// ============================================================================
// kernel/src/net/runtime/stack/core_impl/receive.rs - ランタイム / スタック / コア実装 / 受信処理
// ============================================================================

// =============================================================================
// Receive Path — IPv4/IPv6 incoming packet processing
//
// =============================================================================

use super::*;
use crate::net::l3::delivery::{EchoData, IpDelivery};
use crate::net::l3::ipv6::Ipv6IngressPacket;
use crate::net::l4::tcp::tcp_rx::{TcpAddresses, process_tcp_window_on};
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::transport::tcp_table_in;

fn tcp_ipv6_destination(destination: Ipv6Address) -> bool {
    !destination.is_unspecified() && !destination.is_multicast()
}

fn is_ipv4_ping_reply(code: u8, identifier: u16) -> bool {
    // RFC 792, Echo or Echo Reply: code zero and the sender's identifier.
    code == 0 && identifier == crate::net::runtime::icmp::PING_IDENTIFIER
}

impl NetworkStack {
    pub fn process_icmp_payload(
        &mut self,
        runtime: NetRuntimeHandle,
        ingress_if_id: NetIfId,
        payload: kernel_api::resource::net::PacketPayload,
        src_ip: Ipv4Address,
        dst_ip: Ipv4Address,
        _ttl: u8,
        current_time: u64,
    ) {
        let Some(ingress_config) = self.interface_config(ingress_if_id) else {
            return;
        };
        if !ingress_config.ipv4.is_assigned_unicast(dst_ip) {
            return;
        }

        let result = {
            let Some(state) = self.interfaces.get_mut(&ingress_if_id) else {
                return;
            };
            state
                .icmp
                .process_payload(&payload, src_ip, dst_ip, current_time)
        };

        match result {
            IcmpResult::SendEchoReply {
                src_ip,
                identifier,
                sequence,
                data_offset,
                data_len,
            } => {
                if !ingress_config.icmp_echo_enabled {
                    return;
                }
                let Some(echo_data) = EchoData::from_request(payload, data_offset, data_len) else {
                    self.record_rx_error_on(ingress_if_id);
                    return;
                };
                self.send_icmp_echo_reply_payload(
                    ingress_if_id,
                    src_ip,
                    identifier,
                    sequence,
                    echo_data,
                    current_time,
                );
            }
            IcmpResult::EchoReplyReceived {
                code,
                identifier,
                sequence,
            } => {
                if !is_ipv4_ping_reply(code, identifier) {
                    return;
                }
                // The waiter is runtime-wide. A queued second delivery could
                // complete a different ping after this key has been reused.
                crate::net::api::icmp::notify_icmp_echo_reply_in(
                    runtime,
                    *src_ip.as_bytes(),
                    sequence,
                    crate::time::precise_time_nanos(),
                );
            }
            IcmpResult::Error { icmp_type, code } => {
                self.handle_icmp_error_payload(
                    runtime,
                    ingress_if_id,
                    &payload,
                    icmp_type,
                    code,
                    current_time,
                );
            }
            IcmpResult::Redirect {
                code,
                gateway,
                destination,
            } => {
                self.handle_icmp_redirect(ingress_if_id, code, gateway, destination, src_ip);
            }
            IcmpResult::SendTimestampReply {
                src_ip,
                identifier,
                sequence,
                originate_ts,
                receive_ts,
                transmit_ts,
            } => {
                self.send_icmp_timestamp_reply(
                    ingress_if_id,
                    src_ip,
                    identifier,
                    sequence,
                    originate_ts,
                    receive_ts,
                    transmit_ts,
                    current_time,
                );
            }
            IcmpResult::Invalid => self.record_rx_error_on(ingress_if_id),
            IcmpResult::Ignored => {}
        }
    }

    pub(crate) fn deliver_ipv4(
        &mut self,
        if_id: NetIfId,
        delivery: IpDelivery<Ipv4Address>,
        now: u64,
    ) {
        let IpDelivery {
            source,
            destination,
            hop_limit,
            protocol,
            transport,
        } = delivery;
        match protocol {
            IpProtocol::Udp => {
                self.process_udp_payload(if_id, transport, source, destination, hop_limit, now);
            }
            // RFC 9293 §3.9.2.3: silently discard group traffic before TCP
            // can consult a listener or generate a reply, even after reassembly.
            IpProtocol::Tcp
                if !self
                    .interfaces
                    .get(&if_id)
                    .is_some_and(|state| state.config.ipv4.is_assigned_unicast(destination)) =>
            {
                self.record_dropped_on(if_id);
            }
            IpProtocol::Tcp => process_tcp_window_on(
                self.runtime,
                if_id,
                TcpAddresses::V4 {
                    source,
                    destination,
                },
                transport,
            ),
            IpProtocol::Icmp => {
                if let Ok(payload) = transport.into_payload() {
                    self.process_icmp_payload(
                        self.runtime,
                        if_id,
                        payload,
                        source,
                        destination,
                        hop_limit,
                        now,
                    );
                }
            }
            IpProtocol::Igmp => {
                if let Ok(payload) = transport.into_payload() {
                    self.process_igmp_payload(if_id, &payload, source, hop_limit);
                }
            }
            _ => {}
        }
    }

    /// Dispatch tries to refresh the stack before each command. If the manager
    /// was busy or published a newer snapshot, reject the stale view.
    pub(crate) fn ingress_topology_ready(&self) -> bool {
        let revision =
            crate::net::runtime::manager::current_interface_topology_revision_in(self.runtime);
        !self.needs_interface_topology_revision(revision)
    }

    /// Reapply normal IPv4 admission, including the unconfigured DHCP window.
    pub(crate) fn accepts_reassembled_ipv4(
        &self,
        if_id: NetIfId,
        destination: Ipv4Address,
    ) -> bool {
        self.ingress_topology_ready()
            && self
                .interfaces
                .get(&if_id)
                .is_some_and(|state| state.ipv4.is_for_us(&destination))
    }

    /// A queued datagram can outlive its address.
    pub(crate) fn accepts_reassembled_ipv6(
        &self,
        if_id: NetIfId,
        destination: Ipv6Address,
    ) -> bool {
        self.ingress_topology_ready()
            && self
                .interfaces
                .get(&if_id)
                .and_then(|state| state.ipv6.as_ref())
                .is_some_and(|ip| ip.is_for_us(&destination))
    }

    pub(crate) fn deliver_ipv6(
        &mut self,
        if_id: NetIfId,
        delivery: IpDelivery<Ipv6Address>,
        source_mac: MacAddress,
        now: u64,
    ) {
        let IpDelivery {
            source,
            destination,
            hop_limit,
            protocol,
            transport,
        } = delivery;
        match protocol {
            IpProtocol::Udp => {
                self.process_udp_payload_v6(if_id, transport, source, destination, hop_limit);
            }
            IpProtocol::Tcp if !tcp_ipv6_destination(destination) => self.record_dropped_on(if_id),
            IpProtocol::Tcp if transport.span().is_empty() => self.record_rx_error_on(if_id),
            IpProtocol::Tcp => process_tcp_window_on(
                self.runtime,
                if_id,
                TcpAddresses::V6 {
                    source,
                    destination,
                },
                transport,
            ),
            IpProtocol::Icmpv6 => match transport.into_payload() {
                Ok(payload) => self.process_icmpv6_data(
                    self.runtime,
                    if_id,
                    payload,
                    source,
                    destination,
                    source_mac,
                    hop_limit,
                    now,
                ),
                Err(_) => self.record_rx_error_on(if_id),
            },
            _ => {}
        }
    }

    pub(crate) fn process_ipv6_ingress(
        &mut self,
        ingress_if_id: NetIfId,
        current_time: u64,
        src_mac: MacAddress,
        packet: Ipv6IngressPacket,
    ) {
        if !self.ingress_topology_ready() {
            self.record_dropped_on(ingress_if_id);
            return;
        }
        let Some(state) = self.interfaces.get_mut(&ingress_if_id) else {
            return;
        };
        let Some(ipv6) = state.ipv6.as_mut() else {
            return;
        };

        // The buffers belong to this replica, not a later manager snapshot.
        let link_epoch = state.link_epoch;
        match ipv6.process_ingress(packet, current_time) {
            Ipv6ProcessResult::Deliver(delivery) => {
                self.deliver_ipv6(ingress_if_id, delivery, src_mac, current_time);
            }
            Ipv6ProcessResult::NoNextHeader => {}
            Ipv6ProcessResult::Reassembled(payload) => {
                // Reassembled IPv6 payload is offloaded to endpoint async path.
                let _ = crate::net::runtime::command::try_enqueue_command_in(
                    self.runtime,
                    crate::net::runtime::command::RuntimeCommand::Ingress(
                        crate::net::runtime::command::IngressCommand::ReassembledIpv6 {
                            if_id: ingress_if_id,
                            link_epoch,
                            payload,
                        },
                    ),
                );
            }
            Ipv6ProcessResult::FragmentPending => {
                // Waiting for additional fragments.
            }
            Ipv6ProcessResult::ReassemblyError(err, src, _dst, quoted_packet) => match err {
                crate::net::l3::ipv6::Ipv6ReassemblyError::Overlap => {
                    // RFC 8200 / RFC 5722: overlapping fragments are silently dropped.
                    log::warn!(
                        "IPv6: Fragment overlap from {} - discarding (RFC 8200)",
                        src
                    );
                }
                crate::net::l3::ipv6::Ipv6ReassemblyError::ResourceLimit => {
                    log::warn!(
                        "IPv6: Fragment budget exceeded by datagram from {} - discarding",
                        src
                    );
                }
                crate::net::l3::ipv6::Ipv6ReassemblyError::InvalidSize
                | crate::net::l3::ipv6::Ipv6ReassemblyError::PacketTooLarge => {
                    // RFC 8200: Parameter Problem, pointer to Payload Length field.
                    self.send_icmpv6_parameter_problem_payload(
                        ingress_if_id,
                        src,
                        0,
                        4,
                        quoted_packet,
                    );
                }
                crate::net::l3::ipv6::Ipv6ReassemblyError::IncompleteHeaderChain => {
                    // RFC 7112: pointer targets first byte of Fragment Header.
                    let fragment_header_pointer =
                        (quoted_packet.total_len() as u32).saturating_sub(8);
                    self.send_icmpv6_parameter_problem_payload(
                        ingress_if_id,
                        src,
                        0,
                        fragment_header_pointer,
                        quoted_packet,
                    );
                }
            },
            Ipv6ProcessResult::UnknownNextHeader(_proto, pointer, src, _dst, orig_packet) => {
                // RFC 4443 Section 3.4: Parameter Problem (Code 1).
                self.send_icmpv6_parameter_problem_payload(
                    ingress_if_id,
                    src,
                    1,
                    pointer,
                    orig_packet,
                );
            }
            Ipv6ProcessResult::ParameterProblem(code, pointer, src, _dst, orig_packet) => {
                // RFC 4443 Section 3.4: Parameter Problem with specific code (e.g. Code 2 for Unrecognized Option).
                self.send_icmpv6_parameter_problem_payload(
                    ingress_if_id,
                    src,
                    code,
                    pointer,
                    orig_packet,
                );
            }
            Ipv6ProcessResult::Dropped => self.record_dropped_on(ingress_if_id),
            Ipv6ProcessResult::Error => self.record_rx_error_on(ingress_if_id),
        }
    }

    // =========================================================================
    // IPv6 Processing
    // =========================================================================

    /// Process ICMPv6 data
    pub(crate) fn process_icmpv6_data(
        &mut self,
        runtime: NetRuntimeHandle,
        if_id: super::NetIfId,
        payload: kernel_api::resource::net::PacketPayload,
        src: Ipv6Address,
        dst: Ipv6Address,
        src_mac: MacAddress,
        hop_limit: u8,
        current_time: u64,
    ) {
        let ingress_if_id = if_id;
        let Some(state) = self.interfaces.get(&ingress_if_id) else {
            return;
        };
        let Some(ref icmpv6) = state.icmpv6 else {
            return;
        };
        let result = icmpv6.process_payload(payload, src, dst, src_mac, hop_limit, current_time);

        match result {
            Icmpv6Result::SendEchoReply {
                dst: reply_dst,
                identifier,
                sequence,
                data: echo_data,
            } => {
                // SECURITY: RFC 4443 に従い multicast Echo Request へ応答しない。
                if dst.is_multicast() {
                    return;
                }

                // Choose source address: if the original request was to our global address,
                // use that as source for the reply.
                let mut reply_src = None;
                if let Some(config) = self
                    .interface_config_or_runtime(ingress_if_id)
                    .and_then(|cfg| cfg.ipv6)
                {
                    if config.addresses.assigned().any(|address| address == dst) {
                        reply_src = Some(dst);
                    }
                    if reply_src.is_none() {
                        reply_src = config.addresses.link_local();
                    }
                }

                if let Some(src_addr) = reply_src {
                    self.send_icmpv6_echo_reply_with_src_on(
                        ingress_if_id,
                        src_addr,
                        reply_dst,
                        identifier,
                        sequence,
                        echo_data,
                    );
                }
            }
            Icmpv6Result::EchoReplyReceived {
                identifier,
                sequence,
            } => {
                log::info!(
                    "ICMPv6: Echo Reply received id={} seq={}",
                    identifier,
                    sequence
                );
            }
            Icmpv6Result::NdpMessage {
                msg_type,
                data: ndp_data,
                src: ndp_src,
                dst: ndp_dst,
                src_mac: ndp_src_mac,
                hop_limit,
            } => {
                self.process_ndp_message(
                    runtime,
                    ingress_if_id,
                    msg_type,
                    ndp_data,
                    ndp_src,
                    ndp_dst,
                    ndp_src_mac,
                    hop_limit,
                    current_time,
                );
            }
            Icmpv6Result::PacketTooBig {
                quoted_src,
                dst,
                mtu,
                quoted_packet,
            } => {
                let local = self
                    .interface_config_or_runtime(ingress_if_id)
                    .and_then(|config| config.ipv6)
                    .is_some_and(|config| {
                        config.addresses.assigned().any(|addr| addr == quoted_src)
                    });
                if !local
                    || !matches_ipv6_pmtu_quote(
                        runtime,
                        ingress_if_id,
                        quoted_src,
                        dst,
                        mtu,
                        &quoted_packet,
                    )
                {
                    return;
                }
                let now = self.current_time();
                if let Some(state) = self.interfaces.get_mut(&ingress_if_id) {
                    state.ipv6_pmtu_cache.update(dst, mtu, now);
                }
            }

            Icmpv6Result::DestinationUnreachable {
                code,
                quoted_src,
                quoted_dst,
                quoted_packet,
            } => {
                log::warn!(
                    "ICMPv6: Destination Unreachable (code={}) src={} dst={}",
                    code,
                    quoted_src,
                    quoted_dst
                );
                self.handle_icmpv6_error_transport_notification(
                    runtime,
                    ingress_if_id,
                    quoted_src,
                    quoted_dst,
                    Icmpv6Type::DestinationUnreachable,
                    code,
                    &quoted_packet,
                );
            }
            Icmpv6Result::TimeExceeded {
                code,
                quoted_src,
                quoted_dst,
                quoted_packet,
            } => {
                log::warn!(
                    "ICMPv6: Time Exceeded (code={}) src={} dst={}",
                    code,
                    quoted_src,
                    quoted_dst
                );
                self.handle_icmpv6_error_transport_notification(
                    runtime,
                    ingress_if_id,
                    quoted_src,
                    quoted_dst,
                    Icmpv6Type::TimeExceeded,
                    code,
                    &quoted_packet,
                );
            }
            Icmpv6Result::ParameterProblem {
                code,
                pointer,
                quoted_src,
                quoted_dst,
                quoted_packet,
            } => {
                log::warn!(
                    "ICMPv6: Parameter Problem (code={}, pointer={}) src={} dst={}",
                    code,
                    pointer,
                    quoted_src,
                    quoted_dst
                );
                self.handle_icmpv6_error_transport_notification(
                    runtime,
                    ingress_if_id,
                    quoted_src,
                    quoted_dst,
                    Icmpv6Type::ParameterProblem,
                    code,
                    &quoted_packet,
                );
            }
            Icmpv6Result::Dropped | Icmpv6Result::Error => {}
        }
    }

    /// Process NDP message
    pub(crate) fn process_ndp_message(
        &mut self,
        runtime: NetRuntimeHandle,
        if_id: super::NetIfId,
        msg_type: crate::net::l3::icmpv6::Icmpv6Type,
        payload: kernel_api::resource::net::PacketPayload,
        src: Ipv6Address,
        dst: Ipv6Address,
        src_mac: MacAddress,
        hop_limit: u8,
        current_time: u64,
    ) {
        use crate::net::l3::ndp::{TentativeObservation, ValidatedNdp};
        use crate::net::runtime::manager::{self, DadEvent};

        let Some(message) =
            ValidatedNdp::parse(msg_type, &payload, src, dst, *src_mac.as_bytes(), hop_limit)
        else {
            return;
        };
        if let Some((target, observation)) = message.tentative_observation()
            && self
                .interface_config(if_id)
                .and_then(|config| config.ipv6)
                .is_some_and(|ipv6| {
                    ipv6.addresses
                        .entries
                        .iter()
                        .flatten()
                        .any(|entry| entry.address == target && !entry.assigned())
                })
        {
            if let TentativeObservation::Conflict { nonce } = observation
                && manager::update_ipv6_dad_in(
                    runtime,
                    if_id,
                    target,
                    DadEvent::Conflict {
                        received_nonce: nonce,
                    },
                )
                .is_ok_and(|changed| changed)
            {
                self.refresh_interface_topology();
            }
            return;
        }
        let ingress_if_id = if_id;
        let (link_epoch, result) = {
            let Some(state) = self.interfaces.get_mut(&ingress_if_id) else {
                return;
            };
            let Some(ref mut ndp) = state.ndp else {
                return;
            };
            (state.link_epoch, ndp.process(message, current_time))
        };

        match result {
            NdpResult::SendNeighborAdvertisement {
                dst: na_dst,
                target,
                our_mac,
                solicited,
            } => {
                // Get our link-local address
                let our_addr = self
                    .interface_config_or_runtime(ingress_if_id)
                    .and_then(|cfg| cfg.ipv6)
                    .and_then(|cfg| cfg.addresses.link_local());
                if let Some(our_addr) = our_addr {
                    let Some(na_msg) = NdpProcessor::build_na(
                        self.runtime,
                        &our_addr,
                        &na_dst,
                        &target,
                        &our_mac,
                        solicited,
                    ) else {
                        self.record_dropped_on(ingress_if_id);
                        return;
                    };
                    self.send_ipv6_icmpv6_on(ingress_if_id, &our_addr, &na_dst, na_msg);
                    log::info!("NDP: Sent NA for {} to {}", target, na_dst);
                }
            }
            NdpResult::SendNeighborAdvertisementMulticast { target, our_mac } => {
                // Get our link-local address
                let our_addr = self
                    .interface_config_or_runtime(ingress_if_id)
                    .and_then(|cfg| cfg.ipv6)
                    .and_then(|cfg| cfg.addresses.link_local());
                if let Some(our_addr) = our_addr {
                    let mcast_dst = Ipv6Address::ALL_NODES_LINK_LOCAL;
                    let Some(na_msg) = NdpProcessor::build_na(
                        self.runtime,
                        &our_addr,
                        &mcast_dst,
                        &target,
                        &our_mac,
                        false, // solicited = false for multicast defense
                    ) else {
                        self.record_dropped_on(ingress_if_id);
                        return;
                    };
                    self.send_ipv6_icmpv6_on(ingress_if_id, &our_addr, &mcast_dst, na_msg);
                    log::info!(
                        "NDP: Sent Multicast NA for {} to defend address (DAD)",
                        target
                    );
                }
            }
            NdpResult::NeighborUpdated { ip, update } => {
                if !self.ingress_topology_ready() {
                    return;
                }
                if let Some(mac) = update.learned_mac() {
                    crate::net::l3::ndp::notify_ndp_resolved_in(
                        runtime,
                        ingress_if_id,
                        ip.octets(),
                        mac,
                    );
                    self.drain_ndp_pending_on(ingress_if_id, &ip);
                }
                crate::net::runtime::command::broadcast_command_in(runtime, || {
                    crate::net::runtime::command::RuntimeCommand::Control(
                        crate::net::runtime::command::ControlCommand::NeighborCacheV6 {
                            if_id: ingress_if_id,
                            link_epoch,
                            ip,
                            update,
                            observed_at: current_time,
                        },
                    )
                });
            }
            NdpResult::RouterAdvertisement {
                router,
                router_lifetime_secs,
                prefixes,
            } => {
                match crate::net::runtime::manager::learn_ipv6_ra_in(
                    self.runtime,
                    if_id,
                    router,
                    router_lifetime_secs,
                    &prefixes,
                    current_time,
                ) {
                    Ok(()) => self.refresh_interface_topology(),
                    Err(error) => {
                        log::warn!(
                            "[NET] IPv6 router advertisement on if{} rejected: {:?}",
                            if_id.0,
                            error
                        );
                        return;
                    }
                }
            }
            NdpResult::None => {}
        }
    }

    pub fn process_igmp_payload(
        &mut self,
        if_id: NetIfId,
        payload: &kernel_api::resource::net::PacketPayload,
        src_ip: Ipv4Address,
        ttl: u8,
    ) {
        if ttl != 1 {
            log::warn!("IGMP: Dropping packet with invalid TTL {}", ttl);
            return;
        }

        let Some(config) = self.interface_config(if_id) else {
            return;
        };
        let local_ip = config.ipv4.address;
        let subnet_mask = config.ipv4.subnet_mask;
        if local_ip.apply_mask(subnet_mask) != src_ip.apply_mask(subnet_mask) {
            log::warn!("IGMP: Dropping packet from different subnet {}", src_ip);
            return;
        }

        if !self.reconcile_multicast(crate::task::current_tick()) {
            return;
        }
        let result = {
            let Some(state) = self.interfaces.get_mut(&if_id) else {
                return;
            };
            state.igmp.process_payload(payload, src_ip)
        };

        match result {
            IgmpResult::GeneralQueryReceived { max_resp_time: _ } => {}
            IgmpResult::GroupQueryReceived {
                group: _,
                max_resp_time: _,
            } => {}
            IgmpResult::ReportReceived { group: _ } => {}
            IgmpResult::Ignored => {}
            IgmpResult::InvalidPacket | IgmpResult::InvalidChecksum => {
                if let Some(stats) = self.interface_stats(if_id) {
                    stats.record_rx_error();
                }
            }
            IgmpResult::UnknownType(_) => {
                if let Some(stats) = self.interface_stats(if_id) {
                    stats.record_dropped();
                }
            }
        }

        self.flush_multicast();
    }
}

/// PTB quotes can end before the original datagram ends, but must include
/// enough of a supported transport to associate the report with local traffic.
fn matches_ipv6_pmtu_quote(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    src: Ipv6Address,
    dst: Ipv6Address,
    mtu: u32,
    packet: &PacketPayload,
) -> bool {
    use crate::net::l4::EndpointAddr;

    let view = PacketPayloadView::new(packet);
    let Some([version, _, _, _, len_hi, len_lo]) = view.read_array::<6>(0) else {
        return false;
    };
    let original_len = u32::from(u16::from_be_bytes([len_hi, len_lo])) + 40;
    if version >> 4 != 6 || mtu < 1280 || mtu >= original_len {
        return false;
    }
    let Some((protocol, transport)) = crate::net::payload::ipv6_transport_payload(packet) else {
        return false;
    };
    // Do not interpret bytes past the end of the original IP payload as transport.
    let offset = view.total_len() - transport.total_len();
    if offset + 8 > original_len as usize {
        return false;
    }
    let Some([sh, sl, dh, dl, a, b, c, d]) = transport.read_array::<8>(0) else {
        return false;
    };
    let local_port = u16::from_be_bytes([sh, sl]);
    let remote_port = u16::from_be_bytes([dh, dl]);
    match protocol {
        IpProtocol::Tcp => tcp_table_in(runtime).validate_icmp_sequence(
            if_id,
            EndpointAddr::new_v6(src.octets(), local_port),
            EndpointAddr::new_v6(dst.octets(), remote_port),
            u32::from_be_bytes([a, b, c, d]),
        ),
        IpProtocol::Udp => {
            let udp_len = usize::from(u16::from_be_bytes([a, b]));
            udp_len >= 8
                && offset + udp_len == original_len as usize
                && [c, d] != [0, 0]
                && remote_port != 0
                && crate::net::l4::socket::find_udp_by_port_in(runtime, local_port, if_id).is_some()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tcp_destination_tests {
    use super::*;

    #[test]
    fn tcp_ipv4_requires_assignment_on_ingress() {
        let destination = Ipv4Address::new([10, 1, 2, 9]);
        let mut config = Ipv4Config::default();
        assert!(!config.is_assigned_unicast(destination));
        config.address = Ipv4Address::new([10, 1, 2, 10]);
        assert!(!config.is_assigned_unicast(destination));
        config.address = destination;
        assert!(config.is_assigned_unicast(destination));
        config.address = Ipv4Address::LOOPBACK;
        assert!(config.is_assigned_unicast(Ipv4Address::LOOPBACK));
    }

    #[test]
    fn tcp_ipv4_delivery_uses_unicast_destinations() {
        let mut config = Ipv4Config {
            address: Ipv4Address::new([10, 1, 2, 9]),
            subnet_mask: Ipv4Address::new([255, 255, 255, 248]),
            ..Ipv4Config::default()
        };
        assert!(config.is_assigned_unicast(config.address));
        for destination in [
            Ipv4Address::ANY,
            Ipv4Address::BROADCAST,
            Ipv4Address::new([10, 1, 2, 15]),
            Ipv4Address::new([224, 0, 0, 1]),
        ] {
            // Equality alone cannot make a non-unicast address admissible.
            let invalid = Ipv4Config {
                address: destination,
                ..config
            };
            assert!(!invalid.is_assigned_unicast(destination));
        }
        // The upper endpoint remains unicast even with all host bits set.
        config.subnet_mask = Ipv4Address::new([255, 255, 255, 254]);
        assert!(config.is_assigned_unicast(config.address));
        config.subnet_mask = Ipv4Address::new([255, 255, 255, 255]);
        assert!(config.is_assigned_unicast(config.address));
    }

    #[test]
    fn tcp_ipv6_delivery_uses_unicast_destinations() {
        assert!(tcp_ipv6_destination(Ipv6Address::from_eui64(&[
            2, 0, 0, 0, 0, 1
        ])));
        assert!(!tcp_ipv6_destination(Ipv6Address::ALL_NODES_LINK_LOCAL));
        assert!(!tcp_ipv6_destination(Ipv6Address::UNSPECIFIED));
    }
}

#[cfg(any(
    feature = "qemu-test-export",
    all(test, any(feature = "std", target_os = "linux"))
))]
pub(super) fn assert_echo_reply_is_immediate(
    stack: &mut NetworkStack,
    if_id: NetIfId,
    peer: Ipv4Address,
    local: Ipv4Address,
    payload: impl FnOnce(&[u8]) -> kernel_api::resource::net::PacketPayload,
) {
    use crate::net::l3::icmp::{IcmpEchoBuilder, IcmpEchoHeader};
    use crate::net::runtime::icmp::icmp_runtime_in;
    use core::task::{Poll, Waker};

    let runtime = stack.runtime;
    let registry = icmp_runtime_in(runtime);
    let sequence = 7;
    let source = *peer.as_bytes();
    let waiter = registry.register_echo_waiter(source, sequence).unwrap();
    assert!(waiter.poll_result(Waker::noop()).is_pending());
    assert!(
        registry.submit_echo(source, sequence, Some(waiter.owner()), || {
            Some(crate::time::precise_time_nanos())
        })
    );

    let mut bytes = [0; IcmpEchoHeader::SIZE];
    let len = IcmpEchoBuilder::new(&mut bytes)
        .unwrap()
        .build_reply(0x1234, sequence)
        .finalize();
    stack.process_icmp_payload(runtime, if_id, payload(&bytes[..len]), peer, local, 64, 2);
    let Poll::Ready(Ok(reply)) = waiter.poll_result(Waker::noop()) else {
        panic!("reply should not require a command worker");
    };
    assert_eq!((reply.source, reply.sequence), (source, sequence));
    drop(waiter);
    let next = registry.register_echo_waiter(source, sequence).unwrap();
    assert!(next.poll_result(Waker::noop()).is_pending());
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
mod tests {
    use super::*;
    use crate::net::l4::test_support::packet_fixture_with_data;
    use crate::net::l4::udp::UdpEndpoint;
    use crate::net::types::InterfaceScope;

    #[test]
    fn header_only_echo_v4_reaches_the_existing_egress_gate() {
        use crate::net::l3::icmp::{IcmpEchoBuilder, IcmpEchoHeader};
        use crate::net::security::firewall::{
            FirewallAction, FirewallDirection, enable_in, set_default_policy_in,
        };
        use kernel_api::resource::net::PacketPayload;

        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        let mut stack = NetworkStack::new_in(runtime);
        let if_id = NetIfId(1);
        let local = Ipv4Address::new([192, 0, 2, 2]);
        let peer = Ipv4Address::new([192, 0, 2, 1]);
        let mut config = NetworkConfig::default();
        config.ipv4.address = local;
        enable_in(runtime).unwrap();
        set_default_policy_in(runtime, FirewallDirection::Egress, FirewallAction::Deny).unwrap();
        let mut bytes = [0; IcmpEchoHeader::SIZE];
        IcmpEchoBuilder::new(&mut bytes)
            .unwrap()
            .build_request(0x1234, 7)
            .finalize();
        for enabled in [false, true] {
            config.icmp_echo_enabled = enabled;
            stack.register_interface_state(if_id, config);
            let counters = |stack: &NetworkStack| {
                let stats = stack.interface_stats(if_id).unwrap();
                (
                    stats.rx_errors.load(Ordering::Relaxed),
                    stats.rx_dropped.load(Ordering::Relaxed),
                    stats.tx_packets.load(Ordering::Relaxed),
                )
            };
            let (errors, dropped, sent) = counters(&stack);
            let request = PacketPayload::try_single(packet_fixture_with_data(&bytes)).unwrap();
            stack.process_icmp_payload(runtime, if_id, request, peer, local, 64, 1);
            assert_eq!(
                counters(&stack),
                (errors, dropped + u64::from(enabled), sent)
            );
        }
    }

    #[test]
    fn echo_v6_distinguishes_empty_and_nonempty_data_after_validation() {
        use crate::net::l3::ipv4::data_checksum;
        use crate::net::l3::ipv6::ipv6_pseudo_header_checksum;
        use kernel_api::resource::net::PacketPayload;

        let peer = Ipv6Address::parse_text("fe80::1").unwrap();
        let local = Ipv6Address::parse_text("fe80::2").unwrap();
        let mac = MacAddress::new([2, 0, 0, 0, 0, 1]);
        for len in [8, 11] {
            let mut bytes = [128, 0, 0, 0, 0x12, 0x34, 0, 7, 1, 2, 3];
            let pseudo = ipv6_pseudo_header_checksum(&peer, &local, IpProtocol::Icmpv6, len as u32);
            let checksum = data_checksum(&bytes[..len], pseudo);
            bytes[2..4].copy_from_slice(&checksum.to_be_bytes());
            let process = |enabled| {
                let request = PacketPayload::try_pair(
                    packet_fixture_with_data(&bytes[..5]),
                    packet_fixture_with_data(&bytes[5..len]),
                )
                .unwrap();
                Icmpv6Processor::new(enabled).process_payload(request, peer, local, mac, 64, 1)
            };
            assert!(matches!(process(false), Icmpv6Result::Dropped));
            let Icmpv6Result::SendEchoReply {
                dst,
                identifier,
                sequence,
                data,
            } = process(true)
            else {
                panic!("valid unicast Echo Request");
            };
            assert_eq!((dst, identifier, sequence), (peer, 0x1234, 7));
            match data {
                EchoData::Empty => assert_eq!(len, 8),
                EchoData::Bytes(payload) => {
                    assert_eq!(len, 11);
                    assert_eq!(
                        PacketPayloadView::new(&payload).read_array::<3>(0),
                        Some([1, 2, 3])
                    );
                }
            }
        }
    }

    #[test]
    fn ipv4_ping_matches_the_echo_code_and_its_own_identifier() {
        assert!(is_ipv4_ping_reply(0, 0x1234));
        assert!(!is_ipv4_ping_reply(0, 0));
        assert!(!is_ipv4_ping_reply(1, 0x1234));
    }

    #[test]
    fn ipv4_echo_reply_completes_without_a_command_worker() {
        use kernel_api::resource::net::PacketPayload;

        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        let mut stack = NetworkStack::new_in(runtime);
        let if_id = NetIfId(1);
        let local = Ipv4Address::new([192, 0, 2, 2]);
        let peer = Ipv4Address::new([192, 0, 2, 1]);
        let mut config = NetworkConfig::default();
        config.ipv4.address = local;
        stack.register_interface_state(if_id, config);
        assert_echo_reply_is_immediate(&mut stack, if_id, peer, local, |bytes| {
            PacketPayload::try_single(packet_fixture_with_data(bytes)).unwrap()
        });
        // A normal reply may have its identifier split between RX segments.
        assert_echo_reply_is_immediate(&mut stack, if_id, peer, local, |bytes| {
            PacketPayload::try_pair(
                packet_fixture_with_data(&bytes[..5]),
                packet_fixture_with_data(&bytes[5..]),
            )
            .unwrap()
        });
    }

    #[test]
    fn no_next_header_preserves_ingress_policy_and_raw_bytes() {
        use crate::net::l2::ethernet::{EtherType, EthernetFrameMut, EthernetHeader};
        use crate::net::l4::socket::{Socket, register_raw_scope_in};
        use crate::net::payload::PayloadSpanRef;
        use crate::net::runtime::command::{IngressCommand, RuntimeCommand};
        use crate::net::runtime::command_handler::RuntimeCommandHandler;
        use crate::net::runtime::manager::{self, LinkState, PrimaryPreference};
        use crate::net::security::firewall::{
            FirewallAction, FirewallDirection, FirewallProtocol, FirewallRule, add_rule_in,
            set_default_policy_in,
        };
        use kernel_api::resource::net::PacketPayload;

        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        manager::init_network_manager_in(runtime);
        let if_id = manager::register_interface_in(runtime, "v6", PrimaryPreference::Auto).unwrap();
        let config = NetworkConfig {
            ipv6: Some(Ipv6Config::default()),
            ..NetworkConfig::default()
        };
        manager::set_interface_config_in(runtime, if_id, config).unwrap();
        manager::set_interface_link_state_in(runtime, if_id, LinkState::Up).unwrap();
        let link_epoch = manager::operational_link_epoch_in(runtime, if_id).unwrap();
        let mut stack = NetworkStack::new_in(runtime);
        let raw = Socket::new_raw_in(runtime);
        register_raw_scope_in(runtime, InterfaceScope::Pinned(if_id), raw.socket_id()).unwrap();
        let handler = RuntimeCommandHandler::new();
        let peer = MacAddress::new([2, 0, 0, 0, 0, 2]);
        let mut bytes = [0; 52];
        let mut ip = Ipv6PacketMut::new(&mut bytes).unwrap();
        ip.init_header();
        ip.set_source(&Ipv6Address::from_eui64(peer.as_bytes()));
        ip.set_destination(&Ipv6Address::ALL_NODES_LINK_LOCAL);
        ip.set_next_header(IpProtocol::from(60u8)); // Destination Options
        ip.payload_mut()
            .copy_from_slice(&[59, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4]);
        ip.finalize(12);
        let mut frame = [0; EthernetHeader::SIZE + 52];
        EthernetFrameMut::new(&mut frame)
            .unwrap()
            .set_destination(MacAddress::new([0x33, 0x33, 0, 0, 0, 1]))
            .set_source(peer)
            .set_ether_type(EtherType::Ipv6)
            .payload_mut()
            .copy_from_slice(&bytes);

        set_default_policy_in(runtime, FirewallDirection::Ingress, FirewallAction::Deny).unwrap();
        for admitted in [false, true] {
            if admitted {
                add_rule_in(
                    runtime,
                    FirewallRule::builder()
                        .ingress()
                        .protocol(FirewallProtocol::Number(59))
                        .allow()
                        .build(),
                )
                .unwrap();
            }
            let payload = PacketPayload::try_pair(
                packet_fixture_with_data(&bytes[..41]),
                packet_fixture_with_data(&bytes[41..]),
            )
            .unwrap();
            for (command, segments) in [
                (
                    IngressCommand::Packet {
                        if_id,
                        packet: packet_fixture_with_data(&frame),
                    },
                    1,
                ),
                (
                    IngressCommand::ReassembledIpv6 {
                        if_id,
                        link_epoch,
                        payload,
                    },
                    2,
                ),
            ] {
                let _ =
                    handler.dispatch(runtime, RuntimeCommand::Ingress(command), Some(&mut stack));
                if admitted {
                    let (original, received_on) = raw.try_recv_raw_payload().unwrap();
                    assert_eq!(received_on, if_id);
                    assert_eq!(original.segments().len(), segments);
                    assert_eq!(
                        PayloadSpanRef::from_payload(&original).read_array::<52>(0),
                        Some(bytes)
                    );
                }
                assert!(raw.try_recv_raw_payload().is_err());
            }
        }
    }

    #[test]
    fn local_ipv6_udp_preserves_zero_hop_limit() {
        use crate::net::l3::ipv6::address_state::{LocalAddressState, LocalIpv6Address};
        use crate::net::l4::udp::{UdpAddr, UdpPayload};

        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        let if_id = NetIfId(1);
        let local = Ipv6Address::parse_text("2001:db8::1").unwrap();
        let peer = Ipv6Address::parse_text("2001:db8::2").unwrap();
        let mut ipv6 = Ipv6Config::default();
        ipv6.addresses.entries[0] = Some(LocalIpv6Address {
            address: local,
            state: LocalAddressState::Preferred,
        });
        let mut stack = NetworkStack::new_in(runtime);
        stack.register_interface_state(
            if_id,
            NetworkConfig {
                ipv6: Some(ipv6),
                ..NetworkConfig::default()
            },
        );
        let socket = UdpEndpoint::bind_in(runtime, InterfaceScope::Pinned(if_id), 8080, None)
            .expect("UDP endpoint");
        for limit in [0, 1] {
            let mut bytes = [0; IPV6_HEADER_SIZE + 8];
            let mut packet = Ipv6PacketMut::new(&mut bytes).unwrap();
            packet.init_header();
            packet.set_source(&peer);
            packet.set_destination(&local);
            packet.set_next_header(IpProtocol::Udp);
            packet.set_hop_limit(limit);
            // Header-only UDP 12345 -> 8080, including the IPv6 checksum.
            packet
                .payload_mut()
                .copy_from_slice(&[0x30, 0x39, 0x1f, 0x90, 0, 8, 0x54, 0xa0]);
            packet.finalize(8);
            let ingress = Ipv6IngressPacket::parse(packet_fixture_with_data(&bytes)).unwrap();
            stack.process_ipv6_ingress(if_id, 1, MacAddress::ZERO, ingress);
            let (received_on, source, received_limit, body) = socket.try_recv().unwrap();
            assert_eq!(received_on, if_id);
            assert_eq!(source, UdpAddr::new_v6(peer, 12345));
            assert_eq!(received_limit, limit);
            assert!(matches!(body, UdpPayload::Empty));
        }
    }

    #[test]
    fn ipv6_pmtu_requires_transport_evidence_on_the_ingress_interface() {
        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        let if_id = NetIfId(1);
        let local = Ipv6Address::from_eui64(&[2, 0, 0, 0, 0, 1]);
        let remote = Ipv6Address::from_eui64(&[2, 0, 0, 0, 0, 2]);
        let _endpoint = UdpEndpoint::bind_in(runtime, InterfaceScope::Pinned(if_id), 12345, None)
            .expect("UDP endpoint");

        let mut quote = [0u8; 48];
        quote[0] = 0x60;
        quote[4..6].copy_from_slice(&1460u16.to_be_bytes());
        quote[6] = u8::from(IpProtocol::Udp);
        quote[8..24].copy_from_slice(local.as_bytes());
        quote[24..40].copy_from_slice(remote.as_bytes());
        quote[40..42].copy_from_slice(&12345u16.to_be_bytes());
        quote[42..44].copy_from_slice(&53u16.to_be_bytes());
        quote[44..46].copy_from_slice(&1460u16.to_be_bytes());
        quote[46..48].copy_from_slice(&1u16.to_be_bytes());

        let matches = |interface, mtu, bytes: &[u8]| {
            let packet = PacketPayload::try_single(packet_fixture_with_data(bytes)).expect("quote");
            matches_ipv6_pmtu_quote(runtime, interface, local, remote, mtu, &packet)
        };
        assert!(matches(if_id, 1280, &quote));
        assert!(!matches(NetIfId(2), 1280, &quote));
        assert!(!matches(if_id, 1279, &quote));
        assert!(!matches(if_id, 1500, &quote));
        assert!(!matches(if_id, 1280, &quote[..44]));
        quote[6] = u8::from(IpProtocol::Tcp);
        assert!(!matches(if_id, 1280, &quote[..47]));
        assert!(!matches(if_id, 1280, &quote));
        quote[6] = u8::from(IpProtocol::Icmpv6);
        assert!(!matches(if_id, 1280, &quote));
        quote[6] = 0; // Extension header with no complete transport in the quote.
        assert!(!matches(if_id, 1280, &quote[..41]));
    }
}
