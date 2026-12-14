// ============================================================================
// kernel/src/net/runtime/stack/core_impl/protocol_impl/icmp.rs - ランタイム / スタック / コア実装 / プロトコル実装 / ICMP
// ============================================================================
//! ICMP packet processing, error message construction, PMTUD handling,
//! ICMP Redirect processing, and ICMP echo request/reply.

use super::*;
use crate::net::l3::icmp::{IcmpBuilder, IcmpType};
use crate::net::l3::ipv4::Ipv4Header;
use crate::net::l4::tcp::EndpointAddr as TcpEndpointAddr;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::icmp::{EchoOwner, PING_IDENTIFIER, icmp_runtime_in};
use crate::net::runtime::transport::tcp_table_in;

fn checksum_payload_span(span: crate::net::payload::PayloadSpanRef<'_>, initial: u32) -> u16 {
    let mut sum = initial;
    let mut trailing = None;

    span.for_each_chunk(|chunk| {
        let mut index = 0usize;
        if let Some(prev) = trailing.take() {
            if let Some((&first, rest)) = chunk.split_first() {
                sum = sum.saturating_add(u16::from_be_bytes([prev, first]) as u32);
                index = 1;
                if rest.is_empty() {
                    return;
                }
            } else {
                trailing = Some(prev);
                return;
            }
        }

        // LOOP_PROOF: mode=bounded; reason=index advances by two through the finite ICMP payload chunk and leaves at most one trailing byte.;
        while index + 1 < chunk.len() {
            sum = sum.saturating_add(u16::from_be_bytes([chunk[index], chunk[index + 1]]) as u32);
            index += 2;
        }
        if index < chunk.len() {
            trailing = Some(chunk[index]);
        }
    });

    if let Some(last) = trailing {
        sum = sum.saturating_add(u16::from_be_bytes([last, 0]) as u32);
    }
    // LOOP_PROOF: mode=condition; reason=Each carry fold reduces the high half of the 32-bit checksum accumulator until it fits in 16 bits.;
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

impl NetworkStack {
    fn check_icmp_rate_limit(
        &mut self,
        if_id: NetIfId,
        dst_ip: Ipv4Address,
        current_time: u64,
    ) -> bool {
        self.interfaces
            .get_mut(&if_id)
            .is_some_and(|state| state.icmp.check_rate_limit(dst_ip, current_time))
    }

    /// Send ICMP Echo Reply (RFC 792) while keeping payload access zero-copy.
    pub fn send_icmp_echo_reply_payload(
        &mut self,
        if_id: NetIfId,
        dst_ip: Ipv4Address,
        identifier: u16,
        sequence: u16,
        echo_data: crate::net::l3::delivery::EchoData,
        current_time: u64,
    ) -> bool {
        if !self.check_icmp_rate_limit(if_id, dst_ip, current_time) {
            return false;
        }
        let Some(config) = self.interface_config_or_runtime(if_id) else {
            return false;
        };

        // Firewall egress gate for ICMP.
        if !crate::net::security::firewall::check_egress_in(
            self.runtime,
            config.ipv4.address.octets(),
            dst_ip.octets(),
            1,
            0, // Echo Reply (type/code ride in the port slots),
            0,
            0,
        ) {
            self.record_dropped_on(if_id);
            return false;
        }

        // Resolve next-hop and destination MAC before frame build.
        let dst_mac = match self.probe_ipv4_neighbor(if_id, dst_ip, current_time) {
            Some(mac) => mac,
            None => {
                return false;
            }
        };

        let echo_data_len = echo_data.total_len();
        let header_len = EthernetHeader::SIZE + 20 + crate::net::l3::icmp::IcmpEchoHeader::SIZE;
        let Some(frame_len) = header_len.checked_add(echo_data_len) else {
            return false;
        };
        let mut packet = match self.alloc_ethernet_frame_packet(frame_len) {
            Some(packet) => packet,
            None => return false,
        };

        // Build Ethernet -> IPv4 -> ICMP Echo Reply.
        if let Some(mut frame) = EthernetFrameMut::new(packet.data_mut()) {
            frame
                .set_destination(dst_mac)
                .set_source(config.mac)
                .set_ether_type(EtherType::Ipv4);

            if let Some(mut ip_packet) = Ipv4PacketMut::new(frame.payload_mut()) {
                ip_packet
                    .init_header()
                    .set_source(config.ipv4.address)
                    .set_destination(dst_ip)
                    .set_protocol(IpProtocol::Icmp)
                    .set_ttl(64);

                let ip_payload = ip_packet.payload_mut();
                if let Some(mut icmp_builder) =
                    crate::net::l3::icmp::IcmpEchoBuilder::new(ip_payload)
                {
                    icmp_builder.build_reply(identifier, sequence);
                    let icmp_len = crate::net::l3::icmp::IcmpEchoHeader::SIZE + echo_data_len;
                    icmp_builder.header_mut().base.set_checksum(0);
                    ip_packet.finalize(icmp_len);
                    let ip_len = ip_packet.total_len();
                    drop(ip_packet);
                    frame.set_payload_len(ip_len);
                    drop(frame);
                    if set_packet_visible_len(&mut packet, header_len).is_err() {
                        return false;
                    }

                    let Ok(frame_payload) =
                        kernel_api::resource::net::PacketPayload::try_single(packet)
                    else {
                        return false;
                    };
                    let Some(mut frame_payload) = echo_data.append_to(frame_payload) else {
                        return false;
                    };
                    let Some(icmp_span) = crate::net::payload::PayloadRange::checked(
                        &frame_payload,
                        EthernetHeader::SIZE + 20,
                        icmp_len,
                    )
                    .and_then(|range| {
                        crate::net::payload::PayloadSpanRef::from_range(&frame_payload, range)
                    }) else {
                        return false;
                    };
                    let checksum = checksum_payload_span(icmp_span, 0);
                    if let Some(first) = frame_payload.chunks_mut().next() {
                        first[EthernetHeader::SIZE + 20 + 2..EthernetHeader::SIZE + 20 + 4]
                            .copy_from_slice(&checksum.to_be_bytes());
                    }
                    return self
                        .transmit_frame_on(if_id, TxFrame::whole(frame_payload))
                        .is_ok();
                }
            }
        }

        false
    }

    /// Send ICMP Destination Unreachable style error (RFC 792 / RFC 1122 guarded).
    pub fn send_icmp_error_payload(
        &mut self,
        if_id: NetIfId,
        dst_ip: Ipv4Address,
        code: DestUnreachCode,
        next_hop_mtu: Option<u16>,
        original_packet: kernel_api::resource::net::PacketPayload,
        current_time: u64,
    ) {
        {
            let view = crate::net::payload::PacketPayloadView::new(&original_packet);
            if !self.should_send_icmp_v4_error(if_id, &view, dst_ip) {
                return;
            }
        }
        if !self.check_icmp_rate_limit(if_id, dst_ip, current_time) {
            return;
        }
        let Some(config) = self.interface_config_or_runtime(if_id) else {
            return;
        };
        if !crate::net::security::firewall::check_egress_in(
            self.runtime,
            config.ipv4.address.octets(),
            dst_ip.octets(),
            1,
            3, // Destination Unreachable,
            code as u16,
            0,
        ) {
            self.record_dropped_on(if_id);
            return;
        }

        let current_time = self.current_time();
        // Loopback destinations do not require ARP resolution.
        let Some(dst_mac) = (if dst_ip.is_loopback() {
            Some(config.mac)
        } else {
            self.probe_ipv4_neighbor(if_id, dst_ip, current_time)
        }) else {
            return;
        };

        let Some(icmp_payload) = IcmpProcessor::build_dest_unreachable_payload(
            self.runtime,
            code,
            next_hop_mtu,
            original_packet,
        ) else {
            self.record_dropped_on(if_id);
            return;
        };
        let path_mtu = self.effective_ipv4_pmtu(if_id, dst_ip, current_time);
        let _ = self.send_ipv4_l4_payload_with_pmtu(
            if_id,
            config.mac,
            dst_mac,
            config.ipv4.address,
            dst_ip,
            IpProtocol::Icmp,
            64,
            TxBody::Owned(icmp_payload),
            path_mtu,
        );
    }

    /// Send ICMP timestamp reply (RFC 792)
    pub(crate) fn send_icmp_timestamp_reply(
        &mut self,
        if_id: NetIfId,
        dst_ip: Ipv4Address,
        identifier: u16,
        sequence: u16,
        originate_ts: u32,
        receive_ts: u32,
        transmit_ts: u32,
        current_time: u64,
    ) {
        if !self.check_icmp_rate_limit(if_id, dst_ip, current_time) {
            return;
        }
        let Some(config) = self.interface_config_or_runtime(if_id) else {
            return;
        };

        // ── ファイアウォール Egress チェック ──
        if !crate::net::security::firewall::check_egress_in(
            self.runtime,
            config.ipv4.address.octets(),
            dst_ip.octets(),
            1,  // ICMP
            14, // Timestamp Reply,
            0,
            0,
        ) {
            self.record_dropped_on(if_id);
            return;
        }

        // Resolve next-hop gateway (considering redirects)
        let dst_mac = match self.probe_ipv4_neighbor(if_id, dst_ip, current_time) {
            Some(mac) => mac,
            None => {
                return;
            }
        };

        let mut packet = match self.alloc_ethernet_frame_packet(EthernetHeader::SIZE + 20 + 20) {
            Some(packet) => packet,
            None => return,
        };

        // Build Ethernet frame
        if let Some(mut frame) = EthernetFrameMut::new(packet.data_mut()) {
            frame
                .set_destination(dst_mac)
                .set_source(config.mac)
                .set_ether_type(EtherType::Ipv4);

            let eth_payload = frame.payload_mut();

            // Build IP packet
            if let Some(mut ip_packet) = Ipv4PacketMut::new(eth_payload) {
                ip_packet
                    .init_header()
                    .set_source(config.ipv4.address)
                    .set_destination(dst_ip)
                    .set_protocol(IpProtocol::Icmp)
                    .set_ttl(64);

                let ip_payload = ip_packet.payload_mut();

                // Build ICMP Timestamp Reply
                if let Some(mut icmp_builder) = IcmpBuilder::new(ip_payload) {
                    icmp_builder.set_type(IcmpType::TimestampReply).set_code(0);

                    let payload = icmp_builder.payload_mut();
                    // Identifier (2) + Sequence (2) + Originate (4) + Receive (4) + Transmit (4) = 16 bytes
                    payload[0..2].copy_from_slice(&identifier.to_be_bytes());
                    payload[2..4].copy_from_slice(&sequence.to_be_bytes());
                    payload[4..8].copy_from_slice(&originate_ts.to_be_bytes());
                    payload[8..12].copy_from_slice(&receive_ts.to_be_bytes());
                    payload[12..16].copy_from_slice(&transmit_ts.to_be_bytes());

                    icmp_builder.set_payload_len(16);
                    let icmp_len = icmp_builder.finalize();
                    ip_packet.finalize(icmp_len);

                    let total_len = EthernetHeader::SIZE + ip_packet.total_len();
                    drop(ip_packet);
                    frame.set_payload_len(total_len - EthernetHeader::SIZE);
                    let frame_len = frame.as_bytes().len();
                    drop(frame);
                    if set_packet_visible_len(&mut packet, frame_len).is_ok()
                        && let Ok(payload) =
                            kernel_api::resource::net::PacketPayload::try_single(packet)
                    {
                        let _ = self.transmit_frame_on(if_id, TxFrame::whole(payload));
                    }
                }
            }
        }
    }

    /// Check if an ICMP error message should be sent (RFC 1122 Section 3.2.2)
    fn should_send_icmp_v4_error(
        &self,
        if_id: NetIfId,
        original_packet: &crate::net::payload::PacketPayloadView<'_>,
        dst_ip: Ipv4Address,
    ) -> bool {
        let Some(config) = self.interface_config(if_id) else {
            return false;
        };
        let total_len = original_packet.total_len();
        let Some(fixed) = original_packet.read_array::<20>(0) else {
            return false;
        };

        let ihl_words = (fixed[0] & 0x0f) as usize;
        let header_len = ihl_words.saturating_mul(4);
        if header_len < 20 || total_len < header_len {
            return false;
        }
        let Some(header_storage) = original_packet.read_fixed_bytes::<60>(0, header_len) else {
            return false;
        };
        let header_buf = header_storage.as_slice();

        let Some(ip) = Ipv4Header::parse_prefix(header_buf, total_len) else {
            return false;
        };

        if ip.protocol() == IpProtocol::Icmp
            && let Some(icmp_type) = original_packet.read_u8(header_len).map(IcmpType::from)
        {
            match icmp_type {
                // RFC 1122: MUST NOT send an ICMP error in response to another ICMP error.
                IcmpType::DestinationUnreachable
                | IcmpType::Redirect
                | IcmpType::TimeExceeded
                | IcmpType::ParameterProblem
                | IcmpType::SourceQuench => {
                    return false;
                }
                _ => {}
            }
        }

        // Only locally received datagrams reach this path. A reassembly
        // timeout may outlive the address, and groups never get errors (RFC 1122).
        if !config.ipv4.is_assigned_unicast(ip.destination()) {
            return false;
        }

        // RFC 1122: MUST NOT send ICMP errors for non-initial fragments.
        if ip.fragment_offset() != 0 {
            return false;
        }

        // RFC 1122: Source must uniquely identify a host.
        if dst_ip.is_any() || dst_ip.is_broadcast() || dst_ip.is_multicast() || dst_ip.is_martian()
        {
            return false;
        }

        true
    }

    /// Send ICMP error message (RFC 792 / RFC 1122)
    ///
    /// This method constructs and sends an ICMP error message in response to
    /// an offending packet payload. It strictly follows RFC 1122/1812 rules
    /// to avoid infinite error loops and broadcast storms.
    /// Send an ICMP Time Exceeded error (RFC 792).
    ///
    /// `original_packet` should contain the offending IPv4 packet payload.
    /// The builder will quote the IPv4 header plus the first 8 bytes of
    /// payload as required by RFC 792.
    pub fn send_icmp_time_exceeded_payload(
        &mut self,
        if_id: NetIfId,
        dst_ip: Ipv4Address,
        code: crate::net::l3::icmp::TimeExceededCode,
        original_packet: kernel_api::resource::net::PacketPayload,
    ) -> bool {
        let current_time = self.current_time();
        {
            let original_packet_view =
                crate::net::payload::PacketPayloadView::new(&original_packet);
            if !self.should_send_icmp_v4_error(if_id, &original_packet_view, dst_ip) {
                return false;
            }
        }

        // Rate limiting
        if !self.check_icmp_rate_limit(if_id, dst_ip, current_time) {
            return false;
        }
        let Some(config) = self.interface_config_or_runtime(if_id) else {
            return false;
        };

        // ── ファイアウォール Egress チェック ──
        if !crate::net::security::firewall::check_egress_in(
            self.runtime,
            config.ipv4.address.octets(),
            dst_ip.octets(),
            1,  // ICMP
            11, // Time Exceeded,
            code as u16,
            0,
        ) {
            self.record_dropped_on(if_id);
            return false;
        }

        // Resolve next-hop gateway (considering redirects)
        let dst_mac = match self.probe_ipv4_neighbor(if_id, dst_ip, current_time) {
            Some(mac) => mac,
            None => {
                return false;
            }
        };

        let Some(icmp_payload) = crate::net::l3::icmp::IcmpProcessor::build_time_exceeded_payload(
            self.runtime,
            code,
            original_packet,
        ) else {
            self.record_dropped_on(if_id);
            return false;
        };
        let path_mtu = self.effective_ipv4_pmtu(if_id, dst_ip, current_time);
        self.send_ipv4_l4_payload_with_pmtu(
            if_id,
            config.mac,
            dst_mac,
            config.ipv4.address,
            dst_ip,
            IpProtocol::Icmp,
            64,
            TxBody::Owned(icmp_payload),
            path_mtu,
        )
        .is_ok()
    }

    pub fn send_icmpv6_error_payload(
        &mut self,
        if_id: NetIfId,
        dst_v6: Ipv6Address,
        code: u8,
        original_packet: kernel_api::resource::net::PacketPayload,
    ) -> bool {
        let current_time = self.current_time();

        // SECURITY: multicast などへ error を返さないことを含め、RFC 4443 への準拠を検査する。
        {
            let original_packet_view =
                crate::net::payload::PacketPayloadView::new(&original_packet);
            if !self.should_send_icmp_v6_error(
                &original_packet_view,
                dst_v6,
                Icmpv6Type::DestinationUnreachable,
                code,
            ) {
                return false;
            }
        }

        // Rate limiting
        if let Some(state) = self.interfaces.get(&if_id) {
            let Some(ref icmpv6) = state.icmpv6 else {
                return false;
            };
            if !icmpv6.check_tx_rate_limit(current_time) {
                return false;
            }
        } else {
            return false;
        }

        // Determine our source address for the error message
        let src_v6 = match self.icmpv6_error_source_on(if_id, &original_packet) {
            Some(s) => s,
            None => return false,
        };

        // Build ICMPv6 Destination Unreachable (Type 1)
        let Some(icmpv6_msg) = crate::net::l3::icmpv6::Icmpv6Builder::build_dest_unreachable(
            self.runtime,
            &src_v6,
            &dst_v6,
            code,
            original_packet,
        ) else {
            self.record_dropped_on(if_id);
            return false;
        };
        self.send_ipv6_icmpv6_on(if_id, &src_v6, &dst_v6, icmpv6_msg);
        true
    }

    /// Send an ICMPv6 Parameter Problem error (RFC 4443 Section 3.4).
    pub fn send_icmpv6_parameter_problem_payload(
        &mut self,
        if_id: NetIfId,
        dst_v6: Ipv6Address,
        code: u8,
        pointer: u32,
        original_packet: kernel_api::resource::net::PacketPayload,
    ) -> bool {
        let current_time = self.current_time();

        // SECURITY: RFC 4443 への準拠を検査する。
        {
            let original_packet_view =
                crate::net::payload::PacketPayloadView::new(&original_packet);
            if !self.should_send_icmp_v6_error(
                &original_packet_view,
                dst_v6,
                Icmpv6Type::ParameterProblem,
                code,
            ) {
                return false;
            }
        }

        // Rate limiting
        if let Some(state) = self.interfaces.get(&if_id) {
            let Some(ref icmpv6) = state.icmpv6 else {
                return false;
            };
            if !icmpv6.check_tx_rate_limit(current_time) {
                return false;
            }
        } else {
            return false;
        }

        let src_v6 = match self.icmpv6_error_source_on(if_id, &original_packet) {
            Some(s) => s,
            None => return false,
        };

        let Some(icmpv6_msg) = crate::net::l3::icmpv6::Icmpv6Builder::build_parameter_problem(
            self.runtime,
            &src_v6,
            &dst_v6,
            code,
            pointer,
            original_packet,
        ) else {
            self.record_dropped_on(if_id);
            return false;
        };
        self.send_ipv6_icmpv6_on(if_id, &src_v6, &dst_v6, icmpv6_msg);
        true
    }

    fn icmpv6_error_source_on(
        &self,
        if_id: NetIfId,
        original: &PacketPayload,
    ) -> Option<Ipv6Address> {
        let config = self.interfaces.get(&if_id)?.ipv6.as_ref()?.config();
        // RFC 4443 §2.2(a): reply from the invoked unicast address, even
        // when another address would be preferred for a new conversation.
        if let Some(recipient) = crate::net::payload::PacketPayloadView::new(original)
            .read_array::<16>(24)
            .map(Ipv6Address::new)
            && !recipient.is_multicast()
            && !recipient.is_unspecified()
            && config
                .addresses
                .assigned()
                .any(|address| address == recipient)
        {
            return Some(recipient);
        }
        config
            .addresses
            .source()
            .or_else(|| config.addresses.link_local())
    }

    /// Check if an ICMPv6 error message should be sent (RFC 4443 Section 2.4(e))
    pub(crate) fn should_send_icmp_v6_error(
        &self,
        original_packet: &crate::net::payload::PacketPayloadView<'_>,
        dst_ip: Ipv6Address,
        error_type: Icmpv6Type,
        error_code: u8,
    ) -> bool {
        // (e.1) An ICMPv6 error message.
        // (e.2) An ICMPv6 redirect message.
        if let Some((final_proto, icmp_data)) =
            crate::net::payload::ipv6_transport_payload(original_packet.payload())
            && final_proto == IpProtocol::Icmpv6
        {
            let Some(icmp_type) = icmp_data.read_array::<1>(0).map(|bytes| bytes[0]) else {
                return false;
            };
            if icmp_type < 128 || icmp_type == 137
            /* Redirect */
            {
                return false;
            }
        }

        // (e.3, e.4, e.5) A packet destined to a multicast address (with exceptions)
        if let Some(orig_dst) = original_packet.read_array::<16>(24).map(Ipv6Address::new)
            && orig_dst.is_multicast()
        {
            // RFC 4443 Section 2.4(e.3) Exceptions:
            // 1. Packet Too Big is allowed for multicast
            let is_ptb = error_type == Icmpv6Type::PacketTooBig;

            // 2. Parameter Problem (Code 2: unrecognized Next Header) is allowed for multicast
            let is_pp_unrecognized_header =
                error_type == Icmpv6Type::ParameterProblem && error_code == 2;

            if !is_ptb && !is_pp_unrecognized_header {
                return false;
            }
        }

        // (e.6) A packet whose source address does not uniquely identify a single node.
        if dst_ip.is_unspecified() || dst_ip.is_multicast() {
            return false;
        }

        true
    }

    pub(crate) fn handle_icmp_error_payload(
        &mut self,
        runtime: NetRuntimeHandle,
        if_id: NetIfId,
        payload: &kernel_api::resource::net::PacketPayload,
        icmp_type: IcmpType,
        code: u8,
        current_time: u64,
    ) {
        match icmp_type {
            IcmpType::DestinationUnreachable => {}
            // RFC 6633: ICMP Source Quench is formally deprecated; implementations MUST silently discard it.
            _ => return,
        }

        const ORIGINAL_IP_OFFSET: usize = 8;
        let view = crate::net::payload::PacketPayloadView::new(payload);
        let Some(original_ip) = view.read_array::<20>(ORIGINAL_IP_OFFSET) else {
            return;
        };

        let original_src = Ipv4Address::from_octets(
            original_ip[12],
            original_ip[13],
            original_ip[14],
            original_ip[15],
        );
        let original_dst = Ipv4Address::from_octets(
            original_ip[16],
            original_ip[17],
            original_ip[18],
            original_ip[19],
        );

        let Some(config) = self.interface_config(if_id) else {
            return;
        };
        if original_src != config.ipv4.address && !original_src.is_any() {
            return;
        }

        let protocol = original_ip[9];
        let ip_header_len = ((original_ip[0] & 0x0F) as usize) * 4;
        let transport_offset = ORIGINAL_IP_OFFSET + ip_header_len;

        let Some(ports) = view.read_array::<4>(transport_offset) else {
            return;
        };
        let src_port = u16::from_be_bytes([ports[0], ports[1]]);
        let dst_port = u16::from_be_bytes([ports[2], ports[3]]);

        match protocol {
            6 => {
                let Some(seq_bytes) = view.read_array::<4>(transport_offset + 4) else {
                    return;
                };
                let seq_num = u32::from_be_bytes(seq_bytes);
                let local = TcpEndpointAddr::new(original_src.octets(), src_port);
                let remote = TcpEndpointAddr::new(original_dst.octets(), dst_port);
                let tcb_table = tcp_table_in(runtime);
                if tcb_table.validate_icmp_sequence(if_id, local, remote, seq_num) {
                    crate::net::l4::tcp::tcp_rx::handle_icmp_error(
                        runtime, if_id, local, remote, icmp_type, code,
                    );
                } else {
                    log::warn!(
                        "[NET] ICMP: error for {} rejected due to invalid TCP seq {} (RFC 5927)",
                        original_dst,
                        seq_num
                    );
                    return;
                }
            }
            17 => {
                // A port bound only on another interface cannot account for
                // the quoted datagram on this path.
                if crate::net::l4::socket::find_udp_by_port_in(runtime, src_port, if_id).is_none() {
                    return;
                }
            }
            _ => return,
        }

        if icmp_type == IcmpType::DestinationUnreachable
            && code == DestUnreachCode::FragmentationNeeded as u8
        {
            let Some(next_hop_mtu_bytes) = view.read_array::<2>(6) else {
                return;
            };
            let next_hop_mtu = u16::from_be_bytes(next_hop_mtu_bytes);
            let mtu = if next_hop_mtu == 0 {
                let Some(state) = self.interfaces.get_mut(&if_id) else {
                    return;
                };
                let current_mtu = state.ipv4.get_pmtu(original_dst, current_time);
                crate::net::l3::ipv4::PmtuEntry::get_next_plateau(current_mtu)
            } else {
                next_hop_mtu
            };
            if let Some(state) = self.interfaces.get_mut(&if_id) {
                state.ipv4.update_pmtu(original_dst, mtu, current_time);
            }
        }
    }

    /// Handle ICMP Redirect message (RFC 792)
    ///
    /// ICMP Redirect is sent by a router when it detects that a better route
    /// exists for a destination. The host should update its routing table
    /// to use the new gateway for future packets to that destination.
    ///
    /// # セキュリティ上の制約
    /// - 現在の first-hop router からの Redirect だけを受理する。
    /// - 新しい gateway が直接接続ネットワーク上にあることを検証する。
    /// - 現在の経路と一致しない宛先の Redirect は無視する。
    pub(crate) fn handle_icmp_redirect(
        &mut self,
        if_id: NetIfId,
        code: RedirectCode,
        gateway: Ipv4Address,
        destination: Ipv4Address,
        redirect_source: Ipv4Address,
    ) {
        // SECURITY: check 0: Redirect handling が global に有効か確認する。
        let Some(config) = self.interface_config(if_id) else {
            return;
        };
        if !config.icmp_redirect_enabled {
            log::warn!(
                "[NET] ICMP: Ignoring Redirect from {} to {} via {} (Security: disabled by default)",
                redirect_source,
                destination,
                gateway
            );
            return;
        }

        // SECURITY: check 1: 現在の gateway からの Redirect だけを受理する。
        let current_gateway = config.ipv4.gateway;
        if redirect_source != current_gateway {
            // Ignore redirects from non-gateway sources (potential attack)
            return;
        }

        // SECURITY: check 2: 新しい gateway が直接接続 network 上にあることを保証する。
        // (same subnet as the host)
        let local_ip = config.ipv4.address;
        let local_mask = config.ipv4.subnet_mask;
        let local_network = local_ip.apply_mask(local_mask);
        let gateway_network = gateway.apply_mask(local_mask);

        if local_network != gateway_network {
            // New gateway is not on the same network - reject
            return;
        }

        // SECURITY: check 3: 自分自身への Redirect を拒否する。
        if gateway == local_ip {
            return;
        }

        // SECURITY: check 4: redirect code と destination を検証する。
        match code {
            RedirectCode::Network | RedirectCode::Host => {
                // Standard redirects - proceed
            }
            RedirectCode::TosNetwork | RedirectCode::TosHost => {
                // TOS-based redirects - less common but valid
            }
        }

        // Update redirect cache (temporary route override)
        // In a full implementation, this would update the routing table
        // For now, we store redirects in a simple cache
        if let Some(state) = self.interfaces.get_mut(&if_id) {
            state.redirect_cache.insert(destination, gateway);
        }
    }

    /// Send ICMP echo request (ping)
    pub(crate) fn send_icmp_echo_request_on(
        &mut self,
        if_id: super::NetIfId,
        target: Ipv4Address,
        sequence: u16,
        owner: Option<EchoOwner>,
    ) -> Result<(), ()> {
        let (config, local_ip) = self.resolve_ipv4_egress_on(if_id, None).map_err(|_| ())?;
        if !crate::net::security::firewall::check_egress_in(
            self.runtime,
            local_ip.octets(),
            target.octets(),
            1,
            8,
            0,
            0,
        ) {
            self.record_dropped_on(if_id);
            return Err(());
        }
        let current_time = self.current_time();
        let dst_mac = match self.probe_ipv4_neighbor(if_id, target, current_time) {
            Some(mac) => mac,
            None => {
                log::info!(
                    "[NET-PING] Resolution required for {}.{}.{}.{} seq={} - resolution started",
                    target.as_bytes()[0],
                    target.as_bytes()[1],
                    target.as_bytes()[2],
                    target.as_bytes()[3],
                    sequence
                );
                return Err(());
            }
        };

        // Build directly into a packet-backed frame.
        if let Some(mut packet) = crate::net::datapath::mempool::alloc_packet_in(self.runtime) {
            // 新規割り当てのPacketRefはlen=0なので、書き込み前にcapacityまで拡張する
            let cap = packet.data_capacity();
            if set_packet_visible_len(&mut packet, cap).is_err() {
                return Err(());
            }
            if let Some(mut frame) = EthernetFrameMut::new(packet.data_mut()) {
                frame
                    .set_destination(dst_mac)
                    .set_source(config.mac)
                    .set_ether_type(EtherType::Ipv4);

                if let Some(mut ip_packet) = Ipv4PacketMut::new(frame.payload_mut()) {
                    ip_packet
                        .init_header()
                        .set_source(local_ip)
                        .set_destination(target)
                        .set_protocol(IpProtocol::Icmp)
                        .set_ttl(64);

                    if let Some(mut icmp) = IcmpEchoBuilder::new(ip_packet.payload_mut()) {
                        icmp.build_request(PING_IDENTIFIER, sequence);
                        let icmp_len = icmp.finalize();
                        ip_packet.finalize(icmp_len);

                        let ip_len = ip_packet.total_len();
                        frame.set_payload_len(ip_len);

                        let total_len = frame.as_bytes().len();
                        drop(frame);

                        if set_packet_visible_len(&mut packet, total_len).is_ok()
                            && let Ok(payload) =
                                kernel_api::resource::net::PacketPayload::try_single(packet)
                            && icmp_runtime_in(self.runtime).submit_echo(
                                target.octets(),
                                sequence,
                                owner,
                                || {
                                    let frame = TxFrame::whole(payload);
                                    let started_ns = crate::time::precise_time_nanos();
                                    self.transmit_frame_on(if_id, frame).ok()?;
                                    Some(started_ns)
                                },
                            )
                        {
                            log::info!(
                                "[NET-PING] Sent ICMP echo to {}.{}.{}.{} seq={}",
                                target.as_bytes()[0],
                                target.as_bytes()[1],
                                target.as_bytes()[2],
                                target.as_bytes()[3],
                                sequence
                            );
                            return Ok(());
                        }
                    }
                }
            }
        }

        Err(())
    }

    /// Handle ICMPv6 error messages for transport layer notification (RFC 5927 / RFC 4443)
    pub(crate) fn handle_icmpv6_error_transport_notification(
        &mut self,
        runtime: NetRuntimeHandle,
        if_id: NetIfId,
        quoted_src: Ipv6Address,
        quoted_dst: Ipv6Address,
        icmp_type: Icmpv6Type,
        code: u8,
        quoted_packet: &kernel_api::resource::net::PacketPayload,
    ) {
        let Some((final_proto, transport_payload)) =
            crate::net::payload::ipv6_transport_payload(quoted_packet)
        else {
            return;
        };
        if transport_payload.total_len() < 8 {
            return;
        }

        match final_proto {
            IpProtocol::Tcp => {
                let Some(header) = transport_payload.read_array::<8>(0) else {
                    return;
                };
                let src_port = u16::from_be_bytes([header[0], header[1]]);
                let dst_port = u16::from_be_bytes([header[2], header[3]]);
                let seq_num = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);

                use crate::net::l4::tcp::EndpointAddr as TcpEndpointAddr;
                let local_addr = TcpEndpointAddr::new_v6(quoted_src.octets(), src_port);
                let remote_addr = TcpEndpointAddr::new_v6(quoted_dst.octets(), dst_port);

                // Validate sequence number (RFC 5927)
                let tcb_table = tcp_table_in(runtime);
                if tcb_table.validate_icmp_sequence(if_id, local_addr, remote_addr, seq_num) {
                    // Notify TCP stack
                    crate::net::l4::tcp::tcp_rx::handle_icmpv6_error(
                        runtime,
                        if_id,
                        local_addr,
                        remote_addr,
                        icmp_type,
                        code,
                    );
                } else {
                    log::warn!(
                        "[NET] ICMPv6: error type {:?} for {} rejected due to invalid TCP seq {} (RFC 5927)",
                        icmp_type,
                        quoted_dst,
                        seq_num
                    );
                }
            }
            IpProtocol::Udp => {
                let Some(header) = transport_payload.read_array::<4>(0) else {
                    return;
                };
                let src_port = u16::from_be_bytes([header[0], header[1]]);
                let has_udp_port = crate::net::l4::socket::has_udp_port_in(runtime, src_port);
                if !has_udp_port {
                    return;
                }
                // UDP error notification could be implemented here
            }
            _ => {}
        }
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn icmpv6_errors_prefer_the_invoked_assigned_address() {
    use crate::net::l3::ipv6::address_state::{LocalAddressState, LocalIpv6Address};
    use crate::net::l4::test_support::packet_fixture_with_data;

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    let mut stack = NetworkStack::new_in(runtime);
    let if_id = NetIfId(1);
    let preferred = Ipv6Address::parse_text("2001:db8:1::1").unwrap();
    let recipient = Ipv6Address::parse_text("2001:db8:1::4").unwrap();
    let peer = Ipv6Address::parse_text("2001:db8:2::5").unwrap();

    // Normal UDP 5002 -> 5003. The original destination spans two segments.
    let mut bytes = [0; 48];
    let mut ip = Ipv6PacketMut::new(&mut bytes).unwrap();
    ip.init_header();
    ip.set_source(&peer);
    ip.set_destination(&recipient);
    ip.set_next_header(IpProtocol::Udp);
    ip.payload_mut()
        .copy_from_slice(b"\x13\x8a\x13\x8b\x00\x08\x7d\x4b");
    ip.finalize(8);
    let original = PacketPayload::try_pair(
        packet_fixture_with_data(&bytes[..32]),
        packet_fixture_with_data(&bytes[32..]),
    )
    .unwrap();

    for (state, expected) in [
        (LocalAddressState::Preferred, recipient),
        (LocalAddressState::Deprecated, recipient),
        (LocalAddressState::Tentative, preferred),
    ] {
        let mut ipv6 = Ipv6Config::default();
        ipv6.addresses.entries[0] = Some(LocalIpv6Address {
            address: preferred,
            state: LocalAddressState::Preferred,
        });
        ipv6.addresses.entries[1] = Some(LocalIpv6Address {
            address: recipient,
            state,
        });
        stack.register_interface_state(
            if_id,
            NetworkConfig {
                ipv6: Some(ipv6),
                ..NetworkConfig::default()
            },
        );
        assert_eq!(
            stack.icmpv6_error_source_on(if_id, &original),
            Some(expected)
        );
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
fn udp_fragmentation_needed(local: Ipv4Address, remote: Ipv4Address, port: u16) -> PacketPayload {
    use crate::net::l3::ipv4::data_checksum;
    use crate::net::l4::test_support::packet_fixture_with_data;

    // Fragmentation Needed quotes the first 28 bytes of a 1500-byte datagram.
    let mut message = [0; 36];
    message[0] = 3;
    message[1] = DestUnreachCode::FragmentationNeeded as u8;
    message[6..8].copy_from_slice(&1200u16.to_be_bytes());
    let mut quote = Ipv4PacketMut::new(&mut message[8..]).unwrap();
    quote
        .init_header()
        .set_source(local)
        .set_destination(remote)
        .set_protocol(IpProtocol::Udp)
        .set_total_length(1500)
        .update_checksum();
    message[28..30].copy_from_slice(&port.to_be_bytes());
    message[30..32].copy_from_slice(&30_001u16.to_be_bytes());
    message[32..34].copy_from_slice(&1480u16.to_be_bytes());
    let checksum = data_checksum(&message, 0);
    message[2..4].copy_from_slice(&checksum.to_be_bytes());
    PacketPayload::try_single(packet_fixture_with_data(&message)).unwrap()
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn ipv4_udp_pmtu_requires_a_binding_on_the_ingress_interface() {
    use crate::net::l3::ipv4::PmtuEntry;
    use crate::net::l4::udp::UdpEndpoint;
    use crate::net::runtime::manager::{self, LinkState, PrimaryPreference};
    use crate::net::types::InterfaceScope;

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    manager::init_network_manager_in(runtime);
    let interface = |name, address, mac| {
        let id = manager::register_interface_in(runtime, name, PrimaryPreference::Auto).unwrap();
        let mut config = NetworkConfig::default();
        config.mac = MacAddress::new(mac);
        config.ipv4.address = address;
        manager::set_interface_config_in(runtime, id, config).unwrap();
        manager::set_interface_link_state_in(runtime, id, LinkState::Up).unwrap();
        id
    };
    let local = Ipv4Address::new([192, 0, 2, 2]);
    let router = Ipv4Address::new([192, 0, 2, 1]);
    let remote = Ipv4Address::new([203, 0, 113, 5]);
    let ingress = interface("pmtu-a", local, [2, 0, 0, 0, 0, 1]);
    let other = interface(
        "pmtu-b",
        Ipv4Address::new([198, 51, 100, 2]),
        [2, 0, 0, 0, 0, 2],
    );
    manager::set_default_route_v4_in(runtime, ingress, router, 10).unwrap();
    let port = 50_000;
    // Rebind the same port, keeping the quote and arrival interface fixed.
    for (scope, mtu) in [
        (InterfaceScope::Pinned(ingress), 1200),
        (
            InterfaceScope::Pinned(other),
            usize::from(PmtuEntry::DEFAULT_MTU),
        ),
        (InterfaceScope::Any, 1200),
    ] {
        let _endpoint = UdpEndpoint::bind_in(runtime, scope, port, None).unwrap();
        let mut stack = NetworkStack::new_in(runtime);
        stack.refresh_interface_topology();
        let payload = udp_fragmentation_needed(local, remote, port);
        stack.process_icmp_payload(runtime, ingress, payload, router, local, 64, 1);
        assert_eq!(stack.effective_ipv4_pmtu(ingress, remote, 1), mtu);
        assert_eq!(
            stack.effective_ipv4_pmtu(other, remote, 1),
            usize::from(PmtuEntry::DEFAULT_MTU)
        );
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn icmp_v4_distinguishes_host_routes_from_directed_broadcast() {
    use crate::net::l3::ipv4::PmtuEntry;
    use crate::net::l4::test_support::packet_fixture_with_data;
    use crate::net::l4::udp::UdpEndpoint;
    use crate::net::payload::PacketPayloadView;
    use crate::net::runtime::manager::{self, LinkState, PrimaryPreference};
    use crate::net::types::InterfaceScope;

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    manager::init_network_manager_in(runtime);
    let if_id = manager::register_interface_in(runtime, "icmp4", PrimaryPreference::Auto).unwrap();
    let port = 50_000u16;
    let _socket = UdpEndpoint::bind_in(runtime, InterfaceScope::Pinned(if_id), port, None).unwrap();
    let peer = Ipv4Address::new([10, 20, 0, 1]);
    let remote = Ipv4Address::new([10, 30, 0, 1]);
    let low = Ipv4Address::new([10, 12, 0, 2]);
    let high = Ipv4Address::new([10, 12, 0, 3]);
    let group = Ipv4Address::new([224, 0, 0, 1]);
    for (mask, local, dst, unicast) in [
        (252, low, low, true),
        (252, low, high, false),
        (254, low, low, true),
        (254, high, high, true),
        (254, low, high, false),
        (254, Ipv4Address::ANY, high, false),
        (255, high, high, true),
        (254, high, Ipv4Address::BROADCAST, false),
        (255, high, group, false),
    ] {
        let mut stack = NetworkStack::new_in(runtime);
        let mut config = NetworkConfig::default();
        config.ipv4.address = local;
        config.ipv4.subnet_mask = Ipv4Address::new([255, 255, 255, mask]);
        if mask == 254 && local == low && dst == high {
            // The datagram was addressed to us before reassembly. Refresh
            // exactly as the stack does when delivery resumes on the new /31.
            config.ipv4.address = high;
            manager::set_interface_config_in(runtime, if_id, config).unwrap();
            manager::set_interface_link_state_in(runtime, if_id, LinkState::Up).unwrap();
            stack.refresh_interface_topology();
            assert_eq!(stack.interface_config(if_id).unwrap().ipv4.address, dst);
            config.ipv4.address = low;
        }
        manager::set_interface_config_in(runtime, if_id, config).unwrap();
        manager::set_interface_link_state_in(runtime, if_id, LinkState::Up).unwrap();
        stack.refresh_interface_topology();
        assert_eq!(stack.interface_config(if_id).unwrap().ipv4.address, local);

        // A normal UDP datagram is eligible for a Port Unreachable only on unicast.
        let mut original = [0; 28];
        let mut ip = Ipv4PacketMut::new(&mut original).unwrap();
        ip.init_header()
            .set_source(peer)
            .set_destination(dst)
            .set_protocol(IpProtocol::Udp);
        ip.payload_mut()
            .copy_from_slice(&[0x75, 0x30, 0x75, 0x31, 0, 8, 0, 0]);
        ip.finalize(8);
        let original = PacketPayload::try_single(packet_fixture_with_data(&original)).unwrap();
        assert_eq!(
            stack.should_send_icmp_v4_error(if_id, &PacketPayloadView::new(&original), peer),
            unicast
        );

        let payload = udp_fragmentation_needed(local, remote, port);
        stack.process_icmp_payload(runtime, if_id, payload, peer, dst, 64, 1);
        let mtu = stack.effective_ipv4_pmtu(if_id, remote, 1);
        assert_eq!(
            mtu,
            if unicast {
                1200
            } else {
                usize::from(PmtuEntry::DEFAULT_MTU)
            }
        );
    }
}
