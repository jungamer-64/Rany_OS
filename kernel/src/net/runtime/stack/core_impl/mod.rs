// ============================================================================
// kernel/src/net/runtime/stack/core_impl/mod.rs - ランタイム / スタック / コア実装 モジュール
// ============================================================================

use super::NetIfId;
use super::*;
use crate::net::payload::PacketPayloadView;
use crate::net::types::NetworkError;
use crate::resource_registry::tx::{TxAdmissionError, TxBody, TxFrame};
use kernel_api::resource::net::{PacketByteCount, PacketPayload, PacketRef, RetainedPayloadFront};

/// The original datagram must fit the IPv4 total-length field even when
/// the path MTU requires fragmentation. Check before deferring to ARP too.
fn validate_ipv4_payload_len(length: usize) -> Result<(), NetworkError> {
    if length > u16::MAX as usize - crate::net::l3::ipv4::Ipv4Header::MIN_SIZE {
        return Err(NetworkError::BufferTooSmall);
    }
    Ok(())
}

enum Ipv4Neighbor {
    Resolved(MacAddress),
    Resolving(Ipv4Address),
}

/// Cut the body into retained windows. Progress is measured in payload bytes
/// accepted by the port, before any device completion.
fn submit_ip_fragments(
    body: TxBody,
    fragment_capacity: usize,
    mut submit: impl FnMut(TxBody, usize, bool, u16) -> Result<(), NetworkError>,
) -> Result<(), NetworkError> {
    let aligned_capacity = fragment_capacity & !7;
    if aligned_capacity == 0 {
        return Err(NetworkError::BufferTooSmall);
    }

    let mut remaining = Some(body.into_retained());
    let mut accepted_payload_bytes = 0;
    // LOOP_PROOF: mode=condition; reason=Each iteration submits the remaining body or takes a positive aligned prefix and retains only the shorter remainder.;
    while let Some(body) = remaining.take() {
        let body_len = body.total_len();
        let more = body_len > fragment_capacity;
        let failure = |error| {
            if accepted_payload_bytes == 0 {
                error
            } else {
                NetworkError::PartialTransmit {
                    accepted_payload_bytes,
                }
            }
        };
        let offset = u16::try_from(accepted_payload_bytes / 8)
            .map_err(|_| failure(NetworkError::BufferTooSmall))?;
        let (fragment, length) = if more {
            let length = PacketByteCount::new(aligned_capacity)
                .ok_or_else(|| failure(NetworkError::BufferTooSmall))?;
            match body.try_take_front(length) {
                Ok(RetainedPayloadFront::Prefix { front, remainder }) => {
                    remaining = Some(remainder);
                    (front, aligned_capacity)
                }
                Ok(RetainedPayloadFront::Whole(front)) => (front, body_len),
                Err(_) => return Err(failure(NetworkError::ResourceExhausted)),
            }
        } else {
            (body, body_len)
        };
        submit(TxBody::Retained(fragment), length, more, offset).map_err(failure)?;
        accepted_payload_bytes += length;
    }
    Ok(())
}

fn set_packet_visible_len(
    packet: &mut PacketRef,
    len: usize,
) -> Result<(), crate::net::types::NetworkError> {
    let len = PacketByteCount::new(len).ok_or(crate::net::types::NetworkError::BufferTooSmall)?;
    packet
        .try_resize(len.get())
        .map_err(|_| crate::net::types::NetworkError::BufferTooSmall)
}

/// Flow hash of an L3 datagram, from its addresses, protocol and, for TCP and
/// UDP, the ports at the start of its body. Every frame of the datagram gets
/// it, so they share one TX queue.
pub(super) fn l4_flow_hash(src: u32, dst: u32, protocol: IpProtocol, body: &TxBody) -> u32 {
    let protocol = u8::from(protocol);
    let (src_port, dst_port) = match protocol {
        6 | 17 => PacketPayloadView::new(body.payload())
            .read_array::<4>(0)
            .map_or((0, 0), |ports| {
                (
                    u16::from_be_bytes([ports[0], ports[1]]),
                    u16::from_be_bytes([ports[2], ports[3]]),
                )
            }),
        _ => (0, 0),
    };
    crate::net::datapath::optimization::FlowAffinity::hash_5tuple(
        src, dst, src_port, dst_port, protocol,
    )
}

/// Ethernet and IPv4 header fields shared by every frame of one datagram.
struct Ipv4FrameHeader {
    src_mac: MacAddress,
    dst_mac: MacAddress,
    src_ip: Ipv4Address,
    dst_ip: Ipv4Address,
    protocol: IpProtocol,
    ttl: u8,
    identification: u16,
}

impl Ipv4FrameHeader {
    const LEN: usize = EthernetHeader::SIZE + crate::net::l3::ipv4::Ipv4Header::MIN_SIZE;
    const BYTE_LEN: PacketByteCount = match PacketByteCount::new(Self::LEN) {
        Some(len) => len,
        None => panic!("Ethernet and IPv4 headers are non-empty"),
    };

    /// Write the Ethernet and IPv4 headers of a frame carrying
    /// `payload_len` IP payload bytes into `buffer` of exactly `LEN` bytes.
    fn write(
        &self,
        buffer: &mut [u8],
        payload_len: usize,
        more_fragments: bool,
        fragment_offset_units: u16,
    ) -> Result<(), crate::net::types::NetworkError> {
        const IPV4_HEADER_LEN: usize = crate::net::l3::ipv4::Ipv4Header::MIN_SIZE;
        let total_len = IPV4_HEADER_LEN
            .checked_add(payload_len)
            .and_then(|len| u16::try_from(len).ok())
            .ok_or(crate::net::types::NetworkError::BufferTooSmall)?;
        if buffer.len() != Self::LEN {
            return Err(crate::net::types::NetworkError::BufferTooSmall);
        }
        let Some(mut frame) = EthernetFrameMut::new(buffer) else {
            return Err(crate::net::types::NetworkError::BufferTooSmall);
        };
        frame
            .set_destination(self.dst_mac)
            .set_source(self.src_mac)
            .set_ether_type(EtherType::Ipv4);
        let Some(mut ip_packet) = Ipv4PacketMut::new(frame.payload_mut()) else {
            return Err(crate::net::types::NetworkError::BufferTooSmall);
        };
        ip_packet
            .init_header()
            .set_source(self.src_ip)
            .set_destination(self.dst_ip)
            .set_protocol(self.protocol)
            .set_identification(self.identification)
            .set_ttl(self.ttl);
        let Some(header) = ip_packet.header_mut() else {
            return Err(crate::net::types::NetworkError::BufferTooSmall);
        };
        header.set_total_length(total_len);
        header.set_fragmentation(
            !more_fragments && fragment_offset_units == 0,
            more_fragments,
            fragment_offset_units,
        );
        header.set_checksum(0);
        ip_packet.update_checksum();
        Ok(())
    }
}

mod global_instance;
pub(crate) use global_instance::*;
/// Protocol-specific NetworkStack impl methods (IGMP, ARP, ICMP, TCP bind, UDP raw).
mod multicast;
mod protocol_impl;
/// Receive path — IPv4/IPv6 incoming packet processing.
mod receive;
/// Send path — IPv6 / ICMPv6 / NDP / IGMP outgoing packet construction.
mod send_v6;

impl NetworkStack {
    pub(crate) fn interface_config_or_runtime(&self, if_id: NetIfId) -> Option<NetworkConfig> {
        self.interface_config(if_id)
    }

    pub(crate) fn interface_state_for_ingress(
        &self,
        if_id: NetIfId,
    ) -> Option<(NetIfId, &InterfaceStackState)> {
        self.interfaces.get(&if_id).map(|state| (if_id, state))
    }

    pub(crate) fn interface_state_for_ingress_mut(
        &mut self,
        if_id: NetIfId,
    ) -> Option<(NetIfId, &mut InterfaceStackState)> {
        self.interfaces.get_mut(&if_id).map(|state| (if_id, state))
    }

    fn select_ipv4_source(
        &self,
        config: NetworkConfig,
        explicit_src: Option<Ipv4Address>,
    ) -> Result<Ipv4Address, crate::net::types::NetworkError> {
        match explicit_src {
            Some(src_ip) if !src_ip.is_any() => {
                if config.ipv4.address == src_ip {
                    Ok(src_ip)
                } else {
                    Err(crate::net::types::NetworkError::InvalidAddress)
                }
            }
            Some(src_ip) => Ok(src_ip),
            None => {
                if config.ipv4.address.is_any() {
                    Err(crate::net::types::NetworkError::NetworkUnreachable)
                } else {
                    Ok(config.ipv4.address)
                }
            }
        }
    }

    fn select_ipv6_source(
        &self,
        config: NetworkConfig,
        explicit_src: Option<Ipv6Address>,
        dst_ip: Ipv6Address,
    ) -> Result<Ipv6Address, crate::net::types::NetworkError> {
        let Some(ipv6_cfg) = config.ipv6 else {
            return Err(crate::net::types::NetworkError::NetworkUnreachable);
        };

        match explicit_src {
            Some(src_ip) if !src_ip.is_unspecified() => {
                if ipv6_cfg
                    .addresses
                    .assigned()
                    .any(|address| address == src_ip)
                {
                    Ok(src_ip)
                } else {
                    Err(crate::net::types::NetworkError::InvalidAddress)
                }
            }
            _ => {
                let addresses = &ipv6_cfg.addresses;
                let candidate = if dst_ip.is_link_local() {
                    addresses.link_local()
                } else {
                    addresses.source().or_else(|| addresses.link_local())
                };
                candidate.ok_or(crate::net::types::NetworkError::NetworkUnreachable)
            }
        }
    }

    pub(crate) fn resolve_ipv4_egress_on(
        &self,
        if_id: NetIfId,
        explicit_src: Option<Ipv4Address>,
    ) -> Result<(NetworkConfig, Ipv4Address), crate::net::types::NetworkError> {
        if !crate::net::runtime::manager::is_interface_operational_in(self.runtime, if_id) {
            return Err(crate::net::types::NetworkError::NetworkUnreachable);
        }
        let config = self
            .interface_config_or_runtime(if_id)
            .ok_or(crate::net::types::NetworkError::NetworkUnreachable)?;

        let src_ip = self.select_ipv4_source(config, explicit_src)?;
        Ok((config, src_ip))
    }

    pub(crate) fn resolve_ipv6_egress(
        &self,
        scope: crate::net::types::InterfaceScope,
        explicit_src: Option<Ipv6Address>,
        dst_ip: Ipv6Address,
    ) -> Result<
        (
            crate::net::runtime::manager::Ipv6Path,
            NetworkConfig,
            Ipv6Address,
        ),
        crate::net::types::NetworkError,
    > {
        let path = crate::net::runtime::manager::resolve_ipv6_path_in(self.runtime, scope, dst_ip)?;
        let config = self
            .interface_config_or_runtime(path.if_id)
            .ok_or(crate::net::types::NetworkError::NetworkUnreachable)?;
        let src_ip = self.select_ipv6_source(config, explicit_src, dst_ip)?;
        if path.next_hop != dst_ip && src_ip.is_link_local() {
            return Err(crate::net::types::NetworkError::InvalidAddress);
        }
        Ok((path, config, src_ip))
    }

    pub fn send_raw_ip_payload_on(
        &mut self,
        if_id: NetIfId,
        payload: PacketPayload,
    ) -> Result<(), crate::net::types::NetworkPayloadError> {
        let view = PacketPayloadView::new(&payload);
        let Some(version) = view.first_byte().map(|byte| byte >> 4) else {
            return Err(crate::net::types::NetworkPayloadError::new(
                crate::net::types::NetworkError::BufferTooSmall,
                payload,
            ));
        };

        match version {
            4 => self.send_raw_ipv4_payload_on(if_id, payload),
            6 => self.send_raw_ipv6_payload_on(if_id, payload),
            _ => Err(crate::net::types::NetworkPayloadError::new(
                crate::net::types::NetworkError::InvalidAddress,
                payload,
            )),
        }
    }

    fn send_raw_ipv4_payload_on(
        &mut self,
        if_id: NetIfId,
        payload: PacketPayload,
    ) -> Result<(), crate::net::types::NetworkPayloadError> {
        let payload_view = PacketPayloadView::new(&payload);
        let parsed = (|| {
            let fixed = payload_view
                .read_array::<20>(0)
                .ok_or(crate::net::types::NetworkError::BufferTooSmall)?;
            if (fixed[0] >> 4) != 4 {
                return Err(crate::net::types::NetworkError::InvalidAddress);
            }
            let ihl = ((fixed[0] & 0x0f) as usize) * 4;
            if !(20..=60).contains(&ihl) {
                return Err(crate::net::types::NetworkError::InvalidAddress);
            }
            let header_storage = payload_view
                .read_fixed_bytes::<60>(0, ihl)
                .ok_or(crate::net::types::NetworkError::BufferTooSmall)?;
            let header = header_storage.as_slice();
            let total_len = u16::from_be_bytes([header[2], header[3]]) as usize;
            if total_len < ihl || total_len != payload_view.total_len() {
                return Err(crate::net::types::NetworkError::InvalidAddress);
            }
            if !crate::net::l3::ipv4::Ipv4Header::header_checksum_is_valid(&header[..ihl]) {
                return Err(crate::net::types::NetworkError::InvalidAddress);
            }
            let src_ip = crate::net::l3::ipv4::Ipv4Address::new([
                header[12], header[13], header[14], header[15],
            ]);
            let dst_ip = crate::net::l3::ipv4::Ipv4Address::new([
                header[16], header[17], header[18], header[19],
            ]);
            let protocol = header[9];
            let (src_port, dst_port, tcp_flags) = match protocol {
                6 if total_len >= ihl + 14 => {
                    let ports = payload_view
                        .read_array::<14>(ihl)
                        .ok_or(crate::net::types::NetworkError::BufferTooSmall)?;
                    (
                        u16::from_be_bytes([ports[0], ports[1]]),
                        u16::from_be_bytes([ports[2], ports[3]]),
                        ports[13],
                    )
                }
                17 if total_len >= ihl + 4 => {
                    let ports = payload_view
                        .read_array::<4>(ihl)
                        .ok_or(crate::net::types::NetworkError::BufferTooSmall)?;
                    (
                        u16::from_be_bytes([ports[0], ports[1]]),
                        u16::from_be_bytes([ports[2], ports[3]]),
                        0,
                    )
                }
                _ => (0, 0, 0),
            };
            Ok((
                src_ip, dst_ip, protocol, header[8], src_port, dst_port, tcp_flags,
            ))
        })();
        let (src_ip, dst_ip, protocol, _, src_port, dst_port, tcp_flags) = match parsed {
            Ok(parsed) => parsed,
            Err(cause) => {
                return Err(crate::net::types::NetworkPayloadError::new(cause, payload));
            }
        };

        if !crate::net::security::firewall::check_egress_in(
            self.runtime,
            src_ip.octets(),
            dst_ip.octets(),
            protocol,
            src_port,
            dst_port,
            tcp_flags,
        ) {
            self.record_dropped_on(if_id);
            return Err(crate::net::types::NetworkPayloadError::new(
                crate::net::types::NetworkError::PermissionDenied,
                payload,
            ));
        }

        let (config, _) = match self.resolve_ipv4_egress_on(if_id, Some(src_ip)) {
            Ok(egress) => egress,
            Err(cause) => {
                return Err(crate::net::types::NetworkPayloadError::new(cause, payload));
            }
        };
        let current_time = self.current_time();
        let dst_mac = match self.ipv4_neighbor(if_id, dst_ip, &config, current_time) {
            Ok(Ipv4Neighbor::Resolved(mac)) => mac,
            Ok(Ipv4Neighbor::Resolving(next_hop)) => {
                return match self.defer_ipv4_packet(
                    if_id,
                    PendingIpv4Packet {
                        next_hop,
                        dst: dst_ip,
                        src: src_ip,
                        payload: PendingIpv4Payload::Raw(payload),
                        queued_at: current_time,
                    },
                ) {
                    Ok(_) => Ok(()),
                    Err((cause, PendingIpv4Payload::Raw(payload))) => {
                        Err(crate::net::types::NetworkPayloadError::new(cause, payload))
                    }
                    Err(_) => unreachable!("the rejected queue item owns the original raw packet"),
                };
            }
            Err(cause) => return Err(crate::net::types::NetworkPayloadError::new(cause, payload)),
        };
        let raw_payload = payload;
        let packet = match self.build_ethernet_header_packet(config.mac, dst_mac, EtherType::Ipv4) {
            Ok(packet) => packet,
            Err(cause) => {
                return Err(crate::net::types::NetworkPayloadError::new(
                    cause,
                    raw_payload,
                ));
            }
        };
        match self.transmit_frame_on(
            if_id,
            TxFrame::with_header(packet, TxBody::Owned(raw_payload)),
        ) {
            Ok(()) => Ok(()),
            Err(error) => {
                let cause = match error.cause() {
                    crate::resource_registry::tx::TxAdmissionCause::TooManySegments => {
                        crate::net::types::NetworkError::BufferTooSmall
                    }
                    _ => crate::net::types::NetworkError::TransmitFailed,
                };
                let (_header, body) = error.into_frame().into_parts();
                match body {
                    TxBody::Owned(payload) => {
                        Err(crate::net::types::NetworkPayloadError::new(cause, payload))
                    }
                    TxBody::Retained(_) => {
                        unreachable!("an owned raw payload is never frozen by a rejected admission")
                    }
                }
            }
        }
    }

    fn send_raw_ipv6_payload_on(
        &mut self,
        if_id: NetIfId,
        payload: PacketPayload,
    ) -> Result<(), crate::net::types::NetworkPayloadError> {
        let payload_view = PacketPayloadView::new(&payload);
        let Some(header) = payload_view.read_array::<40>(0) else {
            return Err(crate::net::types::NetworkPayloadError::new(
                crate::net::types::NetworkError::BufferTooSmall,
                payload,
            ));
        };
        if (header[0] >> 4) != 6 {
            return Err(crate::net::types::NetworkPayloadError::new(
                crate::net::types::NetworkError::InvalidAddress,
                payload,
            ));
        }

        let total_len = IPV6_HEADER_SIZE + u16::from_be_bytes([header[4], header[5]]) as usize;
        if total_len != payload_view.total_len() {
            return Err(crate::net::types::NetworkPayloadError::new(
                crate::net::types::NetworkError::InvalidAddress,
                payload,
            ));
        }

        let src_ip = crate::net::l3::ipv6::Ipv6Address::new([
            header[8], header[9], header[10], header[11], header[12], header[13], header[14],
            header[15], header[16], header[17], header[18], header[19], header[20], header[21],
            header[22], header[23],
        ]);
        let dst_ip = crate::net::l3::ipv6::Ipv6Address::new([
            header[24], header[25], header[26], header[27], header[28], header[29], header[30],
            header[31], header[32], header[33], header[34], header[35], header[36], header[37],
            header[38], header[39],
        ]);
        let next_header = header[6];

        let (path, config, _) = match self.resolve_ipv6_egress(
            crate::net::types::InterfaceScope::Pinned(if_id),
            Some(src_ip),
            dst_ip,
        ) {
            Ok(egress) => egress,
            Err(cause) => {
                return Err(crate::net::types::NetworkPayloadError::new(cause, payload));
            }
        };
        let dst_mac = match self.resolve_ipv6_neighbor(path) {
            Ok(Some(mac)) => mac,
            Ok(None) => {
                return Err(crate::net::types::NetworkPayloadError::new(
                    crate::net::types::NetworkError::ArpResolutionPending,
                    payload,
                ));
            }
            Err(error) => return Err(crate::net::types::NetworkPayloadError::new(error, payload)),
        };

        let transport_offset = IPV6_HEADER_SIZE;
        let (src_port, dst_port, tcp_flags) = match next_header {
            6 if total_len >= transport_offset + 14 => {
                let ports = payload_view
                    .read_array::<14>(transport_offset)
                    .expect("validated IPv6 TCP header remains readable");
                (
                    u16::from_be_bytes([ports[0], ports[1]]),
                    u16::from_be_bytes([ports[2], ports[3]]),
                    ports[13],
                )
            }
            17 if total_len >= transport_offset + 4 => {
                let ports = payload_view
                    .read_array::<4>(transport_offset)
                    .expect("validated IPv6 UDP header remains readable");
                (
                    u16::from_be_bytes([ports[0], ports[1]]),
                    u16::from_be_bytes([ports[2], ports[3]]),
                    0,
                )
            }
            _ => (0, 0, 0),
        };

        if !crate::net::security::firewall::check_egress_in(
            self.runtime,
            crate::net::security::firewall::IpAddress::V6(src_ip.octets()),
            crate::net::security::firewall::IpAddress::V6(dst_ip.octets()),
            next_header,
            src_port,
            dst_port,
            tcp_flags,
        ) {
            self.record_dropped_on(if_id);
            return Err(crate::net::types::NetworkPayloadError::new(
                crate::net::types::NetworkError::PermissionDenied,
                payload,
            ));
        }

        let packet = match self.build_ethernet_header_packet(config.mac, dst_mac, EtherType::Ipv6) {
            Ok(packet) => packet,
            Err(cause) => {
                return Err(crate::net::types::NetworkPayloadError::new(cause, payload));
            }
        };
        match self.transmit_frame_on(if_id, TxFrame::with_header(packet, TxBody::Owned(payload))) {
            Ok(()) => Ok(()),
            Err(error) => {
                let cause = match error.cause() {
                    crate::resource_registry::tx::TxAdmissionCause::TooManySegments => {
                        crate::net::types::NetworkError::BufferTooSmall
                    }
                    _ => crate::net::types::NetworkError::TransmitFailed,
                };
                let (_header, body) = error.into_frame().into_parts();
                match body {
                    TxBody::Owned(payload) => {
                        Err(crate::net::types::NetworkPayloadError::new(cause, payload))
                    }
                    TxBody::Retained(_) => {
                        unreachable!("an owned raw payload is never frozen by a rejected admission")
                    }
                }
            }
        }
    }

    /// Create a new network stack with configuration
    ///
    /// # パフォーマンス注意
    /// NetworkConfig is copied as scalar configuration at the stack boundary.
    pub fn new_in(runtime: NetRuntimeHandle) -> Self {
        NetworkStack {
            runtime,
            interfaces: BTreeMap::new(),
            multicast: Vec::new(),
            multicast_retirements_seen: 0,
            applied_topology_revision:
                crate::net::runtime::manager::InterfaceTopologyRevision::INITIAL,
            transmit_fn: crate::net::runtime::bridge::transmit_from_stack_in,
            current_time: AtomicU64::new(0),
        }
    }

    /// Register or refresh per-interface state.
    ///
    /// A newly assigned or changed IPv4 address is announced with a gratuitous
    /// ARP (RFC 5227 Section 2.3) so neighbors replace stale cache entries.
    pub fn register_interface_state(&mut self, if_id: NetIfId, config: NetworkConfig) {
        let previous_ip = match self.interfaces.get_mut(&if_id) {
            Some(state) if state.config != config => {
                let previous_ip = state.config.ipv4.address;
                state.set_config(config);
                previous_ip
            }
            Some(_) => return,
            None => {
                self.interfaces.insert(
                    if_id,
                    InterfaceStackState::new(
                        config,
                        &self.runtime.context().ipv4_fragments,
                        &self.runtime.context().ipv6_fragments,
                    ),
                );
                Ipv4Address::ANY
            }
        };
        let assigned_ip = config.ipv4.address;
        if assigned_ip != Ipv4Address::ANY && assigned_ip != previous_ip {
            self.send_arp_request_on(if_id, assigned_ip);
        }
    }

    pub(crate) fn needs_interface_topology_revision(
        &self,
        revision: crate::net::runtime::manager::InterfaceTopologyRevision,
    ) -> bool {
        self.applied_topology_revision != revision
    }

    /// Stack commands observe the current authoritative topology even if a
    /// change notification could not enter a full command queue.
    pub(crate) fn refresh_interface_topology(&mut self) {
        let revision =
            crate::net::runtime::manager::current_interface_topology_revision_in(self.runtime);
        if self.needs_interface_topology_revision(revision)
            && let Some(topology) =
                crate::net::runtime::manager::try_interface_topology_in(self.runtime)
        {
            self.reconcile_interface_topology(topology);
        }
    }

    pub(crate) fn reconcile_interface_topology(
        &mut self,
        topology: crate::net::runtime::manager::InterfaceTopologySnapshot,
    ) {
        let revision = topology.revision();
        self.interfaces.retain(|if_id, _| topology.contains(*if_id));

        for entry in topology.into_entries() {
            if let Some(state) = self.interfaces.get_mut(&entry.if_id)
                && state.link_epoch != entry.link_epoch
            {
                // A down/up can coalesce into one active snapshot. Treat old
                // reports, path estimates, neighbors and queued datagrams as
                // on actual down, before an address change can trigger ARP.
                state.ipv4.reset_path_mtu();
                state.ipv6_pmtu_cache = Ipv6PmtuCache::new(Ipv6PmtuCache::DEFAULT_MAX_ENTRIES);
                state.ipv4.discard_incomplete_datagrams();
                if let Some(ipv6) = state.ipv6.as_mut() {
                    ipv6.discard_incomplete_datagrams();
                }
                state.igmp = IgmpProcessor::new(entry.config.ipv4.address);
                state.arp = ArpProcessor::new(entry.config.mac, entry.config.ipv4.address);
                state.arp_pending_queue = ArpPendingQueue::new();
                if let Some(ndp) = state.ndp.as_mut() {
                    *ndp.cache_mut() = crate::net::l3::ndp::NeighborCache::new();
                }
                state.ndp_pending_queue = NdpPendingQueue::new();
            }
            self.register_interface_state(entry.if_id, entry.config);
            if let Some(state) = self.interfaces.get_mut(&entry.if_id) {
                state.link_epoch = entry.link_epoch;
            }
        }
        self.applied_topology_revision = revision;
    }

    pub fn interface_config(&self, if_id: NetIfId) -> Option<NetworkConfig> {
        self.interfaces.get(&if_id).map(|state| state.config)
    }

    pub fn interface_stats(&self, if_id: NetIfId) -> Option<&NetworkStats> {
        self.interfaces.get(&if_id).map(|state| &state.stats)
    }

    fn record_rx_error_on(&self, if_id: NetIfId) {
        if let Some(stats) = self.interface_stats(if_id) {
            stats.record_rx_error();
        }
    }

    /// A CPU stack can lag topology publication during startup or removal.
    /// Rejection remains valid without a local counter for the selected interface.
    fn record_dropped_on(&self, if_id: NetIfId) {
        if let Some(stats) = self.interface_stats(if_id) {
            stats.record_dropped();
        }
    }

    /// Hand `frame` to the device boundary of `if_id`.
    ///
    /// # Errors
    /// Returns the unchanged frame with the reason the device did not admit it.
    pub(crate) fn transmit_frame_on(
        &self,
        if_id: NetIfId,
        frame: TxFrame,
    ) -> Result<(), TxAdmissionError> {
        let frame_len = frame.total_len();
        match (self.transmit_fn)(
            self.runtime,
            if_id,
            frame,
            kernel_api::service::netdev::NetTxMeta::default(),
        ) {
            Ok(()) => {
                self.record_tx_success_on(if_id, frame_len);
                Ok(())
            }
            Err(error) => {
                self.record_tx_error_on(if_id);
                Err(error)
            }
        }
    }

    fn record_tx_success_on(&self, if_id: NetIfId, packet_len: usize) {
        if let Some(stats) = self.interface_stats(if_id) {
            stats.record_tx(packet_len);
        }
    }

    fn record_tx_error_on(&self, if_id: NetIfId) {
        if let Some(stats) = self.interface_stats(if_id) {
            stats.record_tx_error();
        }
    }

    /// Allocate a packet for a complete generated frame, at least the minimum
    /// Ethernet frame length long so short frames are padded with zeros.
    fn alloc_ethernet_frame_packet(&self, frame_len: usize) -> Option<PacketRef> {
        crate::net::payload::alloc_packet_with_headroom_in(self.runtime, frame_len.max(60), 0)
    }

    /// Allocate a generated-header packet of exactly `header_len` bytes. Its
    /// tailroom lets the device boundary move a small leading body segment in.
    pub(crate) fn alloc_header_packet(&self, header_len: usize) -> Option<PacketRef> {
        crate::net::payload::alloc_packet_with_headroom_in(self.runtime, header_len, 0)
    }

    fn build_ethernet_header_packet(
        &self,
        src_mac: MacAddress,
        dst_mac: MacAddress,
        ether_type: EtherType,
    ) -> Result<PacketRef, crate::net::types::NetworkError> {
        let mut packet = self
            .alloc_header_packet(EthernetHeader::SIZE)
            .ok_or(crate::net::types::NetworkError::BufferTooSmall)?;
        let Some(mut frame) = EthernetFrameMut::new(packet.data_mut()) else {
            return Err(crate::net::types::NetworkError::BufferTooSmall);
        };
        frame
            .set_destination(dst_mac)
            .set_source(src_mac)
            .set_ether_type(ether_type);
        Ok(packet)
    }

    fn effective_ipv4_pmtu(
        &mut self,
        if_id: NetIfId,
        dst_ip: Ipv4Address,
        current_time: u64,
    ) -> usize {
        self.interfaces
            .get_mut(&if_id)
            .map(|state| {
                state
                    .ipv4
                    .get_pmtu(dst_ip, current_time)
                    .max(crate::net::l3::ipv4::PmtuEntry::MIN_MTU)
                    .min(crate::net::runtime::stack::MTU as u16) as usize
            })
            .unwrap_or(crate::net::runtime::stack::MTU)
    }

    /// Send `body` in one IPv4 datagram, or in fragments when it exceeds the
    /// path MTU. An owned body takes its headers in place when its headroom
    /// allows; otherwise each frame carries its own generated header packet
    /// followed by a retained window of the body.
    fn send_ipv4_l4_payload_with_pmtu(
        &mut self,
        if_id: NetIfId,
        src_mac: MacAddress,
        dst_mac: MacAddress,
        src_ip: Ipv4Address,
        dst_ip: Ipv4Address,
        protocol: IpProtocol,
        ttl: u8,
        body: TxBody,
        path_mtu: usize,
    ) -> Result<(), crate::net::types::NetworkError> {
        const IPV4_HEADER_LEN: usize = crate::net::l3::ipv4::Ipv4Header::MIN_SIZE;
        let payload_len = body.total_len();
        validate_ipv4_payload_len(payload_len)?;

        let Some(unfragmented_payload_limit) = path_mtu.checked_sub(IPV4_HEADER_LEN) else {
            return Err(crate::net::types::NetworkError::BufferTooSmall);
        };
        let Some(state) = self.interfaces.get_mut(&if_id) else {
            return Err(crate::net::types::NetworkError::NetworkUnreachable);
        };
        let identification = state.ipv4.next_id(dst_ip);
        let flow_hash = l4_flow_hash(
            u32::from_be_bytes(src_ip.octets()),
            u32::from_be_bytes(dst_ip.octets()),
            protocol,
            &body,
        );
        let header = Ipv4FrameHeader {
            src_mac,
            dst_mac,
            src_ip,
            dst_ip,
            protocol,
            ttl,
            identification,
        };

        if payload_len <= unfragmented_payload_limit {
            let frame = match body {
                TxBody::Owned(mut payload) => {
                    match payload.try_prepend_in_place(Ipv4FrameHeader::BYTE_LEN) {
                        Ok(buffer) => {
                            header.write(buffer, payload_len, false, 0)?;
                            TxFrame::whole(payload)
                        }
                        Err(_) => {
                            let packet =
                                self.build_ipv4_header_packet(&header, payload_len, false, 0)?;
                            TxFrame::with_header(packet, TxBody::Owned(payload))
                        }
                    }
                }
                retained @ TxBody::Retained(_) => {
                    let packet = self.build_ipv4_header_packet(&header, payload_len, false, 0)?;
                    TxFrame::with_header(packet, retained)
                }
            };
            return self
                .transmit_frame_on(if_id, frame.in_flow(flow_hash))
                .map_err(|_| crate::net::types::NetworkError::TransmitFailed);
        }

        submit_ip_fragments(
            body,
            unfragmented_payload_limit,
            |fragment, length, more, offset| {
                let packet = self.build_ipv4_header_packet(&header, length, more, offset)?;
                self.transmit_frame_on(
                    if_id,
                    TxFrame::with_header(packet, fragment).in_flow(flow_hash),
                )
                .map_err(|_| NetworkError::TransmitFailed)
            },
        )
    }

    fn build_ipv4_header_packet(
        &self,
        header: &Ipv4FrameHeader,
        payload_len: usize,
        more_fragments: bool,
        fragment_offset_units: u16,
    ) -> Result<PacketRef, crate::net::types::NetworkError> {
        let mut packet = self
            .alloc_header_packet(Ipv4FrameHeader::LEN)
            .ok_or(crate::net::types::NetworkError::BufferTooSmall)?;
        header.write(
            packet.data_mut(),
            payload_len,
            more_fragments,
            fragment_offset_units,
        )?;
        Ok(packet)
    }

    pub(crate) fn send_ipv4_tcp(
        &mut self,
        if_id: NetIfId,
        src: Ipv4Address,
        dst: Ipv4Address,
        segment: TxBody,
        ttl: u8,
    ) -> Result<IpSendOutcome, NetworkError> {
        let segment_view = PacketPayloadView::new(segment.payload());
        let header = segment_view
            .read_array::<14>(0)
            .ok_or(NetworkError::BufferTooSmall)?;
        let src_port = u16::from_be_bytes([header[0], header[1]]);
        let dst_port = u16::from_be_bytes([header[2], header[3]]);

        if !crate::net::security::firewall::check_egress_in(
            self.runtime,
            src.octets(),
            dst.octets(),
            IpProtocol::Tcp.into(),
            src_port,
            dst_port,
            header[13],
        ) {
            self.record_dropped_on(if_id);
            return Err(NetworkError::PermissionDenied);
        }
        let (config, resolved_src) = self
            .resolve_ipv4_egress_on(if_id, Some(src))
            .inspect_err(|_| self.record_dropped_on(if_id))?;
        let now = self.current_time();
        let mac = match self.ipv4_neighbor(if_id, dst, &config, now)? {
            Ipv4Neighbor::Resolved(mac) => mac,
            Ipv4Neighbor::Resolving(next_hop) => {
                return self
                    .defer_ipv4_packet(
                        if_id,
                        PendingIpv4Packet {
                            next_hop,
                            dst,
                            src: resolved_src,
                            payload: PendingIpv4Payload::Tcp { ttl, segment },
                            queued_at: now,
                        },
                    )
                    .map_err(|(cause, _)| cause);
            }
        };
        let path_mtu = self.effective_ipv4_pmtu(if_id, dst, now);
        self.send_ipv4_l4_payload_with_pmtu(
            if_id,
            config.mac,
            mac,
            resolved_src,
            dst,
            IpProtocol::Tcp,
            ttl,
            segment,
            path_mtu,
        )
        .map(|()| IpSendOutcome::PortAccepted)
    }

    /// Update current time (call periodically)
    pub fn update_time(&self, ticks: u64) {
        self.current_time.store(ticks, Ordering::Release);
    }

    /// Get current time
    pub fn current_time(&self) -> u64 {
        self.current_time.load(Ordering::Acquire)
    }

    /// Process periodic timeouts (call periodically, e.g., every 100ms)
    pub fn process_timeouts(&mut self) {
        let now = self.current_time();

        let revision =
            crate::net::runtime::manager::current_interface_topology_revision_in(self.runtime);
        if self.needs_interface_topology_revision(revision) {
            let _ = crate::net::runtime::command::try_enqueue_command_in(
                self.runtime,
                crate::net::runtime::command::RuntimeCommand::Control(
                    crate::net::runtime::command::ControlCommand::InterfaceTopologyDirty {
                        revision,
                    },
                ),
            );
        }

        // Expire timed-out pending packets
        self.expire_arp_pending();
        self.process_ndp_timeouts(now);
        self.expire_ndp_pending();
        self.expire_fragment_reassembly(now);
    }

    pub(crate) fn maintain_ipv6_addresses(
        &mut self,
        now: u64,
    ) -> Result<(), crate::net::types::NetworkError> {
        use crate::net::l3::ipv6::address_state::LocalAddressState;
        use crate::net::runtime::manager::{self, DadEvent};
        use crate::net::types::NetworkError;

        manager::maintain_ipv6_in(self.runtime, now)?;
        self.refresh_interface_topology();
        let mut pending = Vec::new();
        for (&if_id, interface) in &self.interfaces {
            let Some(config) = interface.config.ipv6 else {
                continue;
            };
            for address in config.addresses.entries.into_iter().flatten() {
                if address.state == LocalAddressState::AwaitingProbe {
                    pending
                        .try_reserve(1)
                        .map_err(|_| NetworkError::ResourceExhausted)?;
                    pending.push((if_id, address.address));
                }
            }
        }
        let mut admission = Ok(());
        for (if_id, address) in pending {
            let mut nonce = [0; 6];
            crate::net::runtime::entropy::fill_secure_random(&mut nonce)
                .map_err(|_| NetworkError::ResourceExhausted)?;
            let packet = NdpProcessor::build_dad_ns(self.runtime, address, &nonce)
                .ok_or(NetworkError::ResourceExhausted)?;
            let (receipt, reporter) = crate::resource_registry::tx::TxReceipt::reserve()
                .map_err(|_| crate::net::types::NetworkError::ResourceExhausted)?;
            if manager::update_ipv6_dad_in(
                self.runtime,
                if_id,
                address,
                DadEvent::Reserve { nonce, receipt },
            )? {
                let dst = address.solicited_node();
                if let Err(error) = self.send_ndp_probe(
                    if_id,
                    Ipv6Address::UNSPECIFIED,
                    dst,
                    MacAddress::new(dst.multicast_mac()),
                    packet,
                    Some(reporter),
                ) {
                    admission = Err(error);
                }
            }
        }
        admission
    }

    /// Expire timed-out NDP pending packets
    pub fn expire_ndp_pending(&mut self) {
        let current_time = self.current_time.load(Ordering::Relaxed);
        for state in self.interfaces.values_mut() {
            state.ndp_pending_queue.expire(current_time);
        }
    }

    /// Run the IPv4 and IPv6 reassembly timers on every interface. Datagrams
    /// are reclaimed here even when no further fragment arrives, and each one
    /// whose first fragment was received is reported to its source with a
    /// Time Exceeded (fragment reassembly) message.
    fn expire_fragment_reassembly(&mut self, now: u64) {
        let mut expired_v4 = Vec::new();
        let mut expired_v6 = Vec::new();
        for (if_id, state) in self.interfaces.iter_mut() {
            let (v4, v6) = state.expire_fragment_reassembly(now);
            expired_v4.extend(v4.into_iter().map(|datagram| (*if_id, datagram)));
            expired_v6.extend(v6.into_iter().map(|datagram| (*if_id, datagram)));
        }
        for (if_id, datagram) in expired_v4 {
            self.send_icmp_time_exceeded_payload(
                if_id,
                datagram.source,
                crate::net::l3::icmp::TimeExceededCode::FragmentReassemblyExceeded,
                datagram.quoted,
            );
        }
        for (if_id, datagram) in expired_v6 {
            self.send_icmpv6_time_exceeded_on(if_id, datagram.source, 1, datagram.quoted);
        }
    }

    /// Expire timed-out ARP pending packets
    pub fn expire_arp_pending(&mut self) {
        let current_time = self.current_time.load(Ordering::Relaxed);
        for state in self.interfaces.values_mut() {
            state.arp_pending_queue.expire(current_time);
        }
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
fn dual_link_fixture() -> (NetworkStack, NetIfId, NetIfId, NetworkConfig) {
    use crate::net::runtime::manager::{self, LinkState, PrimaryPreference};

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    manager::init_network_manager_in(runtime);
    let activate = |name, suffix| {
        let id = manager::register_interface_in(runtime, name, PrimaryPreference::Auto).unwrap();
        let mut config = NetworkConfig {
            mac: MacAddress::new([2, 0, 0, 0, 0, suffix]),
            ipv6: Some(Ipv6Config::default()),
            ..NetworkConfig::default()
        };
        config.ipv4.address = Ipv4Address::new([10, 0, suffix, 1]);
        manager::set_interface_config_in(runtime, id, config).unwrap();
        manager::set_interface_link_state_in(runtime, id, LinkState::Up).unwrap();
        (id, config)
    };
    let (first, config) = activate("path-a", 1);
    let (second, _) = activate("path-b", 2);
    let mut stack = NetworkStack::new_in(runtime);
    stack.refresh_interface_topology();
    (stack, first, second, config)
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn path_mtu_estimates_follow_the_link_epoch_of_each_interface() {
    use crate::net::runtime::manager::{self, LinkState};
    let (mut stack, first, second, mut config) = dual_link_fixture();
    let runtime = stack.runtime;
    let original = stack.interfaces[&first].link_epoch;
    let v4 = Ipv4Address::new([192, 0, 2, 5]);
    let v6 = Ipv6Address::parse_text("2001:db8::5").unwrap();
    let learn = |stack: &mut NetworkStack, id, mtu4, mtu6| {
        let state = stack.interfaces.get_mut(&id).unwrap();
        state.ipv4.update_pmtu(v4, mtu4, 100);
        state.ipv6_pmtu_cache.update(v6, mtu6, 100);
    };
    let estimates = |stack: &mut NetworkStack, id| {
        let mtu4 = stack.effective_ipv4_pmtu(id, v4, 100);
        let state = stack.interfaces.get_mut(&id).unwrap();
        (mtu4, state.ipv6_pmtu_cache.get(&v6, 100))
    };
    learn(&mut stack, first, 1200, 1300);
    learn(&mut stack, second, 1150, 1350);
    config.ipv4.dns = Some(Ipv4Address::new([10, 0, 1, 53]));
    manager::set_interface_config_in(runtime, first, config).unwrap();
    stack.refresh_interface_topology();
    assert_eq!(stack.interfaces[&first].config.ipv4.dns, config.ipv4.dns);
    assert_eq!(stack.interfaces[&first].link_epoch, original);
    // A higher estimate must not replace a current path on the same link.
    learn(&mut stack, first, 1400, 1450);
    assert_eq!(estimates(&mut stack, first), (1200, 1300));

    // The worker sees just one active snapshot, with no time for TTL expiry.
    manager::set_interface_link_state_in(runtime, first, LinkState::Down).unwrap();
    manager::set_interface_link_state_in(runtime, first, LinkState::Up).unwrap();
    stack.refresh_interface_topology();
    assert_ne!(stack.interfaces[&first].link_epoch, original);
    assert_eq!(estimates(&mut stack, first), (1500, 1500));
    assert_eq!(estimates(&mut stack, second), (1150, 1350));
    learn(&mut stack, first, 1400, 1450);
    assert_eq!(estimates(&mut stack, first), (1400, 1450));
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn incomplete_datagrams_release_only_the_changed_links_rx_slots() {
    use crate::net::l3::ipv4::Ipv4Header;
    use crate::net::l3::ipv6::Ipv6FragmentHeader;
    use crate::net::l4::test_support::packet_fixture_with_data;
    use crate::net::runtime::manager::{self, LinkState};

    let (mut stack, first, second, mut config) = dual_link_fixture();
    let runtime = stack.runtime;
    let available = || {
        (
            runtime.context().ipv4_fragments.remaining_for_test(),
            runtime.context().ipv6_fragments.remaining_for_test(),
        )
    };
    let (initial4, initial6) = available();
    let payload =
        |bytes: &[u8]| PacketPayload::try_single(packet_fixture_with_data(bytes)).unwrap();
    let retain = |stack: &mut NetworkStack, id: NetIfId, identification: u16| {
        let state = stack.interfaces.get_mut(&id).unwrap();
        // Only the first fragment of each UDP datagram has arrived. The
        // remaining eight data bytes ("12345678") are not submitted.
        let mut header4 = [0; Ipv4Header::MIN_SIZE];
        let mut ip = Ipv4PacketMut::new(&mut header4).unwrap();
        ip.init_header()
            .set_source(Ipv4Address::new([192, 0, 2, 5]))
            .set_destination(state.config.ipv4.address)
            .set_protocol(IpProtocol::Udp)
            .set_identification(identification)
            .set_total_length(28);
        ip.header_mut().unwrap().set_fragmentation(false, true, 0);
        ip.update_checksum();
        let header = Ipv4Header::parse_prefix(&header4, 28).unwrap();
        assert!(
            state
                .ipv4
                .reassembly_for_test()
                .process_fragment(
                    header,
                    payload(&header4),
                    payload(&[0x13, 0x89, 0x13, 0x8a, 0, 16, 0, 0]),
                    100
                )
                .is_none()
        );

        let source = Ipv6Address::parse_text("fe80::9").unwrap();
        let destination = Ipv6Address::ALL_NODES_LINK_LOCAL;
        let mut header6 = [0; IPV6_HEADER_SIZE];
        let mut ip = Ipv6PacketMut::new(&mut header6).unwrap();
        ip.init_header();
        ip.set_source(&source);
        ip.set_destination(&destination);
        ip.set_next_header(IpProtocol::Unknown(44));
        ip.set_payload_length(16);
        let fragment = Ipv6FragmentHeader {
            next_header: 17,
            fragment_offset: 0,
            more_fragments: true,
            identification: u32::from(identification),
        };
        assert!(matches!(
            state
                .ipv6
                .as_mut()
                .unwrap()
                .reassembly_for_test()
                .process_fragment(
                    source,
                    destination,
                    Some(payload(&header6)),
                    &fragment,
                    payload(&[0x13, 0x89, 0x13, 0x8a, 0, 16, 0x0a, 0x59]),
                    100
                ),
            Ok(None)
        ));
    };
    let check = |stack: &mut NetworkStack, id: NetIfId, active: usize, received: u64| {
        let state = stack.interfaces.get_mut(&id).unwrap();
        let v4 = state.ipv4.reassembly_for_test();
        let v6 = state.ipv6.as_mut().unwrap().reassembly_for_test();
        assert_eq!((v4.active_buffers(), v6.active_buffers()), (active, active));
        assert_eq!(
            (v4.stats().fragments_received, v6.stats().fragments_received),
            (received, received)
        );
        assert_eq!((v4.stats().timeouts, v6.stats().timeouts), (0, 0));
    };

    retain(&mut stack, first, 1);
    retain(&mut stack, second, 2);
    config.ipv4.dns = Some(Ipv4Address::new([10, 0, 1, 53]));
    manager::set_interface_config_in(runtime, first, config).unwrap();
    stack.refresh_interface_topology();
    check(&mut stack, first, 1, 1);
    assert_eq!(available(), (initial4 - 2, initial6 - 2));

    manager::set_interface_link_state_in(runtime, first, LinkState::Down).unwrap();
    manager::set_interface_link_state_in(runtime, first, LinkState::Up).unwrap();
    stack.refresh_interface_topology();
    check(&mut stack, first, 0, 1);
    check(&mut stack, second, 1, 1);
    assert_eq!(available(), (initial4 - 1, initial6 - 1));
    retain(&mut stack, first, 3);
    check(&mut stack, first, 1, 2);
    drop(stack);
    assert_eq!(available(), (initial4, initial6));
}

#[cfg(feature = "qemu-test-export")]
pub(crate) mod qemu_tests;
