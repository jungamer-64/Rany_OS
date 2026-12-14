// ============================================================================
// kernel/src/net/runtime/stack/core_impl/send_v6.rs - ランタイム / スタック / コア実装 / IPv6送信処理
// ============================================================================

// =============================================================================
// kernel/src/net/runtime/stack/core_impl/send_v6.rs Send Path — IPv6 / ICMPv6 / NDP outgoing packet construction & transmission
//
// Split from core_impl/mod.rs for clarity.  Contains all methods that build
// and send outgoing IPv6 packets: ICMPv6, UDP-over-IPv6, TCP-over-IPv6,
// NDP pending-queue draining, and IGMP reporting.
// =============================================================================

use super::*;
use crate::net::l4::udp::{build_datagram, datagram_length};
use crate::net::runtime::device::tx::TxReporter;
use crate::net::runtime::manager::Ipv6Path;
use crate::net::types::{InterfaceScope, NetworkError};
use core::sync::atomic::AtomicU32;

fn set_packet_visible_len(
    packet: &mut PacketRef,
    len: usize,
) -> Result<(), crate::net::types::NetworkError> {
    let len = PacketByteCount::new(len).ok_or(crate::net::types::NetworkError::BufferTooSmall)?;
    packet
        .try_resize(len.get())
        .map_err(|_| crate::net::types::NetworkError::BufferTooSmall)
}

// Fragment header fields of one IPv6 fragment.
#[derive(Clone, Copy)]
struct Ipv6FragmentFields {
    offset_units: u16,
    more_fragments: bool,
    identification: u32,
}

/// Ethernet and IPv6 header fields shared by every frame of one packet.
struct Ipv6FrameHeader {
    src_mac: MacAddress,
    dst_mac: MacAddress,
    src: Ipv6Address,
    dst: Ipv6Address,
    hop_limit: u8,
}

impl Ipv6FrameHeader {
    const UNFRAGMENTED_BYTE_LEN: PacketByteCount = match PacketByteCount::new(Self::len(false)) {
        Some(len) => len,
        None => panic!("Ethernet and IPv6 headers are non-empty"),
    };

    const fn len(fragmented: bool) -> usize {
        EthernetHeader::SIZE + IPV6_HEADER_SIZE + if fragmented { 8 } else { 0 }
    }

    /// The ICMPv6 body already includes its checksum. Its entire length goes
    /// on the wire, independently of the space left in the header packet.
    fn icmpv6_frame(
        &self,
        mut packet: PacketRef,
        payload: PacketPayload,
    ) -> Result<TxFrame, NetworkError> {
        self.write(
            packet.data_mut(),
            IpProtocol::Icmpv6,
            payload.total_len(),
            None,
        )?;
        Ok(TxFrame::with_header(packet, TxBody::Owned(payload)))
    }

    /// Write the Ethernet, IPv6 and optional fragment headers of a frame that
    /// carries `payload_len` bytes of `next_header` into `buffer`, which must be
    /// exactly as long as those headers.
    fn write(
        &self,
        buffer: &mut [u8],
        next_header: IpProtocol,
        payload_len: usize,
        fragment: Option<Ipv6FragmentFields>,
    ) -> Result<(), crate::net::types::NetworkError> {
        if buffer.len() != Self::len(fragment.is_some()) {
            return Err(crate::net::types::NetworkError::BufferTooSmall);
        }
        let Some(mut frame) = EthernetFrameMut::new(buffer) else {
            return Err(crate::net::types::NetworkError::BufferTooSmall);
        };
        frame
            .set_destination(self.dst_mac)
            .set_source(self.src_mac)
            .set_ether_type(EtherType::Ipv6);
        let Some(mut ip_packet) = Ipv6PacketMut::new(frame.payload_mut()) else {
            return Err(crate::net::types::NetworkError::BufferTooSmall);
        };
        ip_packet.init_header();
        ip_packet.set_source(&self.src);
        ip_packet.set_destination(&self.dst);
        ip_packet.set_hop_limit(self.hop_limit);
        // The payload follows in other segments, so its length is set
        // directly rather than bounded by this header buffer.
        let ip_payload_len = payload_len + if fragment.is_some() { 8 } else { 0 };
        let Ok(ip_payload_len) = u16::try_from(ip_payload_len) else {
            return Err(crate::net::types::NetworkError::BufferTooSmall);
        };
        ip_packet.set_payload_length(ip_payload_len);
        match fragment {
            None => {
                ip_packet.set_next_header(next_header);
            }
            Some(fields) => {
                ip_packet.set_next_header(IpProtocol::Unknown(44));
                let fragment_header = ip_packet.payload_mut();
                if fragment_header.len() < 8 {
                    return Err(crate::net::types::NetworkError::BufferTooSmall);
                }
                fragment_header[0] = u8::from(next_header);
                fragment_header[1] = 0;
                let offset_and_flags =
                    (fields.offset_units << 3) | u16::from(fields.more_fragments);
                fragment_header[2..4].copy_from_slice(&offset_and_flags.to_be_bytes());
                fragment_header[4..8].copy_from_slice(&fields.identification.to_be_bytes());
            }
        }
        Ok(())
    }
}

impl NetworkStack {
    fn next_ipv6_fragment_identification() -> u32 {
        static IPV6_FRAGMENT_ID_COUNTER: AtomicU32 = AtomicU32::new(1);
        IPV6_FRAGMENT_ID_COUNTER.fetch_add(1, Ordering::Relaxed)
    }

    fn effective_ipv6_pmtu(
        &mut self,
        if_id: super::NetIfId,
        dst: &Ipv6Address,
        current_time: u64,
    ) -> usize {
        let pmtu = self
            .interfaces
            .get_mut(&if_id)
            .map(|state| state.ipv6_pmtu_cache.get(dst, current_time))
            .unwrap_or(crate::net::runtime::stack::MTU as u32);
        pmtu.max(crate::net::l3::ipv6::Ipv6PmtuEntry::MIN_MTU)
            .min(crate::net::runtime::stack::MTU as u32) as usize
    }

    /// Send `body` in one IPv6 packet, or in fragments when it exceeds the
    /// path MTU. An owned body takes its headers in place when its headroom
    /// allows; otherwise each frame carries its own generated header packet
    /// followed by a retained window of the body.
    fn send_ipv6_l4_payload_with_pmtu(
        &mut self,
        if_id: super::NetIfId,
        src_mac: MacAddress,
        dst_mac: MacAddress,
        src: Ipv6Address,
        dst: Ipv6Address,
        next_header: IpProtocol,
        hop_limit: u8,
        body: TxBody,
        path_mtu: usize,
    ) -> Result<(), crate::net::types::NetworkError> {
        let Some(unfragmented_payload_limit) = path_mtu.checked_sub(IPV6_HEADER_SIZE) else {
            return Err(crate::net::types::NetworkError::BufferTooSmall);
        };
        let total_payload_len = body.total_len();
        let fold = |address: &Ipv6Address| {
            address.octets().chunks_exact(4).fold(0u32, |folded, word| {
                folded ^ u32::from_be_bytes([word[0], word[1], word[2], word[3]])
            })
        };
        let flow_hash = super::l4_flow_hash(fold(&src), fold(&dst), next_header, &body);
        let header = Ipv6FrameHeader {
            src_mac,
            dst_mac,
            src,
            dst,
            hop_limit,
        };

        if total_payload_len <= unfragmented_payload_limit {
            let frame = match body {
                TxBody::Owned(mut payload) => {
                    match payload.try_prepend_in_place(Ipv6FrameHeader::UNFRAGMENTED_BYTE_LEN) {
                        Ok(buffer) => {
                            header.write(buffer, next_header, total_payload_len, None)?;
                            TxFrame::whole(payload)
                        }
                        Err(_) => {
                            let packet = self.build_ipv6_header_packet(
                                &header,
                                next_header,
                                total_payload_len,
                                None,
                            )?;
                            TxFrame::with_header(packet, TxBody::Owned(payload))
                        }
                    }
                }
                retained @ TxBody::Retained(_) => {
                    let packet = self.build_ipv6_header_packet(
                        &header,
                        next_header,
                        total_payload_len,
                        None,
                    )?;
                    TxFrame::with_header(packet, retained)
                }
            };
            return self
                .transmit_frame_on(if_id, frame.in_flow(flow_hash))
                .map_err(|_| crate::net::types::NetworkError::TransmitFailed);
        }

        let Some(fragment_payload_limit) = path_mtu.checked_sub(IPV6_HEADER_SIZE + 8) else {
            return Err(crate::net::types::NetworkError::BufferTooSmall);
        };
        if fragment_payload_limit < 8 {
            return Err(NetworkError::BufferTooSmall);
        }
        let identification = Self::next_ipv6_fragment_identification();
        submit_ip_fragments(
            body,
            fragment_payload_limit,
            |fragment, length, more_fragments, offset_units| {
                let packet = self.build_ipv6_header_packet(
                    &header,
                    next_header,
                    length,
                    Some(Ipv6FragmentFields {
                        offset_units,
                        more_fragments,
                        identification,
                    }),
                )?;
                self.transmit_frame_on(
                    if_id,
                    TxFrame::with_header(packet, fragment).in_flow(flow_hash),
                )
                .map_err(|_| NetworkError::TransmitFailed)
            },
        )
    }

    fn build_ipv6_header_packet(
        &self,
        header: &Ipv6FrameHeader,
        next_header: IpProtocol,
        payload_len: usize,
        fragment: Option<Ipv6FragmentFields>,
    ) -> Result<PacketRef, crate::net::types::NetworkError> {
        let len = Ipv6FrameHeader::len(fragment.is_some());
        let mut packet = self
            .alloc_header_packet(len)
            .ok_or(crate::net::types::NetworkError::BufferTooSmall)?;
        header.write(packet.data_mut(), next_header, payload_len, fragment)?;
        Ok(packet)
    }

    pub(crate) fn send_icmpv6_echo_reply_with_src_on(
        &mut self,
        if_id: super::NetIfId,
        src: Ipv6Address,
        dst: Ipv6Address,
        identifier: u16,
        sequence: u16,
        echo_data: crate::net::l3::delivery::EchoData,
    ) {
        let Some(icmpv6_msg) = Icmpv6Builder::build_echo_reply(
            self.runtime,
            &src,
            &dst,
            identifier,
            sequence,
            echo_data,
        ) else {
            self.record_dropped_on(if_id);
            return;
        };

        self.send_ipv6_icmpv6_payload_on(if_id, &src, &dst, icmpv6_msg);

        log::info!(
            "ICMPv6: Echo Reply sent from {} to {} on {:?} id={} seq={}",
            src,
            dst,
            if_id,
            identifier,
            sequence
        );
    }

    /// Send an ICMPv6 Time Exceeded error (RFC 4443).
    pub fn send_icmpv6_time_exceeded_on(
        &mut self,
        if_id: super::NetIfId,
        dst_v6: Ipv6Address,
        code: u8,
        original_packet: PacketPayload,
    ) -> bool {
        let Some(our_addr) = self
            .interface_config(if_id)
            .and_then(|cfg| cfg.ipv6)
            .and_then(|cfg| cfg.addresses.link_local())
        else {
            return false;
        };
        {
            let original_packet_view =
                crate::net::payload::PacketPayloadView::new(&original_packet);
            if !self.should_send_icmp_v6_error(
                &original_packet_view,
                dst_v6,
                Icmpv6Type::TimeExceeded,
                code,
            ) {
                return false;
            }
        }
        let current_time = self.current_time();
        if !self
            .interfaces
            .get(&if_id)
            .and_then(|state| state.icmpv6.as_ref())
            .is_some_and(|icmpv6| icmpv6.check_tx_rate_limit(current_time))
        {
            return false;
        }

        let Some(icmp_msg) = crate::net::l3::icmpv6::Icmpv6Builder::build_time_exceeded(
            self.runtime,
            &our_addr,
            &dst_v6,
            code,
            original_packet,
        ) else {
            self.record_dropped_on(if_id);
            return false;
        };
        self.send_ipv6_icmpv6_payload_on(if_id, &our_addr, &dst_v6, icmp_msg);
        true
    }

    pub(crate) fn send_ipv6_icmpv6_on(
        &mut self,
        if_id: super::NetIfId,
        src: &Ipv6Address,
        dst: &Ipv6Address,
        icmpv6_data: PacketPayload,
    ) {
        self.send_ipv6_icmpv6_payload_on(if_id, src, dst, icmpv6_data);
    }

    pub(crate) fn send_ipv6_icmpv6_payload_on(
        &mut self,
        if_id: super::NetIfId,
        src: &Ipv6Address,
        dst: &Ipv6Address,
        icmpv6_payload: PacketPayload,
    ) {
        let Ok((path, config, resolved_src)) =
            self.resolve_ipv6_egress(InterfaceScope::Pinned(if_id), Some(*src), *dst)
        else {
            self.record_dropped_on(if_id);
            return;
        };
        if !self.allow_icmpv6_egress(if_id, resolved_src, *dst, &icmpv6_payload) {
            return;
        }
        let dst_mac = match self.resolve_ipv6_neighbor(path) {
            Ok(Some(mac)) => mac,
            Ok(None) => {
                if self
                    .defer_ipv6_packet(
                        path,
                        resolved_src,
                        *dst,
                        PendingIpv6Payload::Icmpv6(icmpv6_payload),
                    )
                    .is_err()
                {
                    self.record_dropped_on(if_id);
                }
                return;
            }
            Err(_) => {
                self.record_dropped_on(if_id);
                return;
            }
        };
        let header = Ipv6FrameHeader {
            src_mac: config.mac,
            dst_mac,
            src: resolved_src,
            dst: *dst,
            hop_limit: 255,
        };
        let Ok(frame) = self.build_icmpv6_frame(&header, icmpv6_payload) else {
            self.record_dropped_on(if_id);
            return;
        };
        let _ = self.transmit_frame_on(if_id, frame);
    }

    fn build_icmpv6_frame(
        &self,
        header: &Ipv6FrameHeader,
        payload: PacketPayload,
    ) -> Result<TxFrame, NetworkError> {
        let packet = self
            .alloc_header_packet(Ipv6FrameHeader::len(false))
            .ok_or(NetworkError::BufferTooSmall)?;
        header.icmpv6_frame(packet, payload)
    }

    fn allow_icmpv6_egress(
        &self,
        if_id: super::NetIfId,
        src: Ipv6Address,
        dst: Ipv6Address,
        payload: &PacketPayload,
    ) -> bool {
        let view = crate::net::payload::PacketPayloadView::new(payload);
        let allowed = view.read_array::<2>(0).is_some_and(|[kind, code]| {
            crate::net::security::firewall::check_egress_in(
                self.runtime,
                src.octets(),
                dst.octets(),
                58,
                kind.into(),
                code.into(),
                0,
            )
        });
        if !allowed {
            self.record_dropped_on(if_id);
        }
        allowed
    }

    /// Submit an unfragmented NDP probe directly to a known link-layer destination.
    pub(crate) fn send_ndp_probe(
        &mut self,
        if_id: super::NetIfId,
        src: Ipv6Address,
        dst: Ipv6Address,
        dst_mac: MacAddress,
        payload: PacketPayload,
        completion: Option<TxReporter>,
    ) -> Result<(), NetworkError> {
        if !self.allow_icmpv6_egress(if_id, src, dst, &payload) {
            return Err(NetworkError::PermissionDenied);
        }
        let config = self
            .interface_config_or_runtime(if_id)
            .ok_or(NetworkError::NetworkUnreachable)?;
        let header = Ipv6FrameHeader {
            src_mac: config.mac,
            dst_mac,
            src,
            dst,
            hop_limit: 255,
        };
        let mut frame = self.build_icmpv6_frame(&header, payload)?;
        if let Some(completion) = completion {
            frame = frame.observe_completion(completion);
        }
        self.transmit_frame_on(if_id, frame)
            .map_err(|_| NetworkError::TransmitFailed)
    }

    /// Resolve an already selected next hop without taking ownership of a packet.
    pub(crate) fn resolve_ipv6_neighbor(
        &mut self,
        path: Ipv6Path,
    ) -> Result<Option<MacAddress>, NetworkError> {
        use crate::net::l3::ndp::NeighborResolution;

        let Ipv6Path { if_id, next_hop } = path;
        // Multicast has a synthetic MAC. Only unicast consults the link's
        // neighbor cache or starts a solicitation.
        if !next_hop.is_multicast() && !self.ingress_topology_ready() {
            return Err(NetworkError::NetworkUnreachable);
        }
        let now = self.current_time();
        let ndp = self
            .interfaces
            .get_mut(&if_id)
            .and_then(|state| state.ndp.as_mut())
            .ok_or(NetworkError::NetworkUnreachable)?;
        match ndp.resolve_for_send(self.runtime, next_hop, now)? {
            NeighborResolution::Resolved(mac) => Ok(Some(MacAddress::new(mac))),
            NeighborResolution::Pending => Ok(None),
            NeighborResolution::Probe(probe) => {
                self.transmit_neighbor_probe(if_id, probe)?;
                Ok(None)
            }
        }
    }

    fn transmit_neighbor_probe(
        &mut self,
        if_id: NetIfId,
        probe: crate::net::l3::ndp::NeighborProbe,
    ) -> Result<(), NetworkError> {
        self.send_ndp_probe(
            if_id,
            probe.source,
            probe.destination,
            MacAddress::new(probe.mac),
            probe.payload,
            None,
        )
    }

    pub(crate) fn process_ndp_timeouts(&mut self, now: u64) {
        if !self.ingress_topology_ready() {
            return;
        }
        let mut probes = Vec::new();
        for (&if_id, state) in &mut self.interfaces {
            if let Some(ndp) = &mut state.ndp {
                probes.extend(
                    ndp.tick(self.runtime, now)
                        .into_iter()
                        .map(|probe| (if_id, probe)),
                );
            }
        }
        for (if_id, probe) in probes {
            // The NDP timer owns retries. A local TX failure only drops this attempt.
            if self.transmit_neighbor_probe(if_id, probe).is_err() {
                self.record_dropped_on(if_id);
            }
        }
    }

    fn defer_ipv6_packet(
        &mut self,
        path: Ipv6Path,
        src: Ipv6Address,
        dst: Ipv6Address,
        payload: PendingIpv6Payload,
    ) -> Result<IpSendOutcome, NetworkError> {
        if !self.ingress_topology_ready() {
            return Err(NetworkError::NetworkUnreachable);
        }
        let now = self.current_time();
        let state = self
            .interfaces
            .get_mut(&path.if_id)
            .ok_or(NetworkError::NetworkUnreachable)?;
        state
            .ndp_pending_queue
            .try_enqueue(path.next_hop, src, dst, payload, now)
            .map(|()| IpSendOutcome::WaitingForNeighbor)
    }

    /// Accept a UDP datagram for transmission on a valid IPv6 path.
    ///
    /// # Errors
    /// A route, source, policy, length, or resource rejection happens before
    /// admission to the neighbor queue. A successful queue admission transfers
    /// ownership to the stack until resolution completes or the entry expires.
    pub fn send_udp_v6_payload(
        &mut self,
        scope: InterfaceScope,
        src_ip: Ipv6Address,
        dst: Ipv6Address,
        ports: crate::net::l4::udp::UdpPorts,
        data: crate::net::l4::udp::UdpPayload,
        ttl: u8,
    ) -> Result<IpSendOutcome, NetworkError> {
        let data_total_len = data.total_len();
        let (path, config, resolved_src) = self.resolve_ipv6_egress(scope, Some(src_ip), dst)?;
        let if_id = path.if_id;
        let length = datagram_length(data_total_len)?;

        if !crate::net::security::firewall::check_egress_in(
            self.runtime,
            crate::net::security::firewall::IpAddress::V6(resolved_src.octets()),
            crate::net::security::firewall::IpAddress::V6(dst.octets()),
            17,
            ports.source(),
            ports.destination(),
            0,
        ) {
            self.record_dropped_on(if_id);
            return Err(crate::net::types::NetworkError::PermissionDenied);
        }

        let current_time = self.current_time();
        let Some(dst_mac) = self.resolve_ipv6_neighbor(path)? else {
            return self.defer_ipv6_packet(
                path,
                resolved_src,
                dst,
                PendingIpv6Payload::Udp {
                    src_port: ports.source(),
                    dst_port: ports.destination(),
                    hop_limit: ttl,
                    data,
                },
            );
        };

        let pseudo = crate::net::l3::ipv6::ipv6_pseudo_header_checksum(
            &resolved_src,
            &dst,
            IpProtocol::Udp,
            u32::from(length),
        );
        let udp_payload = build_datagram(self.runtime, ports, length, data, pseudo)?;
        let path_mtu = self.effective_ipv6_pmtu(if_id, &dst, current_time);
        self.send_ipv6_l4_payload_with_pmtu(
            if_id,
            config.mac,
            dst_mac,
            resolved_src,
            dst,
            IpProtocol::Udp,
            ttl,
            TxBody::Owned(udp_payload),
            path_mtu,
        )
        .map(|()| IpSendOutcome::PortAccepted)
    }

    pub(crate) fn send_tcp_v6_payload(
        &mut self,
        scope: InterfaceScope,
        src_ip: Ipv6Address,
        dst: Ipv6Address,
        tcp_segment: TxBody,
    ) -> Result<IpSendOutcome, NetworkError> {
        let tcp_segment_view = PacketPayloadView::new(tcp_segment.payload());
        let (path, config, resolved_src) = self.resolve_ipv6_egress(scope, Some(src_ip), dst)?;
        let if_id = path.if_id;
        let Some(header) = tcp_segment_view.read_array::<14>(0) else {
            return Err(crate::net::types::NetworkError::BufferTooSmall);
        };
        let src_port = u16::from_be_bytes([header[0], header[1]]);
        let dst_port = u16::from_be_bytes([header[2], header[3]]);
        let tcp_flags = header[13];
        if !crate::net::security::firewall::check_egress_in(
            self.runtime,
            crate::net::security::firewall::IpAddress::V6(resolved_src.octets()),
            crate::net::security::firewall::IpAddress::V6(dst.octets()),
            6,
            src_port,
            dst_port,
            tcp_flags,
        ) {
            self.record_dropped_on(if_id);
            return Err(crate::net::types::NetworkError::PermissionDenied);
        }

        let current_time = self.current_time.load(Ordering::Relaxed);
        let Some(dst_mac) = self.resolve_ipv6_neighbor(path)? else {
            return self.defer_ipv6_packet(
                path,
                resolved_src,
                dst,
                PendingIpv6Payload::Tcp {
                    segment: tcp_segment,
                },
            );
        };

        let path_mtu = self.effective_ipv6_pmtu(if_id, &dst, current_time);
        self.send_ipv6_l4_payload_with_pmtu(
            if_id,
            config.mac,
            dst_mac,
            resolved_src,
            dst,
            IpProtocol::Tcp,
            64,
            tcp_segment,
            path_mtu,
        )
        .map(|()| IpSendOutcome::PortAccepted)
    }

    /// Drain pending packets for a resolved neighbor
    ///
    /// NDP Neighbor Advertisementを受信してキャッシュが更新された際に呼び出す。
    /// 指定アドレス宛の保留パケットを全て送信する。
    fn drain_ndp_pending_queue(
        &mut self,
        if_id: super::NetIfId,
        resolved_ip: &Ipv6Address,
        pending: Vec<PendingIpv6Packet>,
    ) {
        if pending.is_empty() {
            return;
        }

        log::debug!(
            "NDP: Draining {} pending packets for {} on {:?}",
            pending.len(),
            resolved_ip,
            if_id
        );

        for pkt in pending {
            match pkt.payload {
                PendingIpv6Payload::Icmpv6(data) => {
                    self.send_ipv6_icmpv6_payload_on(if_id, &pkt.src, &pkt.dst, data);
                }
                PendingIpv6Payload::Udp {
                    src_port,
                    dst_port,
                    hop_limit,
                    data,
                } => {
                    let _ = self.send_udp_v6_payload(
                        InterfaceScope::Pinned(if_id),
                        pkt.src,
                        pkt.dst,
                        crate::net::l4::udp::UdpPorts::new(src_port, dst_port),
                        data,
                        hop_limit,
                    );
                }
                PendingIpv6Payload::Tcp { segment } => {
                    let _ = self.send_tcp_v6_payload(
                        InterfaceScope::Pinned(if_id),
                        pkt.src,
                        pkt.dst,
                        segment,
                    );
                }
            }
        }
    }

    pub(crate) fn drain_ndp_pending_on(
        &mut self,
        if_id: super::NetIfId,
        resolved_ip: &Ipv6Address,
    ) {
        if !self.ingress_topology_ready() {
            return;
        }
        let now = self.current_time();
        let pending = if let Some(state) = self.interfaces.get_mut(&if_id) {
            state.ndp_pending_queue.drain_for(resolved_ip, now)
        } else {
            Vec::new()
        };

        self.drain_ndp_pending_queue(if_id, resolved_ip, pending);
    }

    pub(crate) fn apply_ndp_peer_update(
        &mut self,
        if_id: super::NetIfId,
        link_epoch: u64,
        ip: Ipv6Address,
        update: crate::net::l3::ndp::NeighborUpdate,
        observed_at: u64,
    ) {
        // A delayed update can predate a down/up even when its timestamp
        // equals that of a new solicitation on the replacement link.
        if self.ingress_topology_ready()
            && let Some(state) = self.interfaces.get_mut(&if_id)
            && state.link_epoch == link_epoch
            && let Some(ndp) = state.ndp.as_mut()
            && ndp.cache_mut().apply_peer_update(&ip, update, observed_at)
        {
            self.drain_ndp_pending_on(if_id, &ip);
        }
    }

    /// Send pending IGMP reports
    pub(crate) fn send_pending_igmp_reports(&mut self) {
        let mut pending_by_interface = Vec::new();
        for (if_id, state) in self.interfaces.iter_mut() {
            if !state.igmp.has_pending_reports() {
                continue;
            }
            // Leave this interface's reports queued if staging fails.
            if pending_by_interface.try_reserve(1).is_err() {
                break;
            }
            let pending = state.igmp.take_pending_report_entries();
            let report_version = state.igmp.report_version();
            pending_by_interface.push((*if_id, pending, report_version));
        }
        for (if_id, pending, report_version) in pending_by_interface {
            for entry in pending {
                self.send_igmp_on(if_id, entry, report_version);
            }
        }
    }

    fn send_igmp_on(
        &mut self,
        if_id: super::NetIfId,
        entry: crate::net::l3::igmp::PendingIgmpReportEntry,
        version: crate::net::l3::igmp::IgmpReportVersion,
    ) {
        let Some(config) = self.interface_config(if_id) else {
            return;
        };
        let destination = entry.destination(version);
        if !crate::net::security::firewall::check_egress_in(
            self.runtime,
            config.ipv4.address.octets(),
            destination.octets(),
            IpProtocol::Igmp.into(),
            0,
            0,
            0,
        ) {
            if let Some(stats) = self.interface_stats(if_id) {
                stats.record_dropped();
            }
            return;
        }
        let Some(mut packet) = self.alloc_ethernet_frame_packet(60) else {
            return;
        };
        let frame_len = {
            let Some(mut frame) = EthernetFrameMut::new(packet.data_mut()) else {
                return;
            };
            frame
                .set_destination(multicast_ip_to_mac(destination))
                .set_source(config.mac)
                .set_ether_type(EtherType::Ipv4);
            let Some(len) = entry.write_ipv4(version, config.ipv4.address, frame.payload_mut())
            else {
                return;
            };
            frame.set_payload_len(len).total_len()
        };
        if set_packet_visible_len(&mut packet, frame_len).is_ok()
            && let Ok(payload) = kernel_api::resource::net::PacketPayload::try_single(packet)
        {
            let _ = self.transmit_frame_on(if_id, TxFrame::whole(payload));
        }
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn ndp_link_epoch_scopes_neighbors_retries_pending_data_and_peer_updates() {
    use crate::net::l3::ipv6::Ipv6Config;
    use crate::net::l3::ndp::{NeighborEntry, NeighborState, NeighborUpdate};
    use crate::net::l4::udp::{UdpPayload, UdpPorts};
    use crate::net::runtime::command::{ControlCommand, RuntimeCommand};
    use crate::net::runtime::command_handler::{EventHandleResult, RuntimeCommandHandler};
    use crate::net::runtime::device::tx::TxReceipt;
    use crate::net::runtime::manager::{self, DadEvent, LinkState, PrimaryPreference};
    use kernel_api::service::netdev::TxDeviceOutcome;

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    manager::init_network_manager_in(runtime);
    let if_id = manager::register_interface_in(runtime, "ndp", PrimaryPreference::Auto).unwrap();
    let mut config = NetworkConfig {
        ipv6: Some(Ipv6Config::default()),
        ..NetworkConfig::default()
    };
    manager::set_interface_config_in(runtime, if_id, config).unwrap();
    manager::set_interface_link_state_in(runtime, if_id, LinkState::Up).unwrap();
    let local = Ipv6Address::from_eui64(config.mac.as_bytes());
    let peer = Ipv6Address::parse_text("fe80::8").unwrap();
    let waiting = Ipv6Address::parse_text("fe80::9").unwrap();
    let mac = [2, 0, 0, 0, 0, 8];
    let path = |next_hop| Ipv6Path { if_id, next_hop };
    let mut stack = NetworkStack::new_in(runtime);
    let assign = |stack: &mut NetworkStack, now| {
        let (receipt, reporter) = TxReceipt::reserve().unwrap();
        let event = DadEvent::Reserve {
            nonce: [1; 6],
            receipt,
        };
        assert!(manager::update_ipv6_dad_in(runtime, if_id, local, event).unwrap());
        reporter.finish(TxDeviceOutcome::Transmitted, now);
        manager::maintain_ipv6_in(runtime, now + 1000).unwrap();
        stack.refresh_interface_topology();
        stack.update_time(now + 1000);
        assert_eq!(
            manager::assigned_ipv6_link_local_in(runtime, if_id),
            Some(local)
        );
    };
    let update = NeighborUpdate::Learned {
        mac,
        solicited: true,
        override_mac: true,
    };
    let publish = |stack: &mut NetworkStack, link_epoch, ip| {
        let command = RuntimeCommand::Control(ControlCommand::NeighborCacheV6 {
            if_id,
            link_epoch,
            ip,
            update,
            observed_at: stack.current_time(),
        });
        assert!(matches!(
            RuntimeCommandHandler::new().dispatch(runtime, command, Some(stack)),
            EventHandleResult::Success
        ));
    };
    let enqueue = |stack: &mut NetworkStack| {
        // Simulate a solicitation already in flight. The real UDP path must
        // wait for it without trying to use a port in the host fixture.
        let entry = NeighborEntry::new_incomplete(waiting, stack.current_time());
        stack
            .interfaces
            .get_mut(&if_id)
            .unwrap()
            .ndp
            .as_mut()
            .unwrap()
            .cache_mut()
            .insert(entry);
        assert_eq!(
            stack.send_udp_v6_payload(
                InterfaceScope::Pinned(if_id),
                local,
                waiting,
                UdpPorts::new(30000, 30001),
                UdpPayload::Empty,
                64
            ),
            Ok(IpSendOutcome::WaitingForNeighbor)
        );
    };
    let pending = |stack: &NetworkStack| stack.interfaces[&if_id].ndp_pending_queue.packets.len();
    let cached = |stack: &NetworkStack, ip| {
        stack.interfaces[&if_id]
            .ndp
            .as_ref()
            .unwrap()
            .cache()
            .lookup(&ip)
            .map(|entry| (entry.state, entry.timestamp))
    };

    assign(&mut stack, 0);
    let old = stack.interfaces[&if_id].link_epoch;
    publish(&mut stack, old, peer);
    enqueue(&mut stack);
    config.ipv4.dns = Some(Ipv4Address::new([10, 0, 0, 53]));
    manager::set_interface_config_in(runtime, if_id, config).unwrap();
    stack.refresh_interface_topology();
    assert_eq!(
        stack.resolve_ipv6_neighbor(path(peer)),
        Ok(Some(MacAddress::new(mac)))
    );
    assert_eq!(pending(&stack), 1);

    manager::set_interface_link_state_in(runtime, if_id, LinkState::Down).unwrap();
    manager::set_interface_link_state_in(runtime, if_id, LinkState::Up).unwrap();
    let guard = runtime.context().manager.lock().ok().expect("manager");
    stack.refresh_interface_topology();
    drop(guard);
    assert_eq!(
        stack.resolve_ipv6_neighbor(path(peer)),
        Err(NetworkError::NetworkUnreachable)
    );
    let group = Ipv6Address::ALL_NODES_LINK_LOCAL;
    assert_eq!(
        stack.resolve_ipv6_neighbor(path(group)),
        Ok(Some(MacAddress::new(group.multicast_mac())))
    );
    stack.process_ndp_timeouts(2000);
    stack.apply_ndp_peer_update(if_id, old, waiting, update, 2000);
    stack.drain_ndp_pending_on(if_id, &waiting);
    let late = PendingIpv6Payload::Udp {
        src_port: 30000,
        dst_port: 30001,
        hop_limit: 64,
        data: UdpPayload::Empty,
    };
    assert_eq!(
        stack.defer_ipv6_packet(path(waiting), local, waiting, late),
        Err(NetworkError::NetworkUnreachable)
    );
    assert_eq!(
        cached(&stack, waiting),
        Some((NeighborState::Incomplete, 1000))
    );
    assert_eq!(pending(&stack), 1);

    // No timeout has elapsed. Reconciliation alone must retire both kinds
    // of neighbor state, before DAD makes this address usable again.
    stack.refresh_interface_topology();
    let fresh = stack.interfaces[&if_id].link_epoch;
    assert_ne!(old, fresh);
    assert_eq!(cached(&stack, peer), None);
    assert_eq!(cached(&stack, waiting), None);
    assert_eq!(pending(&stack), 0);
    assign(&mut stack, 1000);
    enqueue(&mut stack);
    publish(&mut stack, old, waiting);
    publish(&mut stack, old, peer);
    assert_eq!(cached(&stack, peer), None);
    assert_eq!(
        cached(&stack, waiting),
        Some((NeighborState::Incomplete, 2000))
    );
    assert_eq!(pending(&stack), 1);
    publish(&mut stack, fresh, peer);
    assert_eq!(
        stack.resolve_ipv6_neighbor(path(peer)),
        Ok(Some(MacAddress::new(mac)))
    );
    stack.update_time(4999);
    stack.expire_ndp_pending();
    assert_eq!(pending(&stack), 1);
    stack.update_time(5000);
    stack.expire_ndp_pending();
    assert_eq!(pending(&stack), 0);
}

#[cfg(any(
    feature = "qemu-test-export",
    all(test, any(feature = "std", target_os = "linux"))
))]
pub(super) fn assert_icmpv6_body<const N: usize>(
    frame: TxFrame,
    src: Ipv6Address,
    dst: Ipv6Address,
) -> [u8; N] {
    use crate::net::l3::ipv4::data_checksum;
    use crate::net::l3::ipv6::ipv6_pseudo_header_checksum;

    assert_eq!(frame.total_len(), 54 + N);
    let (packet, body) = frame.into_parts();
    let packet = packet.expect("separate Ethernet and IPv6 header");
    let bytes = packet.data();
    assert_eq!(bytes.len(), 54, "no padding before the body");
    assert_eq!(&bytes[12..14], &[0x86, 0xdd]);
    assert_eq!(bytes[14] >> 4, 6);
    let declared = u16::from_be_bytes([bytes[18], bytes[19]]);
    assert_eq!(usize::from(declared), body.total_len());
    assert_eq!((bytes[20], bytes[21]), (58, 255));
    assert_eq!(&bytes[22..38], src.as_bytes());
    assert_eq!(&bytes[38..54], dst.as_bytes());
    let message = PacketPayloadView::new(body.payload())
        .read_array::<N>(0)
        .unwrap();
    let pseudo = ipv6_pseudo_header_checksum(&src, &dst, IpProtocol::Icmpv6, u32::from(declared));
    assert_eq!(data_checksum(&message, pseudo), 0);
    message
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn icmpv6_split_frame_declares_the_entire_body_without_header_padding() {
    use crate::net::l4::test_support::{packet_fixture, packet_fixture_with_data};

    let header = Ipv6FrameHeader {
        src_mac: MacAddress::new([2, 0, 0, 0, 0, 1]),
        dst_mac: MacAddress::new([2, 0, 0, 0, 0, 2]),
        src: Ipv6Address::parse_text("fe80::1").unwrap(),
        dst: Ipv6Address::parse_text("fe80::2").unwrap(),
        hop_limit: 255,
    };
    // Echo Reply, id 0x1234, seq 7. Its odd-length data straddles two segments.
    let bytes = b"\x81\x00\x2b\xa6\x12\x34\x00\x07hello";
    let payload = PacketPayload::try_pair(
        packet_fixture_with_data(&bytes[..9]),
        packet_fixture_with_data(&bytes[9..]),
    )
    .unwrap();
    let mut packet = packet_fixture(128);
    packet.try_resize(Ipv6FrameHeader::len(false)).unwrap();
    let frame = header.icmpv6_frame(packet, payload).unwrap();
    assert_eq!(
        assert_icmpv6_body::<13>(frame, header.src, header.dst),
        *bytes
    );
}
