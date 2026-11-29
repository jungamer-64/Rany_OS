// ============================================================================
// kernel/src/net/runtime/command_handler/ingress.rs - ランタイム / コマンドハンドラ / 受信処理
// ============================================================================

use super::RuntimeCommandHandler;
use crate::net::datapath::mempool::PacketRef;
use crate::net::l2::ethernet::{EthernetIngress, MacAddress};
use crate::net::l3::delivery::IpDelivery;
use crate::net::l3::icmp::DestUnreachCode;
use crate::net::l3::ipv4::{IpProtocol, Ipv4Header, Ipv4IngressPacket, Ipv4ProcessResult};
use crate::net::l3::ipv6::{Ipv6Header, Ipv6HeaderChain, Ipv6IngressPacket};
use crate::net::l4::socket::find_raw_by_scope_in;
use crate::net::payload::PayloadSpanRef;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::manager::{NetIfId, is_interface_operational_in};
use crate::net::runtime::stack::NetworkStack;
use crate::net::security::firewall::{IpAddress, admit_ingress_fragment_in, check_ingress_in};
use kernel_api::resource::net::PacketPayload;

fn admit_upper_layer(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    (source, destination): (IpAddress, IpAddress),
    protocol: IpProtocol,
    header: &[u8],
) -> bool {
    let (source_port, dest_port, flags) = match (protocol, header) {
        (IpProtocol::Tcp, [a, b, c, d, ..]) if header.len() >= 20 => (
            u16::from_be_bytes([*a, *b]),
            u16::from_be_bytes([*c, *d]),
            header[13],
        ),
        (IpProtocol::Udp, [a, b, c, d, ..]) if header.len() >= 8 => (
            u16::from_be_bytes([*a, *b]),
            u16::from_be_bytes([*c, *d]),
            0,
        ),
        (IpProtocol::Icmp | IpProtocol::Icmpv6, [kind, code, ..]) => {
            (u16::from(*kind), u16::from(*code), 0)
        }
        _ => (0, 0, 0),
    };
    check_ingress_in(
        runtime,
        if_id,
        source,
        destination,
        protocol.into(),
        source_port,
        dest_port,
        flags,
    )
}

/// If a scoped RAW endpoint claims a packet, it consumes the original packet,
/// even when the endpoint has no queue capacity.
fn divert_raw<P>(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    packet: P,
    into_payload: impl FnOnce(P) -> Option<PacketPayload>,
) -> Option<P> {
    let Some(endpoint) = find_raw_by_scope_in(runtime, if_id) else {
        return Some(packet);
    };
    if let Some(payload) = into_payload(packet) {
        let _ = endpoint.deliver_raw_payload(if_id, payload);
    }
    None
}

fn admit_reassembled(
    runtime: NetRuntimeHandle,
    stack: &NetworkStack,
    if_id: NetIfId,
    addresses: (IpAddress, IpAddress),
    protocol: IpProtocol,
    transport: PayloadSpanRef<'_>,
) -> bool {
    let Some(prefix) = transport.read_fixed_bytes::<20>(transport.total_len().min(20)) else {
        return false;
    };
    if admit_upper_layer(runtime, if_id, addresses, protocol, prefix.as_slice()) {
        return true;
    }
    if let Some(stats) = stack.interface_stats(if_id) {
        stats.record_dropped();
    }
    false
}

impl RuntimeCommandHandler {
    pub(super) fn receive_frame(
        &self,
        runtime: NetRuntimeHandle,
        if_id: NetIfId,
        packet: PacketRef,
        stack: &mut NetworkStack,
    ) {
        if !is_interface_operational_in(runtime, if_id) {
            return;
        }
        let frame_len = packet.len();
        let now = stack.current_time();
        let Some((_, state)) = stack.interface_state_for_ingress_mut(if_id) else {
            return;
        };
        match state.process_ethernet(packet) {
            EthernetIngress::Ipv4 { packet, .. } => {
                self.receive_ipv4(runtime, if_id, packet, now, stack);
                if let Some(stats) = stack.interface_stats(if_id) {
                    stats.record_rx(frame_len);
                }
            }
            EthernetIngress::Arp { packet, src_mac } => {
                stack.process_arp(runtime, if_id, packet.data(), now, src_mac);
                if let Some(stats) = stack.interface_stats(if_id) {
                    stats.record_rx(frame_len);
                }
            }
            EthernetIngress::Ipv6 { packet, src_mac } => {
                self.receive_ipv6(runtime, if_id, packet, src_mac, now, frame_len, stack);
            }
            _ => {}
        }
    }

    fn receive_ipv4(
        &self,
        runtime: NetRuntimeHandle,
        if_id: NetIfId,
        packet: PacketRef,
        now: u64,
        stack: &mut NetworkStack,
    ) {
        let Some(packet) = Ipv4IngressPacket::parse(packet) else {
            if let Some(stats) = stack.interface_stats(if_id) {
                stats.record_rx_error();
            }
            return;
        };
        let header = packet.header();
        let protocol = header.protocol();
        let source = IpAddress::V4(header.source().octets());
        let destination = IpAddress::V4(header.destination().octets());
        let fragmented = packet.is_fragment();
        let admitted = if fragmented {
            admit_ingress_fragment_in(runtime, source, destination, Some(protocol.into()))
        } else {
            admit_upper_layer(
                runtime,
                if_id,
                (source, destination),
                protocol,
                packet.transport_bytes(),
            )
        };
        if !admitted {
            if let Some(stats) = stack.interface_stats(if_id) {
                stats.record_dropped();
            }
            return;
        }

        let packet = if fragmented {
            packet
        } else {
            let Some(packet) = divert_raw(runtime, if_id, packet, |packet| {
                PacketPayload::try_single(packet.into_packet()).ok()
            }) else {
                return;
            };
            packet
        };
        let Some((_, state)) = stack.interface_state_for_ingress_mut(if_id) else {
            return;
        };
        match state.process_ipv4_ingress(packet, now) {
            Ipv4ProcessResult::Deliver(delivery) => stack.deliver_ipv4(if_id, delivery, now),
            Ipv4ProcessResult::Reassembled(packet) => {
                self.receive_reassembled_ipv4(runtime, if_id, packet, stack);
            }
            Ipv4ProcessResult::Dropped => {
                if let Some(stats) = stack.interface_stats(if_id) {
                    stats.record_dropped();
                }
            }
            Ipv4ProcessResult::Error => {
                if let Some(stats) = stack.interface_stats(if_id) {
                    stats.record_rx_error();
                }
            }
            Ipv4ProcessResult::UnknownProtocol(protocol, src, packet) => {
                log::warn!(
                    "[NET] Unknown protocol {protocol} from {src} - sending ICMP Protocol Unreachable"
                );
                stack.send_icmp_error_payload(
                    if_id,
                    src,
                    DestUnreachCode::ProtocolUnreachable,
                    None,
                    packet,
                    now,
                );
            }
            Ipv4ProcessResult::FragmentPending => {}
        }
    }

    fn receive_ipv6(
        &self,
        runtime: NetRuntimeHandle,
        if_id: NetIfId,
        packet: PacketRef,
        src_mac: MacAddress,
        now: u64,
        frame_len: usize,
        stack: &mut NetworkStack,
    ) {
        if !stack
            .interface_state_for_ingress(if_id)
            .is_some_and(|(_, state)| state.has_ipv6())
        {
            if let Some(stats) = stack.interface_stats(if_id) {
                stats.record_dropped();
            }
            return;
        }
        let Some(packet) = Ipv6IngressPacket::parse(packet) else {
            if let Some(stats) = stack.interface_stats(if_id) {
                stats.record_rx_error();
            }
            return;
        };
        let header = packet.header();
        let source = IpAddress::V6(header.source().octets());
        let destination = IpAddress::V6(header.destination().octets());
        let admitted = match packet.headers() {
            Ipv6HeaderChain::UpperLayer {
                protocol,
                offset,
                len,
                ..
            } => admit_upper_layer(
                runtime,
                if_id,
                (source, destination),
                *protocol,
                &packet.bytes()[*offset..*offset + *len],
            ),
            Ipv6HeaderChain::Fragment { .. } | Ipv6HeaderChain::ParameterProblem { .. } => {
                admit_ingress_fragment_in(runtime, source, destination, None)
            }
            Ipv6HeaderChain::Discard => false,
        };

        if let Some(stats) = stack.interface_stats(if_id) {
            if admitted {
                stats.record_rx(frame_len);
            } else {
                stats.record_dropped();
            }
        }
        if !admitted {
            return;
        }

        let packet = if matches!(packet.headers(), Ipv6HeaderChain::UpperLayer { .. }) {
            let Some(packet) = divert_raw(runtime, if_id, packet, |packet| {
                PacketPayload::try_single(packet.into_packet()).ok()
            }) else {
                return;
            };
            packet
        } else {
            packet
        };
        stack.process_ipv6_ingress(if_id, now, src_mac, packet);
    }

    fn receive_reassembled_ipv4(
        &self,
        runtime: NetRuntimeHandle,
        if_id: NetIfId,
        packet: PacketPayload,
        stack: &mut NetworkStack,
    ) {
        stack.refresh_interface_topology();
        if !is_interface_operational_in(runtime, if_id) {
            return;
        }
        let span = PayloadSpanRef::from_payload(&packet);
        let Some(fixed) = span.read_array::<{ Ipv4Header::MIN_SIZE }>(0) else {
            return;
        };
        let Some(header) = crate::util::get_ref::<Ipv4Header>(&fixed, 0) else {
            return;
        };
        let offset = header.header_len();
        if header.version() != 4 || offset < Ipv4Header::MIN_SIZE {
            return;
        }
        let Some(length) = usize::from(header.total_length()).checked_sub(offset) else {
            return;
        };
        let Some(transport) = span.subspan(offset, length) else {
            return;
        };
        let source = header.source();
        let destination = header.destination();
        let protocol = header.protocol();
        if !admit_reassembled(
            runtime,
            stack,
            if_id,
            (source.octets().into(), destination.octets().into()),
            protocol,
            transport,
        ) {
            return;
        }
        let Some(packet) = divert_raw(runtime, if_id, packet, Some) else {
            return;
        };
        if let Some(delivery) = IpDelivery::new(
            (source, destination),
            header.ttl(),
            protocol,
            packet,
            offset,
            length,
        ) {
            stack.deliver_ipv4(if_id, delivery, stack.current_time());
        }
    }

    pub(super) fn receive_reassembled_ipv6(
        &self,
        runtime: NetRuntimeHandle,
        if_id: NetIfId,
        packet: PacketPayload,
        stack: &mut NetworkStack,
    ) {
        if !is_interface_operational_in(runtime, if_id) {
            return;
        }
        let span = PayloadSpanRef::from_payload(&packet);
        let Some(fixed) = span.read_array::<{ crate::net::l3::ipv6::IPV6_HEADER_SIZE }>(0) else {
            return;
        };
        let Some(header) = crate::util::get_ref::<Ipv6Header>(&fixed, 0) else {
            return;
        };
        let source = header.source();
        let destination = header.destination();
        let headers = Ipv6HeaderChain::parse_reassembled(span);
        let Ipv6HeaderChain::UpperLayer {
            protocol,
            offset,
            len,
            ..
        } = headers
        else {
            if let Ipv6HeaderChain::ParameterProblem {
                code,
                pointer,
                allow_multicast_dst,
            } = headers
                && (allow_multicast_dst || !destination.is_multicast())
            {
                stack.send_icmpv6_parameter_problem_payload(if_id, source, code, pointer, packet);
            }
            return;
        };
        let Some(transport) = span.subspan(offset, len) else {
            return;
        };
        if !admit_reassembled(
            runtime,
            stack,
            if_id,
            (source.octets().into(), destination.octets().into()),
            protocol,
            transport,
        ) {
            return;
        }
        let Some(packet) = divert_raw(runtime, if_id, packet, Some) else {
            return;
        };
        if let Some(delivery) = IpDelivery::new(
            (source, destination),
            header.hop_limit(),
            protocol,
            packet,
            offset,
            len,
        ) {
            stack.deliver_ipv6(if_id, delivery, MacAddress::ZERO, stack.current_time());
        }
    }
}
