// ============================================================================
// kernel/src/net/runtime/command_handler/ingress.rs - ランタイム / コマンドハンドラ / 受信処理
// ============================================================================

use super::RuntimeCommandHandler;
use crate::net::datapath::mempool::PacketRef;
use crate::net::l2::ethernet::{EthernetIngress, MacAddress};
use crate::net::l3::delivery::IpDelivery;
use crate::net::l3::icmp::DestUnreachCode;
use crate::net::l3::ipv4::{IpProtocol, Ipv4Header, Ipv4IngressPacket, Ipv4ProcessResult};
use crate::net::l3::ipv6::{Ipv6Header, Ipv6HeaderChain, Ipv6IngressPacket, NO_NEXT_HEADER};
use crate::net::l4::socket::find_raw_by_scope_in;
use crate::net::payload::PayloadSpanRef;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::manager::{
    NetIfId, is_interface_operational_in, operational_link_epoch_in,
};
use crate::net::runtime::stack::NetworkStack;
use crate::net::security::firewall::{IpAddress, admit_ingress_fragment_in, check_ingress_in};
use kernel_api::resource::net::PacketPayload;
use zerocopy::FromBytes as _;

fn reassembled_on_current_link(link_epoch: u64, operational_epoch: Option<u64>) -> bool {
    operational_epoch == Some(link_epoch)
}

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
            EthernetIngress::Ipv4(packet) => {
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
        // Dispatch refreshes nonblockingly. Do not consult an old assignment
        // or its fragment state if a newer topology has been published.
        if !stack.ingress_topology_ready() {
            if let Some(stats) = stack.interface_stats(if_id) {
                stats.record_dropped();
            }
            return;
        }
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
        let Ok(header) = Ipv4Header::ref_from_bytes(&fixed) else {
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
        // The refresh above may have changed which address belongs to us.
        if !stack.accepts_reassembled_ipv4(if_id, destination) {
            if let Some(stats) = stack.interface_stats(if_id) {
                stats.record_dropped();
            }
            return;
        }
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
        link_epoch: u64,
        packet: PacketPayload,
        stack: &mut NetworkStack,
    ) {
        // A completed datagram can outlive the fragment buffers on a link change.
        // Check its owner before parsing, RAW delivery, or generating an error.
        if !reassembled_on_current_link(link_epoch, operational_link_epoch_in(runtime, if_id)) {
            return;
        }
        let span = PayloadSpanRef::from_payload(&packet);
        let Some(fixed) = span.read_array::<{ crate::net::l3::ipv6::IPV6_HEADER_SIZE }>(0) else {
            return;
        };
        let Ok(header) = Ipv6Header::ref_from_bytes(&fixed) else {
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
                && stack.accepts_reassembled_ipv6(if_id, destination)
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
        // The final fragment and this command can straddle an address change.
        // Preserve the same firewall and RAW precedence as direct IPv6 ingress.
        if !stack.accepts_reassembled_ipv6(if_id, destination) {
            if let Some(stats) = stack.interface_stats(if_id) {
                stats.record_dropped();
            }
            return;
        }
        if protocol == NO_NEXT_HEADER {
            return;
        }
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

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn direct_and_reassembled_ipv4_recheck_assignment_and_allow_dhcp_acquisition() {
    use crate::net::l2::ethernet::{EtherType, EthernetFrameMut};
    use crate::net::l3::ipv4::{Ipv4Address, Ipv4PacketMut};
    use crate::net::l4::test_support::packet_fixture_with_data;
    use crate::net::l4::udp::{UdpEndpoint, UdpPayload};
    use crate::net::payload::PacketPayloadView;
    use crate::net::runtime::manager::{self, LinkState, PrimaryPreference};
    use crate::net::runtime::stack::NetworkConfig;
    use crate::net::security::firewall::{
        FirewallAction, FirewallDirection, set_default_policy_in,
    };
    use crate::net::types::InterfaceScope;
    use core::sync::atomic::Ordering;

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    manager::init_network_manager_in(runtime);
    let if_id =
        manager::register_interface_in(runtime, "v4-swap", PrimaryPreference::Auto).unwrap();
    let old = Ipv4Address::new([10, 12, 0, 3]);
    let new = Ipv4Address::new([10, 12, 0, 2]);
    let mut config = NetworkConfig::default();
    config.ipv4.address = old;
    config.ipv4.subnet_mask = Ipv4Address::new([255, 255, 255, 254]);
    manager::set_interface_config_in(runtime, if_id, config).unwrap();
    manager::set_interface_link_state_in(runtime, if_id, LinkState::Up).unwrap();
    set_default_policy_in(runtime, FirewallDirection::Ingress, FirewallAction::Allow).unwrap();
    let mut stack = NetworkStack::new_in(runtime);
    stack.refresh_interface_topology();
    let socket = UdpEndpoint::bind_in(runtime, InterfaceScope::Pinned(if_id), 68, None).unwrap();
    let handler = RuntimeCommandHandler::new();
    let receive = |stack: &mut NetworkStack, destination, reassembled: bool| {
        // Observe the UDP envelope (server port 67 to client port 68), not
        // the DHCP parser. IPv4 permits a zero UDP checksum.
        let mut bytes = [0; 36];
        let mut ip = Ipv4PacketMut::new(&mut bytes).unwrap();
        ip.init_header()
            .set_source(Ipv4Address::new([10, 12, 0, 1]))
            .set_destination(destination)
            .set_protocol(IpProtocol::Udp);
        ip.header_mut().unwrap().set_fragmentation(false, false, 0);
        ip.payload_mut()
            .copy_from_slice(b"\x00\x43\x00\x44\x00\x10\x00\x00udp-body");
        ip.finalize(16);
        if reassembled {
            let payload = PacketPayload::try_pair(
                packet_fixture_with_data(&bytes[..28]),
                packet_fixture_with_data(&bytes[28..]),
            )
            .unwrap();
            handler.receive_reassembled_ipv4(runtime, if_id, payload, stack);
        } else {
            let mut frame = [0; 60];
            EthernetFrameMut::new(&mut frame)
                .unwrap()
                .set_destination(config.mac)
                .set_source(MacAddress::new([2, 0, 0, 0, 0, 2]))
                .set_ether_type(EtherType::Ipv4)
                .payload_mut()[..bytes.len()]
                .copy_from_slice(&bytes);
            handler.receive_frame(runtime, if_id, packet_fixture_with_data(&frame), stack);
        }
        let Some((id, _, ttl, payload)) = socket.try_recv() else {
            return false;
        };
        assert_eq!((id, ttl), (if_id, 64));
        let UdpPayload::Data(body) = payload else {
            panic!("expected UDP data");
        };
        assert_eq!(
            PacketPayloadView::new(&body).read_array::<8>(0),
            Some(*b"udp-body")
        );
        true
    };
    for reassembled in [false, true] {
        assert!(receive(&mut stack, old, reassembled));
    }

    // A publication after dispatch's refresh leaves the old address in this
    // replica. Direct ingress must reject it, as must reassembly after refresh.
    config.ipv4.address = new;
    manager::set_interface_config_in(runtime, if_id, config).unwrap();
    assert_eq!(stack.interface_config(if_id).unwrap().ipv4.address, old);
    let drops = |stack: &NetworkStack| {
        stack
            .interface_stats(if_id)
            .unwrap()
            .rx_dropped
            .load(Ordering::Relaxed)
    };
    let before = drops(&stack);
    assert!(!receive(&mut stack, old, false));
    assert_eq!(drops(&stack), before + 1);
    assert!(!receive(&mut stack, old, true));
    assert_eq!(drops(&stack), before + 2);
    assert_eq!(stack.interface_config(if_id).unwrap().ipv4.address, new);
    for reassembled in [false, true] {
        assert!(receive(&mut stack, new, reassembled));
    }

    config.ipv4.address = Ipv4Address::ANY;
    manager::set_interface_config_in(runtime, if_id, config).unwrap();
    stack.refresh_interface_topology();
    for reassembled in [false, true] {
        assert!(receive(&mut stack, old, reassembled));
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn reassembly_requires_the_same_operational_link_epoch() {
    assert!(reassembled_on_current_link(7, Some(7)));
    assert!(!reassembled_on_current_link(7, Some(8)));
    assert!(!reassembled_on_current_link(0, None));
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn direct_and_reassembled_ipv6_recheck_the_destination_after_address_expiry() {
    use crate::net::l2::ethernet::{EtherType, EthernetFrameMut, EthernetHeader};
    use crate::net::l3::ipv6::{
        Ipv6Address, Ipv6Config, Ipv6PacketMut, address_state::AddressLifetimes,
    };
    use crate::net::l4::test_support::packet_fixture_with_data;
    use crate::net::l4::udp::{UdpEndpoint, UdpPayload};
    use crate::net::payload::PacketPayloadView;
    use crate::net::runtime::command::{IngressCommand, RuntimeCommand};
    use crate::net::runtime::device::tx::TxReceipt;
    use crate::net::runtime::manager::{self, DadEvent, LinkState, PrimaryPreference};
    use crate::net::runtime::stack::NetworkConfig;
    use crate::net::security::firewall::{
        FirewallAction, FirewallDirection, set_default_policy_in,
    };
    use crate::net::types::InterfaceScope;
    use core::sync::atomic::Ordering;
    use kernel_api::service::netdev::TxDeviceOutcome;

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    manager::init_network_manager_in(runtime);
    let if_id =
        manager::register_interface_in(runtime, "v6-expiry", PrimaryPreference::Auto).unwrap();
    let config = NetworkConfig {
        ipv6: Some(Ipv6Config::default()),
        ..NetworkConfig::default()
    };
    manager::set_interface_config_in(runtime, if_id, config).unwrap();
    manager::set_interface_link_state_in(runtime, if_id, LinkState::Up).unwrap();
    set_default_policy_in(runtime, FirewallDirection::Ingress, FirewallAction::Allow).unwrap();
    let local = Ipv6Address::parse_text("2001:db8::1").unwrap();
    let peer = Ipv6Address::parse_text("2001:db8::2").unwrap();
    let assign = |now| {
        let lifetimes = AddressLifetimes::new(now, 2, 3).unwrap();
        manager::stage_dhcp_ipv6_in(
            runtime,
            manager::DhcpV6Assignment::Initial {
                if_id,
                link_epoch: manager::operational_link_epoch_in(runtime, if_id).unwrap(),
            },
            local,
            lifetimes,
            now,
            &[],
            &[],
        )
        .unwrap();
        let (receipt, reporter) = TxReceipt::reserve().unwrap();
        let event = DadEvent::Reserve {
            nonce: [1; 6],
            receipt,
        };
        assert!(manager::update_ipv6_dad_in(runtime, if_id, local, event).unwrap());
        reporter.finish(TxDeviceOutcome::Transmitted, now);
        manager::maintain_ipv6_in(runtime, now + 1000).unwrap();
    };
    assign(0);

    let mut stack = NetworkStack::new_in(runtime);
    let socket = UdpEndpoint::bind_in(runtime, InterfaceScope::Pinned(if_id), 8080, None).unwrap();
    let handler = RuntimeCommandHandler::new();
    let mut bytes = [0; 56];
    let mut packet = Ipv6PacketMut::new(&mut bytes).unwrap();
    packet.init_header();
    packet.set_source(&peer);
    packet.set_destination(&local);
    packet.set_next_header(IpProtocol::Udp);
    packet.set_hop_limit(64);
    // UDP 12345 -> 8080, length 16, checksum over the IPv6 pseudo-header and data.
    packet
        .payload_mut()
        .copy_from_slice(b"\x30\x39\x1f\x90\x00\x10\xa8\xe8rejoined");
    packet.finalize(16);
    let mut frame = [0; EthernetHeader::SIZE + 56];
    EthernetFrameMut::new(&mut frame)
        .unwrap()
        .set_destination(config.mac)
        .set_source(MacAddress::new([2, 0, 0, 0, 0, 2]))
        .set_ether_type(EtherType::Ipv6)
        .payload_mut()
        .copy_from_slice(&bytes);
    let direct = |stack: &mut NetworkStack| {
        handler.receive_frame(runtime, if_id, packet_fixture_with_data(&frame), stack);
        socket.try_recv()
    };
    let link_epoch = operational_link_epoch_in(runtime, if_id).unwrap();
    for now in [1000, 2000, 3000] {
        let payload = PacketPayload::try_pair(
            packet_fixture_with_data(&bytes[..48]),
            packet_fixture_with_data(&bytes[48..]),
        )
        .unwrap();
        let queued = RuntimeCommand::Ingress(IngressCommand::ReassembledIpv6 {
            if_id,
            link_epoch,
            payload,
        });
        manager::maintain_ipv6_in(runtime, now).unwrap();
        if now == 3000 {
            // The manager published the withdrawal after dispatch's refresh.
            // The unreconciled replica still contains the deprecated address.
            assert!(
                stack
                    .interface_config(if_id)
                    .unwrap()
                    .ipv6
                    .unwrap()
                    .addresses
                    .for_destination(local)
            );
            assert!(!stack.accepts_reassembled_ipv6(if_id, local));
            let drops = |stack: &NetworkStack| {
                stack
                    .interface_stats(if_id)
                    .unwrap()
                    .rx_dropped
                    .load(Ordering::Relaxed)
            };
            let before = drops(&stack);
            assert!(direct(&mut stack).is_none());
            assert_eq!(drops(&stack), before + 1);
        }
        let _ = handler.dispatch(runtime, queued, Some(&mut stack));
        if now < 3000 {
            let (received_on, _, _, UdpPayload::Data(body)) = socket
                .try_recv()
                .expect("preferred and deprecated destinations are assigned")
            else {
                panic!("expected UDP data");
            };
            assert_eq!(received_on, if_id);
            assert_eq!(
                PacketPayloadView::new(&body).read_array::<8>(0),
                Some(*b"rejoined")
            );
            assert!(
                matches!(direct(&mut stack), Some((id, _, 64, UdpPayload::Data(_))) if id == if_id)
            );
        } else {
            assert!(is_interface_operational_in(runtime, if_id));
            assert!(socket.try_recv().is_none(), "expired destination");
        }
    }
    assign(3000);
    stack.refresh_interface_topology();
    assert!(matches!(direct(&mut stack), Some((id, _, 64, UdpPayload::Data(_))) if id == if_id));
}
