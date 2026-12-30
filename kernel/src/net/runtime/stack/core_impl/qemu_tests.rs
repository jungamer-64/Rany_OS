use super::*;
use zerocopy::FromBytes as _;

fn register_operational_interface(
    runtime: crate::net::runtime::NetRuntimeHandle,
    name: &'static str,
    preference: crate::net::runtime::manager::PrimaryPreference,
    config: NetworkConfig,
) -> NetIfId {
    let if_id = crate::net::runtime::manager::register_interface_in(runtime, name, preference)
        .expect("register interface");
    crate::net::runtime::manager::set_interface_config_in(runtime, if_id, config)
        .expect("configure interface");
    crate::net::runtime::manager::set_interface_link_state_in(
        runtime,
        if_id,
        crate::net::runtime::manager::LinkState::Up,
    )
    .expect("raise interface link");
    if_id
}

fn production_stacks_apply_active_topology_and_remove_stopped_interfaces() {
    let runtime = crate::net::runtime::create_runtime().expect("isolated network runtime");
    crate::net::runtime::manager::init_network_manager_in(runtime);
    let if_a = register_operational_interface(
        runtime,
        "if-a",
        crate::net::runtime::manager::PrimaryPreference::Auto,
        NetworkConfig::default(),
    );
    let mut config_b = NetworkConfig::default();
    config_b.mac = crate::net::l2::ethernet::MacAddress::from_octets(2, 0, 0, 0, 0, 2);
    let if_b = register_operational_interface(
        runtime,
        "if-b",
        crate::net::runtime::manager::PrimaryPreference::Prefer,
        config_b,
    );

    let revision = crate::net::runtime::manager::current_interface_topology_revision_in(runtime);
    assert_eq!(
        crate::net::runtime::manager::primary_interface_in(runtime),
        Some(if_b)
    );
    let mut stacks = core::array::from_fn::<_, 4, _>(|_| NetworkStack::new_in(runtime));
    assert!(
        stacks
            .iter()
            .all(|stack| stack.needs_interface_topology_revision(revision))
    );

    let manager_guard = runtime.context().manager.lock().expect("lock manager");
    assert!(crate::net::runtime::manager::try_interface_topology_in(runtime).is_none());
    drop(manager_guard);

    for stack in &mut stacks {
        let topology = crate::net::runtime::manager::try_interface_topology_in(runtime)
            .expect("topology snapshot");
        stack.reconcile_interface_topology(topology);
        assert!(!stack.needs_interface_topology_revision(revision));
        assert_eq!(stack.interface_config(if_a), Some(NetworkConfig::default()));
        assert_eq!(stack.interface_config(if_b), Some(config_b));
    }

    crate::net::runtime::manager::set_interface_link_state_in(
        runtime,
        if_b,
        crate::net::runtime::manager::LinkState::Down,
    )
    .expect("drop primary link");
    let failover_revision =
        crate::net::runtime::manager::current_interface_topology_revision_in(runtime);
    assert_eq!(
        crate::net::runtime::manager::primary_interface_in(runtime),
        Some(if_a)
    );

    for stack in &mut stacks {
        let topology = crate::net::runtime::manager::try_interface_topology_in(runtime)
            .expect("failover topology snapshot");
        stack.reconcile_interface_topology(topology);
        assert!(!stack.needs_interface_topology_revision(failover_revision));
        assert_eq!(stack.interface_config(if_a), Some(NetworkConfig::default()));
        assert_eq!(stack.interface_config(if_b), None);
    }
}

fn identical_topology_snapshot_preserves_interface_protocol_state() {
    let runtime = crate::net::runtime::create_runtime().expect("isolated network runtime");
    crate::net::runtime::manager::init_network_manager_in(runtime);
    let mut config = NetworkConfig::default();
    config.ipv6 = Some(crate::net::l3::ipv6::Ipv6Config::default());
    let if_id = register_operational_interface(
        runtime,
        "if-state",
        crate::net::runtime::manager::PrimaryPreference::Auto,
        config,
    );
    let mut stack = NetworkStack::new_in(runtime);
    stack.reconcile_interface_topology(
        crate::net::runtime::manager::try_interface_topology_in(runtime)
            .expect("initial topology snapshot"),
    );

    let neighbor = crate::net::l3::ipv6::Ipv6Address::new([
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9,
    ]);
    stack
        .interfaces
        .get_mut(&if_id)
        .unwrap()
        .ndp
        .as_mut()
        .unwrap()
        .cache_mut()
        .insert(crate::net::l3::ndp::NeighborEntry::new_reachable(
            neighbor,
            [1, 2, 3, 4, 5, 6],
            42,
        ));
    assert!(
        stack.interfaces[&if_id]
            .ndp
            .as_ref()
            .expect("NDP processor")
            .cache()
            .lookup(&neighbor)
            .is_some()
    );

    stack.reconcile_interface_topology(
        crate::net::runtime::manager::try_interface_topology_in(runtime)
            .expect("identical topology snapshot"),
    );
    assert!(
        stack.interfaces[&if_id]
            .ndp
            .as_ref()
            .expect("preserved NDP processor")
            .cache()
            .lookup(&neighbor)
            .is_some()
    );
}

fn timeout_retries_after_queue_loss_and_manager_contention() {
    use crate::net::runtime::command::{ControlCommand, RuntimeCommand};

    let runtime = crate::net::runtime::create_runtime().expect("isolated network runtime");
    crate::net::runtime::manager::init_network_manager_in(runtime);
    let if_id = register_operational_interface(
        runtime,
        "if-retry",
        crate::net::runtime::manager::PrimaryPreference::Auto,
        NetworkConfig::default(),
    );
    let mut stack = NetworkStack::new_in(runtime);
    stack.reconcile_interface_topology(
        crate::net::runtime::manager::try_interface_topology_in(runtime)
            .expect("initial topology snapshot"),
    );

    let mut changed = NetworkConfig::default();
    changed.icmp_echo_enabled = false;
    crate::net::runtime::manager::set_interface_config_in(runtime, if_id, changed)
        .expect("change interface configuration");
    let changed_revision =
        crate::net::runtime::manager::current_interface_topology_revision_in(runtime);
    assert!(stack.needs_interface_topology_revision(changed_revision));

    let queue = crate::net::runtime::command::command_resources_for_cpu_in(
        runtime,
        crate::cpu::CurrentCpu::acquire()
            .expect("topology retry CPU")
            .id(),
    )
    .expect("current CPU command resources")
    .command_queue
    .clone();
    // LOOP_PROOF: mode=condition; reason=This isolated fixture has no producers and each recv removes one command from the bounded queue until empty.;
    while queue.recv().is_some() {}
    for _ in 0..crate::net::runtime::command::NETWORK_EVENT_QUEUE_CAPACITY {
        assert!(queue.send(RuntimeCommand::Control(
            ControlCommand::ProcessGlobalTimeouts,
        )));
    }
    stack.process_timeouts();
    assert!(stack.needs_interface_topology_revision(changed_revision));
    // LOOP_PROOF: mode=condition; reason=The fixture has stopped producing commands and recv drains at most the queue capacity before returning None.;
    while queue.recv().is_some() {}

    stack.process_timeouts();
    let dirty = queue.recv().expect("timeout retry command");
    let manager_guard = runtime.context().manager.lock().expect("lock manager");
    assert!(matches!(
        crate::net::runtime::command_handler::RuntimeCommandHandler::new().dispatch(
            runtime,
            dirty,
            Some(&mut stack)
        ),
        crate::net::runtime::command_handler::EventHandleResult::Success
    ));
    assert!(stack.needs_interface_topology_revision(changed_revision));
    drop(manager_guard);

    stack.process_timeouts();
    let dirty = queue.recv().expect("contention retry command");
    assert!(matches!(
        crate::net::runtime::command_handler::RuntimeCommandHandler::new().dispatch(
            runtime,
            dirty,
            Some(&mut stack)
        ),
        crate::net::runtime::command_handler::EventHandleResult::Success
    ));
    assert!(!stack.needs_interface_topology_revision(changed_revision));
    assert_eq!(stack.interface_config(if_id), Some(changed));
}

fn ipv4_pmtu_remains_available_with_echo_disabled() {
    use crate::net::l3::icmp::DestUnreachCode;
    use crate::net::l3::ipv4::{IpProtocol, data_checksum};
    use crate::net::l4::socket::{Socket, bind_udp_dual_stack_in};
    use crate::net::payload::GeneratedPacketWriter;
    use crate::net::runtime::command::{ControlCommand, RuntimeCommand, try_enqueue_command_in};
    use crate::net::types::InterfaceScope;
    use kernel_api::resource::net::DEFAULT_PACKET_HEADROOM;

    let runtime = crate::net::runtime::create_runtime().expect("isolated ICMP runtime");
    crate::net::runtime::manager::init_network_manager_in(runtime);
    let mut config = NetworkConfig::default();
    config.icmp_echo_enabled = false;
    let local = Ipv4Address::new([10, 12, 0, 2]);
    let remote = Ipv4Address::new([198, 51, 100, 2]);
    let router = Ipv4Address::new([10, 12, 0, 1]);
    config.ipv4.address = local;
    let if_id = register_operational_interface(
        runtime,
        "icmp-pmtu",
        crate::net::runtime::manager::PrimaryPreference::Auto,
        config,
    );
    let mut stack = NetworkStack::new_in(runtime);
    stack.refresh_interface_topology();

    let socket = Socket::new_udp_in(runtime);
    let local_port = 50_000u16;
    bind_udp_dual_stack_in(
        runtime,
        local_port,
        InterfaceScope::Pinned(if_id),
        socket.socket_id(),
    )
    .expect("bind quoted UDP flow");
    let mut message = [0u8; 36];
    message[0] = 3;
    message[1] = DestUnreachCode::FragmentationNeeded as u8;
    message[6..8].copy_from_slice(&1200u16.to_be_bytes());
    message[8] = 0x45;
    message[10..12].copy_from_slice(&1500u16.to_be_bytes());
    message[14] = 0x40;
    message[16] = 64;
    message[17] = IpProtocol::Udp.into();
    message[20..24].copy_from_slice(local.as_bytes());
    message[24..28].copy_from_slice(remote.as_bytes());
    message[28..30].copy_from_slice(&local_port.to_be_bytes());
    let quoted_checksum = data_checksum(&message[8..28], 0);
    message[18..20].copy_from_slice(&quoted_checksum.to_be_bytes());
    let checksum = data_checksum(&message, 0);
    message[2..4].copy_from_slice(&checksum.to_be_bytes());

    let mut writer =
        GeneratedPacketWriter::new(message.len(), DEFAULT_PACKET_HEADROOM).expect("ICMP packet");
    writer.write_generated_bytes(&message).expect("ICMP bytes");
    stack.process_icmp_payload(
        runtime,
        if_id,
        writer.finish().expect("ICMP payload"),
        router,
        local,
        64,
        1,
    );
    assert_eq!(
        stack
            .interfaces
            .get_mut(&if_id)
            .expect("IPv4 interface")
            .ipv4
            .get_pmtu(remote, 1),
        1200
    );

    // This runtime has no worker. Drain setup notifications and prove the
    // ordinary current-CPU queue is available before checking for duplicates.
    let cpus = runtime.context().cpu_resources_snapshot().unwrap();
    let queued = || {
        cpus.iter()
            .flat_map(|cpu| core::iter::from_fn(move || cpu.command_queue.recv()))
    };
    queued().for_each(drop);
    let marker = RuntimeCommand::Control(ControlCommand::ProcessLocalTimeouts);
    assert!(try_enqueue_command_in(runtime, marker).is_ok());
    super::receive::assert_echo_reply_is_immediate(&mut stack, if_id, remote, local, |bytes| {
        let mut writer = GeneratedPacketWriter::new(bytes.len(), DEFAULT_PACKET_HEADROOM).unwrap();
        writer.write_generated_bytes(bytes).unwrap();
        writer.finish().unwrap()
    });
    let mut remaining = queued();
    assert!(matches!(
        remaining.next(),
        Some(RuntimeCommand::Control(
            ControlCommand::ProcessLocalTimeouts
        ))
    ));
    assert!(remaining.next().is_none());
}

fn ipv6_router_advertisement_reaches_route_lookup_and_peer_stacks() {
    use crate::net::l3::ipv6::Ipv6Config;
    use crate::net::payload::GeneratedPacketWriter;
    use crate::net::runtime::manager::{self, PrimaryPreference};
    use crate::net::types::InterfaceScope;
    use kernel_api::resource::net::DEFAULT_PACKET_HEADROOM;

    let runtime = crate::net::runtime::create_runtime().expect("isolated IPv6 runtime");
    manager::init_network_manager_in(runtime);
    let mut config = NetworkConfig::default();
    config.ipv6 = Some(Ipv6Config::default());
    let if_id = register_operational_interface(runtime, "slaac", PrimaryPreference::Auto, config);
    let mut ingress = NetworkStack::new_in(runtime);
    let mut peer_stack = NetworkStack::new_in(runtime);
    ingress.refresh_interface_topology();
    peer_stack.refresh_interface_topology();

    let router = Ipv6Address::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let prefix = Ipv6Address::new([0x20, 1, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let remote = Ipv6Address::new([0x20, 1, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let mut advertisement = [0; 48];
    advertisement[0] = Icmpv6Type::RouterAdvertisement.into();
    advertisement[6..8].copy_from_slice(&30u16.to_be_bytes());
    advertisement[16..20].copy_from_slice(&[3, 4, 64, 0xc0]);
    advertisement[20..24].copy_from_slice(&120u32.to_be_bytes());
    advertisement[24..28].copy_from_slice(&60u32.to_be_bytes());
    advertisement[32..48].copy_from_slice(prefix.as_bytes());
    let mut writer = GeneratedPacketWriter::new(advertisement.len(), DEFAULT_PACKET_HEADROOM)
        .expect("RA packet");
    writer
        .write_generated_bytes(&advertisement)
        .expect("RA bytes");
    ingress.process_ndp_message(
        runtime,
        if_id,
        Icmpv6Type::RouterAdvertisement,
        writer.finish().expect("RA payload"),
        router,
        Ipv6Address::ALL_NODES_LINK_LOCAL,
        MacAddress::ZERO,
        255,
        1000,
    );

    assert_eq!(
        manager::resolve_ipv6_path_in(runtime, InterfaceScope::Any, remote),
        Ok(manager::Ipv6Path {
            if_id,
            next_hop: router
        }),
    );
    peer_stack.refresh_interface_topology();
    let learned = peer_stack
        .interface_config(if_id)
        .and_then(|config| config.ipv6)
        .expect("peer stack IPv6 topology");
    let address = Ipv6Address::from_prefix_eui64(&prefix, config.mac.as_bytes());
    assert!(learned.addresses.assigned().next().is_none());
    assert!(learned.addresses.for_destination(address.solicited_node()));
    assert!(!learned.addresses.for_destination(address));
}

fn complete_probe(
    _: NetRuntimeHandle,
    _: NetIfId,
    frame: TxFrame,
    meta: kernel_api::service::netdev::NetTxMeta,
) -> Result<(), crate::net::runtime::device::TxAdmissionError> {
    use crate::net::runtime::device::tx::{NetPortTx, TxSubmissionOutcome};
    use kernel_api::service::netdev::TxDeviceOutcome;
    let tx = NetPortTx::new(
        4,
        1,
        crate::net::runtime::device::tx::TxChecksumOffload::Disabled,
    )
    .expect("fake port TX");
    tx.admit(frame, meta)?;
    assert_eq!(
        tx.submit_batch(0, |lease, _, _| {
            tx.complete(lease, TxDeviceOutcome::Transmitted)
                .expect("DAD TX completion");
            TxSubmissionOutcome::Accepted
        }),
        1
    );
    Ok(())
}

/// Run the real command worker on an isolated queue. A manager-only link
/// rejects TX until the fake port is attached; neither case uses the host NIC.
pub(crate) fn verify_dhcp_probe_admission(client: &crate::net::services::dhcp::DhcpClient) {
    use crate::net::l2::arp::ArpPacket;
    use crate::net::services::dhcp::DhcpState;
    use core::future::Future;
    use core::sync::atomic::Ordering;
    use core::task::{Context, Poll, Waker};

    let runtime = client.runtime;
    let if_id = client.if_id;
    let target = client
        .offered_lease()
        .expect("accepted DHCP offer")
        .ip_address;
    assert_eq!(target, Ipv4Address::new([10, 0, 0, 9]));
    let resources = runtime
        .context()
        .cpu_resources(crate::cpu::CpuId::BOOTSTRAP)
        .unwrap();
    *resources
        .stack
        .lock()
        .ok()
        .expect("isolated DHCP stack lock") = Some(NetworkStack::new_in(runtime));
    let mut worker = core::pin::pin!(crate::net::runtime::command_loop::runtime_command_task_in(
        runtime,
        resources.clone()
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    let mut timeout = |now| {
        let mut tick = core::pin::pin!(client.check_timeout(now, 1_000));
        for _ in 0..4 {
            if let Poll::Ready(changed) = tick.as_mut().poll(&mut cx) {
                return changed;
            }
            assert!(worker.as_mut().poll(&mut cx).is_pending());
        }
        panic!("DHCP timeout did not complete on the isolated command queue");
    };

    assert_eq!(client.offered_probe_at.load(Ordering::SeqCst), 0);
    assert!(!timeout(100));
    assert_eq!(client.offered_probe_at.load(Ordering::SeqCst), 0);
    {
        let mut guard = resources
            .stack
            .lock()
            .ok()
            .expect("isolated DHCP stack lock");
        let stack = guard.as_mut().unwrap();
        assert_eq!(
            stack
                .interface_stats(if_id)
                .unwrap()
                .tx_errors
                .load(Ordering::Relaxed),
            1
        );
        stack.transmit_fn = complete_probe;
        stack.update_time(5_000);
    }
    assert!(!timeout(5_000));
    let started = client.offered_probe_at.load(Ordering::SeqCst);
    assert!(started >= 5_000);
    {
        let mut guard = resources
            .stack
            .lock()
            .ok()
            .expect("isolated DHCP stack lock");
        let stack = guard.as_mut().unwrap();
        assert_eq!(
            stack
                .interface_stats(if_id)
                .unwrap()
                .tx_packets
                .load(Ordering::Relaxed),
            1
        );
        assert!(
            stack.interfaces[&if_id]
                .arp
                .cache()
                .is_pending(target, 5_000)
        );
        let peer = MacAddress::new([2, 0, 0, 0, 0, 8]);
        let mut reply = [0; ArpPacket::SIZE];
        ArpPacket::mut_from_bytes(&mut reply).unwrap().init_reply(
            peer,
            target,
            client.mac_address,
            Ipv4Address::ANY,
        );
        stack.process_arp(runtime, if_id, &reply, 5_001, peer);
        assert_eq!(stack.arp_resolve_on(if_id, target, 5_001), Ok(Some(peer)));
    }
    assert!(!timeout(started + 999));
    assert_eq!(client.state(), DhcpState::Selecting);
    let xid = client.xid.load(Ordering::SeqCst);
    assert!(timeout(started + 1_000));
    assert!(client.offered_lease().is_none());
    assert_eq!(client.last_declined_ip(), Some(target));
    verify_dhcp_decline_broadcast(runtime, if_id, xid);
    resources.command_queue.begin_drain();
    assert!(worker.as_mut().poll(&mut cx).is_ready());
}

fn verify_dhcp_decline_broadcast(runtime: NetRuntimeHandle, if_id: NetIfId, xid: u32) {
    use crate::net::runtime::command::{
        RawIpv4Transport, RawSendCommand, RuntimeCommand, TransportCommand,
    };
    use crate::net::runtime::command_handler::{EventHandleResult, RuntimeCommandHandler};
    use crate::net::services::dhcp::DhcpHeader;
    use crate::net::types::InterfaceScope;
    use core::sync::atomic::Ordering;

    // This fixture alone drains the isolated queues. Its inline worker is
    // parked. RawSend follows the caller CPU, unlike the bootstrap ARP probe.
    let cpus = runtime.context().cpu_resources_snapshot().unwrap();
    let mut sends = cpus
        .iter()
        .flat_map(|cpu| core::iter::from_fn(move || cpu.command_queue.recv()))
        .filter(|cmd| matches!(cmd, RuntimeCommand::Transport(TransportCommand::RawSend(_))));
    let command = sends.next().expect("missing DHCPDECLINE");
    assert!(sends.next().is_none());
    let RuntimeCommand::Transport(TransportCommand::RawSend(RawSendCommand::Ipv4 {
        scope,
        dst,
        transport:
            RawIpv4Transport::Udp {
                src,
                ports,
                payload,
                ..
            },
    })) = &command
    else {
        panic!("expected an IPv4 UDP DHCPDECLINE");
    };
    assert_eq!(*scope, InterfaceScope::Pinned(if_id));
    assert_eq!(*src, [0; 4]);
    assert_eq!(*dst, [255; 4]);
    assert_eq!((ports.source(), ports.destination()), (68, 67));
    let view = PacketPayloadView::new(payload);
    assert_eq!(view.read_array::<4>(4), Some(xid.to_be_bytes()));
    // Cookie, DHCPDECLINE, rejected address, and the original server ID.
    assert_eq!(
        view.read_array::<19>(DhcpHeader::SIZE),
        Some([
            99, 130, 83, 99, 53, 1, 4, 50, 4, 10, 0, 0, 9, 54, 4, 10, 0, 0, 1
        ])
    );

    // A fresh stack has no cached route or neighbor for the offering server.
    let mut stack = NetworkStack::new_in(runtime);
    stack.transmit_fn = complete_probe;
    let result = RuntimeCommandHandler::new().dispatch(runtime, command, Some(&mut stack));
    assert!(matches!(result, EventHandleResult::Success));
    assert_eq!(
        stack
            .interface_stats(if_id)
            .unwrap()
            .tx_packets
            .load(Ordering::Relaxed),
        1
    );
}

fn send_header_only_datagram(
    stack: &mut NetworkStack,
    if_id: NetIfId,
    remote: crate::net::l4::EndpointAddr,
) {
    use crate::net::l4::udp::{UdpEndpoint, UdpPayload};
    use crate::net::runtime::command::{RuntimeCommand, TransportCommand, new_command_channel_in};
    use crate::net::runtime::command_handler::{EventHandleResult, RuntimeCommandHandler};
    use core::future::Future;
    use core::task::{Context, Poll, Waker};
    let runtime = stack.runtime;
    let endpoint = UdpEndpoint::bind_in(
        runtime,
        crate::net::types::InterfaceScope::Pinned(if_id),
        42555,
        None,
    )
    .unwrap();
    endpoint.set_ttl(255);
    let socket = crate::net::l4::socket::find_udp_by_port_in(runtime, 42555, if_id).unwrap();
    socket
        .deliver_udp_payload(if_id, None, remote, 63, UdpPayload::Empty)
        .unwrap();
    assert!(matches!(
        endpoint.try_recv(),
        Some((_, _, 63, UdpPayload::Empty))
    ));
    let (reply, mut response) = new_command_channel_in(runtime);
    let command = RuntimeCommand::Transport(TransportCommand::UdpSendTo {
        socket_id: socket.socket_id(),
        remote,
        payload: UdpPayload::Empty,
        reply,
    });
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        core::pin::Pin::new(&mut response)
            .poll(&mut cx)
            .is_pending()
    );
    assert!(matches!(
        RuntimeCommandHandler::new().dispatch(runtime, command, Some(stack)),
        EventHandleResult::Success
    ));
    assert_eq!(
        core::pin::Pin::new(&mut response).poll(&mut cx),
        Poll::Ready(Ok(0))
    );
}

fn ipv6_udp_waits_for_the_gateway_and_preserves_the_ip_destination() {
    use crate::net::l3::ipv6::Ipv6Config;
    use crate::net::l3::ipv6::address_state::AddressLifetimes;
    use crate::net::l4::udp::UdpPorts;
    use crate::net::payload::{GeneratedPacketWriter, PacketPayloadView};
    use crate::net::runtime::device::{TxAdmissionError, TxFrame};
    use crate::net::runtime::manager::{self, PrimaryPreference};
    use crate::net::types::InterfaceScope;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use kernel_api::service::netdev::NetTxMeta;

    const ROUTER: Ipv6Address =
        Ipv6Address::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    const ROUTER_MAC: [u8; 6] = [2, 4, 6, 8, 10, 12];
    const SOURCE: Ipv6Address =
        Ipv6Address::new([0x20, 1, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4]);
    const DESTINATION: Ipv6Address =
        Ipv6Address::new([0x20, 1, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]);
    static DATAGRAMS: AtomicUsize = AtomicUsize::new(0);
    static SOLICITATIONS: AtomicUsize = AtomicUsize::new(0);

    fn capture_icmpv6<const N: usize, const KIND: u8>(
        runtime: NetRuntimeHandle,
        if_id: NetIfId,
        frame: TxFrame,
        _: NetTxMeta,
    ) -> Result<(), TxAdmissionError> {
        let (src, dst) = if KIND == u8::from(Icmpv6Type::NeighborAdvertisement) {
            (
                manager::assigned_ipv6_link_local_in(runtime, if_id).unwrap(),
                ROUTER,
            )
        } else {
            (SOURCE, DESTINATION)
        };
        let message = super::send_v6::assert_icmpv6_body::<N>(frame, src, dst);
        assert_eq!(message[0], KIND);
        if KIND == u8::from(Icmpv6Type::EchoReply) {
            assert_eq!(&message[4..8], &[0x12, 0x34, 0, 7]);
            if N > 8 {
                assert_eq!(&message[8..], b"hello");
            }
        }
        Ok(())
    }

    fn capture(
        _: NetRuntimeHandle,
        _: NetIfId,
        frame: TxFrame,
        _: NetTxMeta,
    ) -> Result<(), TxAdmissionError> {
        let (header, body) = frame.into_parts();
        let packet = header
            .as_ref()
            .map_or_else(
                || PacketPayloadView::new(body.payload()).read_array::<54>(0),
                |header| {
                    header
                        .data()
                        .get(..54)
                        .and_then(|bytes| bytes.try_into().ok())
                },
            )
            .expect("Ethernet and IPv6 header");
        assert_eq!(&packet[12..14], &[0x86, 0xdd]);
        match packet[20] {
            58 => {
                assert_eq!(&packet[38..54], ROUTER.solicited_node().as_bytes());
                SOLICITATIONS.fetch_add(1, Ordering::Relaxed);
            }
            17 => {
                assert_eq!(&packet[..6], &ROUTER_MAC);
                assert_eq!(&packet[22..38], SOURCE.as_bytes());
                assert_eq!(&packet[38..54], DESTINATION.as_bytes());
                let ordinal = DATAGRAMS.fetch_add(1, Ordering::Relaxed);
                assert_eq!(packet[21], if ordinal == 0 { 64 } else { 255 });
                assert_eq!(
                    u16::from_be_bytes([packet[18], packet[19]]),
                    if ordinal == 0 { 12 } else { 8 }
                );
            }
            protocol => panic!("unexpected IPv6 protocol {protocol}"),
        }
        Ok(())
    }

    let runtime = crate::net::runtime::create_runtime().expect("isolated IPv6 runtime");
    manager::init_network_manager_in(runtime);
    let mut config = NetworkConfig::default();
    config.ipv6 = Some(Ipv6Config::default());
    let if_id =
        register_operational_interface(runtime, "ipv6-egress", PrimaryPreference::Auto, config);
    let started = crate::task::current_tick();
    manager::set_default_route_v6_in(runtime, if_id, ROUTER, 10).expect("default route");
    manager::stage_dhcp_ipv6_in(
        runtime,
        manager::DhcpV6Assignment::Initial {
            if_id,
            link_epoch: manager::operational_link_epoch_in(runtime, if_id).unwrap(),
        },
        SOURCE,
        AddressLifetimes::new(started, 60, 60).unwrap(),
        started,
        &[],
        &[],
    )
    .expect("stage address");
    let mut stack = NetworkStack::new_in(runtime);
    stack.transmit_fn = complete_probe;
    stack
        .maintain_ipv6_addresses(started)
        .expect("admit the DAD probe");
    let assigned = |stack: &NetworkStack| {
        stack
            .interface_config(if_id)
            .unwrap()
            .ipv6
            .unwrap()
            .addresses
            .source()
    };
    assert_eq!(assigned(&stack), None);
    assert_eq!(manager::assigned_ipv6_link_local_in(runtime, if_id), None);
    let now = crate::task::current_tick();
    stack.maintain_ipv6_addresses(now + 1000).unwrap();
    assert_eq!(assigned(&stack), Some(SOURCE));
    assert!(
        stack
            .interface_config(if_id)
            .unwrap()
            .ipv6
            .unwrap()
            .addresses
            .link_local()
            .is_some()
    );
    stack.transmit_fn = capture;
    stack.update_time(now + 1000);
    SOLICITATIONS.store(0, Ordering::Relaxed);

    let mut writer =
        GeneratedPacketWriter::new(4, kernel_api::resource::net::DEFAULT_PACKET_HEADROOM)
            .expect("UDP payload");
    writer.write_generated_bytes(b"data").unwrap();
    DATAGRAMS.store(0, Ordering::Relaxed);
    assert_eq!(
        stack.send_udp_v6_payload(
            InterfaceScope::Any,
            Ipv6Address::UNSPECIFIED,
            DESTINATION,
            UdpPorts::new(5000, 5001),
            crate::net::l4::udp::UdpPayload::Data(writer.finish().unwrap()),
            64,
        ),
        Ok(IpSendOutcome::WaitingForNeighbor),
    );
    assert_eq!(DATAGRAMS.load(Ordering::Relaxed), 0);
    assert_eq!(SOLICITATIONS.load(Ordering::Relaxed), 1);
    stack.update_time(now + 1999);
    stack.process_timeouts();
    assert_eq!(SOLICITATIONS.load(Ordering::Relaxed), 1);
    stack.update_time(now + 2000);
    stack.process_timeouts();
    assert_eq!(SOLICITATIONS.load(Ordering::Relaxed), 2);
    stack
        .interfaces
        .get_mut(&if_id)
        .unwrap()
        .ndp
        .as_mut()
        .unwrap()
        .cache_mut()
        .insert(crate::net::l3::ndp::NeighborEntry::new_reachable(
            ROUTER,
            ROUTER_MAC,
            now + 2000,
        ));
    stack.drain_ndp_pending_on(if_id, &ROUTER);
    stack.drain_ndp_pending_on(if_id, &ROUTER);
    assert_eq!(DATAGRAMS.load(Ordering::Relaxed), 1);
    send_header_only_datagram(
        &mut stack,
        if_id,
        crate::net::l4::EndpointAddr::new_v6(DESTINATION.octets(), 5001),
    );
    assert_eq!(DATAGRAMS.load(Ordering::Relaxed), 2);
    let link_local = Ipv6Address::from_eui64(config.mac.as_bytes());
    assert_eq!(
        manager::assigned_ipv6_link_local_in(runtime, if_id),
        Some(link_local)
    );

    // The gateway is reachable and DAD is complete. Observe all three
    // ordinary ICMPv6 builders at the same TX boundary, without a real port.
    let sent = |stack: &NetworkStack| {
        stack
            .interface_stats(if_id)
            .unwrap()
            .tx_packets
            .load(Ordering::Relaxed)
    };
    let before = sent(&stack);
    let payload = |bytes: &[u8]| {
        let mut writer = GeneratedPacketWriter::new_in(runtime, bytes.len(), 0).unwrap();
        writer.write_generated_bytes(bytes).unwrap();
        writer.finish().unwrap()
    };
    stack.transmit_fn = capture_icmpv6::<32, 136>;
    let na = NdpProcessor::build_na(
        runtime,
        &link_local,
        &ROUTER,
        &link_local,
        config.mac.as_bytes(),
        true,
    )
    .expect("neighbor advertisement");
    stack.send_ipv6_icmpv6_on(if_id, &link_local, &ROUTER, na);
    for len in [8, 13] {
        stack.transmit_fn = if len == 8 {
            capture_icmpv6::<8, 129>
        } else {
            capture_icmpv6::<13, 129>
        };
        let mut request = *b"\x80\x00\x00\x00\x12\x34\x00\x07hello";
        let pseudo = crate::net::l3::ipv6::ipv6_pseudo_header_checksum(
            &DESTINATION,
            &SOURCE,
            IpProtocol::Icmpv6,
            len as u32,
        );
        let checksum = crate::net::l3::ipv4::data_checksum(&request[..len], pseudo);
        request[2..4].copy_from_slice(&checksum.to_be_bytes());
        stack.process_icmpv6_data(
            runtime,
            if_id,
            payload(&request[..len]),
            DESTINATION,
            SOURCE,
            MacAddress::new(ROUTER_MAC),
            64,
            stack.current_time(),
        );
    }
    stack.transmit_fn = capture_icmpv6::<56, 1>;
    let mut quote = [0; 48];
    let mut ip = Ipv6PacketMut::new(&mut quote).unwrap();
    ip.init_header();
    ip.set_source(&DESTINATION);
    ip.set_destination(&SOURCE);
    ip.set_next_header(IpProtocol::Udp);
    // UDP 5002 -> 5003, length 8, checksum includes the IPv6 pseudo-header.
    ip.payload_mut()
        .copy_from_slice(b"\x13\x8a\x13\x8b\x00\x08\x7d\x4b");
    ip.finalize(8);
    assert!(stack.send_icmpv6_error_payload(if_id, DESTINATION, 4, payload(&quote)));
    assert_eq!(sent(&stack), before + 4);
    stack.transmit_fn = capture;

    manager::set_interface_link_state_in(runtime, if_id, manager::LinkState::Down).unwrap();
    manager::set_interface_link_state_in(runtime, if_id, manager::LinkState::Up).unwrap();
    assert_eq!(manager::assigned_ipv6_link_local_in(runtime, if_id), None);

    // Even with the same gateway and local addresses, this link needs a
    // fresh solicitation after DAD. The previous mapping must not win.
    stack.transmit_fn = complete_probe;
    stack
        .maintain_ipv6_addresses(crate::task::current_tick())
        .unwrap();
    stack
        .maintain_ipv6_addresses(crate::task::current_tick() + 1000)
        .unwrap();
    assert_eq!(
        manager::assigned_ipv6_link_local_in(runtime, if_id),
        Some(link_local)
    );
    stack.transmit_fn = capture;
    let before = SOLICITATIONS.load(Ordering::Relaxed);
    assert_eq!(
        stack.resolve_ipv6_neighbor(manager::Ipv6Path {
            if_id,
            next_hop: ROUTER
        }),
        Ok(None)
    );
    assert_eq!(SOLICITATIONS.load(Ordering::Relaxed), before + 1);
    assert_eq!(DATAGRAMS.load(Ordering::Relaxed), 2);
}

fn reassembled_ipv6_uses_extension_header_transport_window() {
    use crate::net::l3::ipv6::{Ipv6Config, ipv6_pseudo_header_checksum};
    use crate::net::l4::socket::{Socket, bind_udp_dual_stack_in};
    use crate::net::l4::udp::{UdpProcessor, UdpResult};
    use crate::net::payload::{GeneratedPacketWriter, OwnedPayloadBounds, PacketPayloadView};
    use crate::net::runtime::command::{IngressCommand, RuntimeCommand};
    use crate::net::runtime::manager::{self, PrimaryPreference};
    use crate::net::security::firewall::{
        FirewallAction, FirewallDirection, FirewallRule, PortMatch, add_rule_in,
        set_default_policy_in,
    };
    use crate::net::types::InterfaceScope;
    use kernel_api::resource::net::{DEFAULT_PACKET_HEADROOM, PacketByteCount, PacketPayloadFront};

    let runtime = crate::net::runtime::create_runtime().expect("isolated IPv6 ingress runtime");
    manager::init_network_manager_in(runtime);
    let mut config = NetworkConfig::default();
    let ipv6 = Ipv6Config::default();
    config.ipv6 = Some(ipv6);
    let if_id =
        register_operational_interface(runtime, "ipv6-ingress", PrimaryPreference::Auto, config);
    let mut stack = NetworkStack::new_in(runtime);
    stack.transmit_fn = complete_probe;
    stack
        .maintain_ipv6_addresses(crate::task::current_tick())
        .expect("probe link-local address");
    stack
        .maintain_ipv6_addresses(crate::task::current_tick() + 1000)
        .expect("assign link-local address");
    let socket = Socket::new_udp_in(runtime);
    let dst_port = 30_001u16;
    set_default_policy_in(runtime, FirewallDirection::Ingress, FirewallAction::Deny)
        .expect("require an explicit allow rule");
    add_rule_in(
        runtime,
        FirewallRule::builder()
            .ingress()
            .udp()
            .dst_port(PortMatch::Exact(dst_port))
            .allow()
            .build(),
    )
    .expect("allow destination port");

    let src = Ipv6Address::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let dst = Ipv6Address::from_eui64(config.mac.as_bytes());
    let mut packet = [0; 60];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&20u16.to_be_bytes());
    packet[6] = 60; // Destination Options
    packet[7] = 64;
    packet[8..24].copy_from_slice(src.as_bytes());
    packet[24..40].copy_from_slice(dst.as_bytes());
    packet[40] = 17;
    packet[48..50].copy_from_slice(&30_000u16.to_be_bytes());
    packet[50..52].copy_from_slice(&dst_port.to_be_bytes());
    packet[52..54].copy_from_slice(&12u16.to_be_bytes());
    packet[56..60].copy_from_slice(b"data");
    let sum = ipv6_pseudo_header_checksum(&src, &dst, IpProtocol::Udp, 12);
    let checksum = crate::net::l3::ipv4::data_checksum(&packet[48..], sum);
    packet[54..56].copy_from_slice(&checksum.to_be_bytes());

    let mut writer = GeneratedPacketWriter::new(packet.len(), DEFAULT_PACKET_HEADROOM)
        .expect("reassembled IPv6 packet");
    writer.write_generated_bytes(&packet).expect("IPv6 bytes");
    let PacketPayloadFront::Prefix { front, remainder } = writer
        .finish()
        .expect("IPv6 payload")
        .try_take_front(PacketByteCount::new(41).unwrap())
        .expect("split across Destination Options header")
    else {
        panic!("the extension header must cross packet segments");
    };
    let PacketPayloadFront::Prefix {
        front: middle,
        remainder: tail,
    } = remainder
        .try_take_front(PacketByteCount::new(53 - 41).unwrap())
        .expect("split across UDP header")
    else {
        panic!("the UDP header must cross packet segments");
    };
    let original_start = front.segments()[0].as_ptr();
    let data_start = tail.segments()[0].as_ptr().wrapping_add(56 - 53);
    let payload = front
        .try_append(middle)
        .expect("extension and UDP header segments")
        .try_append(tail)
        .expect("segmented IPv6 payload");
    let transport = OwnedPayloadBounds::checked(&payload, 48, 12)
        .unwrap()
        .take_from(payload)
        .unwrap();
    let (reason, payload) =
        UdpProcessor::process_window_v6_on(runtime, if_id, transport, src, dst, 64)
            .expect_err("the destination socket is not bound yet");
    assert_eq!(reason, UdpResult::NoEndpoint);
    assert_eq!(payload.segments()[0].as_ptr(), original_start);
    assert_eq!(
        PacketPayloadView::new(&payload).read_array::<60>(0),
        Some(packet)
    );

    bind_udp_dual_stack_in(
        runtime,
        dst_port,
        InterfaceScope::Pinned(if_id),
        socket.socket_id(),
    )
    .expect("bind IPv6 destination port");
    let link_epoch = manager::operational_link_epoch_in(runtime, if_id).unwrap();
    let handler = crate::net::runtime::command_handler::RuntimeCommandHandler::new();
    let _ = handler.dispatch(
        runtime,
        RuntimeCommand::Ingress(IngressCommand::ReassembledIpv6 {
            if_id,
            link_epoch,
            payload,
        }),
        Some(&mut stack),
    );
    let (received_if, _, _, payload) = socket.try_recv_udp_payload().expect("allowed UDP delivery");
    let crate::net::l4::udp::UdpPayload::Data(payload) = payload else {
        panic!("expected UDP data")
    };
    assert_eq!(received_if, if_id);
    assert_eq!(payload.total_len(), 4);
    assert_eq!(payload.segments()[0].as_ptr(), data_start);
    assert_eq!(
        PacketPayloadView::new(&payload).read_array::<4>(0),
        Some(*b"data")
    );

    let rx_errors = |stack: &NetworkStack| {
        stack
            .interface_stats(if_id)
            .expect("IPv6 ingress interface")
            .rx_errors
            .load(core::sync::atomic::Ordering::Relaxed)
    };
    let errors_before = rx_errors(&stack);
    let mut corrupt = packet;
    corrupt[56] ^= 1;
    let mut missing_checksum = packet;
    missing_checksum[54..56].fill(0);
    for invalid in [corrupt, missing_checksum] {
        let mut writer =
            GeneratedPacketWriter::new(invalid.len(), DEFAULT_PACKET_HEADROOM).unwrap();
        writer.write_generated_bytes(&invalid).unwrap();
        let payload = writer.finish().unwrap();
        let _ = handler.dispatch(
            runtime,
            RuntimeCommand::Ingress(IngressCommand::ReassembledIpv6 {
                if_id,
                link_epoch,
                payload,
            }),
            Some(&mut stack),
        );
        assert!(socket.try_recv_udp_payload().is_err());
    }
    assert_eq!(rx_errors(&stack), errors_before + 2);
    full_udp_queue_counts_local_drops(&mut stack, if_id, &socket, &packet[48..], src, dst);

    set_default_policy_in(runtime, FirewallDirection::Ingress, FirewallAction::Allow)
        .expect("admit IPv6 TCP");
    reassembled_tcp_preserves_data_across_options(&mut stack, if_id, src, dst);

    // The same interface can be operational again by the time an already
    // reassembled datagram is dispatched, before DAD has restored its address.
    let reassembled = || {
        let mut writer = GeneratedPacketWriter::new(packet.len(), DEFAULT_PACKET_HEADROOM).unwrap();
        writer.write_generated_bytes(&packet).unwrap();
        RuntimeCommand::Ingress(IngressCommand::ReassembledIpv6 {
            if_id,
            link_epoch: manager::operational_link_epoch_in(runtime, if_id).unwrap(),
            payload: writer.finish().unwrap(),
        })
    };
    let queued = reassembled();
    manager::set_interface_link_state_in(runtime, if_id, manager::LinkState::Down).unwrap();
    manager::set_interface_link_state_in(runtime, if_id, manager::LinkState::Up).unwrap();
    assert!(manager::is_interface_operational_in(runtime, if_id));
    assert_eq!(manager::assigned_ipv6_link_local_in(runtime, if_id), None);
    let _ = handler.dispatch(runtime, queued, Some(&mut stack));
    assert!(socket.try_recv_udp_payload().is_err());
    stack
        .maintain_ipv6_addresses(crate::task::current_tick())
        .unwrap();
    stack
        .maintain_ipv6_addresses(crate::task::current_tick() + 1000)
        .unwrap();
    assert_eq!(
        manager::assigned_ipv6_link_local_in(runtime, if_id),
        Some(dst)
    );
    let _ = handler.dispatch(runtime, reassembled(), Some(&mut stack));
    assert!(matches!(
        socket.try_recv_udp_payload(),
        Ok((id, _, 64, crate::net::l4::udp::UdpPayload::Data(_))) if id == if_id
    ));
}

fn full_udp_queue_counts_local_drops(
    stack: &mut NetworkStack,
    if_id: NetIfId,
    socket: &crate::net::l4::socket::Socket,
    datagram: &[u8],
    src: Ipv6Address,
    dst: Ipv6Address,
) {
    use crate::net::l4::socket::RX_SOCKET_RETENTION_LIMIT;
    use crate::net::l4::udp::UdpPayload;
    use crate::net::payload::{GeneratedPacketWriter, OwnedPayloadBounds};
    use core::sync::atomic::Ordering;
    use kernel_api::resource::net::DEFAULT_PACKET_HEADROOM;

    let source = crate::net::l4::EndpointAddr::new_v6(src.octets(), 30_000);
    for _ in 0..RX_SOCKET_RETENTION_LIMIT {
        socket
            .deliver_udp_payload(if_id, None, source, 63, UdpPayload::Empty)
            .unwrap();
    }
    let window = |bytes: &[u8]| {
        let mut writer = GeneratedPacketWriter::new(bytes.len(), DEFAULT_PACKET_HEADROOM).unwrap();
        writer.write_generated_bytes(bytes).unwrap();
        let packet = writer.finish().unwrap();
        OwnedPayloadBounds::checked(&packet, 0, bytes.len())
            .unwrap()
            .take_from(packet)
            .unwrap()
    };
    let counters = |stack: &NetworkStack| {
        let stats = stack.interface_stats(if_id).unwrap();
        (
            stats.rx_dropped.load(Ordering::Relaxed),
            stats.rx_errors.load(Ordering::Relaxed),
        )
    };
    let (drops, errors) = counters(stack);
    // Reuse the bound ports, with an empty IPv4 payload and no optional checksum.
    let mut empty = [0; 8];
    empty[..4].copy_from_slice(&datagram[..4]);
    empty[4..6].copy_from_slice(&8u16.to_be_bytes());
    stack.process_udp_payload(
        if_id,
        window(&empty),
        Ipv4Address::new([192, 0, 2, 2]),
        Ipv4Address::new([192, 0, 2, 1]),
        64,
        0,
    );
    assert_eq!(counters(stack), (drops + 1, errors));
    stack.process_udp_payload_v6(if_id, window(datagram), src, dst, 64);
    assert_eq!(counters(stack), (drops + 2, errors));
    for _ in 0..RX_SOCKET_RETENTION_LIMIT {
        assert!(matches!(
            socket.try_recv_udp_payload(),
            Ok((_, _, 63, UdpPayload::Empty))
        ));
    }
    stack.process_udp_payload_v6(if_id, window(datagram), src, dst, 64);
    assert!(matches!(
        socket.try_recv_udp_payload(),
        Ok((_, _, 64, UdpPayload::Data(_)))
    ));
    assert_eq!(counters(stack), (drops + 2, errors));
}

fn reassembled_tcp_preserves_data_across_options(
    stack: &mut NetworkStack,
    if_id: NetIfId,
    src: Ipv6Address,
    dst: Ipv6Address,
) {
    use crate::net::l3::ipv6::ipv6_pseudo_header_checksum;
    use crate::net::l4::socket::{Socket, TcpSocketState};
    use crate::net::l4::tcp::TcpConnection;
    use crate::net::l4::tcp::segment::TcpSegmentBuilder;
    use crate::net::l4::tcp::tcb::TcpControlBlock;
    use crate::net::l4::tcp::tcp_rx::{TcpAddresses, process_tcp_window_on};
    use crate::net::l4::types::EndpointAddr;
    use crate::net::payload::{GeneratedPacketWriter, OwnedPayloadWindow};
    use crate::net::runtime::command::{IngressCommand, RuntimeCommand};
    use crate::net::runtime::transport::tcp_table_in;
    use crate::net::types::InterfaceScope;
    use core::task::{Context, Poll, Waker};
    use kernel_api::resource::net::DEFAULT_PACKET_HEADROOM;

    let runtime = stack.runtime;
    let local = EndpointAddr::new_v6(dst.octets(), 30_003);
    let remote = EndpointAddr::new_v6(src.octets(), 30_002);
    let socket = Socket::new_registered_tcp_in(runtime, TcpSocketState::Connecting);
    socket
        .with_inner_mut(|inner| {
            inner.local_addr = Some(local);
            inner.remote_addr = Some(remote);
            inner.scope = InterfaceScope::Pinned(if_id);
        })
        .unwrap();
    let table = tcp_table_in(runtime);
    table
        .insert(TcpControlBlock::start_connect(
            socket.socket_id(),
            local,
            remote,
            1000,
            true,
            if_id,
        ))
        .unwrap();
    let syn_ack = TcpSegmentBuilder::new(remote.port(), local.port())
        .seq(5000)
        .ack(1001)
        .syn()
        .ack_flag()
        .window(65535)
        .build_checked_packet(runtime, remote, local)
        .unwrap();
    process_tcp_window_on(
        runtime,
        if_id,
        TcpAddresses::V6 {
            source: src,
            destination: dst,
        },
        OwnedPayloadWindow::whole(syn_ack),
    );
    let connection = TcpConnection::from_socket(socket);

    let mut packet = [0u8; 85];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&45u16.to_be_bytes());
    packet[6] = 60;
    packet[7] = 64;
    packet[8..24].copy_from_slice(src.as_bytes());
    packet[24..40].copy_from_slice(dst.as_bytes());
    packet[40] = 6;
    let tcp = &mut packet[48..];
    tcp[..2].copy_from_slice(&remote.port().to_be_bytes());
    tcp[2..4].copy_from_slice(&local.port().to_be_bytes());
    tcp[4..8].copy_from_slice(&5001u32.to_be_bytes());
    tcp[8..12].copy_from_slice(&1001u32.to_be_bytes());
    tcp[12..16].copy_from_slice(&[0x80, 0x18, 0xff, 0xff]);
    tcp[20..32].copy_from_slice(&[1, 1, 8, 10, 0, 0, 0, 7, 0, 0, 0, 0]);
    tcp[32..].copy_from_slice(b"abcde");
    let pseudo = ipv6_pseudo_header_checksum(&src, &dst, IpProtocol::Tcp, 37);
    let checksum = crate::net::l3::ipv4::data_checksum(tcp, pseudo);
    tcp[16..18].copy_from_slice(&checksum.to_be_bytes());

    let handler = crate::net::runtime::command_handler::RuntimeCommandHandler::new();
    let mut cx = Context::from_waker(Waker::noop());
    let mut corrupt = packet;
    corrupt[84] ^= 1;
    for bytes in [&corrupt, &packet] {
        // Split Destination Options, the fixed TCP header, TSopt and the body.
        let piece = |range: core::ops::Range<usize>| {
            let mut writer =
                GeneratedPacketWriter::new(range.len(), DEFAULT_PACKET_HEADROOM).unwrap();
            writer.write_generated_bytes(&bytes[range]).unwrap();
            writer.finish().unwrap()
        };
        let payload = [41..53, 53..71, 71..82, 82..85]
            .into_iter()
            .fold(piece(0..41), |payload, range| {
                payload.try_append(piece(range)).unwrap()
            });
        let first = payload.segments()[3].as_ptr().wrapping_add(9);
        let second = payload.segments()[4].as_ptr();
        let _ = handler.dispatch(
            runtime,
            RuntimeCommand::Ingress(IngressCommand::ReassembledIpv6 {
                if_id,
                link_epoch: crate::net::runtime::manager::operational_link_epoch_in(runtime, if_id)
                    .unwrap(),
                payload,
            }),
            Some(stack),
        );
        let received =
            core::future::Future::poll(core::pin::pin!(connection.recv_payload()), &mut cx);
        if bytes == &corrupt {
            assert!(received.is_pending());
            continue;
        }
        let Poll::Ready(Ok(Some(body))) = received else {
            panic!("valid TCP data must follow checksum rejection at the same sequence");
        };
        assert_eq!(body.segments().len(), 2);
        assert_eq!(body.segments()[0].as_ptr(), first);
        assert_eq!(body.segments()[1].as_ptr(), second);
        assert_eq!(body.segments()[0].data(), b"ab");
        assert_eq!(body.segments()[1].data(), b"cde");
    }
}

fn ipv4_udp_preserves_frame_backing_with_and_without_reassembly() {
    use crate::net::l4::socket::{Socket, SocketRegistry, bind_udp_dual_stack_in};
    use crate::net::runtime::command::{IngressCommand, RuntimeCommand};
    use crate::net::runtime::command_handler::RuntimeCommandHandler;
    use crate::net::runtime::manager::{self, PrimaryPreference};
    use crate::net::security::firewall::{
        FirewallAction, FirewallDirection, set_default_policy_in,
    };
    use crate::net::types::InterfaceScope;

    let runtime = crate::net::runtime::create_runtime().expect("network runtime");
    manager::init_network_manager_in(runtime);
    crate::net::security::firewall::set_default_policy_in(
        runtime,
        crate::net::security::firewall::FirewallDirection::Ingress,
        crate::net::security::firewall::FirewallAction::Allow,
    )
    .expect("allow fixture ingress");
    let mut config = NetworkConfig::default();
    config.ipv4.address = Ipv4Address::new([10, 12, 0, 1]);
    config.ipv4.subnet_mask = Ipv4Address::new([255, 255, 255, 0]);
    let if_id =
        register_operational_interface(runtime, "ipv4-ingress", PrimaryPreference::Auto, config);
    let mut stack = NetworkStack::new_in(runtime);
    let endpoint = Socket::new_udp_in(runtime);
    let port = 30_002u16;
    bind_udp_dual_stack_in(
        runtime,
        port,
        InterfaceScope::Pinned(if_id),
        endpoint.socket_id(),
    )
    .expect("bind UDP endpoint");

    let handler = RuntimeCommandHandler::new();
    let mut ingress = |offset: u16, more: bool, datagram: &[u8], data_offset: usize| {
        const ETHERNET: usize = 14;
        const IPV4: usize = 20;
        const MIN_FRAME_WITHOUT_FCS: usize = 60;
        let ip_len = IPV4 + datagram.len();
        let length = (ETHERNET + ip_len).max(MIN_FRAME_WITHOUT_FCS);
        let mut frame = crate::net::payload::alloc_packet_with_headroom_in(runtime, length, 0)
            .expect("frame buffer");
        set_packet_visible_len(&mut frame, length).expect("frame length");
        let bytes = frame.data_mut();
        bytes[..6].copy_from_slice(config.mac.as_bytes());
        bytes[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        bytes[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        bytes[ETHERNET + ip_len..].fill(0xa5);
        let packet = &mut bytes[ETHERNET..ETHERNET + ip_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
        packet[4..6].copy_from_slice(&1u16.to_be_bytes());
        packet[6..8].copy_from_slice(&(offset | if more { 0x2000 } else { 0 }).to_be_bytes());
        packet[8] = 64;
        packet[9] = IpProtocol::Udp.into();
        packet[12..16].copy_from_slice(&[10, 12, 0, 2]);
        packet[16..20].copy_from_slice(config.ipv4.address.as_bytes());
        let checksum = crate::net::l3::ipv4::Ipv4Header::compute_checksum_static(&packet[..IPV4]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet[IPV4..].copy_from_slice(datagram);
        let backing = packet.as_ptr().wrapping_add(IPV4 + data_offset);
        let _ = handler.dispatch(
            runtime,
            RuntimeCommand::Ingress(IngressCommand::Packet {
                if_id,
                packet: frame,
            }),
            Some(&mut stack),
        );
        backing
    };

    let mut datagram = [0; 16];
    datagram[..2].copy_from_slice(&30_001u16.to_be_bytes());
    datagram[2..4].copy_from_slice(&port.to_be_bytes());
    datagram[4..6].copy_from_slice(&16u16.to_be_bytes());
    datagram[8..].copy_from_slice(b"fragment");
    let backing = ingress(0, false, &datagram, 8);
    let (received_if, _, _, payload) = endpoint.try_recv_udp_payload().expect("unfragmented UDP");
    let crate::net::l4::udp::UdpPayload::Data(payload) = payload else {
        panic!("expected UDP data")
    };
    assert_eq!(received_if, if_id);
    assert_eq!(payload.total_len(), 8, "Ethernet padding stays outside UDP");
    assert_eq!(
        payload
            .segments()
            .first()
            .expect("UDP payload")
            .data()
            .as_ptr(),
        backing
    );
    assert_eq!(
        PacketPayloadView::new(&payload).read_array::<8>(0),
        Some(*b"fragment")
    );
    drop(payload);

    let mut wrong_length = datagram;
    wrong_length[4..6].copy_from_slice(&15u16.to_be_bytes());
    let _ = ingress(0, false, &wrong_length, 8);
    assert!(endpoint.try_recv_udp_payload().is_err());

    let _ = ingress(0, true, &datagram[..8], 0);
    assert!(endpoint.try_recv_udp_payload().is_err());
    let backing = ingress(1, false, &datagram[8..], 0);
    let (received_if, _, _, payload) = endpoint.try_recv_udp_payload().expect("reassembled UDP");
    let crate::net::l4::udp::UdpPayload::Data(payload) = payload else {
        panic!("expected UDP data")
    };
    assert_eq!(received_if, if_id);
    assert_eq!(
        payload
            .segments()
            .first()
            .expect("UDP payload")
            .data()
            .as_ptr(),
        backing
    );
    assert_eq!(
        PacketPayloadView::new(&payload).read_array::<8>(0),
        Some(*b"fragment")
    );

    let raw = SocketRegistry::open_raw(runtime, InterfaceScope::Pinned(if_id)).unwrap();
    set_default_policy_in(runtime, FirewallDirection::Ingress, FirewallAction::Deny)
        .expect("block ingress");
    let _ = ingress(0, false, &datagram, 0);
    assert!(
        raw.try_recv_raw_payload().is_err(),
        "apply the firewall before RAW delivery"
    );
    set_default_policy_in(runtime, FirewallDirection::Ingress, FirewallAction::Allow)
        .expect("allow ingress to RAW");
    let _ = ingress(0, true, &datagram[..8], 0);
    assert!(
        raw.try_recv_raw_payload().is_err(),
        "RAW waits for reassembly"
    );
    let _ = ingress(1, false, &datagram[8..], 0);
    let (original, received_if) = raw
        .try_recv_raw_payload()
        .expect("RAW receives the datagram");
    assert_eq!(received_if, if_id);
    assert_eq!(
        PacketPayloadView::new(&original).read_array::<16>(20),
        Some(datagram)
    );
    assert!(
        endpoint.try_recv_udp_payload().is_err(),
        "RAW has delivery precedence"
    );
}

fn ipv4_queue_resolves_the_gateway_and_preserves_the_datagram() {
    use crate::net::l4::udp::UdpPorts;
    use crate::net::payload::GeneratedPacketWriter;
    use crate::net::runtime::manager::{self, PrimaryPreference};
    use core::sync::atomic::AtomicUsize;
    use kernel_api::service::netdev::NetTxMeta;

    const BROADCAST: Ipv4Address = Ipv4Address::new([10, 18, 0, 255]);
    const GATEWAY: Ipv4Address = Ipv4Address::new([10, 18, 0, 1]);
    const SOURCE: Ipv4Address = Ipv4Address::new([10, 18, 0, 2]);
    const DESTINATION: Ipv4Address = Ipv4Address::new([10, 19, 0, 1]);
    const GATEWAY_MAC: [u8; 6] = [2, 4, 6, 8, 10, 12];
    static DELIVERED: AtomicUsize = AtomicUsize::new(0);

    fn transmit(
        _: NetRuntimeHandle,
        _: NetIfId,
        frame: TxFrame,
        _: NetTxMeta,
    ) -> Result<(), TxAdmissionError> {
        let (header, body) = frame.into_parts();
        let bytes = header
            .as_ref()
            .map(|packet| packet.data())
            .unwrap_or_else(|| {
                body.payload()
                    .segments()
                    .first()
                    .expect("frame header")
                    .data()
            });
        if bytes[12..14] == [0x08, 0x00] {
            if &bytes[30..34] == BROADCAST.as_bytes() {
                assert_eq!(&bytes[..6], &[255; 6]);
                assert_eq!(bytes[23], 17);
                return Ok(());
            }
            assert_eq!(&bytes[..6], &GATEWAY_MAC);
            assert_eq!(&bytes[30..34], DESTINATION.as_bytes());
            let ordinal = DELIVERED.fetch_add(1, Ordering::Relaxed);
            if ordinal == ARP_PENDING_QUEUE_SIZE {
                assert_eq!(bytes[22], 255);
                assert_eq!(u16::from_be_bytes([bytes[16], bytes[17]]), 28);
            }
        }
        Ok(())
    }

    let runtime = crate::net::runtime::create_runtime().expect("network runtime");
    manager::init_network_manager_in(runtime);
    let mut config = NetworkConfig::default();
    config.ipv4.address = SOURCE;
    config.ipv4.subnet_mask = Ipv4Address::new([255, 255, 255, 0]);
    config.ipv4.gateway = GATEWAY;
    let if_id =
        register_operational_interface(runtime, "ipv4-arp", PrimaryPreference::Auto, config);
    let mut stack = NetworkStack::new_in(runtime);
    stack.refresh_interface_topology();
    stack.transmit_fn = transmit;
    let payload = || {
        let mut writer = GeneratedPacketWriter::new(4, 64).expect("UDP payload");
        writer.write_generated_bytes(b"data").expect("payload");
        writer.finish().expect("datagram body")
    };

    DELIVERED.store(0, Ordering::Relaxed);
    let now = crate::time::get_uptime_ms();
    stack.update_time(now);
    assert_eq!(
        stack.send_ipv4_udp(
            if_id,
            None,
            BROADCAST,
            UdpPorts::new(5000, 5001),
            crate::net::l4::udp::UdpPayload::Empty,
            64
        ),
        Ok(IpSendOutcome::PortAccepted)
    );
    // IPv4 total length includes both headers. A rejected datagram must not
    // consume any of the pending queue slots exercised below.
    let send_sized = |stack: &mut NetworkStack, len: usize| {
        let segments = (0..len)
            .step_by(1024)
            .map(|start| {
                let mut segment = crate::net::payload::alloc_packet_with_headroom_in(
                    runtime,
                    (len - start).min(1024),
                    0,
                )
                .expect("UDP segment");
                segment.data_mut().fill(0);
                segment
            })
            .collect();
        let payload = PacketPayload::try_from_segments(segments).expect("UDP data");
        stack.send_ipv4_udp(
            if_id,
            None,
            DESTINATION,
            UdpPorts::new(5000, 5001),
            crate::net::l4::udp::UdpPayload::Data(payload),
            64,
        )
    };
    assert_eq!(
        send_sized(&mut stack, 65_508),
        Err(NetworkError::BufferTooSmall)
    );
    for _ in 0..ARP_PENDING_QUEUE_SIZE {
        assert_eq!(
            stack.send_ipv4_udp(
                if_id,
                None,
                DESTINATION,
                UdpPorts::new(5000, 5001),
                crate::net::l4::udp::UdpPayload::Data(payload()),
                64
            ),
            Ok(IpSendOutcome::WaitingForNeighbor),
        );
    }
    assert_eq!(
        stack.send_ipv4_udp(
            if_id,
            None,
            DESTINATION,
            UdpPorts::new(5000, 5001),
            crate::net::l4::udp::UdpPayload::Data(payload()),
            64
        ),
        Err(NetworkError::ResourceExhausted),
    );
    assert_eq!(DELIVERED.load(Ordering::Relaxed), 0);
    stack.arp_cache_insert_on(if_id, GATEWAY, MacAddress::new(GATEWAY_MAC), now);
    stack.drain_arp_pending_on(if_id, &GATEWAY);
    assert_eq!(DELIVERED.load(Ordering::Relaxed), ARP_PENDING_QUEUE_SIZE);
    send_header_only_datagram(
        &mut stack,
        if_id,
        crate::net::l4::EndpointAddr::new(DESTINATION.octets(), 5001),
    );
    assert_eq!(
        DELIVERED.load(Ordering::Relaxed),
        ARP_PENDING_QUEUE_SIZE + 1
    );
    assert_eq!(
        send_sized(&mut stack, 65_508),
        Err(NetworkError::BufferTooSmall)
    );
    assert_eq!(
        DELIVERED.load(Ordering::Relaxed),
        ARP_PENDING_QUEUE_SIZE + 1
    );
    assert_eq!(
        send_sized(&mut stack, 65_507),
        Ok(IpSendOutcome::PortAccepted)
    );
}

fn fragment_rejection_preserves_port_admission_progress() {
    use crate::net::payload::GeneratedPacketWriter;
    let payload = || {
        let mut writer = GeneratedPacketWriter::new(24, 64).expect("test fragment body");
        writer
            .write_generated_bytes(&[0; 24])
            .expect("packet bytes");
        TxBody::Owned(writer.finish().expect("retained packet body"))
    };
    let mut attempts = 0;
    assert_eq!(
        submit_ip_fragments(payload(), 8, |body, len, more, offset| {
            attempts += 1;
            assert_eq!(body.total_len(), len);
            assert!(more);
            if offset == 0 {
                Ok(())
            } else {
                Err(NetworkError::TransmitFailed)
            }
        }),
        Err(NetworkError::PartialTransmit {
            accepted_payload_bytes: 8
        }),
    );
    assert_eq!(attempts, 2);
    assert_eq!(
        submit_ip_fragments(payload(), 8, |_, _, _, _| Err(NetworkError::TransmitFailed)),
        Err(NetworkError::TransmitFailed),
    );
}

fn icmp_ipv4_error_quotes_the_complete_header_and_transport_prefix() {
    use crate::net::payload::GeneratedPacketWriter;
    use crate::net::runtime::manager::{self, PrimaryPreference};
    use core::sync::atomic::AtomicUsize;
    use kernel_api::service::netdev::NetTxMeta;

    const SOURCE: Ipv4Address = Ipv4Address::new([10, 16, 0, 2]);
    const LOCAL: Ipv4Address = Ipv4Address::new([10, 16, 0, 1]);
    static RESPONSES: AtomicUsize = AtomicUsize::new(0);

    fn transmit(
        _: NetRuntimeHandle,
        _: NetIfId,
        frame: TxFrame,
        _: NetTxMeta,
    ) -> Result<(), TxAdmissionError> {
        let (header, body) = frame.into_parts();
        let view = PacketPayloadView::new(body.payload());
        let icmp_offset = if header.is_some() { 0 } else { 34 };
        assert_eq!(view.read_array::<2>(icmp_offset), Some([3, 3]));
        let quote = view
            .read_array::<28>(icmp_offset + 8)
            .expect("complete ICMP quote");
        assert_eq!(&quote[12..16], SOURCE.as_bytes());
        assert_eq!(&quote[16..20], LOCAL.as_bytes());
        assert_eq!(&quote[20..], &[0, 68, 0, 67, 0, 8, 0, 0]);
        RESPONSES.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    let runtime = crate::net::runtime::create_runtime().expect("ICMP quote runtime");
    manager::init_network_manager_in(runtime);
    let mut config = NetworkConfig::default();
    config.ipv4.address = LOCAL;
    config.ipv4.subnet_mask = Ipv4Address::new([255, 255, 255, 0]);
    let if_id =
        register_operational_interface(runtime, "icmp-quote", PrimaryPreference::Auto, config);
    let mut stack = NetworkStack::new_in(runtime);
    stack.refresh_interface_topology();
    stack.transmit_fn = transmit;
    let now = crate::time::get_uptime_ms();
    stack.update_time(now);
    stack.arp_cache_insert_on(if_id, SOURCE, MacAddress::new([2, 1, 2, 3, 4, 5]), now);
    RESPONSES.store(0, Ordering::Relaxed);

    let mut original = [0; 28];
    original[0] = 0x45;
    original[2..4].copy_from_slice(&28u16.to_be_bytes());
    original[8] = 64;
    original[9] = IpProtocol::Udp.into();
    original[12..16].copy_from_slice(SOURCE.as_bytes());
    original[16..20].copy_from_slice(LOCAL.as_bytes());
    original[20..].copy_from_slice(&[0, 68, 0, 67, 0, 8, 0, 0]);
    let checksum = crate::net::l3::ipv4::Ipv4Header::compute_checksum_static(&original[..20]);
    original[10..12].copy_from_slice(&checksum.to_be_bytes());
    let mut writer = GeneratedPacketWriter::new(original.len(), 64).expect("IP quote");
    writer
        .write_generated_bytes(&original)
        .expect("write IP quote");
    stack.send_icmp_error_payload(
        if_id,
        SOURCE,
        DestUnreachCode::PortUnreachable,
        None,
        writer.finish().expect("IP datagram"),
        now,
    );
    assert_eq!(RESPONSES.load(Ordering::Relaxed), 1);

    // Use the same resolved neighbor to observe replies with and without
    // data. Ethernet padding is outside the IPv4 total length and checksum.
    stack.transmit_fn = |_, _, frame, _| {
        let (header, body) = frame.into_parts();
        assert!(header.is_none());
        let view = PacketPayloadView::new(body.payload());
        let ip = view.read_array::<20>(14).unwrap();
        assert_eq!(&ip[12..16], LOCAL.as_bytes());
        assert_eq!(&ip[16..20], SOURCE.as_bytes());
        assert_eq!(crate::net::l3::ipv4::data_checksum(&ip, 0), 0);
        let echo = view.read_array::<8>(34).unwrap();
        assert_eq!(&echo[..2], &[0, 0]);
        assert_eq!(&echo[4..], &[0x12, 0x34, 0, 7]);
        match RESPONSES.fetch_add(1, Ordering::Relaxed) {
            1 => {
                assert_eq!(&ip[2..4], &[0, 28]);
                assert_eq!(crate::net::l3::ipv4::data_checksum(&echo, 0), 0);
            }
            2 => {
                assert_eq!(&ip[2..4], &[0, 31]);
                let message = view.read_array::<11>(34).unwrap();
                assert_eq!(&message[8..], b"abc");
                assert_eq!(crate::net::l3::ipv4::data_checksum(&message, 0), 0);
            }
            _ => panic!("unexpected echo response"),
        }
        Ok(())
    };
    for len in [8, 11] {
        let mut request = *b"\x08\x00\x00\x00\x12\x34\x00\x07abc";
        let checksum = crate::net::l3::ipv4::data_checksum(&request[..len], 0);
        request[2..4].copy_from_slice(&checksum.to_be_bytes());
        let mut writer = GeneratedPacketWriter::new_in(runtime, len, 0).unwrap();
        writer.write_generated_bytes(&request[..len]).unwrap();
        stack.process_icmp_payload(
            runtime,
            if_id,
            writer.finish().unwrap(),
            SOURCE,
            LOCAL,
            64,
            now,
        );
    }
    assert_eq!(RESPONSES.load(Ordering::Relaxed), 3);
}

pub(crate) fn interface_topology() -> bool {
    icmp_ipv4_error_quotes_the_complete_header_and_transport_prefix();
    ipv4_queue_resolves_the_gateway_and_preserves_the_datagram();
    fragment_rejection_preserves_port_admission_progress();
    ipv4_udp_preserves_frame_backing_with_and_without_reassembly();
    production_stacks_apply_active_topology_and_remove_stopped_interfaces();
    identical_topology_snapshot_preserves_interface_protocol_state();
    timeout_retries_after_queue_loss_and_manager_contention();
    ipv4_pmtu_remains_available_with_echo_disabled();
    ipv6_router_advertisement_reaches_route_lookup_and_peer_stacks();
    ipv6_udp_waits_for_the_gateway_and_preserves_the_ip_destination();
    reassembled_ipv6_uses_extension_header_transport_window();
    true
}
