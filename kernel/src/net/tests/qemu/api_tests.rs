use crate::loader::live_update::{ExportedState, StateImportError, StateTransfer};
use crate::net::runtime::manager::{
    AdministrativeState, LinkState, NetIfId, PrimaryPreference,
    current_interface_topology_revision_in, init_network_manager_in, primary_interface_in,
    register_interface_in, resolve_ipv4_interface_in, set_interface_administrative_state_in,
    set_interface_config_in, set_interface_link_state_in, set_primary_interface_in,
};
use crate::net::runtime::stack::NetworkConfig;
use crate::net::state_transfer::NetworkCellState;
use crate::net::types::{InterfaceScope, NetworkError};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;

use crate::net::api::{config, connections, dhcp, diagnostics, firewall};
use crate::net::l3::ipv4::Ipv4Address;
use crate::net::runtime::context::NetCpuResources;
use crate::net::runtime::{NetRuntimeHandle, create_runtime, manager};
use crate::net::services::mdns;
use crate::task::{TimeoutResult, with_timeout};

// The service host retains the consumer receipts. The fixture closes admission
// and observes their completion before returning to the next network case.
struct CommandRuntime {
    runtime: NetRuntimeHandle,
    resources: Vec<Arc<NetCpuResources>>,
}

impl CommandRuntime {
    fn new() -> Self {
        let runtime = create_runtime().expect("command API runtime");
        let resources = crate::cpu::snapshot()
            .online()
            .iter()
            .map(|cpu| {
                crate::services::start_network_commands(runtime, cpu)
                    .expect("service host command admission");
                runtime.context().cpu_resources(cpu).expect("CPU resources")
            })
            .collect();
        Self { runtime, resources }
    }

    async fn drain(self) {
        for resources in &self.resources {
            resources.command_queue.begin_drain();
        }
        let drained = with_timeout(
            async {
                // LOOP_PROOF: mode=condition; reason=The condition ends when every queue is quiescent and its service receipt is returned, with timer waits and an owning deadline bounding observation.;
                while self.resources.iter().any(|resources| {
                    !resources.command_queue.is_quiescent()
                        || crate::services::network_consumer_active(
                            self.runtime.id(),
                            resources.cpu_id,
                        )
                }) {
                    crate::task::sleep_ms(1)
                        .await
                        .expect("consumer drain timer");
                }
            },
            5000,
        )
        .await;
        if !matches!(drained, TimeoutResult::Completed(())) {
            for resources in &self.resources {
                log::error!(
                    "network fixture drain runtime={} CPU={} accepting={} quiescent={} consumer={} running={}",
                    self.runtime.id().0,
                    resources.cpu_id,
                    resources.command_queue.is_accepting(),
                    resources.command_queue.is_quiescent(),
                    crate::services::network_consumer_active(self.runtime.id(), resources.cpu_id),
                    crate::net::runtime::command::command_task_running(resources),
                );
            }
            panic!("network consumer drain: {drained:?}");
        }
    }
}

async fn complete<F: Future>(future: F) -> F::Output {
    match with_timeout(future, 1000).await {
        TimeoutResult::Completed(output) => output,
        TimeoutResult::TimedOut => panic!("service-owned network command did not complete"),
        TimeoutResult::TimerFailed(cause) => panic!("network command deadline: {cause:?}"),
    }
}

pub async fn api_queries_complete_through_service_consumers_smoke() -> bool {
    let owner = CommandRuntime::new();
    let runtime = owner.runtime;
    assert!(
        complete(config::list_interfaces_in(runtime))
            .await
            .is_empty()
    );
    assert!(
        complete(connections::get_tcp_connections_in(runtime))
            .await
            .is_empty()
    );
    assert!(
        complete(connections::get_udp_endpoints_in(runtime))
            .await
            .is_empty()
    );
    assert!(
        complete(connections::get_arp_cache_in(runtime))
            .await
            .is_empty()
    );
    assert!(
        complete(diagnostics::network_recent_events_in(runtime, 1))
            .await
            .len()
            <= 1
    );
    complete(firewall::firewall_enable_in(runtime))
        .await
        .expect("enable the runtime firewall before a CPU stack exists");
    assert!(
        complete(firewall::firewall_status_in(runtime))
            .await
            .starts_with("Firewall: ENABLED\n")
    );
    {
        use crate::net::l4::udp::{UdpAddr, UdpEndpoint, UdpPayload};
        let endpoint =
            UdpEndpoint::bind_in(runtime, crate::net::types::InterfaceScope::Any, 42123, None)
                .unwrap();
        let peer = UdpAddr::new(Ipv4Address::LOOPBACK, 42124);
        // The command queue is live, but the consumer has no stack yet.
        assert_eq!(
            complete(endpoint.send(UdpPayload::Empty, peer)).await,
            Err(crate::net::types::NetworkError::ResourceExhausted)
        );
    }
    crate::net::runtime::stack::init_in(runtime).expect("runtime stack admission");
    complete(firewall::firewall_disable_in(runtime))
        .await
        .expect("disable firewall");
    assert!(
        complete(firewall::firewall_status_in(runtime))
            .await
            .starts_with("Firewall: DISABLED\n")
    );
    assert!(
        !complete(dhcp::dhcp_state_in(runtime))
            .await
            .v4_state
            .is_empty()
    );
    owner.drain().await;
    true
}

pub async fn api_queries_preserve_runtime_ownership_smoke() -> bool {
    let first = CommandRuntime::new();
    let second = CommandRuntime::new();
    manager::init_network_manager_in(first.runtime);
    manager::init_network_manager_in(second.runtime);
    let first_id =
        manager::register_interface_in(first.runtime, "query-a0", manager::PrimaryPreference::Auto)
            .expect("first interface");
    let second_id = manager::register_interface_in(
        second.runtime,
        "query-b0",
        manager::PrimaryPreference::Auto,
    )
    .expect("second interface");
    let second_next_id = manager::register_interface_in(
        second.runtime,
        "query-b1",
        manager::PrimaryPreference::Auto,
    )
    .expect("second next interface");

    let names: Vec<_> = complete(config::list_interfaces_in(second.runtime))
        .await
        .into_iter()
        .map(|interface| interface.name)
        .collect();
    assert_eq!(names, alloc::vec!["query-b0", "query-b1"]);
    let first_names: Vec<_> = complete(config::list_interfaces_in(first.runtime))
        .await
        .into_iter()
        .map(|interface| interface.name)
        .collect();
    assert_eq!(first_names, alloc::vec!["query-a0"]);
    let states = complete(dhcp::list_dhcp_states_in(second.runtime)).await;
    assert_eq!(states.len(), 2);
    assert!(states.iter().any(|state| state.if_id == second_id.0));
    assert!(states.iter().any(|state| state.if_id == second_next_id.0));
    let first_states = complete(dhcp::list_dhcp_states_in(first.runtime)).await;
    assert_eq!(first_states.len(), 1);
    assert_eq!(first_states[0].if_id, first_id.0);
    first.drain().await;
    second.drain().await;
    true
}

/// Address the responder puts in its answer to a query for `host`.
fn mdns_answered_address(service: &mut mdns::MdnsService, host: &str) -> Option<Ipv4Address> {
    let query = service.query_payload(host)?;
    match service.process_packet_payload(query, Ipv4Address::ANY, 255, 0) {
        mdns::MdnsResult::SendResponse { payload } => {
            let view = crate::net::payload::PacketPayloadView::new(&payload);
            view.read_array::<4>(view.total_len().checked_sub(4)?)
                .map(Ipv4Address::new)
        }
        _ => None,
    }
}

fn verify_mdns_packet_ownership(runtime: NetRuntimeHandle, service: &mut mdns::MdnsService) {
    use crate::net::datapath::mempool::{header_pool_alloc_count_in, init_net_mempool_in};
    use kernel_api::resource::net::DEFAULT_PACKET_HEADROOM;

    // There are no ports or other packet producers on this isolated runtime.
    // Both short names and their DNS messages fit its 256-byte header slots.
    init_net_mempool_in(runtime).expect("mDNS fixture pools");
    let count = || header_pool_alloc_count_in(runtime).expect("mDNS header pool");
    let before = count();
    let query = service
        .query_payload("query-a.local")
        .expect("mDNS question");
    assert_eq!(count(), before + 2);
    let [packet] = query.segments() else {
        panic!("expected a single mDNS question segment")
    };
    assert_eq!(packet.headroom(), DEFAULT_PACKET_HEADROOM);
    assert_eq!(
        packet.data(),
        b"\0\0\0\0\0\x01\0\0\0\0\0\0\x07query-a\x05local\0\0\x01\0\x01"
    );
    let mdns::MdnsResult::SendResponse { payload } =
        service.process_packet_payload(query, Ipv4Address::ANY, 255, 0)
    else {
        panic!("expected a local mDNS answer")
    };
    assert_eq!(count(), before + 4);
    let [packet] = payload.segments() else {
        panic!("expected a single mDNS answer segment")
    };
    assert_eq!(packet.headroom(), DEFAULT_PACKET_HEADROOM);
    assert_eq!(
        packet.data(),
        b"\0\0\x84\0\0\0\0\x01\0\0\0\0\x07query-a\x05local\0\0\x01\x80\x01\0\0\0\x78\0\x04\x0a\0\0\x2a"
    );
}

fn verify_dns_query_ownership(runtime: NetRuntimeHandle) {
    use crate::net::datapath::mempool::header_pool_alloc_count_in;
    use crate::net::services::dns::{DnsClient, DnsQueryType};
    use kernel_api::resource::net::DEFAULT_PACKET_HEADROOM;

    // Reuse the isolated mDNS pool. No resolver tasks, ports or I/O are needed.
    let client = DnsClient::new(runtime, 1_000);
    let count = || header_pool_alloc_count_in(runtime).expect("DNS header pool");
    let before = count();
    let name = client.query_name("host.test").expect("outbound DNS name");
    assert_eq!(count(), before + 1);
    let [labels] = name.payload().segments() else {
        panic!("expected one DNS label buffer")
    };
    assert_eq!(labels.data(), b"hosttest");
    assert_eq!(labels.headroom(), DEFAULT_PACKET_HEADROOM);

    // ID 0x1234, recursion desired, one A/IN question and an EDNS0 OPT.
    const QUESTION: &[u8; 38] = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\x01\
        \x04host\x04test\0\0\x01\0\x01\
        \0\0\x29\x10\0\0\0\0\0\0\0";
    let udp = client
        .build_query_payload_for_name_with_id(&name, DnsQueryType::A, 0x1234)
        .expect("DNS datagram");
    assert_eq!(count(), before + 2);
    let [question] = udp.segments() else {
        panic!("expected one UDP DNS question")
    };
    assert_eq!(question.data(), QUESTION);
    assert_eq!(question.headroom(), DEFAULT_PACKET_HEADROOM);

    let tcp = client
        .build_tcp_query_payload_for_name_with_id(&name, DnsQueryType::A, 0x1234)
        .expect("DNS TCP query");
    assert_eq!(count(), before + 4);
    let [prefix, question] = tcp.segments() else {
        panic!("expected a TCP length prefix and DNS question")
    };
    assert_eq!(prefix.data(), &[0, 38]);
    assert_eq!(question.data(), QUESTION);
    assert_eq!(prefix.headroom(), DEFAULT_PACKET_HEADROOM);
    assert_eq!(question.headroom(), DEFAULT_PACKET_HEADROOM);
}

pub async fn mdns_configuration_commands_preserve_service_ownership_smoke() -> bool {
    let first = CommandRuntime::new();
    let second = CommandRuntime::new();
    mdns::init_in(first.runtime, "query-a".into(), Ipv4Address::ANY);
    mdns::init_in(second.runtime, "query-b".into(), Ipv4Address::ANY);
    let mut service = mdns::take_service_for_task_in(first.runtime).expect("mDNS owner");
    assert!(mdns::take_service_for_task_in(first.runtime).is_none());
    assert_eq!(
        mdns_answered_address(&mut service, "query-a.local"),
        Some(Ipv4Address::ANY)
    );
    let assigned = Ipv4Address::new([10, 0, 0, 42]);
    mdns::set_local_ip_in(first.runtime, assigned);
    assert_eq!(
        mdns_answered_address(&mut service, "query-a.local"),
        Some(Ipv4Address::ANY)
    );

    // Normal run drains configuration before binding/joining. This fixture has
    // no initialized IP stack: joining completes with a service failure,
    // or the normal deadline cancels the future at its Pending boundary.
    match with_timeout(service.run(), 100).await {
        TimeoutResult::Completed(Err(_)) | TimeoutResult::TimedOut => {}
        TimeoutResult::Completed(Ok(())) => {
            panic!("mDNS responder unexpectedly exited successfully")
        }
        TimeoutResult::TimerFailed(cause) => panic!("mDNS deadline: {cause:?}"),
    }
    assert_eq!(
        mdns_answered_address(&mut service, "query-a.local"),
        Some(assigned)
    );
    verify_mdns_packet_ownership(first.runtime, &mut service);
    verify_dns_query_ownership(first.runtime);
    let mut other = mdns::take_service_for_task_in(second.runtime).expect("second mDNS owner");
    assert_eq!(
        mdns_answered_address(&mut other, "query-b.local"),
        Some(Ipv4Address::ANY)
    );
    first.drain().await;
    second.drain().await;
    true
}

fn configure_interface(runtime: NetRuntimeHandle, name: &'static str) -> NetIfId {
    let if_id = register_interface_in(runtime, name, PrimaryPreference::Auto)
        .expect("register state-transfer interface");
    set_interface_config_in(runtime, if_id, NetworkConfig::default())
        .expect("configure state-transfer interface");
    set_interface_link_state_in(runtime, if_id, LinkState::Up)
        .expect("raise state-transfer interface");
    if_id
}

pub async fn api_topology_revision_tracks_real_mutations_smoke() -> bool {
    let owner = CommandRuntime::new();
    let runtime = owner.runtime;
    init_network_manager_in(runtime);

    let initial = current_interface_topology_revision_in(runtime);
    let if_id =
        register_interface_in(runtime, "if0", PrimaryPreference::Auto).expect("register interface");
    let registered = current_interface_topology_revision_in(runtime);
    assert_ne!(registered, initial);

    set_interface_administrative_state_in(runtime, if_id, AdministrativeState::Enabled)
        .expect("repeat enabled state");
    assert_eq!(current_interface_topology_revision_in(runtime), registered);

    set_interface_config_in(runtime, if_id, NetworkConfig::default()).expect("configure interface");
    let configured = current_interface_topology_revision_in(runtime);
    assert_ne!(configured, registered);
    set_interface_config_in(runtime, if_id, NetworkConfig::default())
        .expect("repeat configuration");
    assert_eq!(current_interface_topology_revision_in(runtime), configured);

    set_interface_link_state_in(runtime, if_id, LinkState::Up).expect("raise link");
    let linked = current_interface_topology_revision_in(runtime);
    assert_ne!(linked, configured);
    assert_eq!(primary_interface_in(runtime), Some(if_id));
    set_interface_link_state_in(runtime, if_id, LinkState::Up).expect("repeat link state");
    set_primary_interface_in(runtime, if_id).expect("repeat primary");
    assert_eq!(current_interface_topology_revision_in(runtime), linked);

    owner.drain().await;
    true
}

pub async fn api_egress_scope_requires_operational_route_smoke() -> bool {
    let owner = CommandRuntime::new();
    let runtime = owner.runtime;
    init_network_manager_in(runtime);
    let if_id = register_interface_in(runtime, "route-if", PrimaryPreference::Auto)
        .expect("register route interface");
    let destination = Ipv4Address::new([192, 0, 2, 99]);

    assert_eq!(
        resolve_ipv4_interface_in(runtime, InterfaceScope::Pinned(if_id), destination),
        Err(NetworkError::NetworkUnreachable)
    );

    let mut config = NetworkConfig::default();
    config.ipv4.address = Ipv4Address::new([192, 0, 2, 10]);
    config.ipv4.subnet_mask = Ipv4Address::new([255, 255, 255, 0]);
    set_interface_config_in(runtime, if_id, config).expect("configure route interface");
    set_interface_link_state_in(runtime, if_id, LinkState::Up).expect("raise route interface");

    assert_eq!(
        resolve_ipv4_interface_in(runtime, InterfaceScope::Pinned(if_id), destination),
        Ok(if_id)
    );
    assert_eq!(
        resolve_ipv4_interface_in(runtime, InterfaceScope::Any, destination),
        Ok(if_id)
    );
    assert_eq!(
        resolve_ipv4_interface_in(
            runtime,
            InterfaceScope::Any,
            Ipv4Address::new([198, 51, 100, 1]),
        ),
        Err(NetworkError::NetworkUnreachable)
    );

    set_interface_link_state_in(runtime, if_id, LinkState::Down).expect("lower route interface");
    assert_eq!(
        resolve_ipv4_interface_in(runtime, InterfaceScope::Pinned(if_id), destination),
        Err(NetworkError::NetworkUnreachable)
    );
    assert_eq!(
        resolve_ipv4_interface_in(runtime, InterfaceScope::Any, destination),
        Err(NetworkError::NetworkUnreachable)
    );

    owner.drain().await;
    true
}

pub async fn api_state_transfer_preserves_primary_on_rejection_smoke() -> bool {
    let source_owner = CommandRuntime::new();
    let source = source_owner.runtime;
    init_network_manager_in(source);
    let _source_a = configure_interface(source, "source-a");
    let source_b = configure_interface(source, "source-b");
    set_primary_interface_in(source, source_b).expect("select source primary");
    let exported = NetworkCellState::new(source)
        .export_state()
        .expect("export network state");

    let target_owner = CommandRuntime::new();
    let target = target_owner.runtime;
    init_network_manager_in(target);
    let target_a = configure_interface(target, "target-a");
    let target_b = configure_interface(target, "target-b");
    assert_eq!(primary_interface_in(target), Some(target_a));
    NetworkCellState::new(target)
        .import_state_into(&exported)
        .expect("restore canonical primary");
    assert_eq!(primary_interface_in(target), Some(target_b));

    let invalid = ExportedState::new(
        NetworkCellState::STATE_VERSION,
        target.id().0 as u64,
        alloc::vec![1, 0xff, 0xff, 0, 0, 0, 0],
    );
    assert_eq!(
        NetworkCellState::new(target).import_state_into(&invalid),
        Err(StateImportError::RestoreFailed)
    );
    assert_eq!(primary_interface_in(target), Some(target_b));

    source_owner.drain().await;
    target_owner.drain().await;
    true
}
