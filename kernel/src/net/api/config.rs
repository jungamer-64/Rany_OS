// ============================================================================
// kernel/src/net/api/config.rs - インターフェース別ネットワーク設定・統計
// ============================================================================

use crate::net::runtime::{
    NetRuntimeHandle,
    command::{self, CommandFuture, ControlCommand, RuntimeCommand},
    device,
    manager::{self, NetIfId, NetworkInterfaceInfo},
    stack,
};

/// Per-interface configuration snapshot for shell and bootstrap consumers.
#[derive(Debug)]
pub struct InterfaceConfigSnapshot {
    pub if_id: u16,
    pub name: alloc::string::String,
    pub admin_up: bool,
    pub link_up: bool,
    pub ip: [u8; 4],
    pub netmask: [u8; 4],
    pub gateway: [u8; 4],
    pub mac: [u8; 6],
}

/// Per-interface runtime statistics snapshot.
#[derive(Debug, Clone, Copy)]
pub struct InterfaceStatsSnapshot {
    pub if_id: u16,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
}

/// Lightweight interface summary used by shell and bootstrap flows.
#[derive(Debug)]
pub struct InterfaceSnapshot {
    pub if_id: u16,
    pub name: alloc::string::String,
    pub admin_up: bool,
    pub link_up: bool,
    pub ip: Option<[u8; 4]>,
    pub mac: Option<[u8; 6]>,
}

pub(crate) fn interface_config_snapshot(
    iface: NetworkInterfaceInfo,
) -> Option<InterfaceConfigSnapshot> {
    let config = iface.config?;
    Some(InterfaceConfigSnapshot {
        if_id: iface.if_id.0,
        name: alloc::string::String::from(iface.name),
        admin_up: matches!(
            iface.administrative_state,
            manager::AdministrativeState::Enabled
        ),
        link_up: matches!(iface.link_state, manager::LinkState::Up),
        ip: *config.ipv4.address.as_bytes(),
        netmask: *config.ipv4.subnet_mask.as_bytes(),
        gateway: *config.ipv4.gateway.as_bytes(),
        mac: *config.mac.as_bytes(),
    })
}

fn add_stack_stats(snapshot: &mut InterfaceStatsSnapshot, stats: &stack::NetworkStats) {
    use core::sync::atomic::Ordering::Relaxed;

    snapshot.rx_packets += stats.rx_packets.load(Relaxed);
    snapshot.tx_packets += stats.tx_packets.load(Relaxed);
    snapshot.rx_bytes += stats.rx_bytes.load(Relaxed);
    snapshot.tx_bytes += stats.tx_bytes.load(Relaxed);
    snapshot.rx_errors += stats.rx_errors.load(Relaxed);
    snapshot.tx_errors = snapshot
        .tx_errors
        .saturating_add(stats.tx_errors.load(Relaxed));
    snapshot.rx_dropped += stats.rx_dropped.load(Relaxed);
}

pub(crate) fn interface_stats_snapshot_with_stack_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    current_stack: Option<&stack::NetworkStack>,
) -> Option<InterfaceStatsSnapshot> {
    let mut stack_snapshot = InterfaceStatsSnapshot {
        if_id: if_id.0,
        rx_packets: 0,
        tx_packets: 0,
        rx_bytes: 0,
        tx_bytes: 0,
        rx_errors: 0,
        tx_errors: 0,
        rx_dropped: 0,
    };

    let current_cpu = crate::cpu::CurrentCpu::acquire().map(|current| current.id());
    let mut found_any = false;

    for resources in runtime.context().cpu_resources_snapshot().ok()? {
        if let Some(stack) = current_stack
            && Some(resources.cpu_id) == current_cpu
        {
            if let Some(stats) = stack.interface_stats(if_id) {
                add_stack_stats(&mut stack_snapshot, stats);
                found_any = true;
            }
            continue;
        }

        if let Ok(guard) = resources.stack.lock()
            && let Some(stack) = guard.as_ref()
            && let Some(stats) = stack.interface_stats(if_id)
        {
            add_stack_stats(&mut stack_snapshot, stats);
            found_any = true;
        }
    }

    if let Some(driver_stats) = device::port_stats_for_interface_in(runtime, if_id) {
        stack_snapshot.rx_packets = stack_snapshot.rx_packets.max(driver_stats.rx_packets);
        stack_snapshot.tx_packets = stack_snapshot.tx_packets.max(driver_stats.tx_packets);
        stack_snapshot.rx_errors = stack_snapshot.rx_errors.max(driver_stats.rx_errors);
        stack_snapshot.tx_errors = stack_snapshot.tx_errors.max(driver_stats.tx_errors);
        // Admitted frames the device did not report as transmitted.
        if let Some(leases) = device::port_tx_stats_in(runtime, if_id) {
            let failed = leases
                .not_transmitted
                .saturating_add(leases.driver_rejected)
                .saturating_add(leases.outcome_unknown);
            stack_snapshot.tx_errors = stack_snapshot.tx_errors.max(failed);
        }
        return Some(stack_snapshot);
    }

    if found_any
        || stack_snapshot.rx_packets != 0
        || stack_snapshot.tx_packets != 0
        || stack_snapshot.rx_bytes != 0
        || stack_snapshot.tx_bytes != 0
        || stack_snapshot.rx_errors != 0
        || stack_snapshot.tx_errors != 0
        || stack_snapshot.rx_dropped != 0
    {
        return Some(stack_snapshot);
    }

    None
}

pub(crate) fn interface_summary_snapshot(iface: NetworkInterfaceInfo) -> InterfaceSnapshot {
    let ip = iface.config.map(|config| *config.ipv4.address.as_bytes());
    let mac = iface.config.map(|config| *config.mac.as_bytes());
    InterfaceSnapshot {
        if_id: iface.if_id.0,
        name: alloc::string::String::from(iface.name),
        admin_up: matches!(
            iface.administrative_state,
            manager::AdministrativeState::Enabled
        ),
        link_up: matches!(iface.link_state, manager::LinkState::Up),
        ip,
        mac,
    }
}

pub(crate) fn primary_interface_id_in(runtime: NetRuntimeHandle) -> Option<NetIfId> {
    manager::primary_interface_in(runtime)
}

pub(crate) fn get_interface_config_from_runtime_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
) -> Option<InterfaceConfigSnapshot> {
    manager::get_interface_in(runtime, if_id)
        .ok()
        .flatten()
        .and_then(interface_config_snapshot)
}

pub(crate) fn list_interface_configs_from_runtime_in(
    runtime: NetRuntimeHandle,
) -> alloc::vec::Vec<InterfaceConfigSnapshot> {
    manager::list_interfaces_in(runtime)
        .unwrap_or_default()
        .into_iter()
        .filter_map(interface_config_snapshot)
        .collect()
}

pub(crate) fn list_interface_stats_with_stack_in(
    runtime: NetRuntimeHandle,
    stack: Option<&stack::NetworkStack>,
) -> alloc::vec::Vec<InterfaceStatsSnapshot> {
    manager::list_interfaces_in(runtime)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|iface| interface_stats_snapshot_with_stack_in(runtime, iface.if_id, stack))
        .collect()
}

pub(crate) fn list_interfaces_from_runtime_in(
    runtime: NetRuntimeHandle,
) -> alloc::vec::Vec<InterfaceSnapshot> {
    manager::list_interfaces_in(runtime)
        .unwrap_or_default()
        .into_iter()
        .map(interface_summary_snapshot)
        .collect()
}

pub(crate) fn primary_interface_config_from_runtime_in(
    runtime: NetRuntimeHandle,
) -> Option<InterfaceConfigSnapshot> {
    let preferred_if = primary_interface_id_in(runtime)?;
    get_interface_config_from_runtime_in(runtime, preferred_if)
}

pub(crate) fn list_interface_stats_from_runtime_in(
    runtime: NetRuntimeHandle,
) -> alloc::vec::Vec<InterfaceStatsSnapshot> {
    list_interface_stats_with_stack_in(runtime, None)
}

// These configuration and interface metadata queries read only the runtime's
// manager. Use the worker's snapshot locally only when submission failed;
// admitted queries must observe their own reply in command order.
pub async fn primary_interface_config_in(
    runtime: NetRuntimeHandle,
) -> Option<InterfaceConfigSnapshot> {
    let (reply, command_future) = crate::net::runtime::command::new_command_channel_in::<
        Option<InterfaceConfigSnapshot>,
    >(runtime);
    let event = crate::net::runtime::command::RuntimeCommand::Control(
        crate::net::runtime::command::ControlCommand::GetPrimaryInterfaceConfig { reply },
    );
    match crate::net::runtime::command::send_command_in(runtime, event).await {
        Ok(()) => command_future.await,
        Err(_) => primary_interface_config_from_runtime_in(runtime),
    }
}

pub async fn get_interface_config_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
) -> Option<InterfaceConfigSnapshot> {
    let (reply, command_future) = crate::net::runtime::command::new_command_channel_in::<
        Option<InterfaceConfigSnapshot>,
    >(runtime);
    let event = crate::net::runtime::command::RuntimeCommand::Control(
        crate::net::runtime::command::ControlCommand::GetInterfaceConfig {
            if_id: if_id.0,
            reply,
        },
    );
    match crate::net::runtime::command::send_command_in(runtime, event).await {
        Ok(()) => command_future.await,
        Err(_) => get_interface_config_from_runtime_in(runtime, if_id),
    }
}

pub async fn list_interface_configs_in(
    runtime: NetRuntimeHandle,
) -> alloc::vec::Vec<InterfaceConfigSnapshot> {
    let (reply, command_future) = crate::net::runtime::command::new_command_channel_in::<
        alloc::vec::Vec<InterfaceConfigSnapshot>,
    >(runtime);
    let event = crate::net::runtime::command::RuntimeCommand::Control(
        crate::net::runtime::command::ControlCommand::ListInterfaceConfigs { reply },
    );
    match crate::net::runtime::command::send_command_in(runtime, event).await {
        Ok(()) => command_future.await,
        Err(_) => list_interface_configs_from_runtime_in(runtime),
    }
}

fn interface_stats_query(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
) -> (
    RuntimeCommand,
    CommandFuture<Option<InterfaceStatsSnapshot>>,
) {
    let (reply, command_future) = command::new_command_channel_in(runtime);
    let event = RuntimeCommand::Control(ControlCommand::GetInterfaceStats {
        if_id: if_id.0,
        reply,
    });
    (event, command_future)
}

pub async fn get_interface_stats_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
) -> Option<InterfaceStatsSnapshot> {
    let (event, command_future) = interface_stats_query(runtime, if_id);
    let _ = command::send_command_in(runtime, event).await;
    command_future.await
}

/// Only the worker can report a missing snapshot. A failed submission must
/// not run driver callbacks on the caller or wait for an unsubmitted reply.
pub(crate) async fn try_get_interface_stats_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
) -> Result<Option<InterfaceStatsSnapshot>, &'static str> {
    let (event, reply) = interface_stats_query(runtime, if_id);
    let admission = command::send_command_in(runtime, event).await;
    admitted_interface_stats(admission, reply).await
}

async fn admitted_interface_stats(
    admission: Result<(), crate::net::l4::types::EndpointError>,
    reply: CommandFuture<Option<InterfaceStatsSnapshot>>,
) -> Result<Option<InterfaceStatsSnapshot>, &'static str> {
    admission.map_err(|_| "network event dispatch failed")?;
    Ok(reply.await)
}

pub async fn list_interface_stats_in(
    runtime: NetRuntimeHandle,
) -> alloc::vec::Vec<InterfaceStatsSnapshot> {
    let (reply, command_future) = crate::net::runtime::command::new_command_channel_in::<
        alloc::vec::Vec<InterfaceStatsSnapshot>,
    >(runtime);
    let event = crate::net::runtime::command::RuntimeCommand::Control(
        crate::net::runtime::command::ControlCommand::ListInterfaceStats { reply },
    );
    let _ = crate::net::runtime::command::send_command_in(runtime, event).await;
    command_future.await
}

pub async fn list_interfaces_in(runtime: NetRuntimeHandle) -> alloc::vec::Vec<InterfaceSnapshot> {
    let (reply, command_future) = crate::net::runtime::command::new_command_channel_in::<
        alloc::vec::Vec<InterfaceSnapshot>,
    >(runtime);
    let event = crate::net::runtime::command::RuntimeCommand::Control(
        crate::net::runtime::command::ControlCommand::ListInterfaces { reply },
    );
    match crate::net::runtime::command::send_command_in(runtime, event).await {
        Ok(()) => command_future.await,
        Err(_) => list_interfaces_from_runtime_in(runtime),
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn interface_stats_accumulate_tx_errors_across_stacks() {
    let first = stack::NetworkStats::default();
    let second = stack::NetworkStats::default();
    first.record_tx_error();
    second.record_tx_error();
    second.record_tx_error();

    let mut snapshot = InterfaceStatsSnapshot {
        if_id: 7,
        rx_packets: 0,
        tx_packets: 0,
        rx_bytes: 0,
        tx_bytes: 0,
        rx_errors: 0,
        tx_errors: 0,
        rx_dropped: 0,
    };
    add_stack_stats(&mut snapshot, &first);
    assert_eq!(snapshot.tx_errors, 1);
    add_stack_stats(&mut snapshot, &second);
    assert_eq!(snapshot.tx_errors, 3);
    assert_eq!(snapshot.rx_errors, 0);
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn unsubmitted_interface_queries_read_the_selected_runtime_manager() {
    use crate::net::l3::ipv4::Ipv4Address;
    use crate::net::runtime::manager::{LinkState, PrimaryPreference};
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    fn ready<F: Future>(query: F) -> F::Output {
        let Poll::Ready(result) = pin!(query).poll(&mut Context::from_waker(Waker::noop())) else {
            panic!("unsubmitted interface query must not wait for a reply");
        };
        result
    }

    // This runtime has a manager and a queue but no host CPU for dispatch.
    assert!(crate::cpu::try_runtime().is_none());
    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    manager::init_network_manager_in(runtime);
    let idle = manager::register_interface_in(runtime, "idle", PrimaryPreference::Auto).unwrap();
    let active =
        manager::register_interface_in(runtime, "uplink", PrimaryPreference::Auto).unwrap();
    let mut config = stack::NetworkConfig::default();
    config.ipv4.address = Ipv4Address::new([192, 0, 2, 7]);
    config.ipv4.gateway = Ipv4Address::new([192, 0, 2, 1]);
    manager::set_interface_config_in(runtime, active, config).unwrap();
    manager::set_interface_link_state_in(runtime, active, LinkState::Up).unwrap();

    let primary = ready(primary_interface_config_in(runtime)).unwrap();
    assert_eq!(primary.if_id, active.0);
    assert_eq!(primary.ip, [192, 0, 2, 7]);
    assert!(ready(get_interface_config_in(runtime, idle)).is_none());
    let selected = ready(get_interface_config_in(runtime, active)).unwrap();
    assert_eq!(selected.name, "uplink");
    assert!(selected.admin_up && selected.link_up);

    let configs = ready(list_interface_configs_in(runtime));
    assert_eq!(configs.len(), 1);
    assert_eq!(configs[0].if_id, active.0);
    assert_eq!(configs[0].gateway, [192, 0, 2, 1]);
    let interfaces = ready(list_interfaces_in(runtime));
    assert_eq!(interfaces.len(), 2);
    assert_eq!(interfaces[0].if_id, idle.0);
    assert_eq!(interfaces[0].ip, None);
    assert_eq!(interfaces[1].if_id, active.0);
    assert_eq!(interfaces[1].ip, Some(primary.ip));
    let cpu = runtime
        .context()
        .cpu_resources(crate::cpu::CpuId::BOOTSTRAP)
        .unwrap();
    assert!(cpu.command_queue.is_quiescent());
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn checked_interface_stats_distinguish_dispatch_failure_from_a_worker_reply() {
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    assert!(crate::cpu::try_runtime().is_none());
    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    let id = NetIfId(7);
    let mut cx = Context::from_waker(Waker::noop());
    let mut checked = pin!(try_get_interface_stats_in(runtime, id));
    assert!(matches!(
        checked.as_mut().poll(&mut cx),
        Poll::Ready(Err("network event dispatch failed"))
    ));
    let cpu = runtime
        .context()
        .cpu_resources(crate::cpu::CpuId::BOOTSTRAP)
        .unwrap();
    assert!(cpu.command_queue.is_quiescent());

    // Complete only the isolated reply tickets; no driver or stack is needed.
    let stats = InterfaceStatsSnapshot {
        if_id: id.0,
        rx_packets: 1,
        tx_packets: 0,
        rx_bytes: 72,
        tx_bytes: 0,
        rx_errors: 0,
        tx_errors: 0,
        rx_dropped: 0,
    };
    for value in [None, Some(stats)] {
        let (event, reply) = interface_stats_query(runtime, id);
        let RuntimeCommand::Control(ControlCommand::GetInterfaceStats {
            if_id,
            reply: ticket,
        }) = event
        else {
            panic!("expected an interface statistics query");
        };
        assert_eq!(if_id, id.0);
        let mut admitted = pin!(admitted_interface_stats(Ok(()), reply));
        assert!(admitted.as_mut().poll(&mut cx).is_pending());
        command::complete_command(ticket, value);
        let Poll::Ready(Ok(received)) = admitted.as_mut().poll(&mut cx) else {
            panic!("expected the worker reply");
        };
        assert_eq!(
            received.map(|s| (s.if_id, s.rx_bytes)),
            value.map(|s| (s.if_id, s.rx_bytes))
        );
    }
}
