// ============================================================================
// kernel/src/net/services/dhcp/runtime.rs - サービス / DHCP / ランタイム
// ============================================================================

use super::v4::{DHCP_CLIENT_PORT, DhcpClient, DhcpLease, DhcpResponseResult};
use super::v6::{DHCPV6_CLIENT_PORT, DhcpV6Client};
use crate::net::l2::ethernet::MacAddress;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::manager::NetIfId;
use crate::net::runtime::stack::NetworkConfig;
use crate::sync::PoisonLock;
use crate::sync::atomic_waker::AtomicWaker;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::fmt;
use core::future::{Future, poll_fn};
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use core::task::Poll;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DhcpRuntimeError {
    StatePoisoned,
    MissingInterface,
    Spawn(crate::task::SpawnError),
}

impl fmt::Display for DhcpRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StatePoisoned => formatter.write_str("DHCP runtime state is poisoned"),
            Self::MissingInterface => formatter.write_str("DHCP interface runtime is missing"),
            Self::Spawn(error) => write!(formatter, "failed to schedule DHCP task: {error:?}"),
        }
    }
}

#[repr(u8)]
enum InterfaceActivity {
    Active,
    Suspended,
    Removed,
}

struct DhcpInterfaceRuntime {
    if_id: NetIfId,
    mac: MacAddress,
    v4: Arc<DhcpClient>,
    v6: Arc<DhcpV6Client>,
    activity: AtomicU8,
    drive_started: AtomicBool,
    v6_drive_started: AtomicBool,
    v4_stop_waker: AtomicWaker,
    v6_stop_waker: AtomicWaker,
}

impl DhcpInterfaceRuntime {
    fn new(runtime: NetRuntimeHandle, if_id: NetIfId, mac: MacAddress) -> Self {
        Self {
            if_id,
            mac,
            v4: Arc::new(DhcpClient::new(runtime, if_id, mac)),
            v6: Arc::new(DhcpV6Client::new(runtime, if_id, mac)),
            activity: AtomicU8::new(InterfaceActivity::Active as u8),
            drive_started: AtomicBool::new(false),
            v6_drive_started: AtomicBool::new(false),
            v4_stop_waker: AtomicWaker::new(),
            v6_stop_waker: AtomicWaker::new(),
        }
    }

    fn change_activity(&self, activity: InterfaceActivity) -> bool {
        let next = activity as u8;
        self.activity
            .try_update(Ordering::AcqRel, Ordering::Acquire, |previous| {
                (previous != InterfaceActivity::Removed as u8).then_some(next)
            })
            .is_ok()
    }

    fn is_active(&self) -> bool {
        self.activity.load(Ordering::Acquire) == InterfaceActivity::Active as u8
    }

    fn is_removed(&self) -> bool {
        self.activity.load(Ordering::Acquire) == InterfaceActivity::Removed as u8
    }

    async fn until_removed(&self, stop_waker: &AtomicWaker, drive: impl Future<Output = ()>) {
        let mut drive = core::pin::pin!(drive);
        poll_fn(|cx| {
            stop_waker.register(cx.waker());
            if self.is_removed() {
                Poll::Ready(())
            } else {
                drive.as_mut().poll(cx)
            }
        })
        .await;
        stop_waker.clear();
    }
}

pub(crate) struct DhcpRuntimeState {
    interface_runtimes: PoisonLock<BTreeMap<NetIfId, Arc<DhcpInterfaceRuntime>>>,
    v4_dispatcher_started: AtomicBool,
    v6_dispatcher_started: AtomicBool,
}

impl DhcpRuntimeState {
    pub const fn new() -> Self {
        Self {
            interface_runtimes: PoisonLock::new(BTreeMap::new()),
            v4_dispatcher_started: AtomicBool::new(false),
            v6_dispatcher_started: AtomicBool::new(false),
        }
    }
}

pub(crate) fn runtime_state_for(runtime: NetRuntimeHandle) -> &'static DhcpRuntimeState {
    &runtime.context().dhcp
}

pub(crate) fn ensure_interface_runtime_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    config: NetworkConfig,
) -> Result<(), DhcpRuntimeError> {
    ensure_v4_dispatcher_task_in(runtime)?;
    ensure_v6_dispatcher_task_in(runtime)?;

    let interface_runtime = {
        let mut guard = runtime_state_for(runtime)
            .interface_runtimes
            .lock()
            .map_err(|_| DhcpRuntimeError::StatePoisoned)?;
        if let Some(existing) = guard.get(&if_id) {
            existing.change_activity(InterfaceActivity::Active);
            Arc::clone(existing)
        } else {
            let interface_runtime = Arc::new(DhcpInterfaceRuntime::new(runtime, if_id, config.mac));
            guard.insert(if_id, Arc::clone(&interface_runtime));
            interface_runtime
        }
    };

    if !interface_runtime.drive_started.swap(true, Ordering::AcqRel)
        && let Err(error) = crate::task::spawn_in_domain(
            dhcp_v4_drive_task(Arc::clone(&interface_runtime)),
            crate::task::TaskOptions::any(),
            crate::domain::DomainId::KERNEL,
        )
    {
        interface_runtime
            .drive_started
            .store(false, Ordering::Release);
        return Err(DhcpRuntimeError::Spawn(error));
    }

    if !interface_runtime
        .v6_drive_started
        .swap(true, Ordering::AcqRel)
        && let Err(error) = crate::task::spawn_in_domain(
            dhcp_v6_drive_task(Arc::clone(&interface_runtime)),
            crate::task::TaskOptions::any(),
            crate::domain::DomainId::KERNEL,
        )
    {
        interface_runtime
            .v6_drive_started
            .store(false, Ordering::Release);
        return Err(DhcpRuntimeError::Spawn(error));
    }

    Ok(())
}

pub(crate) fn unregister_interface_runtime_in(runtime: NetRuntimeHandle, if_id: NetIfId) {
    let removed = runtime_state_for(runtime)
        .interface_runtimes
        .lock()
        .ok()
        .and_then(|mut guard| {
            let interface = guard.remove(&if_id)?;
            interface.change_activity(InterfaceActivity::Removed);
            Some(interface)
        });
    if let Some(interface) = removed {
        interface.v4_stop_waker.wake();
        interface.v6_stop_waker.wake();
    }
}

fn interface_runtime_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
) -> Option<Arc<DhcpInterfaceRuntime>> {
    runtime_state_for(runtime)
        .interface_runtimes
        .lock()
        .ok()
        .and_then(|guard| guard.get(&if_id).cloned())
}

pub(crate) fn interface_v4_client_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
) -> Option<Arc<DhcpClient>> {
    interface_runtime_in(runtime, if_id).map(|runtime| Arc::clone(&runtime.v4))
}

pub(crate) fn interface_v6_client_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
) -> Option<Arc<DhcpV6Client>> {
    interface_runtime_in(runtime, if_id).map(|runtime| Arc::clone(&runtime.v6))
}

pub(crate) fn suspend_interface_in(runtime: NetRuntimeHandle, if_id: NetIfId) {
    if let Some(interface) = interface_runtime_in(runtime, if_id)
        && interface.change_activity(InterfaceActivity::Suspended)
    {
        interface.v4.release(None);
    }
}

pub(crate) fn restart_interface_runtime_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
) -> Result<(), DhcpRuntimeError> {
    ensure_v4_dispatcher_task_in(runtime)?;

    let Some(interface_runtime) = interface_runtime_in(runtime, if_id) else {
        return Err(DhcpRuntimeError::MissingInterface);
    };

    if !interface_runtime.change_activity(InterfaceActivity::Active) {
        return Err(DhcpRuntimeError::MissingInterface);
    }

    if !interface_runtime.drive_started.swap(true, Ordering::AcqRel)
        && let Err(error) = crate::task::spawn_in_domain(
            dhcp_v4_drive_task(Arc::clone(&interface_runtime)),
            crate::task::TaskOptions::any(),
            crate::domain::DomainId::KERNEL,
        )
    {
        interface_runtime
            .drive_started
            .store(false, Ordering::Release);
        return Err(DhcpRuntimeError::Spawn(error));
    }

    interface_runtime
        .v4
        .force_renew_or_restart(crate::task::current_tick());
    Ok(())
}

fn primary_interface_runtime_in(runtime: NetRuntimeHandle) -> Option<Arc<DhcpInterfaceRuntime>> {
    let state = runtime_state_for(runtime);
    let primary_if = crate::net::runtime::manager::primary_interface_in(runtime)?;
    let guard = state.interface_runtimes.lock().ok()?;
    guard
        .get(&primary_if)
        .filter(|interface| interface.is_active())
        .cloned()
}

/// Select both clients from one active owner. A later primary change must
/// not redirect the second half of a dual-stack command to another link.
pub(crate) fn primary_clients_in(
    runtime: NetRuntimeHandle,
) -> Option<(Arc<DhcpClient>, Arc<DhcpV6Client>)> {
    let owner = primary_interface_runtime_in(runtime)?;
    Some((Arc::clone(&owner.v4), Arc::clone(&owner.v6)))
}

pub(crate) fn primary_v4_client_in(runtime: NetRuntimeHandle) -> Option<Arc<DhcpClient>> {
    primary_interface_runtime_in(runtime).map(|runtime| Arc::clone(&runtime.v4))
}

pub(crate) fn request_primary_v4_discovery_in(runtime: NetRuntimeHandle) -> Option<DhcpLease> {
    let owner = primary_interface_runtime_in(runtime)?;
    let driving = owner.drive_started.load(Ordering::Acquire);
    let receiving = runtime_state_for(runtime)
        .v4_dispatcher_started
        .load(Ordering::Acquire);
    if !driving || !receiving {
        log::warn!(
            "[NET] DHCPv4 discovery not scheduled: if{} drive={} dispatcher={}",
            owner.if_id.0,
            driving,
            receiving
        );
    }
    owner.v4.request_discovery_or_offer(driving && receiving)
}

// A NIC registration can run in a driver domain. DHCP dispatchers run under
// the kernel's authority to bind the reserved DHCP client ports.
fn ensure_v4_dispatcher_task_in(runtime: NetRuntimeHandle) -> Result<(), DhcpRuntimeError> {
    if runtime_state_for(runtime)
        .v4_dispatcher_started
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
        && let Err(error) = crate::task::spawn_in_domain(
            dhcp_v4_dispatcher_task(runtime),
            crate::task::TaskOptions::any(),
            crate::domain::DomainId::KERNEL,
        )
    {
        runtime_state_for(runtime)
            .v4_dispatcher_started
            .store(false, Ordering::Release);
        return Err(DhcpRuntimeError::Spawn(error));
    }
    Ok(())
}

fn ensure_v6_dispatcher_task_in(runtime: NetRuntimeHandle) -> Result<(), DhcpRuntimeError> {
    if runtime_state_for(runtime)
        .v6_dispatcher_started
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
        && let Err(error) = crate::task::spawn_in_domain(
            dhcp_v6_dispatcher_task(runtime),
            crate::task::TaskOptions::any(),
            crate::domain::DomainId::KERNEL,
        )
    {
        runtime_state_for(runtime)
            .v6_dispatcher_started
            .store(false, Ordering::Release);
        return Err(DhcpRuntimeError::Spawn(error));
    }
    Ok(())
}

async fn dhcp_v4_drive_task(runtime: Arc<DhcpInterfaceRuntime>) {
    log::info!(
        "[NET] DHCPv4 interface task started: if{} mac={}",
        runtime.if_id.0,
        runtime.mac
    );

    runtime
        .until_removed(&runtime.v4_stop_waker, async {
            // LOOP_PROOF: mode=condition; reason=The interface owner can deactivate this worker and each IPv4 drive or suspended-state wait awaits an admitted timer.;
            while !runtime.is_removed() {
                if !runtime.is_active() {
                    if let Err(cause) = crate::task::sleep_ms(200).await {
                        log::error!("DHCP driver timer failed: {cause}");
                        break;
                    }
                    continue;
                }

                let now = crate::task::current_tick();
                if let Err(err) = runtime.v4.drive(now, 1000).await {
                    log::warn!(
                        "[NET] DHCPv4 interface drive failed: if{} err={}",
                        runtime.if_id.0,
                        err
                    );
                }
                if let Err(cause) = crate::task::sleep_ms(200).await {
                    log::error!("DHCP driver timer failed: {cause}");
                    break;
                }
            }
        })
        .await;

    runtime.drive_started.store(false, Ordering::Release);
}

async fn dhcp_v6_drive_task(runtime: Arc<DhcpInterfaceRuntime>) {
    log::info!(
        "[NET] DHCPv6 interface task started: if{} mac={}",
        runtime.if_id.0,
        runtime.mac
    );

    runtime
        .until_removed(&runtime.v6_stop_waker, async {
            // LOOP_PROOF: mode=condition; reason=The interface owner can deactivate this worker and each IPv6 iteration awaits an admitted timer or reports its failure.;
            while !runtime.is_removed() {
                if !runtime.is_active() {
                    if let Err(cause) = crate::task::sleep_ms(200).await {
                        log::error!("DHCP driver timer failed: {cause}");
                        break;
                    }
                    continue;
                }

                let now = crate::task::current_tick();
                if let Err(err) = runtime.v6.check_timeout(now) {
                    log::warn!(
                        "[NET] DHCPv6 interface check failed: if{} err={}",
                        runtime.if_id.0,
                        err
                    );
                }
                if let Err(cause) = crate::task::sleep_ms(1000).await {
                    log::error!("DHCPv6 driver timer failed: {cause}");
                    break;
                }
            }
        })
        .await;

    runtime.v6_drive_started.store(false, Ordering::Release);
}

async fn dhcp_v4_dispatcher_task(runtime: NetRuntimeHandle) {
    let socket = match crate::net::l4::udp::UdpEndpoint::bind_in(
        runtime,
        crate::net::types::InterfaceScope::Any,
        DHCP_CLIENT_PORT,
        None,
    ) {
        Ok(socket) => socket,
        Err(_) => {
            log::error!("[NET] DHCPv4 dispatcher failed to bind UDP port 68");
            runtime_state_for(runtime)
                .v4_dispatcher_started
                .store(false, Ordering::Release);
            return;
        }
    };

    log::info!("[NET] DHCPv4 dispatcher task started");

    // LOOP_PROOF: mode=event; reason=Each iteration awaits a datagram and socket closure ends the retained IPv4 dispatcher.;
    loop {
        match socket.recv().await {
            Ok((if_id, _src, _ttl, packet)) => {
                let crate::net::l4::udp::UdpPayload::Data(packet) = packet else {
                    continue;
                };
                let now = crate::task::current_tick();
                let process = interface_runtime_in(runtime, if_id)
                    .filter(|interface_runtime| {
                        interface_runtime.is_active()
                            && interface_runtime.v4.matches_response_payload(&packet)
                    })
                    .map(|interface_runtime| {
                        let result = interface_runtime.v4.process_response_payload(packet, now);
                        (interface_runtime, result)
                    });
                let Some((interface_runtime, result)) = process else {
                    continue;
                };

                match result {
                    Ok(DhcpResponseResult::Ack(result)) => {
                        let lease = result.lease;
                        log::info!(
                            "[NET] DHCPv4 ACK received: if{} mac={} ip={:?}",
                            interface_runtime.if_id.0,
                            interface_runtime.mac,
                            lease.ip_address
                        );
                        interface_runtime.v4.publish_ack(result);
                    }
                    Ok(DhcpResponseResult::Offer(lease)) => {
                        log::info!(
                            "[NET] DHCPv4 OFFER received: if{} mac={} ip={:?} server={:?}",
                            interface_runtime.if_id.0,
                            interface_runtime.mac,
                            lease.ip_address,
                            lease.server_ip
                        );
                    }
                    Ok(DhcpResponseResult::Nak) => {
                        log::warn!(
                            "[NET] DHCPv4 NAK received: if{} mac={}",
                            interface_runtime.if_id.0,
                            interface_runtime.mac
                        );
                    }
                    Err(err) => {
                        log::warn!(
                            "[NET] DHCPv4 response error: if{} mac={} err={}",
                            interface_runtime.if_id.0,
                            interface_runtime.mac,
                            err
                        );
                    }
                }
            }
            Err(error) => {
                log::warn!("[NET] DHCPv4 dispatcher receive failed: {error:?}");
                runtime_state_for(runtime)
                    .v4_dispatcher_started
                    .store(false, Ordering::Release);
                break;
            }
        }
    }
}

async fn dhcp_v6_dispatcher_task(runtime: NetRuntimeHandle) {
    let socket = match crate::net::l4::udp::UdpEndpoint::bind_in(
        runtime,
        crate::net::types::InterfaceScope::Any,
        DHCPV6_CLIENT_PORT,
        None,
    ) {
        Ok(socket) => socket,
        Err(_) => {
            log::error!("[NET] DHCPv6 dispatcher failed to bind UDP port 546");
            runtime_state_for(runtime)
                .v6_dispatcher_started
                .store(false, Ordering::Release);
            return;
        }
    };

    log::info!("[NET] DHCPv6 dispatcher task started");

    // LOOP_PROOF: mode=event; reason=Each iteration awaits a datagram and socket closure ends the retained IPv6 dispatcher.;
    loop {
        match socket.recv().await {
            Ok((if_id, src, _ttl, packet)) => {
                let crate::net::l4::udp::UdpPayload::Data(packet) = packet else {
                    continue;
                };
                let src_v6 = match src {
                    crate::net::l4::udp::UdpAddr::V6 { ip, .. } => ip,
                    _ => continue,
                };

                let Some(interface) =
                    interface_runtime_in(runtime, if_id).filter(|interface| interface.is_active())
                else {
                    continue;
                };
                if let Err(error) =
                    interface
                        .v6
                        .receive(packet, src_v6, crate::task::current_tick())
                {
                    log::debug!("[NET] DHCPv6 response ignored on if{}: {error}", if_id.0);
                }
            }
            Err(error) => {
                log::warn!("[NET] DHCPv6 dispatcher receive failed: {error:?}");
                runtime_state_for(runtime)
                    .v6_dispatcher_started
                    .store(false, Ordering::Release);
                break;
            }
        }
    }
}

#[cfg(test)]
#[test]
fn discover_command_coalesces_on_the_periodic_owner_and_only_reports_current_offers() {
    use super::v4::{
        DHCP_MAGIC_COOKIE, DHCP_MAX_MESSAGE_SIZE, DhcpHeader, DhcpMessageType, DhcpOperation,
        DhcpOption, DhcpState,
    };
    use crate::net::l4::test_support::packet_fixture_with_data;
    use crate::net::runtime::command::{ControlCommand, RuntimeCommand, new_command_channel_in};
    use crate::net::runtime::command_handler::{EventHandleResult, RuntimeCommandHandler};
    use crate::net::runtime::manager::{self, LinkState, PrimaryPreference};
    use core::task::{Context, Waker};
    use kernel_api::resource::net::PacketPayload;

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    manager::init_network_manager_in(runtime);
    let id = manager::register_interface_in(runtime, "discover", PrimaryPreference::Auto).unwrap();
    let config = NetworkConfig::default();
    manager::set_interface_config_in(runtime, id, config).unwrap();
    manager::set_interface_link_state_in(runtime, id, LinkState::Up).unwrap();
    let owner = Arc::new(DhcpInterfaceRuntime::new(runtime, id, config.mac));
    let registry = runtime_state_for(runtime);
    registry
        .interface_runtimes
        .lock()
        .ok()
        .expect("DHCP registry")
        .insert(id, Arc::clone(&owner));
    let client = &owner.v4;
    let request = || {
        let (reply, mut result) = new_command_channel_in(runtime);
        let command = RuntimeCommand::Control(ControlCommand::DhcpDiscover { reply });
        assert!(matches!(
            RuntimeCommandHandler::new().dispatch(runtime, command, None),
            EventHandleResult::Success
        ));
        let Poll::Ready(offer) =
            core::pin::Pin::new(&mut result).poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("snapshot must not wait for the drive or server");
        };
        offer
    };
    let due = || {
        // The ordinary four-second retry cannot have fired at this time.
        let mut tick = core::pin::pin!(client.check_timeout(1_200, 1_000));
        tick.as_mut().poll(&mut Context::from_waker(Waker::noop()))
    };
    let response = |kind: DhcpMessageType| {
        let mut bytes = [0; DhcpHeader::SIZE + 14];
        bytes[..3].copy_from_slice(&[DhcpOperation::Reply as u8, 1, 6]);
        bytes[4..8].copy_from_slice(&client.xid.load(Ordering::SeqCst).to_be_bytes());
        bytes[16..20].copy_from_slice(&[10, 0, 0, 8]);
        bytes[28..34].copy_from_slice(config.mac.as_bytes());
        let opts = &mut bytes[DhcpHeader::SIZE..];
        opts[..4].copy_from_slice(&DHCP_MAGIC_COOKIE);
        opts[4..].copy_from_slice(&[
            DhcpOption::MessageType as u8,
            1,
            kind as u8,
            DhcpOption::ServerIdentifier as u8,
            4,
            10,
            0,
            0,
            1,
            DhcpOption::End as u8,
        ]);
        let payload = PacketPayload::try_single(packet_fixture_with_data(&bytes)).unwrap();
        client.process_response_payload(payload, 1_200).unwrap()
    };

    // Model the owner between polls. Neither worker may be missing.
    client.xid.store(11, Ordering::SeqCst);
    *client.state.lock().unwrap() = DhcpState::Selecting;
    let mut bytes = [0; DHCP_MAX_MESSAGE_SIZE];
    client.build_discover(&mut bytes, 1_000).unwrap();
    assert!(request().is_none());
    assert_eq!(due(), Poll::Ready(false));
    owner.drive_started.store(true, Ordering::Release);
    assert!(request().is_none());
    assert_eq!(due(), Poll::Ready(false));
    registry
        .v4_dispatcher_started
        .store(true, Ordering::Release);
    assert!(request().is_none());
    assert!(request().is_none());
    assert_eq!(due(), Poll::Ready(true));
    client.build_discover(&mut bytes, 1_200).unwrap();
    assert_eq!(&bytes[4..8], &11u32.to_be_bytes());
    assert!(request().is_none());
    assert_eq!(due(), Poll::Ready(false));

    client.xid.store(22, Ordering::SeqCst);
    assert!(request().is_none());
    manager::set_interface_down_in(runtime, id).unwrap();
    manager::set_interface_up_in(runtime, id).unwrap();
    assert_eq!(due(), Poll::Ready(false));
    assert!(request().is_none());
    assert_eq!(due(), Poll::Ready(true));
    // An offer arriving before serialization wins over the selected retry.
    response(DhcpMessageType::Offer);
    assert!(client.build_discover(&mut bytes, 1_201).is_err());
    let snapshot = request().expect("current offer");
    assert_eq!(snapshot.server_ip, [10, 0, 0, 1]);
    assert_eq!(snapshot.offered_ip, [10, 0, 0, 8]);
    manager::set_interface_down_in(runtime, id).unwrap();
    manager::set_interface_up_in(runtime, id).unwrap();
    assert!(request().is_none());
    assert_eq!(due(), Poll::Ready(true));
    assert_eq!(client.state(), DhcpState::Init);

    *client.state.lock().unwrap() = DhcpState::Selecting;
    response(DhcpMessageType::Offer);
    *client.state.lock().unwrap() = DhcpState::Requesting;
    assert!(request().is_some());
    response(DhcpMessageType::Ack);
    let lease = client.lease().unwrap();
    assert_eq!(client.state(), DhcpState::Bound);
    for phase in [
        DhcpState::Bound,
        DhcpState::Renewing,
        DhcpState::Rebinding,
        DhcpState::Informing,
    ] {
        *client.state.lock().unwrap() = phase;
        assert!(request().is_none());
        assert_eq!(client.state(), phase);
        assert_eq!(client.lease(), Some(lease));
    }
    unregister_interface_runtime_in(runtime, id);
    assert!(request().is_none());
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn interface_status_distinguishes_dispatch_failure_from_the_live_dhcp_snapshot() {
    use crate::net::api::dhcp::{get_dhcp_state_in, try_get_dhcp_state_in};
    use crate::net::runtime::command::{ControlCommand, RuntimeCommand, new_command_channel_in};
    use crate::net::runtime::command_handler::{EventHandleResult, RuntimeCommandHandler};
    use core::pin::{Pin, pin};
    use core::task::{Context, Waker};

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    let if_id = NetIfId(7);
    let interface = Arc::new(DhcpInterfaceRuntime::new(runtime, if_id, MacAddress::ZERO));
    *interface.v4.state.lock().unwrap() = super::v4::DhcpState::Selecting;
    runtime_state_for(runtime)
        .interface_runtimes
        .lock()
        .ok()
        .expect("DHCP registry")
        .insert(if_id, interface);

    // A host process has no CurrentCpu to take the command. Neither API may
    // wait on an unsubmitted ticket, and the legacy read must not invent Init.
    let mut cx = Context::from_waker(Waker::noop());
    let mut checked = pin!(try_get_dhcp_state_in(runtime, if_id));
    assert_eq!(
        checked.as_mut().poll(&mut cx),
        Poll::Ready(Err("network event dispatch failed"))
    );
    let mut legacy = pin!(get_dhcp_state_in(runtime, if_id));
    let Poll::Ready(snapshot) = legacy.as_mut().poll(&mut cx) else {
        panic!("unsubmitted query must read the local snapshot");
    };
    assert_eq!(snapshot.v4_state, "Selecting");

    let (reply, mut result) = new_command_channel_in(runtime);
    let command = RuntimeCommand::Control(ControlCommand::GetDhcpState {
        if_id: Some(if_id.0),
        reply,
    });
    assert!(Pin::new(&mut result).poll(&mut cx).is_pending());
    assert!(matches!(
        RuntimeCommandHandler::new().dispatch(runtime, command, None),
        EventHandleResult::Success
    ));
    assert_eq!(Pin::new(&mut result).poll(&mut cx), Poll::Ready(snapshot));
    unregister_interface_runtime_in(runtime, if_id);
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn unsubmitted_dhcp_list_and_primary_match_the_worker_on_two_interfaces() {
    use super::v4::DhcpState;
    use crate::net::api::dhcp::{dhcp_state_in, list_dhcp_states_in};
    use crate::net::runtime::command::{ControlCommand, RuntimeCommand, new_command_channel_in};
    use crate::net::runtime::command_handler::{EventHandleResult, RuntimeCommandHandler};
    use crate::net::runtime::manager::{self, LinkState, PrimaryPreference};
    use core::pin::{Pin, pin};
    use core::task::{Context, Waker};

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    manager::init_network_manager_in(runtime);
    let register = |name, state| {
        let id = manager::register_interface_in(runtime, name, PrimaryPreference::Auto).unwrap();
        let config = NetworkConfig::default();
        manager::set_interface_config_in(runtime, id, config).unwrap();
        manager::set_interface_link_state_in(runtime, id, LinkState::Up).unwrap();
        let interface = Arc::new(DhcpInterfaceRuntime::new(runtime, id, config.mac));
        *interface.v4.state.lock().unwrap() = state;
        runtime_state_for(runtime)
            .interface_runtimes
            .lock()
            .ok()
            .expect("DHCP registry")
            .insert(id, interface);
        id
    };
    assert!(primary_clients_in(runtime).is_none());
    let first = register("query-a", DhcpState::Selecting);
    let (old_v4, old_v6) = primary_clients_in(runtime).unwrap();
    let primary = register("query-b", DhcpState::Requesting);
    manager::set_primary_interface_in(runtime, primary).unwrap();

    let first_owner = interface_runtime_in(runtime, first).unwrap();
    let primary_owner = interface_runtime_in(runtime, primary).unwrap();
    let (new_v4, new_v6) = primary_clients_in(runtime).unwrap();
    assert!(Arc::ptr_eq(&old_v4, &first_owner.v4));
    assert!(Arc::ptr_eq(&old_v6, &first_owner.v6));
    assert!(Arc::ptr_eq(&new_v4, &primary_owner.v4));
    assert!(Arc::ptr_eq(&new_v6, &primary_owner.v6));

    // There is no host CurrentCpu. Check real values before comparing each
    // unsubmitted query to the command handler on this same runtime.
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(states) = pin!(list_dhcp_states_in(runtime)).poll(&mut cx) else {
        panic!("unsubmitted list must not wait for a reply");
    };
    let Poll::Ready(selected) = pin!(dhcp_state_in(runtime)).poll(&mut cx) else {
        panic!("unsubmitted primary query must not wait for a reply");
    };
    assert_eq!(states.len(), 2);
    assert_eq!(selected.v4_state, "Requesting");
    assert!(
        states
            .iter()
            .any(|s| s.if_id == first.0 && s.state.v4_state == "Selecting")
    );
    assert!(
        states
            .iter()
            .any(|s| s.if_id == primary.0 && s.state == selected)
    );

    let dispatch = |command| {
        assert!(matches!(
            RuntimeCommandHandler::new().dispatch(runtime, RuntimeCommand::Control(command), None),
            EventHandleResult::Success
        ));
    };
    let (reply, mut result) = new_command_channel_in(runtime);
    dispatch(ControlCommand::ListDhcpStates { reply });
    assert_eq!(Pin::new(&mut result).poll(&mut cx), Poll::Ready(states));
    let (reply, mut result) = new_command_channel_in(runtime);
    dispatch(ControlCommand::GetDhcpState { if_id: None, reply });
    assert_eq!(Pin::new(&mut result).poll(&mut cx), Poll::Ready(selected));
    assert!(primary_owner.change_activity(InterfaceActivity::Suspended));
    assert!(primary_clients_in(runtime).is_none());
    unregister_interface_runtime_in(runtime, first);
    unregister_interface_runtime_in(runtime, primary);
}

#[cfg(test)]
#[test]
fn unregister_revokes_the_interface_and_releases_its_owner() {
    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    let if_id = NetIfId(1);
    let interface = Arc::new(DhcpInterfaceRuntime::new(runtime, if_id, MacAddress::ZERO));
    let in_flight = Arc::clone(&interface);
    let weak = Arc::downgrade(&interface);
    {
        let Ok(mut registry) = runtime_state_for(runtime).interface_runtimes.lock() else {
            panic!("DHCP registry is poisoned");
        };
        registry.insert(if_id, interface);
    }

    unregister_interface_runtime_in(runtime, if_id);
    assert!(interface_runtime_in(runtime, if_id).is_none());
    assert!(in_flight.is_removed());
    assert!(!in_flight.change_activity(InterfaceActivity::Active));
    drop(in_flight);
    assert!(weak.upgrade().is_none());
}
