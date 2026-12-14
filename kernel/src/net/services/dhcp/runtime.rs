// ============================================================================
// kernel/src/net/services/dhcp/runtime.rs - サービス / DHCP / ランタイム
// ============================================================================

use super::v4::{DHCP_CLIENT_PORT, DhcpClient, DhcpResponseResult};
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

pub(crate) fn primary_v6_client_in(runtime: NetRuntimeHandle) -> Option<Arc<DhcpV6Client>> {
    primary_interface_runtime_in(runtime).map(|runtime| Arc::clone(&runtime.v6))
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

pub(crate) fn primary_v4_client_in(runtime: NetRuntimeHandle) -> Option<Arc<DhcpClient>> {
    primary_interface_runtime_in(runtime).map(|runtime| Arc::clone(&runtime.v4))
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
