// ============================================================================
// kernel/src/net/runtime/device/mod.rs - ランタイム / device モジュール
// ============================================================================
//! Shared network port runtime.
//!
//! This layer owns port registration, interface binding, TX admission, ISR-safe
//! event delivery, and the runtime object exposed to driver adapters.

extern crate alloc;

pub(crate) mod tx;
use tx::{NetPortTx, TX_SUBMISSION_BATCH, TxSubmissionOutcome};
pub(crate) use tx::{
    TX_FRAME_MAX_SEGMENTS, TxAdmissionCause, TxAdmissionError, TxBody, TxCompletionError, TxFrame,
    TxLeaseStats,
};

use crate::net::l2::ethernet::MacAddress as StackMacAddress;
use crate::net::l3::ipv4::Ipv4Config;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::context::{self, NetRuntimeContext, NetRuntimeGeneration, NetRuntimeId};
use crate::net::runtime::manager::{self, NetIfId};
use crate::net::runtime::stack::{self, NetworkConfig};
use crate::sync::atomic_waker::AtomicWaker;
use crate::sync::lockfree::MpmcRingBuffer;
use crate::sync::{PoisonLock, PoisonRwLock};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU8, Ordering};
use core::task::{Context, Poll};
use kernel_api::service::netdev::{
    MacAddress, NETDEV_FLAG_ADMIN_UP, NETDEV_FLAG_BOUND_PORT, NETDEV_FLAG_HEALTHY,
    NETDEV_FLAG_INTERRUPT_MODERATION, NETDEV_FLAG_LINK_UP, NETDEV_FLAG_PRIMARY, NetDeviceInfo,
    NetDevicePort, NetDriverEvent, NetLogLevel, NetPortId, NetPortRegistration,
    NetPortRuntimeCookie, NetPortRuntimeHandle, NetPortRuntimeOps, NetPortStats, NetTxMeta,
    PrimaryPortPolicy, ReceivedPacket, RxBuffer, RxLeaseError, RxSubmitError, TxDeviceOutcome,
    TxLeaseId, TxPacketSubmission,
};

const NET_DEVICE_EVENT_QUEUE_CAPACITY: usize = 256;

/// RX buffers of one port. Protocol state may retain received buffers up to
/// its own limits (IPv4 and IPv6 reassembly, TCP out-of-order segments and
/// socket receive queues); the pool covers all of them together with the
/// buffers a device keeps posted, so retention cannot starve reception.
const RX_RETENTION_SLOTS: usize = crate::net::l3::ipv4::FragmentReassembler::MAX_HELD_FRAGMENTS
    + crate::net::l3::ipv6::fragment::Ipv6FragmentReassembler::MAX_HELD_FRAGMENTS
    + crate::net::l4::tcp::ooo_queue::MAX_OOO_SLOTS
    + crate::net::l4::socket::RX_SOCKET_RETENTION_LIMIT;

fn runtime_context_for(runtime: NetRuntimeHandle) -> &'static NetRuntimeContext {
    runtime.context()
}

fn device_manager_in(runtime: NetRuntimeHandle) -> &'static PoisonRwLock<NetDeviceManager> {
    &runtime_context_for(runtime).device_manager
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetDeviceBinding {
    pub port_id: NetPortId,
    pub if_id: NetIfId,
}

pub struct NetEventSink {
    queue: MpmcRingBuffer<NetDriverEvent, NET_DEVICE_EVENT_QUEUE_CAPACITY>,
    waker: AtomicWaker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventWakeContext {
    Task,
    Interrupt,
}

impl NetEventSink {
    pub fn new() -> Self {
        Self {
            queue: MpmcRingBuffer::new(),
            waker: AtomicWaker::new(),
        }
    }

    fn try_boxed() -> Result<Box<Self>, &'static str> {
        Box::try_new(Self::new()).map_err(|_| "network event queue allocation failed")
    }

    fn push(&self, event: NetDriverEvent, context: EventWakeContext) -> bool {
        match self.queue.push(event) {
            Ok(()) => {
                match context {
                    EventWakeContext::Task => self.waker.wake(),
                    EventWakeContext::Interrupt => self.waker.wake_from_isr(),
                }
                true
            }
            Err(_) => false,
        }
    }

    pub fn pop(&self) -> Option<NetDriverEvent> {
        self.queue.pop()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn wake(&self) {
        self.waker.wake();
    }
}

#[derive(Clone, Copy)]
struct RuntimeHandleId {
    runtime_id: NetRuntimeId,
    generation: NetRuntimeGeneration,
}

impl RuntimeHandleId {
    fn from_context(context: &'static NetRuntimeContext) -> Option<Self> {
        Some(Self {
            runtime_id: context.id(),
            generation: context.generation(),
        })
    }

    fn from_cookie(cookie: NetPortRuntimeCookie) -> Option<Self> {
        let raw = u64::try_from(cookie.as_raw()).ok()?.checked_sub(1)?;
        let id = raw & u32::MAX as u64;
        let generation = raw >> 32;
        let generation = u32::try_from(generation).ok()?;
        Some(Self {
            runtime_id: NetRuntimeId(id),
            generation: NetRuntimeGeneration::from_raw(generation),
        })
    }

    fn into_cookie(self) -> Option<NetPortRuntimeCookie> {
        let id = u32::try_from(self.runtime_id.0).ok()? as u64;
        let raw = ((self.generation.raw() as u64) << 32) | id;
        NetPortRuntimeCookie::from_raw(usize::try_from(raw.checked_add(1)?).ok()?)
    }

    fn context(self) -> Option<&'static NetRuntimeContext> {
        context::runtime_with_generation(self.runtime_id, self.generation)
            .map(NetRuntimeHandle::context)
    }
}

fn runtime_context_from_cookie(
    cookie: NetPortRuntimeCookie,
) -> Result<&'static NetRuntimeContext, &'static str> {
    RuntimeHandleId::from_cookie(cookie)
        .and_then(RuntimeHandleId::context)
        .ok_or("network runtime cookie is not registered")
}

fn runtime_handle_for_port(
    context: &'static NetRuntimeContext,
    port_id: NetPortId,
) -> NetPortRuntimeHandle {
    NetPortRuntimeHandle::new(
        RuntimeHandleId::from_context(context)
            .and_then(RuntimeHandleId::into_cookie)
            .expect("runtime ids are stored as non-zero driver cookies"),
        port_id,
        &NET_PORT_RUNTIME_OPS,
    )
}

fn port_handle_for_callback(
    context: &'static NetRuntimeContext,
    port_id: NetPortId,
) -> Option<Arc<NetDeviceHandle>> {
    context
        .device_manager
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .bound_port(port_id)
        .cloned()
}

fn runtime_lease_rx_buffer(
    cookie: NetPortRuntimeCookie,
    port_id: NetPortId,
) -> Result<RxBuffer, RxLeaseError> {
    use crate::resource_registry::packet_pool::MempoolError;
    let context = runtime_context_from_cookie(cookie).map_err(|_| RxLeaseError::PortUnavailable)?;
    let handle = port_handle_for_callback(context, port_id).ok_or(RxLeaseError::PortUnavailable)?;
    if !handle.lifecycle().accepts_events() {
        return Err(RxLeaseError::PortUnavailable);
    }
    let packet = handle
        .rx_pool
        .alloc(kernel_api::resource::net::DEFAULT_PACKET_HEADROOM)
        .map_err(|cause| match cause {
            MempoolError::OutOfBuffers => RxLeaseError::PoolExhausted,
            _ => RxLeaseError::BufferUnavailable,
        })?;
    RxBuffer::try_from_empty_packet(packet).map_err(|_| RxLeaseError::BufferUnavailable)
}

fn runtime_submit_rx(
    cookie: NetPortRuntimeCookie,
    port_id: NetPortId,
    received: ReceivedPacket,
) -> Result<(), RxSubmitError> {
    let context =
        runtime_context_from_cookie(cookie).map_err(|_| RxSubmitError::PortUnavailable)?;
    let if_id = {
        let registry = context
            .device_manager
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let handle = registry
            .bound_port(port_id)
            .ok_or(RxSubmitError::PortUnavailable)?;
        if handle.lifecycle() != PortLifecycle::Running {
            return Err(RxSubmitError::PortStopped);
        }
        handle.binding.if_id
    };
    if !manager::is_interface_operational_in(context.handle(), if_id) {
        return Err(RxSubmitError::InterfaceDown);
    }
    super::bridge::enqueue_received_frame(context.handle(), if_id, received)
}

fn runtime_complete_tx_lease(
    cookie: NetPortRuntimeCookie,
    port_id: NetPortId,
    lease_id: TxLeaseId,
    outcome: TxDeviceOutcome,
) -> Result<(), &'static str> {
    let context = runtime_context_from_cookie(cookie)?;
    let handle = port_handle_for_callback(context, port_id).ok_or("device port not registered")?;
    // A stopping port retains its submitted leases for terminal callbacks.
    handle
        .tx
        .complete(lease_id, outcome)
        .map_err(TxCompletionError::as_str)
}

fn runtime_schedule_event(
    cookie: NetPortRuntimeCookie,
    port_id: NetPortId,
    event: NetDriverEvent,
) -> Result<(), &'static str> {
    let context = runtime_context_from_cookie(cookie)?;
    let handle = port_handle_for_callback(context, port_id).ok_or("device port not registered")?;
    let queued = match crate::cpu::CurrentCpu::acquire() {
        Some(current_cpu) if current_cpu.in_interrupt() => handle.enqueue_event_from_isr(event),
        Some(_) => handle.enqueue_event(event),
        None => return Err("CPU-local execution context unavailable"),
    };
    if queued {
        Ok(())
    } else {
        Err("port event queue full")
    }
}

fn runtime_update_link(
    cookie: NetPortRuntimeCookie,
    port_id: NetPortId,
    up: bool,
) -> Result<(), &'static str> {
    let context = runtime_context_from_cookie(cookie)?;
    let runtime = context.handle();
    let handle = port_handle_for_callback(context, port_id).ok_or("device port not registered")?;
    let if_id = handle.binding.if_id;
    let mut startup_link = handle
        .link_transition
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let link_state = if up {
        manager::LinkState::Up
    } else {
        manager::LinkState::Down
    };
    match handle.lifecycle() {
        PortLifecycle::Starting => {
            *startup_link = link_state;
            return Ok(());
        }
        PortLifecycle::Running => {}
        _ => return Err("device port is stopping"),
    }
    let previous_primary = manager::primary_interface_in(runtime);
    manager::set_interface_link_state_in(runtime, if_id, link_state)
        .map_err(|_| "failed to update interface link state")?;

    if up {
        if let Ok(Some(iface)) = manager::get_interface_in(runtime, if_id)
            && let Some(config) = iface.config
            && let Err(error) =
                crate::net::services::dhcp::ensure_interface_runtime_in(runtime, if_id, config)
        {
            log::warn!(
                target: "net::device",
                "DHCP runtime start failed for if{} after link-up: {}",
                if_id.0,
                error
            );
        }
        if let Err(error) = crate::net::services::dhcp::restart_interface_runtime_in(runtime, if_id)
        {
            log::warn!(
                target: "net::device",
                "DHCP runtime restart failed for if{} after link-up: {}",
                if_id.0,
                error
            );
        }
        let primary = manager::primary_interface_in(runtime);
        if primary == Some(if_id) {
            log::info!(
                target: "net::device",
                "[NET] link_up: port={} if{} role=primary",
                port_id.as_u64(),
                if_id.0
            );
        } else {
            log::info!(
                target: "net::device",
                "[NET] secondary_rejoined: port={} if{}",
                port_id.as_u64(),
                if_id.0
            );
        }
    } else {
        log::warn!(
            target: "net::device",
            "[NET] link_down: port={} if{}",
            port_id.as_u64(),
            if_id.0
        );
        handle_interface_departure_in(runtime, if_id, FailoverReason::LinkDown, previous_primary);
    }

    Ok(())
}

fn runtime_log(level: NetLogLevel, message: &str) {
    match level {
        NetLogLevel::Error => log::error!(target: "net::device", "{}", message),
        NetLogLevel::Warn => log::warn!(target: "net::device", "{}", message),
        NetLogLevel::Info => log::info!(target: "net::device", "{}", message),
        NetLogLevel::Debug => log::debug!(target: "net::device", "{}", message),
        NetLogLevel::Trace => log::trace!(target: "net::device", "{}", message),
    }
}

static NET_PORT_RUNTIME_OPS: NetPortRuntimeOps = NetPortRuntimeOps::new(
    runtime_lease_rx_buffer,
    runtime_submit_rx,
    runtime_complete_tx_lease,
    runtime_schedule_event,
    runtime_update_link,
    runtime_log,
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum PortLifecycle {
    Starting,
    Running,
    Stopping,
    StopFailed,
    Stopped,
}

impl PortLifecycle {
    fn accepts_events(self) -> bool {
        matches!(self, Self::Starting | Self::Running)
    }
}

pub struct NetDeviceHandle {
    driver: Box<dyn NetDevicePort>,
    binding: NetDeviceBinding,
    runtime: NetPortRuntimeHandle,
    tx: NetPortTx,
    rx_pool: crate::resource_registry::packet_pool::PacketPool,
    event_sink: Box<NetEventSink>,
    interrupt_moderation: bool,
    /// Driver calls hold it shared; stop holds it exclusively, so stop runs
    /// only after every submission and event call has returned.
    driver_gate: PoisonRwLock<()>,
    lifecycle: AtomicU8,
    link_transition: PoisonLock<manager::LinkState>,
}

impl NetDeviceHandle {
    fn new(
        driver: Box<dyn NetDevicePort>,
        binding: NetDeviceBinding,
        context: &'static NetRuntimeContext,
        startup_link: manager::LinkState,
    ) -> Result<Self, (Box<dyn NetDevicePort>, &'static str)> {
        let info = driver.info();
        let tx = match NetPortTx::new(
            usize::from(info.max_tx_segments.get()),
            usize::from(info.queue_pairs),
            tx::TxChecksumOffload::from_port_flags(info.flags),
        ) {
            Ok(tx) => tx,
            Err(_) => return Err((driver, "TX lease storage allocation failed")),
        };
        let rx_slots = RX_RETENTION_SLOTS + usize::from(driver.posted_rx_slots());
        let Some(rx_geometry) =
            crate::resource_registry::packet_pool::PacketPoolGeometry::rx(info.mtu, rx_slots)
        else {
            return Err((driver, "device MTU has no RX buffer geometry"));
        };
        let rx_pool = match crate::resource_registry::packet_pool::PacketPool::new(
            binding.port_id.as_u64() as u32,
            rx_geometry,
            &crate::cpu::snapshot(),
        ) {
            Ok(pool) => pool,
            Err(_) => return Err((driver, "RX buffer pool allocation failed")),
        };
        let event_sink = match NetEventSink::try_boxed() {
            Ok(sink) => sink,
            Err(cause) => return Err((driver, cause)),
        };
        Ok(Self {
            driver,
            runtime: runtime_handle_for_port(context, binding.port_id),
            binding,
            tx,
            rx_pool,
            event_sink,
            interrupt_moderation: info.flags & NETDEV_FLAG_INTERRUPT_MODERATION != 0,
            driver_gate: PoisonRwLock::new(()),
            lifecycle: AtomicU8::new(PortLifecycle::Starting as u8),
            link_transition: PoisonLock::new(startup_link),
        })
    }

    fn lifecycle(&self) -> PortLifecycle {
        match self.lifecycle.load(Ordering::Acquire) {
            x if x == PortLifecycle::Starting as u8 => PortLifecycle::Starting,
            x if x == PortLifecycle::Running as u8 => PortLifecycle::Running,
            x if x == PortLifecycle::Stopping as u8 => PortLifecycle::Stopping,
            x if x == PortLifecycle::StopFailed as u8 => PortLifecycle::StopFailed,
            _ => PortLifecycle::Stopped,
        }
    }

    fn publish_running(
        &self,
        runtime: NetRuntimeHandle,
        config: NetworkConfig,
    ) -> Result<(), &'static str> {
        let link = self
            .link_transition
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        manager::set_interface_link_state_in(runtime, self.binding.if_id, *link)
            .map_err(|_| "failed to publish initial network link state")?;
        self.lifecycle
            .store(PortLifecycle::Running as u8, Ordering::Release);
        self.event_sink.wake();
        let if_id = self.binding.if_id;
        if let Err(error) =
            crate::net::services::dhcp::ensure_interface_runtime_in(runtime, if_id, config)
        {
            log::warn!(target: "net::device", "DHCP interface runtime init failed for if{}: {error}", if_id.0);
        }
        Ok(())
    }

    /// Admit `frame` to this port's TX leases.
    ///
    /// # Errors
    /// Returns the unchanged frame with the reason it was not admitted.
    pub(crate) fn transmit(&self, frame: TxFrame, meta: NetTxMeta) -> Result<(), TxAdmissionError> {
        if self.lifecycle() != PortLifecycle::Running {
            return Err(TxAdmissionError::new(TxAdmissionCause::PortStopped, frame));
        }
        self.tx.admit(frame, meta)
    }

    pub(crate) fn tx_stats(&self) -> TxLeaseStats {
        self.tx.stats()
    }

    pub(crate) const fn max_tx_segments(&self) -> usize {
        self.tx.max_segments()
    }

    pub const fn binding(&self) -> NetDeviceBinding {
        self.binding
    }

    pub fn driver(&self) -> &dyn NetDevicePort {
        self.driver.as_ref()
    }

    fn info_in(&self, runtime: NetRuntimeHandle) -> NetDeviceInfo {
        let binding = self.binding();
        let mut info = self.driver.info();
        info.port_id = binding.port_id;
        info.if_id = Some(binding.if_id.0);
        info.flags |= NETDEV_FLAG_BOUND_PORT;
        // Registration flags are a boot-time snapshot, not current carrier state.
        info.flags &= !(NETDEV_FLAG_LINK_UP | NETDEV_FLAG_ADMIN_UP | NETDEV_FLAG_PRIMARY);
        if manager::primary_interface_in(runtime) == Some(binding.if_id) {
            info.flags |= NETDEV_FLAG_PRIMARY;
        }
        if let Ok(Some(interface)) = manager::get_interface_in(runtime, binding.if_id) {
            if self.lifecycle() == PortLifecycle::Running
                && interface.link_state == manager::LinkState::Up
            {
                info.flags |= NETDEV_FLAG_LINK_UP;
            }
            if matches!(
                interface.administrative_state,
                manager::AdministrativeState::Enabled
            ) {
                info.flags |= NETDEV_FLAG_ADMIN_UP;
            }
        }
        info
    }

    pub fn enqueue_event(&self, event: NetDriverEvent) -> bool {
        self.lifecycle().accepts_events() && self.event_sink.push(event, EventWakeContext::Task)
    }

    pub fn enqueue_event_from_isr(&self, event: NetDriverEvent) -> bool {
        self.lifecycle().accepts_events()
            && self.event_sink.push(event, EventWakeContext::Interrupt)
    }

    fn begin_shutdown(
        &self,
        previous: PortLifecycle,
    ) -> kernel_api::error::KapiResult<PortShutdown<'_>> {
        self.lifecycle
            .compare_exchange(
                previous as u8,
                PortLifecycle::Stopping as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|_| kernel_api::error::KapiError::Busy)?;
        self.tx.close_and_release_queued();
        self.event_sink.wake();
        Ok(PortShutdown(self))
    }
}

/// Owns one attempt to stop the device. The framework retains DMA regions
/// and driver code when the device cannot confirm quiescence.
struct PortShutdown<'a>(&'a NetDeviceHandle);

impl PortShutdown<'_> {
    fn finish(self) -> kernel_api::error::KapiResult<()> {
        let handle = self.0;
        let _driver_guard = handle
            .driver_gate
            .write()
            .unwrap_or_else(|error| error.into_inner());
        let result = handle.driver.stop();
        let state = if result.is_ok() {
            handle.tx.release_after_stop();
            PortLifecycle::Stopped
        } else {
            PortLifecycle::StopFailed
        };
        handle.lifecycle.store(state as u8, Ordering::Release);
        result
    }
}

fn with_port_handle_in<R>(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    f: impl FnOnce(&NetDeviceHandle) -> R,
) -> Option<R> {
    let handle = device_manager_in(runtime)
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .handles
        .get(&if_id)
        .cloned()?;
    Some(f(handle.as_ref()))
}

/// Start the port's TX and event workers. Each worker owns a handle to its
/// port until stop closes admission and wakes it. The driver adapter enters
/// its own domain at each device call while these workers stay kernel-owned.
fn start_port_workers(handle: &Arc<NetDeviceHandle>) -> Result<(), &'static str> {
    for queue in 0..handle.tx.queue_count() {
        crate::task::spawn_in_domain(
            tx_worker(Arc::clone(handle), queue),
            crate::task::TaskOptions::any(),
            crate::domain::DomainId::KERNEL,
        )
        .map_err(|_| "failed to spawn network TX worker")?;
    }
    crate::task::spawn_in_domain(
        event_worker(Arc::clone(handle)),
        crate::task::TaskOptions::any(),
        crate::domain::DomainId::KERNEL,
    )
    .map_err(|_| "failed to spawn network event worker")?;
    Ok(())
}

#[derive(Clone, Copy)]
enum DeviceQueueKind {
    Tx(usize),
    Event,
    PortStart,
}

/// Wait until the port has work of `kind` or stops admitting it.
struct DeviceQueueWaitFuture<'a> {
    handle: &'a NetDeviceHandle,
    kind: DeviceQueueKind,
}

impl DeviceQueueWaitFuture<'_> {
    fn ready(&self) -> bool {
        match self.handle.lifecycle() {
            PortLifecycle::Starting => false,
            PortLifecycle::Running => match self.kind {
                DeviceQueueKind::Tx(queue) => self.handle.tx.has_queued(queue),
                DeviceQueueKind::Event => !self.handle.event_sink.is_empty(),
                DeviceQueueKind::PortStart => true,
            },
            _ => true,
        }
    }
}

impl Future for DeviceQueueWaitFuture<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.ready() {
            return Poll::Ready(());
        }
        match self.kind {
            DeviceQueueKind::Tx(queue) => self.handle.tx.register_waker(queue, cx.waker()),
            DeviceQueueKind::Event | DeviceQueueKind::PortStart => {
                self.handle.event_sink.waker.register(cx.waker())
            }
        }
        if self.ready() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// Submit the leases of one TX queue of a port, in admission order.
async fn tx_worker(handle: Arc<NetDeviceHandle>, queue: usize) {
    // LOOP_PROOF: mode=event; reason=Each iteration offers at most one bounded lease batch, then awaits more work or yields at the batch limit.;
    loop {
        if !handle.lifecycle().accepts_events() {
            return;
        }
        let processed = {
            let _driver_guard = handle
                .driver_gate
                .read()
                .unwrap_or_else(|error| error.into_inner());
            handle.tx.submit_batch(queue, |lease_id, regions, meta| {
                if handle.lifecycle() != PortLifecycle::Running {
                    return TxSubmissionOutcome::PortStopping;
                }
                // SAFETY: consumed or frozen backing keeps the regions read-only.
                // The batch retains them through the driver call, even if a
                // completion arrives before the call returns.
                let result = match unsafe { TxPacketSubmission::new(lease_id, regions) } {
                    Some(submission) => handle.driver.submit_tx_chain(submission, meta),
                    None => Err("TX lease holds no descriptors"),
                };
                match result {
                    Ok(()) => TxSubmissionOutcome::Accepted,
                    Err(cause) => {
                        log::warn!(
                            target: "net::device",
                            "device port={} TX submission failed: {}",
                            handle.binding().port_id.as_u64(),
                            cause
                        );
                        TxSubmissionOutcome::Rejected
                    }
                }
            })
        };
        if processed == 0 {
            DeviceQueueWaitFuture {
                handle: &handle,
                kind: DeviceQueueKind::Tx(queue),
            }
            .await;
        } else if processed == TX_SUBMISSION_BATCH {
            crate::task::yield_now().await;
        }
    }
}

const ACTIVE_PORT_POLL_MS: u64 = 1;
const IDLE_PORT_POLL_MS: u64 = 50;
const PORT_EVENT_BATCH: usize = 32;
const BUSY_POLL_ROUNDS: usize = 8;

enum PortEventMode {
    Timed {
        interval_ms: u64,
        last_counts: Option<(u64, u64)>,
    },
    InterruptsArmed,
    BusyPolling,
    /// A transition can fail after updating only some hardware queues.
    RearmPending,
}

enum PortWork {
    Event(NetDriverEvent),
    AdaptivePoll,
}

fn poll_port(
    handle: &NetDeviceHandle,
    rounds: usize,
    last_counts: &mut Option<(u64, u64)>,
) -> Result<bool, &'static str> {
    let packet_counts = || {
        let stats = handle.driver.stats();
        (stats.rx_packets, stats.tx_packets)
    };
    let mut previous = last_counts.unwrap_or_else(packet_counts);
    let mut made_progress = false;
    for _ in 0..rounds {
        handle.driver.poll(handle.binding.if_id.0)?;
        let current = packet_counts();
        *last_counts = Some(current);
        if current == previous {
            break;
        }
        made_progress = true;
        previous = current;
    }
    Ok(made_progress)
}

fn rearm_port(handle: &NetDeviceHandle) -> Result<(), &'static str> {
    handle.driver.set_interrupts_enabled(true)?;
    // A completion may have arrived after the last empty poll, while
    // interrupts were still suppressed. Observe it with delivery armed.
    handle.driver.poll(handle.binding.if_id.0)
}

async fn event_worker(handle: Arc<NetDeviceHandle>) {
    use crate::task::{self, TimeoutResult};

    let mut mode = if handle.interrupt_moderation {
        PortEventMode::InterruptsArmed
    } else {
        PortEventMode::Timed {
            interval_ms: IDLE_PORT_POLL_MS,
            last_counts: None,
        }
    };
    let mut events = 0;
    let wait_for_event = || DeviceQueueWaitFuture {
        handle: &handle,
        kind: DeviceQueueKind::Event,
    };

    // LOOP_PROOF: mode=event; reason=The worker waits while idle and yields after each bounded polling turn under sustained work.;
    loop {
        match handle.lifecycle() {
            PortLifecycle::Starting => {
                DeviceQueueWaitFuture {
                    handle: &handle,
                    kind: DeviceQueueKind::PortStart,
                }
                .await;
                continue;
            }
            PortLifecycle::Running => {}
            _ => return,
        }

        let batch_full = events == PORT_EVENT_BATCH;
        let work = if batch_full {
            PortWork::AdaptivePoll
        } else if let Some(event) = handle.event_sink.pop() {
            if event == NetDriverEvent::Poll && matches!(mode, PortEventMode::Timed { .. }) {
                PortWork::AdaptivePoll
            } else {
                PortWork::Event(event)
            }
        } else {
            events = 0;
            let interval = match mode {
                PortEventMode::InterruptsArmed => {
                    wait_for_event().await;
                    continue;
                }
                PortEventMode::Timed { interval_ms, .. } => Some(interval_ms),
                PortEventMode::RearmPending => Some(ACTIVE_PORT_POLL_MS),
                PortEventMode::BusyPolling => None,
            };
            if let Some(interval_ms) = interval {
                let rearming = matches!(mode, PortEventMode::RearmPending);
                match task::with_timeout(wait_for_event(), interval_ms).await {
                    TimeoutResult::Completed(()) if !rearming => continue,
                    TimeoutResult::Completed(()) | TimeoutResult::TimedOut => {}
                    TimeoutResult::TimerFailed(error) => {
                        log::warn!(target: "net::device", "device port={} poll timer failed: {error}", handle.binding.port_id.as_u64());
                        if rearming {
                            task::yield_now().await;
                        } else {
                            wait_for_event().await;
                            continue;
                        }
                    }
                }
            }
            PortWork::AdaptivePoll
        };

        {
            let _driver_guard = handle
                .driver_gate
                .read()
                .unwrap_or_else(|error| error.into_inner());
            if handle.lifecycle() != PortLifecycle::Running {
                return;
            }
            let binding = handle.binding;
            let result = match work {
                PortWork::Event(event) => {
                    events += 1;
                    if let PortEventMode::Timed { interval_ms, .. } = &mut mode {
                        *interval_ms = ACTIVE_PORT_POLL_MS;
                    }
                    match event {
                        NetDriverEvent::Poll => handle.driver.poll(binding.if_id.0),
                        _ => handle.driver.handle_event(binding.if_id.0, event),
                    }
                }
                PortWork::AdaptivePoll => {
                    events = 0;
                    match mode {
                        PortEventMode::Timed {
                            ref mut interval_ms,
                            ref mut last_counts,
                        } => poll_port(&handle, 1, last_counts).map(|made_progress| {
                            *interval_ms = if made_progress {
                                ACTIVE_PORT_POLL_MS
                            } else {
                                IDLE_PORT_POLL_MS
                            };
                        }),
                        PortEventMode::RearmPending => {
                            rearm_port(&handle).map(|()| mode = PortEventMode::InterruptsArmed)
                        }
                        PortEventMode::InterruptsArmed | PortEventMode::BusyPolling => {
                            let start = if matches!(mode, PortEventMode::InterruptsArmed) {
                                handle.driver.set_interrupts_enabled(false)
                            } else {
                                Ok(())
                            };
                            if let Err(error) = start {
                                mode = PortEventMode::RearmPending;
                                Err(error)
                            } else {
                                mode = PortEventMode::BusyPolling;
                                let polled = poll_port(&handle, BUSY_POLL_ROUNDS, &mut None);
                                if matches!(polled, Ok(true)) {
                                    Ok(())
                                } else {
                                    mode = PortEventMode::RearmPending;
                                    let rearmed = rearm_port(&handle).map(|()| {
                                        mode = PortEventMode::InterruptsArmed;
                                    });
                                    polled.and(rearmed)
                                }
                            }
                        }
                    }
                }
            };
            if let Err(error) = result {
                log::warn!(target: "net::device", "device port={} event processing failed: {error}", binding.port_id.as_u64());
            }
        }
        if batch_full || (events == 0 && matches!(mode, PortEventMode::BusyPolling)) {
            task::yield_now().await;
        }
    }
}

enum PortRegistrationSlot {
    Reserved,
    Bound(Arc<NetDeviceHandle>),
}

#[derive(Default)]
pub struct NetDeviceManager {
    handles: BTreeMap<NetIfId, Arc<NetDeviceHandle>>,
    port_map: BTreeMap<NetPortId, PortRegistrationSlot>,
}

impl NetDeviceManager {
    pub const fn new() -> Self {
        Self {
            handles: BTreeMap::new(),
            port_map: BTreeMap::new(),
        }
    }

    fn bound_port(&self, port_id: NetPortId) -> Option<&Arc<NetDeviceHandle>> {
        match self.port_map.get(&port_id)? {
            PortRegistrationSlot::Reserved => None,
            PortRegistrationSlot::Bound(handle) => Some(handle),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailoverReason {
    LinkDown,
    Unregister,
}

impl FailoverReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::LinkDown => "link_down",
            Self::Unregister => "unregister",
        }
    }
}

fn handle_interface_departure_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    reason: FailoverReason,
    previous_primary: Option<NetIfId>,
) {
    crate::net::services::dhcp::suspend_interface_in(runtime, if_id);

    if previous_primary != Some(if_id) {
        return;
    }

    if let Some(new_if) = manager::primary_interface_in(runtime) {
        log::info!(
            target: "net::device",
            "[NET] primary_failover: old=if{} new=if{} reason={}",
            if_id.0,
            new_if.0,
            reason.as_str()
        );
    } else {
        log::warn!(
            target: "net::device",
            "[NET] primary_cleared: old=if{} reason={}",
            if_id.0,
            reason.as_str()
        );
    }
}

pub fn ensure_stack_initialized_in(runtime: NetRuntimeHandle) -> Result<(), &'static str> {
    runtime
        .context()
        .stack_initialized
        .try_call_once(|| {
            crate::net::runtime::transport::ensure_tcp_runtime_initialized_in(runtime).map_err(
                |error| {
                    log::warn!(target: "net::device", "TCP runtime init failed: {error:?}");
                    "network secure entropy unavailable"
                },
            )?;

            if let Err(error) = crate::net::datapath::mempool::init_net_mempool_in(runtime) {
                log::warn!(target: "net::device", "mempool init failed: {error}");
            }

            manager::init_network_manager_in(runtime);
            stack::init_in(runtime).map_err(|error| {
                log::warn!(target: "net::device", "per-CPU stack resource init failed: {error:?}");
                "network CPU resources unavailable"
            })?;
            crate::net::services::initialize_for_runtime(runtime);
            Ok(())
        })
        .map(|_| ())
}

pub fn is_initialized_in(runtime: NetRuntimeHandle) -> bool {
    runtime.context().stack_initialized.get().is_some()
}

fn rollback_interface_registration_in(runtime: NetRuntimeHandle, if_id: NetIfId) {
    crate::net::services::dhcp::unregister_interface_runtime_in(runtime, if_id);
    let _ = manager::unregister_interface_in(runtime, if_id);
    crate::net::runtime::bridge::remove_stack_glue_interface_in(runtime, if_id);
}

/// Registration failure distinguishes completed rollback from an interface
/// whose callbacks or DMA remain owned by the runtime for shutdown retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetPortRegistrationError {
    NotPublished(&'static str),
    /// Startup had side effects, followed by acknowledged shutdown/release.
    Released(&'static str),
    Retained {
        if_id: NetIfId,
        cause: &'static str,
        shutdown: kernel_api::error::KapiError,
    },
}

impl core::fmt::Display for NetPortRegistrationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotPublished(cause) | Self::Released(cause) => f.write_str(cause),
            Self::Retained {
                if_id,
                cause,
                shutdown,
            } => write!(f, "{cause}; if{} retained: {shutdown}", if_id.0),
        }
    }
}

fn finish_failed_registration(
    runtime: NetRuntimeHandle,
    handle: &Arc<NetDeviceHandle>,
    cause: &'static str,
) -> NetPortRegistrationError {
    let if_id = handle.binding.if_id;
    match unregister_port_handle(runtime, handle, PortLifecycle::Starting) {
        Ok(true) => NetPortRegistrationError::Released(cause),
        outcome => NetPortRegistrationError::Retained {
            if_id,
            cause,
            shutdown: match outcome {
                Err(cause) => cause,
                Ok(false) => kernel_api::error::KapiError::NotFound,
                Ok(true) => unreachable!(),
            },
        },
    }
}

const fn manager_primary_preference(policy: PrimaryPortPolicy) -> manager::PrimaryPreference {
    match policy {
        PrimaryPortPolicy::Prefer => manager::PrimaryPreference::Prefer,
        PrimaryPortPolicy::Auto => manager::PrimaryPreference::Auto,
        PrimaryPortPolicy::Never => manager::PrimaryPreference::Never,
    }
}

fn default_config_for_port(info: NetDeviceInfo) -> NetworkConfig {
    let mac_bytes = if info.mac == MacAddress::ZERO {
        MacAddress::from_octets(0x02, 0x00, 0x00, 0x00, 0x00, 0x01)
    } else {
        info.mac
    };
    let mac = StackMacAddress::new(*mac_bytes.as_bytes());

    NetworkConfig {
        mac,
        ipv4: Ipv4Config::default(),
        ipv6: Some(crate::net::l3::ipv6::Ipv6Config::default()),
        icmp_echo_enabled: true,
        icmp_redirect_enabled: false,
        icmpv6_redirect_enabled: false,
    }
}

pub fn register_port_in(
    runtime: NetRuntimeHandle,
    registration: NetPortRegistration,
) -> Result<NetIfId, NetPortRegistrationError> {
    register_port_with_policy_in(runtime, registration, ExistingPortPolicy::ReuseRunning)
}

/// A bridge receipt must refer to the driver this call actually registered.
pub(crate) fn register_owned_port_in(
    runtime: NetRuntimeHandle,
    registration: NetPortRegistration,
) -> Result<NetIfId, NetPortRegistrationError> {
    register_port_with_policy_in(runtime, registration, ExistingPortPolicy::RequireVacant)
}

enum ExistingPortPolicy {
    ReuseRunning,
    RequireVacant,
}

impl ExistingPortPolicy {
    fn resolve_running(self, if_id: NetIfId) -> Result<NetIfId, NetPortRegistrationError> {
        match self {
            Self::ReuseRunning => Ok(if_id),
            Self::RequireVacant => Err(NetPortRegistrationError::NotPublished(
                "network port already has an owner",
            )),
        }
    }
}

fn register_port_with_policy_in(
    runtime: NetRuntimeHandle,
    registration: NetPortRegistration,
    policy: ExistingPortPolicy,
) -> Result<NetIfId, NetPortRegistrationError> {
    use alloc::collections::btree_map::Entry;
    let NetPortRegistration {
        driver,
        info,
        primary_policy,
    } = registration;
    ensure_stack_initialized_in(runtime).map_err(NetPortRegistrationError::NotPublished)?;
    let preference = manager_primary_preference(primary_policy);
    let existing = {
        let mut registry = device_manager_in(runtime)
            .write()
            .unwrap_or_else(|e| e.into_inner());
        match registry.port_map.entry(info.port_id) {
            Entry::Vacant(slot) => {
                slot.insert(PortRegistrationSlot::Reserved);
                Ok(None)
            }
            Entry::Occupied(slot) => match slot.get() {
                PortRegistrationSlot::Bound(handle)
                    if handle.lifecycle() == PortLifecycle::Running =>
                {
                    policy.resolve_running(handle.binding.if_id).map(Some)
                }
                _ => Err(NetPortRegistrationError::NotPublished(
                    "network port is starting or stopping",
                )),
            },
        }
    };
    // Release the registry lock before dropping a rejected driver or updating preferences.
    if let Some(if_id) = existing? {
        manager::set_primary_preference_in(runtime, if_id, preference).map_err(|_| {
            NetPortRegistrationError::NotPublished("failed to update network interface preference")
        })?;
        return Ok(if_id);
    }

    let config = default_config_for_port(info);
    let initial_link = if info.flags & NETDEV_FLAG_LINK_UP != 0 {
        manager::LinkState::Up
    } else {
        manager::LinkState::Down
    };
    let handle = match prepare_port_registration(
        runtime,
        info.port_id,
        driver,
        preference,
        config,
        initial_link,
    ) {
        Ok(handle) => handle,
        Err(cause) => {
            device_manager_in(runtime)
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .port_map
                .remove(&info.port_id);
            return Err(NetPortRegistrationError::NotPublished(cause));
        }
    };
    let if_id = handle.binding.if_id;
    crate::net::runtime::bridge::register_stack_glue_interface_in(runtime, if_id);
    {
        let mut registry = device_manager_in(runtime)
            .write()
            .unwrap_or_else(|e| e.into_inner());
        registry.port_map.insert(
            info.port_id,
            PortRegistrationSlot::Bound(Arc::clone(&handle)),
        );
        registry.handles.insert(if_id, Arc::clone(&handle));
    }

    let startup = start_port_workers(&handle)
        .and_then(|()| handle.driver.start(handle.runtime))
        .and_then(|()| handle.publish_running(runtime, config));
    if let Err(cause) = startup {
        return Err(finish_failed_registration(runtime, &handle, cause));
    }

    Ok(if_id)
}

fn prepare_port_registration(
    runtime: NetRuntimeHandle,
    port_id: NetPortId,
    driver: Box<dyn NetDevicePort>,
    preference: manager::PrimaryPreference,
    config: NetworkConfig,
    initial_link: manager::LinkState,
) -> Result<Arc<NetDeviceHandle>, &'static str> {
    let if_id = manager::register_interface_in(runtime, driver.info().driver_name, preference)
        .map_err(|_| "failed to register network interface")?;
    let prepared = (|| {
        manager::set_interface_config_in(runtime, if_id, config)
            .map_err(|_| "failed to configure new network interface")?;
        let binding = NetDeviceBinding { port_id, if_id };
        let handle =
            NetDeviceHandle::new(driver, binding, runtime_context_for(runtime), initial_link)
                .map_err(|(_, cause)| cause)?;
        // Finish allocating the private owner before the first driver bind.
        let handle = Arc::try_new(handle).map_err(|_| "network port handle allocation failed")?;
        handle.driver.bind(if_id.0)?;
        Ok(handle)
    })();
    if prepared.is_err() {
        rollback_interface_registration_in(runtime, if_id);
    }
    prepared
}

pub fn unregister_port_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
) -> kernel_api::error::KapiResult<bool> {
    let handle = device_manager_in(runtime)
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .handles
        .get(&if_id)
        .cloned();
    let Some(handle) = handle else {
        return Ok(false);
    };
    match handle.lifecycle() {
        previous @ (PortLifecycle::Running | PortLifecycle::StopFailed) => {
            unregister_port_handle(runtime, &handle, previous)
        }
        _ => Err(kernel_api::error::KapiError::Busy),
    }
}

fn unregister_port_handle(
    runtime: NetRuntimeHandle,
    handle: &Arc<NetDeviceHandle>,
    previous: PortLifecycle,
) -> kernel_api::error::KapiResult<bool> {
    let shutdown = handle.begin_shutdown(previous)?;
    let if_id = handle.binding.if_id;
    {
        let _link = handle
            .link_transition
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let previous_primary = manager::primary_interface_in(runtime);
        let _ = manager::set_interface_link_state_in(runtime, if_id, manager::LinkState::Down);
        handle_interface_departure_in(runtime, if_id, FailoverReason::Unregister, previous_primary);
    }
    shutdown.finish()?;
    {
        let mut registry = device_manager_in(runtime)
            .write()
            .unwrap_or_else(|e| e.into_inner());
        registry.handles.remove(&if_id);
        registry.port_map.remove(&handle.binding.port_id);
    }
    rollback_interface_registration_in(runtime, if_id);
    Ok(true)
}

pub fn lookup_if_by_port_id_in(runtime: NetRuntimeHandle, port_id: NetPortId) -> Option<NetIfId> {
    device_manager_in(runtime)
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .bound_port(port_id)
        .filter(|handle| handle.lifecycle() != PortLifecycle::Starting)
        .map(|handle| handle.binding.if_id)
}

fn flags_with_port_stats(flags: u32, stats: Option<NetPortStats>) -> u32 {
    if stats.is_some_and(|s| s.initialized || s.rx_packets > 0 || s.tx_packets > 0) {
        flags | NETDEV_FLAG_HEALTHY
    } else {
        flags
    }
}

pub fn list_port_infos_in(runtime: NetRuntimeHandle) -> Vec<NetDeviceInfo> {
    let mut infos: Vec<_> = device_manager_in(runtime)
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .handles
        .values()
        .filter(|handle| handle.lifecycle() != PortLifecycle::Starting)
        .map(|handle| handle.info_in(runtime))
        .collect();

    // Sample stats after the registry snapshot, never taking the driver gate
    // under its lock. Interface IDs are not reused, so a departed port keeps
    // its snapshot flags without inheriting a replacement's stats.
    for info in &mut infos {
        let stats = info
            .if_id
            .and_then(|id| port_stats_for_interface_in(runtime, NetIfId(id)));
        info.flags = flags_with_port_stats(info.flags, stats);
    }
    infos
}

pub fn port_stats_in(runtime: NetRuntimeHandle, port_id: NetPortId) -> Option<NetPortStats> {
    let if_id = lookup_if_by_port_id_in(runtime, port_id)?;
    port_stats_for_interface_in(runtime, if_id)
}

pub fn port_stats_for_interface_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
) -> Option<NetPortStats> {
    with_port_handle_in(runtime, if_id, |handle| {
        // The handle pins the adapter, not the driver's borrowed instance.
        // Do not wait on stop or call the driver after admission closes.
        let Some(guard) = handle.driver_gate.try_read() else {
            return NetPortStats::default();
        };
        let _driver_guard = guard.unwrap_or_else(|error| error.into_inner());
        if !handle.lifecycle().accepts_events() {
            return NetPortStats::default();
        }
        handle.driver().stats()
    })
}

pub fn list_port_ids_in(runtime: NetRuntimeHandle) -> Vec<NetPortId> {
    device_manager_in(runtime)
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .handles
        .values()
        .filter(|handle| handle.lifecycle() != PortLifecycle::Starting)
        .map(|handle| handle.binding.port_id)
        .collect()
}

/// Admit `frame` to the port bound to `if_id`.
///
/// Success means the port holds the frame's regions until the driver's
/// completion; it does not report transmission.
///
/// # Errors
/// Returns the unchanged frame when the interface is down, no port is bound,
/// or the port rejects it.
pub(crate) fn transmit_frame_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    frame: TxFrame,
    meta: NetTxMeta,
) -> Result<(), TxAdmissionError> {
    if !manager::is_interface_operational_in(runtime, if_id) {
        return Err(TxAdmissionError::new(
            TxAdmissionCause::InterfaceDown,
            frame,
        ));
    }
    let manager = device_manager_in(runtime)
        .read()
        .unwrap_or_else(|e| e.into_inner());
    match manager.handles.get(&if_id) {
        Some(handle) => handle.transmit(frame, meta),
        None => Err(TxAdmissionError::new(
            TxAdmissionCause::PortUnavailable,
            frame,
        )),
    }
}

pub(crate) fn port_tx_stats_in(runtime: NetRuntimeHandle, if_id: NetIfId) -> Option<TxLeaseStats> {
    with_port_handle_in(runtime, if_id, NetDeviceHandle::tx_stats)
}

/// Descriptors a frame may use on the port bound to `if_id`.
pub(crate) fn port_max_tx_segments_in(runtime: NetRuntimeHandle, if_id: NetIfId) -> Option<usize> {
    device_manager_in(runtime)
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .handles
        .get(&if_id)
        .map(|handle| handle.max_tx_segments())
}

pub(crate) fn port_rx_pool_stats_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
) -> Option<crate::resource_registry::packet_pool::MempoolStats> {
    with_port_handle_in(runtime, if_id, |handle| handle.rx_pool.stats())
}

#[cfg(feature = "qemu-test-export")]
pub(crate) mod qemu_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn port_stats_can_only_add_health_to_snapshot_flags() {
        let base = NETDEV_FLAG_BOUND_PORT | NETDEV_FLAG_PRIMARY | NETDEV_FLAG_ADMIN_UP;
        let healthy = base | NETDEV_FLAG_HEALTHY;
        let idle = NetPortStats::default();
        for flags in [base, healthy] {
            assert_eq!(flags_with_port_stats(flags, None), flags);
            assert_eq!(flags_with_port_stats(flags, Some(idle)), flags);
        }
        for stats in [
            NetPortStats {
                initialized: true,
                ..idle
            },
            NetPortStats {
                rx_packets: 1,
                ..idle
            },
            NetPortStats {
                tx_packets: 1,
                ..idle
            },
        ] {
            assert_eq!(flags_with_port_stats(base, Some(stats)), healthy);
        }
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn stats_admission_closes_when_port_shutdown_begins() {
        assert!(PortLifecycle::Starting.accepts_events());
        assert!(PortLifecycle::Running.accepts_events());
        assert!(!PortLifecycle::Stopping.accepts_events());
        assert!(!PortLifecycle::StopFailed.accepts_events());
        assert!(!PortLifecycle::Stopped.accepts_events());
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn a_running_interface_is_reusable_but_not_a_new_bridge_receipt() {
        let if_id = NetIfId(7);
        assert_eq!(
            ExistingPortPolicy::ReuseRunning
                .resolve_running(if_id)
                .unwrap(),
            if_id
        );
        assert!(matches!(
            ExistingPortPolicy::RequireVacant.resolve_running(if_id),
            Err(NetPortRegistrationError::NotPublished(_))
        ));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn event_sink_from_isr_roundtrip_smoke() {
        let sink = NetEventSink::try_boxed().expect("event queue allocation");
        assert!(sink.is_empty());
        assert!(sink.push(
            NetDriverEvent::QueueWake { queue_index: 7 },
            EventWakeContext::Task,
        ));
        assert!(!sink.is_empty());
        assert_eq!(
            sink.pop(),
            Some(NetDriverEvent::QueueWake { queue_index: 7 })
        );
        assert!(sink.pop().is_none());
        assert!(sink.is_empty());
    }
}
