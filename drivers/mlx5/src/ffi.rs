// ============================================================================
// drivers/mlx5/src/ffi.rs - ABI-Stable Driver Export
// ============================================================================
//!
//! FFI adapter for the NVIDIA/Mellanox ConnectX Family (mlx5) driver.
//!
//! Exports a C-compatible `DriverVTable` for dynamic loading.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cmp;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use exorust_sync::Mutex;
#[cfg(test)]
use kernel_api::abi::driver::{
    AbiBlockDeviceRegistration, AbiDmaAllocation, AbiDmaRequest, AbiDmaResponse, AbiDmaStatus,
    AbiMmioGrant, AbiNvmeNamespaceRegistration, KernelApiV4,
};
use kernel_api::abi::driver::{
    AbiError, AbiNetDriverEvent, AbiNetDriverEventKind, AbiNetPortInfo, AbiNetPortOps,
    AbiNetPortRegistration, AbiNetPortRuntime, AbiNetPortStats, AbiNetRxFrameLayout, AbiNetRxMeta,
    AbiNetTxMeta, AbiNetTxSubmission, AbiTxDeviceOutcome, CpuRxLease, DriverContext, PostedRxLease,
};
use kernel_api::driver::{AsyncDriver, DriverType, DriverVersion};
use kernel_api::service::netdev::{
    NET_RX_FLAG_IP_CSUM_VERIFIED, NET_RX_FLAG_L4_CSUM_VERIFIED, NETDEV_FLAG_HEALTHY,
    NETDEV_FLAG_INTERRUPT_MODERATION, NETDEV_FLAG_LINK_UP, NETDEV_FLAG_RX_CSUM_OFFLOAD,
    NETDEV_FLAG_TX_CSUM_OFFLOAD, TxLeaseId,
};

use crate::bootstrap::{
    BootstrapAllocationCause, BootstrapDmaInventory, BootstrapDmaPlan, BootstrapRetirementFailure,
    Mlx5BootstrapConfig, Mlx5PciIdentity, Mlx5QueueProfile,
};
use crate::defs::{CqeOpcode, MLX5_WQ_DEPTH};
use crate::device::Mlx5Device;
use crate::error::Mlx5Error;
use crate::wq::TxOptions;

// ============================================================================
// External Kernel API Access
// ============================================================================

#[cfg(test)]
extern "C" fn test_kernel_log(_level: u32, _msg_ptr: *const u8, _msg_len: usize) {}

#[cfg(test)]
unsafe extern "C" fn test_kernel_dma_allocate(
    _size: usize,
    _device_id: u64,
    _direction: u8,
    _out: *mut AbiDmaAllocation,
) -> i32 {
    AbiError::NotSupported as i32
}

#[cfg(test)]
unsafe extern "C" fn test_kernel_dma_command(
    _lease_id: u64,
    _request: *const AbiDmaRequest,
    _out: *mut AbiDmaResponse,
) -> i32 {
    AbiDmaStatus::NotSupported as i32
}

#[cfg(test)]
unsafe extern "C" fn test_kernel_dma_read(
    _lease_id: u64,
    _context: *mut u8,
    _visitor: unsafe extern "C" fn(*mut u8, *const u8, usize),
) -> i32 {
    AbiDmaStatus::NotSupported as i32
}

#[cfg(test)]
unsafe extern "C" fn test_kernel_dma_write(
    _lease_id: u64,
    _context: *mut u8,
    _visitor: unsafe extern "C" fn(*mut u8, *mut u8, usize),
) -> i32 {
    AbiDmaStatus::NotSupported as i32
}

#[cfg(test)]
unsafe extern "C" fn test_kernel_mmio_acquire(
    _device: u64,
    _bar: u8,
    _aperture: u8,
    _offset: usize,
    _length: usize,
    _out: *mut AbiMmioGrant,
) -> i32 {
    kernel_api::mmio::MmioAcquireError::Unavailable.into_abi()
}

#[cfg(test)]
unsafe extern "C" fn test_kernel_mmio_release(_identity: u64) {}

#[cfg(test)]
extern "C" fn test_kernel_irq_bind(_irq: u32, _cookie: u64) -> i32 {
    0
}

#[cfg(test)]
extern "C" fn test_kernel_irq_unbind(_irq: u32) -> i32 {
    0
}

#[cfg(test)]
extern "C" fn test_kernel_register_block_device(
    _reg: *const AbiBlockDeviceRegistration,
    _out: *mut u64,
) -> i32 {
    -1
}

#[cfg(test)]
extern "C" fn test_kernel_unregister_block_device(_handle: u64) -> i32 {
    0
}

#[cfg(test)]
extern "C" fn test_kernel_register_nvme_namespace(
    _reg: *const AbiNvmeNamespaceRegistration,
    _out: *mut u64,
) -> i32 {
    -1
}

#[cfg(test)]
extern "C" fn test_kernel_unregister_nvme_namespace(_handle: u64) -> i32 {
    0
}

#[cfg(test)]
extern "C" fn test_kernel_register_netdev_port(
    _reg: *const AbiNetPortRegistration,
    _out: *mut u64,
) -> i32 {
    -1
}

#[cfg(test)]
extern "C" fn test_kernel_unregister_netdev_port(_handle: u64) -> i32 {
    0
}

#[cfg(test)]
extern "C" fn test_kernel_current_domain_id() -> u64 {
    0
}

#[cfg(test)]
unsafe extern "C-unwind" fn test_kernel_exchange_create(
    _init: *mut core::ffi::c_void,
    _id: *mut u64,
) -> i32 {
    AbiError::NotSupported as i32
}

#[cfg(test)]
unsafe extern "C-unwind" fn test_kernel_exchange_visit(
    _id: u64,
    _visit: *mut core::ffi::c_void,
) -> i32 {
    AbiError::NotSupported as i32
}

#[cfg(test)]
unsafe extern "C-unwind" fn test_kernel_exchange_release(_id: u64) {}

#[cfg(test)]
extern "C" fn test_kernel_ipc_create_channel_raw(
    _receiver: u64,
    _out_sender: *mut u64,
    _out_receiver: *mut u64,
) -> i32 {
    AbiError::NotSupported as i32
}

#[cfg(test)]
extern "C" fn test_kernel_ipc_close_raw(_handle: u64) -> i32 {
    AbiError::NotSupported as i32
}

#[cfg(test)]
unsafe extern "C" fn test_kernel_ipc_send(_handle: u64, _slot: *mut core::ffi::c_void) -> i32 {
    AbiError::NotSupported as i32
}

#[cfg(test)]
unsafe extern "C" fn test_kernel_ipc_recv(_handle: u64, _slot: *mut core::ffi::c_void) -> i32 {
    AbiError::NotSupported as i32
}

#[cfg(test)]
#[unsafe(no_mangle)]
pub static __exorust_kernel_services: KernelApiV4 = KernelApiV4 {
    abi_version: kernel_api::abi::driver::KERNEL_API_ABI_VERSION,
    abi_size: core::mem::size_of::<KernelApiV4>() as u64,
    task_waker_abi: kernel_api::abi::driver::TASK_WAKER_ABI,
    log: test_kernel_log,
    spawn: test_kernel_spawn,
    timer_register: test_kernel_timer_register,
    time_snapshot: test_kernel_time_snapshot,
    timer_statistics: test_kernel_timer_statistics,
    current_tick: test_kernel_current_tick,
    current_task_id: test_kernel_current_domain_id,
    dma_allocate: test_kernel_dma_allocate,
    dma_command: test_kernel_dma_command,
    dma_read: test_kernel_dma_read,
    dma_write: test_kernel_dma_write,
    mmio_acquire: test_kernel_mmio_acquire,
    mmio_release: test_kernel_mmio_release,
    pci_config_read: rejected_pci_read,
    irq_bind: test_kernel_irq_bind,
    irq_unbind: test_kernel_irq_unbind,
    heap_alloc: None,
    heap_dealloc: None,
    report_cell_panic: None,
    current_domain_id: test_kernel_current_domain_id,
    exchange_create: test_kernel_exchange_create,
    exchange_visit: test_kernel_exchange_visit,
    exchange_release: test_kernel_exchange_release,
    ipc_create_channel_raw: test_kernel_ipc_create_channel_raw,
    ipc_close_raw: test_kernel_ipc_close_raw,
    ipc_send: test_kernel_ipc_send,
    ipc_recv: test_kernel_ipc_recv,
    register_block_device: test_kernel_register_block_device,
    unregister_block_device: test_kernel_unregister_block_device,
    register_nvme_namespace: test_kernel_register_nvme_namespace,
    unregister_nvme_namespace: test_kernel_unregister_nvme_namespace,
    register_netdev_port: test_kernel_register_netdev_port,
    unregister_netdev_port: test_kernel_unregister_netdev_port,
    reserved: [0; 2],
    enable_msix_raw: None,
    disable_msix_raw: None,
    balloon_page_reserve: rejected_balloon_page_reserve,
    balloon_page_command: rejected_balloon_page_command,
};

#[cfg(test)]
unsafe extern "C" fn rejected_balloon_page_reserve(
    _device: u64,
    _out: *mut kernel_api::balloon::AbiBalloonPage,
) -> i32 {
    kernel_api::balloon::BalloonPageError::Unavailable as i32
}
#[cfg(test)]
unsafe extern "C" fn rejected_balloon_page_command(
    _lease: u64,
    _command: u8,
    _device: u64,
    _generation: u64,
) -> i32 {
    kernel_api::balloon::BalloonPageError::Unavailable as i32
}

#[cfg(test)]
unsafe extern "C" fn rejected_pci_read(_device: u64, _out: *mut u8) -> i32 {
    AbiError::NotSupported as i32
}

#[cfg(test)]
unsafe extern "C" fn test_kernel_spawn(
    future: *mut kernel_api::abi::driver::AbiTaskFuture,
    _options: *const kernel_api::abi::driver::AbiTaskOptions,
) -> kernel_api::abi::driver::AbiTaskSpawnResult {
    // SAFETY: the fixture receives the importer's uniquely borrowed capsule.
    drop(unsafe { (&mut *future).take() });
    kernel_api::abi::driver::AbiTaskSpawnResult::from_result(Err(
        kernel_api::resource::task::SpawnError::SchedulerUnavailable,
    ))
}

#[cfg(test)]
unsafe extern "C" fn test_kernel_timer_register(
    _schedule: *const kernel_api::abi::driver::AbiTimerSchedule,
) -> kernel_api::abi::driver::AbiTimerAdmission {
    kernel_api::abi::driver::AbiTimerAdmission::from_result(Err(
        kernel_api::service::time::TimerError::ServiceUnavailable,
    ))
}

#[cfg(test)]
extern "C" fn test_kernel_time_snapshot() -> kernel_api::abi::driver::AbiTimeSnapshot {
    kernel_api::abi::driver::AbiTimeSnapshot {
        available: 0,
        tick_ms: 0,
        uptime_ns: 0,
        unix_seconds: 0,
        unix_ms: 0,
    }
}

#[cfg(test)]
extern "C" fn test_kernel_current_tick() -> u64 {
    0
}

#[cfg(test)]
extern "C" fn test_kernel_timer_statistics() -> kernel_api::abi::driver::AbiTimerStatistics {
    kernel_api::abi::driver::AbiTimerStatistics {
        active_timers: 0,
        total_fired: 0,
        notifications: 0,
        due_timers: 0,
    }
}

// ============================================================================
// Unpublished DMA retirement
// ============================================================================

// ============================================================================
// Driver State
// ============================================================================

const MLX5_POLL_BATCH: u32 = 64;
const MLX5_POLL_INTERVAL_MS: u64 = 1;

// Sleeping workers can outlive a slot and its replacement. Never recycle a
// generation, including across a failed start or a fresh probe in this cell.
static NEXT_POLL_GENERATION: AtomicU64 = AtomicU64::new(1);

fn claim_poll_generation(next: &AtomicU64) -> Result<u64, AbiError> {
    next.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        value.checked_add(1)
    })
    .map_err(|_| AbiError::ResourceExhausted)
}

enum BootstrapDmaRetention {
    Unpublished(BootstrapDmaInventory),
    UnmapFailed(BootstrapRetirementFailure),
    Released,
}

/// Each attempt resumes the retained allocation's final unmap progress. Active
/// device allocations are outside this unpublished bootstrap inventory.
fn retire_bootstrap_dma(
    retention: &mut BootstrapDmaRetention,
) -> Result<(), kernel_api::error::KapiError> {
    let result = match core::mem::replace(retention, BootstrapDmaRetention::Released) {
        BootstrapDmaRetention::Unpublished(inventory) => inventory.close(),
        BootstrapDmaRetention::UnmapFailed(failure) => failure.retry_close(),
        BootstrapDmaRetention::Released => return Ok(()),
    };
    if let Err(failure) = result {
        log::warn!(target: "mlx5", "DMA close retained: {:?}, released={} retained={}",
            failure.cause(), failure.released_count(), failure.retained_count());
        *retention = BootstrapDmaRetention::UnmapFailed(failure);
        return Err(kernel_api::error::KapiError::IoError);
    }
    Ok(())
}

/// Allocation failed before command/ring publication. This claim retains the
/// original acquisition cause and every successfully acquired DMA capability.
struct Mlx5AcquisitionFailure {
    cause: BootstrapAllocationCause,
    dma: BootstrapDmaRetention,
    device: Option<Mlx5Device>,
}

impl Mlx5AcquisitionFailure {
    fn close(&mut self) -> Result<(), kernel_api::error::KapiError> {
        log::warn!(target: "mlx5", "Retiring failed acquisition: {:?}", self.cause);
        retire_bootstrap_dma(&mut self.dma)?;
        // No hardware publication occurred; DMA retirement precedes release
        // of the device's retained register owner.
        drop(self.device.take());
        Ok(())
    }
}

struct Mlx5StandaloneState {
    lifecycle: Mlx5Lifecycle,
    device: Mlx5Device,
    dma: BootstrapDmaRetention,
    registration_handle: Option<u64>,
    runtime: Option<AbiNetPortRuntime>,
    poll_generation: u64,
    poll_task: Option<kernel_api::resource::task::TaskId>,
    poll_failure: Option<kernel_api::service::time::TimerError>,
    interrupts_enabled: bool,
    next_sq: AtomicU32,
    next_rq: usize,
    last_link_up: bool,
    tx_packets: u64,
    rx_packets: u64,
    tx_errors: u64,
    rx_errors: u64,
    tx_slots: Vec<Vec<Option<TxLeaseRecord>>>,
    rx_slots: Vec<Vec<Option<RxLeaseRecord>>>,
    poll_scratch: Vec<crate::cq::CqeInfo>,
}

/// A stop retry retains CPU ownership after hardware quiescence; it never
/// repeats a completion claim or posts that storage back to a stopped queue.
enum RxLeaseRecord {
    Posted(PostedRxLease),
    Returning(CpuRxLease),
}

enum Mlx5Lifecycle {
    Running,
    StartupFailed(Mlx5Error),
    /// New packet operations are rejected while the retained owner finalizes.
    StopRequested,
    DeviceStopped,
}

// The finalizing future owns the resource state outside this lock. The slot
// retains its claim so another probe cannot reacquire the same function.
enum Mlx5Slot {
    Vacant,
    Live(Mlx5StandaloneState),
    AcquisitionFailed(Mlx5AcquisitionFailure),
    Finalizing,
}

struct TxLeaseRecord {
    lease: TxLeaseId,
    counter: u16,
    completion: Option<AbiTxDeviceOutcome>,
}

static MLX5_STANDALONE_STATE: Mutex<Mlx5Slot> = Mutex::new(Mlx5Slot::Vacant);

fn fallback_mac() -> [u8; 6] {
    [0x02, 0x00, 0x5E, 0x00, 0x53, 0x01]
}

fn reported_mac(device: &Mlx5Device) -> [u8; 6] {
    let mac = device
        .port(0)
        .map(|port| port.mac_bytes())
        .unwrap_or_else(fallback_mac);
    if mac == [0; 6] { fallback_mac() } else { mac }
}

fn port_flags(device: &Mlx5Device) -> u32 {
    let mut flags = NETDEV_FLAG_HEALTHY | NETDEV_FLAG_INTERRUPT_MODERATION;
    if device
        .port(0)
        .map(|port| port.is_link_up())
        .unwrap_or(false)
    {
        flags |= NETDEV_FLAG_LINK_UP;
    }
    flags | checksum_offload_flags(device.hca_caps())
}

fn checksum_offload_flags(caps: Option<&crate::defs::HcaCaps>) -> u32 {
    if caps.is_some_and(|caps| caps.csum_cap) {
        NETDEV_FLAG_TX_CSUM_OFFLOAD | NETDEV_FLAG_RX_CSUM_OFFLOAD
    } else {
        0
    }
}

fn tx_options_for_metadata(
    segments: kernel_api::abi::driver::AbiNetTxSegments<'_>,
    meta: AbiNetTxMeta,
    checksum_capable: bool,
    total_len: usize,
) -> Result<TxOptions, AbiError> {
    if meta.gso_type != 0 || meta.gso_size != 0 {
        return Err(AbiError::NotSupported);
    }
    let checksum_requested = meta.checksum_start != 0 || meta.checksum_offset != 0;
    if checksum_requested != (meta.checksum_start != 0 && meta.checksum_offset != 0) {
        return Err(AbiError::InvalidParam);
    }
    if !checksum_requested {
        return Ok(TxOptions {
            vlan_tag: if meta.has_vlan_tag { meta.vlan_tag } else { 0 },
            ..TxOptions::default()
        });
    }
    if !checksum_capable {
        return Err(AbiError::NotSupported);
    }
    let checksum_start = usize::from(meta.checksum_start);
    let checksum_end = checksum_start
        .checked_add(usize::from(meta.checksum_offset))
        .and_then(|offset| offset.checked_add(2))
        .ok_or(AbiError::InvalidParam)?;
    if checksum_end > total_len {
        return Err(AbiError::InvalidParam);
    }

    let first = segments.first();
    if first.len().get() < 14 {
        return Err(AbiError::NotSupported);
    }
    // SAFETY: the host retains initialized immutable packet bytes for the
    // synchronous submission callback and the descriptor is validated above.
    let first_bytes = unsafe { core::slice::from_raw_parts(first.cpu_ptr(), first.len().get()) };
    let ether_type = u16::from_be_bytes([first_bytes[12], first_bytes[13]]);
    let l3_cs = match ether_type {
        0x0800 => {
            if first_bytes.len() < 20 {
                return Err(AbiError::NotSupported);
            }
            let ihl = usize::from(first_bytes[14] & 0x0f) * 4;
            if ihl < 20 || checksum_start != 14 + ihl {
                return Err(AbiError::InvalidParam);
            }
            true
        }
        0x86dd => {
            if checksum_start != 54 {
                return Err(AbiError::NotSupported);
            }
            false
        }
        _ => return Err(AbiError::NotSupported),
    };
    Ok(TxOptions {
        l3_cs,
        l4_cs: true,
        vlan_tag: if meta.has_vlan_tag { meta.vlan_tag } else { 0 },
        ..TxOptions::default()
    })
}

struct StandalonePacketTables {
    tx_slots: Vec<Vec<Option<TxLeaseRecord>>>,
    rx_slots: Vec<Vec<Option<RxLeaseRecord>>>,
    poll_scratch: Vec<crate::cq::CqeInfo>,
}

impl StandalonePacketTables {
    fn prepare(plan: &BootstrapDmaPlan) -> Result<Self, Mlx5Error> {
        use crate::bootstrap::BootstrapQueueKind as Kind;

        fn rings<T>(count: u16, depth: usize) -> Result<Vec<Vec<Option<T>>>, Mlx5Error> {
            let mut queues = Vec::new();
            queues
                .try_reserve_exact(usize::from(count))
                .map_err(|_| Mlx5Error::OutOfMemory)?;
            // LOOP_PROOF: mode=bounded; reason=The validated plan bounds the number of queues.;
            for _ in 0..count {
                let mut slots = Vec::new();
                slots
                    .try_reserve_exact(depth)
                    .map_err(|_| Mlx5Error::OutOfMemory)?;
                slots.resize_with(depth, || None);
                queues.push(slots);
            }
            Ok(queues)
        }

        // Bootstrap creates every planned queue or fails. TX tracks a fixed
        // lease window; RX needs one slot per entry in the planned RQ.
        let rx_depth = 1usize
            .checked_shl(u32::from(plan.ring_log_size(Kind::Receive)))
            .ok_or(Mlx5Error::NotSupported)?;
        let tx_slots = rings(plan.queue_count(Kind::Send), MLX5_WQ_DEPTH as usize)?;
        let rx_slots = rings(plan.queue_count(Kind::Receive), rx_depth)?;
        let mut poll_scratch = Vec::new();
        poll_scratch
            .try_reserve_exact(MLX5_POLL_BATCH as usize)
            .map_err(|_| Mlx5Error::OutOfMemory)?;
        Ok(Self {
            tx_slots,
            rx_slots,
            poll_scratch,
        })
    }
}

fn lease_runtime_rx_buffer(runtime: AbiNetPortRuntime) -> Result<CpuRxLease, AbiError> {
    // SAFETY: start retains the host's callback binding until every packet
    // lease returns and stop succeeds. The host owns packet backing/mappings.
    unsafe { CpuRxLease::acquire(runtime) }
}

fn schedule_runtime_poll_locked(state: &Mlx5StandaloneState) {
    let Some(runtime) = state.runtime else {
        return;
    };
    // SAFETY: the retained runtime binding remains live until stop completes.
    let status = unsafe {
        (runtime.schedule_event)(
            runtime.runtime_cookie,
            AbiNetDriverEvent {
                kind: AbiNetDriverEventKind::Poll as u32,
                queue_index: 0,
                _padding: 0,
            },
        )
    };
    let cause = AbiError::from_raw(status);
    if !cause.is_success() {
        // The owned periodic worker retries polling. Accepted descriptors and
        // notification records remain retained when event admission fails.
        log::warn!(target: "mlx5", "Poll notification deferred to owned worker: {cause:?}");
    }
}

fn post_runtime_receive(
    state: &mut Mlx5StandaloneState,
    runtime: AbiNetPortRuntime,
    rq_index: usize,
) -> Result<(), AbiError> {
    // Never acquire a packet for a full ring or overwrite an owner retained
    // after a failed completion. The same lock protects both cursor reads.
    let slot = match state.device.rqs[rq_index].next_post_slot() {
        Ok(slot) => usize::from(slot),
        Err(Mlx5Error::NoResources) => return Err(AbiError::DeviceBusy),
        Err(_) => return Err(AbiError::IoError),
    };
    if !matches!(state.rx_slots[rq_index].get(slot), Some(None)) {
        state.device.state = crate::device::DeviceState::Error;
        return Err(AbiError::IoError);
    }
    let buffer = lease_runtime_rx_buffer(runtime)?;
    let region = buffer.device_region();
    let size = u32::try_from(region.writable_len).map_err(|_| AbiError::InvalidParam)?;
    let buffer = buffer.arm();
    // SAFETY: this posted owner retains unique packet backing and its admitted
    // IOVA before publication. Every accepted/uncertain result stores it below.
    let result = unsafe {
        state
            .device
            .post_receive(rq_index, region.device_addr, size)
    };
    match result {
        Ok(posted) => {
            state.rx_slots[rq_index][posted.slot as usize] = Some(RxLeaseRecord::Posted(buffer));
            Ok(())
        }
        Err(crate::error::WorkSubmissionError::OutcomeUnknown { slot, cause, .. }) => {
            state.rx_slots[rq_index][slot as usize] = Some(RxLeaseRecord::Posted(buffer));
            state.device.state = crate::device::DeviceState::Error;
            log::error!(target: "mlx5", "RX publication uncertain; retaining slot {slot}: {cause:?}");
            Err(AbiError::IoError)
        }
        Err(crate::error::WorkSubmissionError::NotPublished(cause)) => {
            // SAFETY: NotPublished guarantees no descriptor or doorbell became
            // visible to hardware. CPU Drop may return this unpublished lease.
            drop(unsafe { buffer.quiesce() });
            if cause == Mlx5Error::NoResources {
                Err(AbiError::DeviceBusy)
            } else {
                log::warn!(target: "mlx5", "RX publication rejected: {cause:?}");
                Err(AbiError::IoError)
            }
        }
    }
}

fn refill_rx_ring(state: &mut Mlx5StandaloneState) -> Result<(), AbiError> {
    let runtime = state.runtime.ok_or(AbiError::NotInitialized)?;
    for rq_index in 0..state.rx_slots.len() {
        for _ in 0..state.rx_slots[rq_index].len() {
            post_runtime_receive(state, runtime, rq_index)?;
        }
    }
    Ok(())
}

/// Replace up to one completion batch per queue plus one older deficit
/// even under sustained load. The periodic poll retries without a new CQE.
/// A scarce lease goes to a different first queue on each turn.
fn refill_rx_turn(
    count: usize,
    first: usize,
    mut post: impl FnMut(usize) -> Result<(), AbiError>,
) -> Result<(), AbiError> {
    for rq in (first..count).chain(0..first) {
        for _ in 0..=MLX5_POLL_BATCH {
            match post(rq) {
                Ok(()) => {}
                Err(AbiError::DeviceBusy | AbiError::ResourceExhausted | AbiError::OutOfMemory) => {
                    break;
                }
                Err(cause) => return Err(cause),
            }
        }
    }
    Ok(())
}

fn poll_rx_locked(state: &mut Mlx5StandaloneState, scratch: &mut Vec<crate::cq::CqeInfo>) {
    let Some(runtime) = state.runtime else {
        return;
    };
    for rq_index in 0..state.rx_slots.len() {
        let Some(rx_cq_index) = state.device.rx_cq_index_for_rq(rq_index) else {
            continue;
        };
        let completion = state.device.poll_cq_into(
            rx_cq_index,
            MLX5_POLL_BATCH,
            state.interrupts_enabled,
            scratch,
        );
        if let Err(cause) = completion {
            log::error!(target: "mlx5", "RX completion polling failed; consumed entries remain valid: {cause:?}");
        }
        for cqe in scratch.drain(..) {
            let Ok(rx_info) = state
                .device
                .process_rx_completion(rq_index, rx_cq_index, &cqe)
            else {
                state.rx_errors = state.rx_errors.saturating_add(1);
                continue;
            };
            let slot = rx_info.slot_index as usize;
            let Some(record) = state.rx_slots[rq_index][slot].take() else {
                state.rx_errors = state.rx_errors.saturating_add(1);
                continue;
            };
            let buffer = match record {
                RxLeaseRecord::Posted(buffer) => buffer,
                returning @ RxLeaseRecord::Returning(_) => {
                    state.rx_slots[rq_index][slot] = Some(returning);
                    state.rx_errors = state.rx_errors.saturating_add(1);
                    continue;
                }
            };
            let region = buffer.device_region();
            if rx_info.device_addr != region.device_addr
                || rx_info.size as usize != region.writable_len
                || cqe.byte_count as usize > region.writable_len
            {
                // A malformed completion cannot authorize packet reuse. The
                // slot owner remains until acknowledged queue destruction.
                state.rx_slots[rq_index][slot] = Some(RxLeaseRecord::Posted(buffer));
                state.device.state = crate::device::DeviceState::Error;
                state.rx_errors = state.rx_errors.saturating_add(1);
                continue;
            }
            if cqe.opcode == CqeOpcode::RespErr {
                // SAFETY: matching response/error CQE consumed the exact active
                // RQ counter and ended DMA; no initialized payload is claimed.
                drop(unsafe { buffer.quiesce() });
                state.rx_errors = state.rx_errors.saturating_add(1);
                continue;
            }
            // SAFETY: CQ parsing acquired device writes and validated RQ/CQ,
            // active counter and retained IOVA/length. RespOk wrote this prefix.
            let completed = unsafe { buffer.complete(cqe.byte_count as usize) };
            let completed = match completed {
                Ok(completed) => completed,
                Err(failure) => {
                    state.rx_slots[rq_index][slot] = Some(RxLeaseRecord::Posted(failure.lease));
                    state.device.state = crate::device::DeviceState::Error;
                    state.rx_errors = state.rx_errors.saturating_add(1);
                    continue;
                }
            };
            let Some(layout) = AbiNetRxFrameLayout::whole_payload(completed.bytes().len()) else {
                state.rx_errors = state.rx_errors.saturating_add(1);
                continue;
            };
            let mut flags = 0;
            if cqe.l3_ok {
                flags |= NET_RX_FLAG_IP_CSUM_VERIFIED;
            }
            if cqe.l4_ok {
                flags |= NET_RX_FLAG_L4_CSUM_VERIFIED;
            }
            let status = completed.submit(AbiNetRxMeta::new(rq_index as u16, layout, flags));
            if status.is_success() {
                state.rx_packets = state.rx_packets.saturating_add(1);
            } else {
                state.rx_errors = state.rx_errors.saturating_add(1);
            }
        }
    }
    let count = state.rx_slots.len();
    if count == 0
        || !matches!(
            state.device.state,
            crate::device::DeviceState::Active | crate::device::DeviceState::QueuesReady
        )
    {
        return;
    }
    let first = state.next_rq;
    state.next_rq = (first + 1) % count;
    if let Err(cause) = refill_rx_turn(count, first, |rq| post_runtime_receive(state, runtime, rq))
    {
        if cause == AbiError::DeviceNotFound {
            // The host closed lease admission during shutdown.
            return;
        }
        // A hard posting failure must not be retried by the periodic worker.
        // Retain outstanding descriptors for acknowledged device teardown.
        state.device.state = crate::device::DeviceState::Error;
        state.rx_errors = state.rx_errors.saturating_add(1);
        log::error!(target: "mlx5", "RX refill stopped: {cause:?}");
    }
}
/// Completion delivery can fail after hardware completion. Retain the exact
/// outcome and lease until the runtime acknowledges it, independently of CQ RAM.
fn deliver_tx_completions(state: &mut Mlx5StandaloneState) -> Result<(), AbiError> {
    let Some(runtime) = state.runtime else {
        return if state.tx_slots.iter().flatten().any(|slot| slot.is_some()) {
            Err(AbiError::NotInitialized)
        } else {
            Ok(())
        };
    };
    for queue in &mut state.tx_slots {
        for slot in queue {
            let Some(record) = slot.as_ref() else {
                continue;
            };
            let Some(outcome) = record.completion else {
                continue;
            };
            // SAFETY: the runtime binding remains retained until every
            // completion record is acknowledged, including stop retries.
            let status = unsafe {
                (runtime.complete_tx_lease)(runtime.runtime_cookie, record.lease.get(), outcome)
            };
            let result = AbiError::from_raw(status);
            if !result.is_success() {
                return Err(result);
            }
            *slot = None;
        }
    }
    Ok(())
}

/// Called only after acknowledged destruction of every packet queue. Preserve
/// notification failures and RX return failures in their original slot owner.
fn return_stopped_packets(state: &mut Mlx5StandaloneState) -> Result<(), AbiError> {
    for record in state.tx_slots.iter_mut().flatten().flatten() {
        if record.completion.is_none() {
            record.completion = Some(AbiTxDeviceOutcome::OUTCOME_UNKNOWN);
        }
    }
    deliver_tx_completions(state)?;
    for slot in state.rx_slots.iter_mut().flatten() {
        let Some(record) = slot.take() else {
            continue;
        };
        let buffer = match record {
            RxLeaseRecord::Posted(buffer) => {
                // SAFETY: teardown_full acknowledged RQ/RMP destruction and
                // ended DMA before this boundary. No packet bytes are claimed.
                unsafe { buffer.quiesce() }
            }
            RxLeaseRecord::Returning(buffer) => buffer,
        };
        if let Err(failure) = buffer.close() {
            *slot = failure.retained.map(RxLeaseRecord::Returning);
            return Err(failure.cause);
        }
    }
    Ok(())
}

fn poll_tx_locked(state: &mut Mlx5StandaloneState, scratch: &mut Vec<crate::cq::CqeInfo>) {
    if let Err(cause) = deliver_tx_completions(state) {
        log::error!(target: "mlx5", "TX completion delivery retained: {cause:?}");
        return;
    }
    for sq_index in 0..state.tx_slots.len() {
        let Some(cq_index) = state.device.tx_cq_index_for_sq(sq_index) else {
            continue;
        };
        let completion =
            state
                .device
                .poll_cq_into(cq_index, MLX5_POLL_BATCH, state.interrupts_enabled, scratch);
        if let Err(cause) = completion {
            log::error!(target: "mlx5", "TX polling failed; processing consumed prefix: {cause:?}");
        }
        for cqe in scratch.drain(..) {
            let slot = cqe.wqe_counter as usize % state.tx_slots[sq_index].len();
            if state.tx_slots[sq_index][slot]
                .as_ref()
                .map(|record| record.counter)
                != Some(cqe.wqe_counter)
            {
                state.device.state = crate::device::DeviceState::Error;
                state.tx_errors = state.tx_errors.saturating_add(1);
                continue;
            }
            if let Err(cause) = state.device.process_tx_completion(sq_index, cq_index, &cqe) {
                state.device.state = crate::device::DeviceState::Error;
                log::error!(target: "mlx5", "TX completion mismatch; packet retained: {cause:?}");
                continue;
            }
            let record = state.tx_slots[sq_index][slot]
                .as_mut()
                .expect("verified lease/counter relation");
            record.completion = Some(if cqe.opcode == CqeOpcode::ReqErr {
                state.tx_errors = state.tx_errors.saturating_add(1);
                AbiTxDeviceOutcome::NOT_TRANSMITTED
            } else {
                AbiTxDeviceOutcome::TRANSMITTED
            });
        }
    }
    if let Err(cause) = deliver_tx_completions(state) {
        log::error!(target: "mlx5", "TX completion delivery retained: {cause:?}");
    }
}

fn poll_device_locked(state: &mut Mlx5StandaloneState) {
    // Terminal failures retain all outstanding owners for stop. Keep the
    // link notification retryable without re-entering the failed device.
    if state.device.state != crate::device::DeviceState::Error {
        if let Err(cause) = state.device.process_events() {
            log::error!(target: "mlx5", "event processing failed; resources retained: {cause:?}");
        }
        let mut scratch = core::mem::take(&mut state.poll_scratch);
        if state.device.state != crate::device::DeviceState::Error {
            poll_rx_locked(state, &mut scratch);
        }
        if state.device.state != crate::device::DeviceState::Error {
            poll_tx_locked(state, &mut scratch);
        }
        state.poll_scratch = scratch;
    }

    let link_up =
        state.device.is_active() && state.device.port(0).is_some_and(|port| port.is_link_up());
    publish_link_locked(state, link_up);
}

fn report_link_change(
    last: &mut bool,
    up: bool,
    notify: impl FnOnce(bool) -> AbiError,
) -> Result<(), AbiError> {
    if *last != up {
        let status = notify(up);
        if !status.is_success() {
            return Err(status);
        }
        *last = up;
    }
    Ok(())
}

fn publish_link_locked(state: &mut Mlx5StandaloneState, up: bool) {
    let Some(runtime) = state.runtime else { return };
    if let Err(cause) = report_link_change(&mut state.last_link_up, up, |link| {
        // SAFETY: the slot lock excludes finalization and retains the binding
        // through the synchronous callback, including the timer's last turn.
        AbiError::from_raw(unsafe { (runtime.update_link)(runtime.runtime_cookie, link) })
    }) {
        log::warn!(target: "mlx5", "Link notification remains pending: {cause:?}");
    }
}

// A terminal timer failure closes admission but does not revoke DMA. Only
// already-arriving host callbacks can retry a failed notification; never
// schedule another timer, poll hardware, or claim a new packet here.
fn admit_packet_work_locked(state: &mut Mlx5StandaloneState) -> bool {
    if matches!(state.lifecycle, Mlx5Lifecycle::Running) {
        return true;
    }
    if matches!(state.lifecycle, Mlx5Lifecycle::StopRequested) && state.poll_failure.is_some() {
        publish_link_locked(state, false);
    }
    false
}

/// Failure retains the device, page capabilities, DMA resources and mapping.
/// Device/DMA retirement finishes before the last derived MMIO owner retires.
#[expect(
    clippy::result_large_err,
    reason = "failed teardown returns the inline resource owner without allocating after hardware effects"
)]
fn destroy_state(
    mut state: Mlx5StandaloneState,
) -> Result<(), (kernel_api::error::KapiError, Mlx5StandaloneState)> {
    match state.lifecycle {
        Mlx5Lifecycle::Running | Mlx5Lifecycle::StartupFailed(_) | Mlx5Lifecycle::StopRequested => {
            // SAFETY: the retained state owns the startup resources and mapping;
            // registration/runtime admission was closed before reaching here.
            if let Err(cause) = unsafe { state.device.teardown_full() } {
                log::warn!(target: "mlx5", "Teardown retained resources: {:?}", cause);
                return Err((map_driver_error(cause), state));
            }
            state.lifecycle = Mlx5Lifecycle::DeviceStopped;
        }
        Mlx5Lifecycle::DeviceStopped => {}
    }
    if let Err(cause) = return_stopped_packets(&mut state) {
        log::warn!(target: "mlx5", "Stopped packet returns remain incomplete: {cause:?}");
        return Err((kernel_api::error::KapiError::Busy, state));
    }
    if let Err(cause) = retire_bootstrap_dma(&mut state.dma) {
        return Err((cause, state));
    }
    Ok(())
}

fn owns_poll_turn(state: &Mlx5StandaloneState, generation: u64) -> bool {
    state.poll_generation == generation
        && state.runtime.is_some()
        && matches!(state.lifecycle, Mlx5Lifecycle::Running)
}

async fn mlx5_poll_kicker(generation: u64) {
    // LOOP_PROOF: mode=event; reason=Each generation-owned device poll awaits a timer outside the slot lock and exits on generation retirement, shutdown, or timer failure.;
    loop {
        let should_continue = {
            let guard = MLX5_STANDALONE_STATE.lock();
            match &*guard {
                Mlx5Slot::Live(state) if owns_poll_turn(state, generation) => {
                    schedule_runtime_poll_locked(state);
                    true
                }
                _ => false,
            }
        };

        if !should_continue {
            break;
        }

        if let Err(cause) = kernel_api::service::time::sleep_ms(MLX5_POLL_INTERVAL_MS).await {
            let mut guard = MLX5_STANDALONE_STATE.lock();
            if let Mlx5Slot::Live(state) = &mut *guard
                && owns_poll_turn(state, generation)
            {
                state.poll_failure = Some(cause);
                state.poll_task = None;
                state.lifecycle = Mlx5Lifecycle::StopRequested;
                publish_link_locked(state, false);
                log::error!("MLX5 poll timer failed; owned device requires shutdown: {cause}");
            }
            return;
        }
    }
}

extern "C" fn mlx5_netdev_start(_opaque: u64, runtime: *const AbiNetPortRuntime) -> i32 {
    kernel_api::abi::driver::invoke_cell(kernel_api::abi::driver::AbiError::IoError as i32, || {
        if runtime.is_null() {
            return AbiError::InvalidParam as i32;
        }
        let mut guard = MLX5_STANDALONE_STATE.lock();
        let Mlx5Slot::Live(state) = &mut *guard else {
            return AbiError::NotInitialized as i32;
        };
        if !matches!(state.lifecycle, Mlx5Lifecycle::Running) || state.runtime.is_some() {
            return AbiError::DeviceBusy as i32;
        }
        let generation = match claim_poll_generation(&NEXT_POLL_GENERATION) {
            Ok(generation) => generation,
            Err(cause) => return cause as i32,
        };
        let worker = match Box::try_new(mlx5_poll_kicker(generation)) {
            Ok(worker) => Box::into_pin(worker),
            Err(_) => return AbiError::OutOfMemory as i32,
        };
        // SAFETY: the ABI caller retains a live callback table through successful
        // stop, including incomplete startup. The state keeps its copied binding.
        state.runtime = Some(unsafe { *runtime });
        state.poll_generation = generation;
        // The guard prevents the admitted worker from observing partial startup.
        // No receive descriptor has been published if task admission fails.
        match kernel_api::service::kernel::instance()
            .spawn(worker, kernel_api::resource::task::TaskOptions::any())
        {
            Ok(task) => state.poll_task = Some(task),
            Err(cause) => {
                state.runtime = None;
                log::error!(target: "mlx5", "Poll worker admission failed before RX publication: {cause}");
                return match cause {
                    kernel_api::resource::task::SpawnError::PhysicalMemoryExhausted => {
                        AbiError::OutOfMemory
                    }
                    kernel_api::resource::task::SpawnError::TaskSlotsExhausted
                    | kernel_api::resource::task::SpawnError::TaskIdentityExhausted => {
                        AbiError::DeviceBusy
                    }
                    kernel_api::resource::task::SpawnError::MappingFailed(_) => AbiError::IoError,
                    _ => AbiError::NotInitialized,
                } as i32;
            }
        }
        if let Err(cause) = refill_rx_ring(state) {
            // The worker and any posted prefix remain owned. Shutdown must retain
            // the runtime binding until those packet/command leases can retire.
            state.lifecycle = Mlx5Lifecycle::StopRequested;
            log::error!(target: "mlx5", "RX startup incomplete; retained for shutdown: {cause:?}");
            return AbiError::IoError as i32;
        }
        if let Some(runtime) = state.runtime {
            // SAFETY: the host retains this runtime through incomplete startup
            // and its subsequent stop, including all previously posted RX leases.
            let result =
                unsafe { (runtime.update_link)(runtime.runtime_cookie, state.last_link_up) };
            let status = AbiError::from_raw(result);
            if !status.is_success() {
                state.lifecycle = Mlx5Lifecycle::StopRequested;
                return status as i32;
            }
        }
        AbiError::Success as i32
    })
}

extern "C" fn mlx5_netdev_bind(_opaque: u64, _if_id: u16) -> i32 {
    kernel_api::abi::driver::invoke_cell(kernel_api::abi::driver::AbiError::IoError as i32, || {
        AbiError::Success as i32
    })
}

extern "C" fn mlx5_netdev_submit_tx_chain(
    _opaque: u64,
    submission: *const AbiNetTxSubmission,
    meta: AbiNetTxMeta,
) -> i32 {
    kernel_api::abi::driver::invoke_cell(kernel_api::abi::driver::AbiError::IoError as i32, || {
        if submission.is_null() {
            return AbiError::InvalidParam as i32;
        }
        let submission = unsafe { &*submission };
        // SAFETY: the registered host retains the initialized immutable descriptor
        // slice for this synchronous submission callback. No borrow is stored.
        let Some(segments) = (unsafe { submission.segments() }) else {
            return AbiError::InvalidParam as i32;
        };
        let mut guard = MLX5_STANDALONE_STATE.lock();
        let Mlx5Slot::Live(state) = &mut *guard else {
            return AbiError::NotInitialized as i32;
        };
        if !admit_packet_work_locked(state) {
            return AbiError::IoError as i32;
        }
        if !state.device.is_active() {
            return AbiError::NotInitialized as i32;
        }

        let data_len: usize = segments.iter().map(|segment| segment.len().get()).sum();
        if data_len == 0 {
            return AbiError::InvalidParam as i32;
        }

        if state
            .device
            .port(0)
            .map(|port| port.min_wqe_inline_mode())
            .unwrap_or(0)
            != 0
        {
            return AbiError::NotSupported as i32;
        }
        let Ok(total_len) = u32::try_from(data_len) else {
            return AbiError::InvalidParam as i32;
        };
        let sq_count = state.tx_slots.len().max(1) as u32;
        let sq_index = if meta.has_queue_index {
            (meta.queue_index as u32 % sq_count) as usize
        } else {
            (state.next_sq.fetch_add(1, Ordering::Relaxed) % sq_count) as usize
        };

        let options = match tx_options_for_metadata(
            segments,
            meta,
            state.device.hca_caps().is_some_and(|caps| caps.csum_cap),
            data_len,
        ) {
            Ok(options) => options,
            Err(cause) => return cause as i32,
        };

        let mut dma_segments = [crate::wq::DmaSegment {
            device_addr: 0,
            virt_addr: 0,
            len: 0,
        }; 2];
        let mut dma_segment_count = 0usize;
        for segment in segments.iter() {
            if dma_segment_count == dma_segments.len() {
                return AbiError::InvalidParam as i32;
            }
            let segment_len = segment.len().get();
            let Ok(len) = u32::try_from(segment_len) else {
                return AbiError::InvalidParam as i32;
            };
            dma_segments[dma_segment_count] = crate::wq::DmaSegment {
                device_addr: segment.device_addr(),
                virt_addr: segment.cpu_ptr() as u64,
                len,
            };
            dma_segment_count += 1;
        }
        if dma_segment_count == 0 {
            return AbiError::InvalidParam as i32;
        }

        let Some(lease_id) = submission.lease_id() else {
            return AbiError::InvalidParam as i32;
        };
        if state.tx_slots[sq_index].iter().any(|slot| {
            slot.as_ref()
                .is_some_and(|record| record.completion.is_some())
        }) {
            return AbiError::IoError as i32;
        }
        // SAFETY: the submission's lease retains each DMA segment through matching
        // CQ completion or acknowledged queue destruction, including unknown post.
        let result = unsafe {
            state.device.transmit_segments(
                sq_index,
                &dma_segments[..dma_segment_count],
                total_len,
                options,
            )
        };
        let counter = match result {
            Ok(counter) => counter,
            Err(crate::error::WorkSubmissionError::NotPublished(cause)) => {
                state.tx_errors = state.tx_errors.saturating_add(1);
                log::warn!(target: "mlx5", "TX was not published: {cause:?}");
                return AbiError::IoError as i32;
            }
            Err(crate::error::WorkSubmissionError::OutcomeUnknown { counter, cause, .. }) => {
                // ABI success transfers the submission owner even when transport
                // outcome is uncertain; returning rejection would release live DMA.
                state.device.state = crate::device::DeviceState::Error;
                log::error!(target: "mlx5", "TX publication uncertain; retaining counter {counter}: {cause:?}");
                counter
            }
        };
        let slot = counter as usize % state.tx_slots[sq_index].len();
        assert!(
            state.tx_slots[sq_index][slot].is_none(),
            "active counter owns its unique submission slot"
        );
        state.tx_slots[sq_index][slot] = Some(TxLeaseRecord {
            lease: lease_id,
            counter,
            completion: None,
        });
        state.tx_packets = state.tx_packets.saturating_add(1);
        schedule_runtime_poll_locked(state);
        AbiError::Success as i32
    })
}

extern "C" fn mlx5_netdev_poll(_opaque: u64, _if_id: u16) -> i32 {
    kernel_api::abi::driver::invoke_cell(kernel_api::abi::driver::AbiError::IoError as i32, || {
        let mut guard = MLX5_STANDALONE_STATE.lock();
        let Mlx5Slot::Live(state) = &mut *guard else {
            return AbiError::NotInitialized as i32;
        };
        if !admit_packet_work_locked(state) {
            return AbiError::IoError as i32;
        }
        poll_device_locked(state);
        AbiError::Success as i32
    })
}

extern "C" fn mlx5_netdev_handle_event(
    _opaque: u64,
    _if_id: u16,
    _event: AbiNetDriverEvent,
) -> i32 {
    kernel_api::abi::driver::invoke_cell(kernel_api::abi::driver::AbiError::IoError as i32, || {
        mlx5_netdev_poll(0, 0)
    })
}

extern "C" fn mlx5_netdev_stats(_opaque: u64, out: *mut AbiNetPortStats) -> i32 {
    kernel_api::abi::driver::invoke_cell(kernel_api::abi::driver::AbiError::IoError as i32, || {
        if out.is_null() {
            return AbiError::InvalidParam as i32;
        }

        let guard = MLX5_STANDALONE_STATE.lock();
        let Mlx5Slot::Live(state) = &*guard else {
            return AbiError::NotInitialized as i32;
        };

        unsafe {
            *out = AbiNetPortStats {
                tx_packets: state.tx_packets,
                rx_packets: state.rx_packets,
                tx_errors: state.tx_errors,
                rx_errors: state.rx_errors,
                initialized: matches!(state.lifecycle, Mlx5Lifecycle::Running)
                    && state.device.is_active(),
                reserved: [0; 7],
            };
        }
        AbiError::Success as i32
    })
}

/// A failed finalization retains the complete owner, including callbacks and
/// packet leases. No runtime is destroyed merely because poll admission stops.
extern "C" fn mlx5_netdev_stop(_opaque: u64) -> i32 {
    kernel_api::abi::driver::invoke_cell(kernel_api::abi::driver::AbiError::IoError as i32, || {
        let mut state = {
            let mut guard = MLX5_STANDALONE_STATE.lock();
            match core::mem::replace(&mut *guard, Mlx5Slot::Finalizing) {
                Mlx5Slot::Live(mut state) => {
                    if !matches!(state.lifecycle, Mlx5Lifecycle::DeviceStopped) {
                        state.lifecycle = Mlx5Lifecycle::StopRequested;
                    }
                    state
                }
                slot @ Mlx5Slot::Finalizing => {
                    *guard = slot;
                    return AbiError::DeviceBusy as i32;
                }
                slot @ (Mlx5Slot::Vacant | Mlx5Slot::AcquisitionFailed(_)) => {
                    *guard = slot;
                    return AbiError::Success as i32;
                }
            }
        };
        let result = if matches!(state.lifecycle, Mlx5Lifecycle::DeviceStopped) {
            Ok(())
        } else {
            // SAFETY: Finalizing excludes new TX/RX/poll callbacks. This local
            // owner retains queue, command, packet and MMIO on every outcome.
            unsafe { state.device.teardown_full() }
        };
        let status = match result {
            Err(Mlx5Error::CommandTransportBusy) => AbiError::DeviceBusy,
            Err(cause) => {
                log::warn!(target: "mlx5", "Shutdown incomplete; owner retained: {cause}");
                AbiError::IoError
            }
            Ok(()) => {
                state.lifecycle = Mlx5Lifecycle::DeviceStopped;
                match return_stopped_packets(&mut state) {
                    Ok(()) => {
                        state.runtime = None;
                        AbiError::Success
                    }
                    Err(cause) => {
                        log::warn!(target: "mlx5", "Stopped packet owner retained: {cause:?}");
                        AbiError::DeviceBusy
                    }
                }
            }
        };
        *MLX5_STANDALONE_STATE.lock() = Mlx5Slot::Live(state);
        status as i32
    })
}

extern "C" fn mlx5_netdev_set_interrupts_enabled(_opaque: u64, enabled: bool) -> i32 {
    kernel_api::abi::driver::invoke_cell(kernel_api::abi::driver::AbiError::IoError as i32, || {
        let mut guard = MLX5_STANDALONE_STATE.lock();
        let Mlx5Slot::Live(state) = &mut *guard else {
            return AbiError::NotInitialized as i32;
        };
        if !matches!(state.lifecycle, Mlx5Lifecycle::Running) {
            return AbiError::DeviceBusy as i32;
        }
        if enabled && let Err(cause) = state.device.arm_completion_queues() {
            log::warn!(target: "mlx5", "failed to re-arm completion queues: {cause:?}");
            return AbiError::IoError as i32;
        }
        state.interrupts_enabled = enabled;
        AbiError::Success as i32
    })
}

fn registered_port_result(
    lifecycle: &Mlx5Lifecycle,
    bound: bool,
    handle: u64,
) -> kernel_api::error::KapiResult<()> {
    if matches!(lifecycle, Mlx5Lifecycle::Running) && bound {
        Ok(())
    } else {
        Err(kernel_api::error::KapiError::NetRegistrationRetained { handle })
    }
}

fn netdev_registration(
    state: &Mlx5StandaloneState,
) -> kernel_api::error::KapiResult<AbiNetPortRegistration> {
    let posted_rx_slots = state
        .rx_slots
        .iter()
        .try_fold(0u16, |total, ring| {
            total.checked_add(u16::try_from(ring.len()).ok()?)
        })
        .ok_or(kernel_api::error::KapiError::InvalidSize)?;
    Ok(AbiNetPortRegistration::new(
        AbiNetPortInfo {
            port_id: state.device.dma_device_id(),
            queue_pairs: cmp::max(state.device.num_rqs(), state.device.num_sqs()) as u16,
            max_tx_segments: 2,
            mtu: state.device.port(0).map(|port| port.mtu()).unwrap_or(1500),
            flags: port_flags(&state.device),
            mac: reported_mac(&state.device),
            posted_rx_slots,
            name_ptr: mlx5_driver_name().as_ptr(),
            name_len: mlx5_driver_name().len(),
        },
        0,
        AbiNetPortOps {
            start: mlx5_netdev_start,
            bind: mlx5_netdev_bind,
            submit_tx_chain: mlx5_netdev_submit_tx_chain,
            poll: mlx5_netdev_poll,
            handle_event: mlx5_netdev_handle_event,
            stats: mlx5_netdev_stats,
            stop: mlx5_netdev_stop,
            set_interrupts_enabled: mlx5_netdev_set_interrupts_enabled,
        },
    ))
}

// ============================================================================
// Driver Probe/Remove Functions
// ============================================================================

pub struct Mlx5AsyncDriver;

impl Mlx5AsyncDriver {
    pub const fn new() -> Self {
        Self
    }
}

impl Default for Mlx5AsyncDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncDriver for Mlx5AsyncDriver {
    fn name(&self) -> &str {
        mlx5_driver_name()
    }

    fn version(&self) -> DriverVersion {
        DriverVersion::new(0, 1, 0)
    }

    fn driver_type(&self) -> DriverType {
        DriverType::Network
    }

    fn probe(
        &mut self,
        ctx: &mut DriverContext,
    ) -> impl core::future::Future<Output = kernel_api::error::KapiResult<()>> + Send {
        let device_id = ctx.device_id;
        let pci_locator = ctx.pci_location();
        async move {
            if !matches!(*MLX5_STANDALONE_STATE.lock(), Mlx5Slot::Vacant) {
                return Err(kernel_api::error::KapiError::AlreadyExists);
            }

            let config = Mlx5BootstrapConfig {
                queue_profile: Mlx5QueueProfile::default(),
                mkey_params: crate::resources::MkeyParams::default(),
                pci_identity: Mlx5PciIdentity {
                    segment: pci_locator.segment(),
                    bus: pci_locator.bus(),
                    device: pci_locator.device(),
                    function: pci_locator.function(),
                },
                is_vf: crate::defs::ConnectXVariant::is_vf_device_id(device_id),
            };
            let plan = BootstrapDmaPlan::new(config.queue_profile).map_err(|cause| {
                log::error!(target: "mlx5", "Unsupported bootstrap allocation profile: {:?}", cause);
                kernel_api::error::KapiError::NotSupported
            })?;

            let request = kernel_api::mmio::PciMmioRequest::whole_bar(pci_locator, 0)
                .map_err(|_| kernel_api::error::KapiError::InvalidHandle)?;
            let tables = StandalonePacketTables::prepare(&plan).map_err(map_driver_error)?;
            let mapping = kernel_api::service::kernel::instance()
                .acquire_pci_mmio(request)
                .map_err(kernel_api::error::KapiError::Mmio)?;
            let mut device = Mlx5Device::new(mapping, device_id).map_err(|(mapping, cause)| {
                log::error!(target: "mlx5", "Device acquisition failed: {:?}", cause);
                drop(mapping);
                map_driver_error(cause)
            })?;

            let mut dma = match BootstrapDmaInventory::allocate(&plan, |request| {
                kernel_api::service::kernel::instance().alloc_dma_for_device(request, pci_locator)
            }) {
                Ok(dma) => dma,
                Err(failure) => {
                    let (cause, inventory) = failure.into_parts();
                    let result = match &cause {
                        BootstrapAllocationCause::Metadata(_) => {
                            kernel_api::error::KapiError::OutOfMemory
                        }
                        BootstrapAllocationCause::Allocation { cause, .. } => *cause,
                        BootstrapAllocationCause::AuthorityViolation { .. } => {
                            kernel_api::error::KapiError::Internal(-1)
                        }
                    };
                    *MLX5_STANDALONE_STATE.lock() =
                        Mlx5Slot::AcquisitionFailed(Mlx5AcquisitionFailure {
                            cause,
                            dma: BootstrapDmaRetention::Unpublished(inventory),
                            device: Some(device),
                        });
                    return Err(result);
                }
            };

            if let Err(err) = device.bootstrap(&config, &mut dma) {
                log::error!(target: "mlx5", "Initialization failed: {:?}", err);
                // The failed/uncertain start keeps the function claimed and
                // retains firmware pages, DMA resources and the live mapping.
                *MLX5_STANDALONE_STATE.lock() = Mlx5Slot::Live(Mlx5StandaloneState {
                    lifecycle: Mlx5Lifecycle::StartupFailed(err),
                    device,
                    dma: BootstrapDmaRetention::Unpublished(dma),
                    registration_handle: None,
                    runtime: None,
                    poll_generation: 0,
                    poll_task: None,
                    poll_failure: None,
                    interrupts_enabled: true,
                    next_sq: AtomicU32::new(0),
                    next_rq: 0,
                    last_link_up: false,
                    tx_packets: 0,
                    rx_packets: 0,
                    tx_errors: 0,
                    rx_errors: 0,
                    tx_slots: Vec::new(),
                    rx_slots: Vec::new(),
                    poll_scratch: Vec::new(),
                });
                return Err(map_driver_error(err));
            }

            let last_link_up = device
                .port(0)
                .map(|port| port.is_link_up())
                .unwrap_or(false);
            let state = Mlx5StandaloneState {
                lifecycle: Mlx5Lifecycle::Running,
                device,
                dma: BootstrapDmaRetention::Unpublished(dma),
                registration_handle: None,
                runtime: None,
                poll_generation: 0,
                poll_task: None,
                poll_failure: None,
                interrupts_enabled: true,
                next_sq: AtomicU32::new(0),
                next_rq: 0,
                last_link_up,
                tx_packets: 0,
                rx_packets: 0,
                tx_errors: 0,
                rx_errors: 0,
                tx_slots: tables.tx_slots,
                rx_slots: tables.rx_slots,
                poll_scratch: tables.poll_scratch,
            };
            *MLX5_STANDALONE_STATE.lock() = Mlx5Slot::Live(state);
            Ok(())
        }
    }

    async fn start(&mut self) -> kernel_api::error::KapiResult<()> {
        let registration = {
            let guard = MLX5_STANDALONE_STATE.lock();
            let Mlx5Slot::Live(state) = &*guard else {
                return Err(kernel_api::error::KapiError::NotFound);
            };
            if let Some(handle) = state.registration_handle {
                return registered_port_result(&state.lifecycle, state.runtime.is_some(), handle);
            }
            if let Mlx5Lifecycle::StartupFailed(cause) = state.lifecycle {
                return Err(map_driver_error(cause));
            }
            if !matches!(state.lifecycle, Mlx5Lifecycle::Running) {
                return Err(kernel_api::error::KapiError::IoError);
            }
            netdev_registration(state)?
        };

        let outcome = kernel_api::service::kernel::instance().register_netdev_port(&registration);
        let (handle, failure) = match outcome {
            Ok(handle) => (handle, None),
            Err(cause @ kernel_api::error::KapiError::NetRegistrationRetained { handle }) => {
                (handle, Some(cause))
            }
            Err(cause) => return Err(cause),
        };
        let mut guard = MLX5_STANDALONE_STATE.lock();
        let Mlx5Slot::Live(state) = &mut *guard else {
            drop(guard);
            return match kernel_api::service::kernel::instance().unregister_netdev_port(handle) {
                Ok(()) => Err(kernel_api::error::KapiError::NotFound),
                Err(_) => Err(kernel_api::error::KapiError::NetRegistrationRetained { handle }),
            };
        };
        // The worker can fail after the host starts the port but before
        // registration returns. Retain its receipt even when no longer ready.
        state.registration_handle = Some(handle);
        match failure {
            Some(cause) => Err(cause),
            None => registered_port_result(&state.lifecycle, state.runtime.is_some(), handle),
        }
    }

    async fn stop(&mut self) -> kernel_api::error::KapiResult<()> {
        let handle = {
            let guard = MLX5_STANDALONE_STATE.lock();
            match &*guard {
                Mlx5Slot::Live(state) => state.registration_handle,
                _ => None,
            }
        };
        if let Some(handle) = handle {
            kernel_api::service::kernel::instance().unregister_netdev_port(handle)?;
        }
        let result = {
            let mut guard = MLX5_STANDALONE_STATE.lock();
            match core::mem::replace(&mut *guard, Mlx5Slot::Finalizing) {
                Mlx5Slot::Live(mut state) => {
                    drop(guard);
                    state.registration_handle = None;
                    destroy_state(state).map_err(|(cause, state)| (cause, Mlx5Slot::Live(state)))
                }
                Mlx5Slot::AcquisitionFailed(mut state) => {
                    drop(guard);
                    state
                        .close()
                        .map_err(|cause| (cause, Mlx5Slot::AcquisitionFailed(state)))
                }
                Mlx5Slot::Vacant => {
                    *guard = Mlx5Slot::Vacant;
                    return Ok(());
                }
                Mlx5Slot::Finalizing => {
                    return Err(kernel_api::error::KapiError::AlreadyExists);
                }
            }
        };
        match result {
            Ok(()) => {
                *MLX5_STANDALONE_STATE.lock() = Mlx5Slot::Vacant;
                Ok(())
            }
            Err((cause, slot)) => {
                *MLX5_STANDALONE_STATE.lock() = slot;
                Err(cause)
            }
        }
    }

    fn remove(
        &mut self,
    ) -> impl core::future::Future<Output = kernel_api::error::KapiResult<()>> + Send {
        self.stop()
    }
}

fn map_driver_error(err: Mlx5Error) -> kernel_api::error::KapiError {
    match err {
        Mlx5Error::PageAllocation(cause) => cause,
        Mlx5Error::CommandTransportBusy => kernel_api::error::KapiError::Busy,
        Mlx5Error::OutOfMemory => kernel_api::error::KapiError::OutOfMemory,
        Mlx5Error::NotSupported => kernel_api::error::KapiError::NotSupported,
        Mlx5Error::NoResources | Mlx5Error::DmaAllocFailed => {
            kernel_api::error::KapiError::OutOfMemory
        }
        Mlx5Error::DeviceNotFound => kernel_api::error::KapiError::NotFound,
        _ => kernel_api::error::KapiError::IoError,
    }
}

pub fn mlx5_driver_name() -> &'static str {
    "mlx5"
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_api::abi::driver::{AbiNetTxSegment, AbiNetTxSegments};
    use kernel_api::resource::net::PacketByteCount;

    #[test]
    fn standalone_packet_tables_match_the_validated_dma_plan() {
        let asymmetric = Mlx5QueueProfile {
            tx_queue_count: 2,
            rx_queue_count: 3,
            log_sq_size: 6,
            log_rq_size: 7,
            ..Mlx5QueueProfile::default()
        };
        for (profile, tx_count, rx_count, rx_depth) in [
            (Mlx5QueueProfile::default(), 4, 4, 256),
            (asymmetric, 2, 3, 128),
        ] {
            let plan = BootstrapDmaPlan::new(profile).unwrap();
            let tables = StandalonePacketTables::prepare(&plan).unwrap();
            assert_eq!(tables.tx_slots.len(), tx_count);
            assert_eq!(tables.rx_slots.len(), rx_count);
            assert!(tables.tx_slots.iter().all(|slots| {
                slots.len() == MLX5_WQ_DEPTH as usize && slots.iter().all(Option::is_none)
            }));
            assert!(
                tables
                    .rx_slots
                    .iter()
                    .all(|slots| slots.len() == rx_depth && slots.iter().all(Option::is_none))
            );
            assert!(tables.poll_scratch.is_empty());
            assert!(tables.poll_scratch.capacity() >= MLX5_POLL_BATCH as usize);
        }
    }

    #[test]
    fn registration_receipt_reports_a_stopped_worker_as_retained() {
        assert!(registered_port_result(&Mlx5Lifecycle::Running, true, 17).is_ok());
        for (lifecycle, bound) in [
            (Mlx5Lifecycle::StopRequested, true),
            (Mlx5Lifecycle::Running, false),
        ] {
            assert!(matches!(
                registered_port_result(&lifecycle, bound, 17),
                Err(kernel_api::error::KapiError::NetRegistrationRetained { handle: 17 })
            ));
        }
    }

    #[test]
    fn poll_generations_do_not_reuse_a_retired_worker_or_wrap() {
        let counter = AtomicU64::new(u64::MAX - 2);
        assert_eq!(claim_poll_generation(&counter), Ok(u64::MAX - 2));
        assert_eq!(claim_poll_generation(&counter), Ok(u64::MAX - 1));
        assert_eq!(
            claim_poll_generation(&counter),
            Err(AbiError::ResourceExhausted)
        );
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
    }

    #[test]
    fn terminal_link_down_retries_until_acknowledged_once() {
        let mut last = true;
        assert_eq!(
            report_link_change(&mut last, false, |_| AbiError::DeviceBusy),
            Err(AbiError::DeviceBusy)
        );
        assert!(last);
        report_link_change(&mut last, false, |up| {
            assert!(!up);
            AbiError::Success
        })
        .unwrap();
        assert!(!last);
        report_link_change(&mut last, false, |_| panic!("duplicate link down")).unwrap();
    }

    #[test]
    fn deferred_refill_recovers_on_idle_polls_and_shares_scarce_leases() {
        let mut holes = [2usize, 2, 2];
        for turn in 0..3 {
            let mut available = 1;
            refill_rx_turn(holes.len(), turn, |rq| {
                if available == 0 {
                    return Err(AbiError::ResourceExhausted);
                }
                available -= 1;
                holes[rq] -= 1;
                Ok(())
            })
            .unwrap();
        }
        assert_eq!(holes, [1, 1, 1]);
        // No new completions; only the previous deficits are outstanding.
        refill_rx_turn(holes.len(), 0, |rq| {
            holes[rq] = holes[rq].checked_sub(1).ok_or(AbiError::DeviceBusy)?;
            Ok(())
        })
        .unwrap();
        assert_eq!(holes, [0, 0, 0]);
    }

    #[test]
    fn refill_is_bounded_and_hard_errors_stop_publication() {
        let mut posted = [0u32; 3];
        let result = refill_rx_turn(posted.len(), 2, |rq| {
            if rq == 0 {
                return Err(AbiError::IoError);
            }
            posted[rq] += 1;
            Ok(())
        });
        assert_eq!(result, Err(AbiError::IoError));
        assert_eq!(posted, [0, 0, MLX5_POLL_BATCH + 1]);
    }

    fn checked_segment(bytes: &[u8]) -> AbiNetTxSegment {
        AbiNetTxSegment::from_checked_parts(
            bytes.as_ptr(),
            1,
            PacketByteCount::new(bytes.len()).expect("test segment is non-empty"),
        )
        .expect("test segment is valid")
    }

    #[test]
    fn checksum_publication_requires_offload_support() {
        let mut caps = crate::defs::HcaCaps::default();
        assert_eq!(checksum_offload_flags(None), 0);
        assert_eq!(checksum_offload_flags(Some(&caps)), 0);
        caps.csum_cap = true;
        assert_eq!(
            checksum_offload_flags(Some(&caps)),
            NETDEV_FLAG_TX_CSUM_OFFLOAD | NETDEV_FLAG_RX_CSUM_OFFLOAD
        );
    }

    #[test]
    fn checksum_metadata_maps_ipv4_l3_and_l4_offload() {
        let mut bytes = [0u8; 64];
        bytes[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        bytes[14] = 0x45;
        let segment = checked_segment(&bytes);
        let segments = AbiNetTxSegments::new(core::slice::from_ref(&segment))
            .expect("test segment list is valid");
        let meta = AbiNetTxMeta {
            checksum_start: 34,
            checksum_offset: 16,
            ..AbiNetTxMeta::default()
        };

        assert!(matches!(
            tx_options_for_metadata(segments, meta, false, bytes.len()),
            Err(AbiError::NotSupported)
        ));
        let plain = tx_options_for_metadata(segments, AbiNetTxMeta::default(), false, bytes.len())
            .expect("software-checksummed packet needs no hardware assist");
        assert!(!plain.l3_cs && !plain.l4_cs);

        let options = tx_options_for_metadata(segments, meta, true, bytes.len())
            .expect("IPv4 checksum metadata should be accepted");
        assert!(options.l3_cs);
        assert!(options.l4_cs);
    }

    #[test]
    fn checksum_metadata_rejects_out_of_range_field() {
        let bytes = [0u8; 64];
        let segment = checked_segment(&bytes);
        let segments = AbiNetTxSegments::new(core::slice::from_ref(&segment))
            .expect("test segment list is valid");
        let meta = AbiNetTxMeta {
            checksum_start: 63,
            checksum_offset: 1,
            ..AbiNetTxMeta::default()
        };

        assert!(matches!(
            tx_options_for_metadata(segments, meta, true, bytes.len()),
            Err(AbiError::InvalidParam)
        ));
    }

    #[test]
    fn gso_metadata_is_rejected_until_descriptor_encoding_is_available() {
        let bytes = [0u8; 64];
        let segment = checked_segment(&bytes);
        let segments = AbiNetTxSegments::new(core::slice::from_ref(&segment))
            .expect("test segment list is valid");
        let meta = AbiNetTxMeta {
            gso_type: 1,
            gso_size: 1460,
            ..AbiNetTxMeta::default()
        };

        assert!(matches!(
            tx_options_for_metadata(segments, meta, true, bytes.len()),
            Err(AbiError::NotSupported)
        ));
    }
}
