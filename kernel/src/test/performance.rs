//! Opt-in measurements through the booted kernel's normal runtime entry points.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::{Future, poll_fn};
use core::hint::black_box;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::Poll;

use crate::cpu::CurrentCpu;
use crate::mm::phys::frame_allocator as pmm;
use crate::mm::sync::tlb;
use crate::mm::virt::higher_half as vm;
use crate::sync::{AtomicWaker, WakerQueue};
use crate::task::{self, TaskOptions, TimeoutResult};

use super::runtime_dispatch::RuntimeTestResult;

const WARMUP: usize = 128;
const SAMPLES: usize = 2048;
const ALLOC_WARMUP: usize = 10_000;
const ALLOC_SAMPLES: usize = 100_000;
const RETURN_BATCH: usize = 32;
const PEER_TIMEOUT_MS: u64 = 30_000;

#[derive(Clone, Copy)]
pub(super) enum Case {
    DirectCall,
    Scheduler,
    RemoteHandoff,
    Memory,
    Heap,
    Ipc,
    Storage,
    Iommu,
}

pub(super) async fn run(case: Case) -> RuntimeTestResult {
    let result = match case {
        Case::DirectCall => direct_call(),
        Case::Scheduler => scheduler().await,
        Case::RemoteHandoff => remote_handoff().await,
        Case::Memory => memory().await,
        Case::Heap => heap(),
        Case::Ipc => ipc(),
        Case::Storage => storage().await,
        Case::Iommu => iommu(),
    };
    match result {
        Ok(()) => RuntimeTestResult::pass(),
        Err(reason) => RuntimeTestResult::fail(reason),
    }
}

fn direct_call() -> Result<(), &'static str> {
    let service = kernel_api::service::kernel::instance();
    measure("direct_call_current_tick", WARMUP, SAMPLES, 0, || {
        black_box(service.current_tick());
        Ok(())
    })
}

struct Samples {
    cycles: Vec<u64>,
    free_frames_before: u64,
    ipis_before: u64,
}

impl Samples {
    fn new(count: usize) -> Self {
        let cycles = Vec::with_capacity(count);
        Self {
            cycles,
            free_frames_before: pmm::frame_allocator_stats().0,
            ipis_before: tlb::remote_shootdown_ipis(),
        }
    }

    fn record(&mut self, cycles: u64) {
        self.cycles.push(cycles);
    }

    fn report(mut self, workload: &str, operations_per_sample: usize, bytes_per_op: usize) {
        let free_frames_after = pmm::frame_allocator_stats().0;
        let ipis = tlb::remote_shootdown_ipis().wrapping_sub(self.ipis_before);
        let retained_bytes_delta =
            (self.free_frames_before as i64 - free_frames_after as i64) * 4096;
        let count = self.cycles.len();
        let operations = count * operations_per_sample;
        let total_cycles: u64 = self.cycles.iter().sum();
        self.cycles.sort_unstable();
        let percentile = |p: usize| self.cycles[(count * p).div_ceil(100) - 1];
        log::info!(
            "[kernel-perf] workload={workload} samples={count} ops_per_sample={operations_per_sample} operations={operations} bytes_per_op={bytes_per_op} total_cycles={total_cycles} p50_cycles={} p99_cycles={} ops_per_million_cycles={} retained_bytes_delta={retained_bytes_delta} tlb_ipis={ipis}",
            percentile(50),
            percentile(99),
            (operations as u64 * 1_000_000)
                .checked_div(total_cycles)
                .unwrap_or(0),
        );
    }
}

fn clock() -> u64 {
    crate::time::rdtsc()
}

fn measure(
    name: &str,
    warmup: usize,
    count: usize,
    bytes: usize,
    mut operation: impl FnMut() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    // LOOP_PROOF: mode=bounded; reason=The caller fixes the finite warmup count.;
    for _ in 0..warmup {
        operation()?;
    }
    let mut samples = Samples::new(count);
    // LOOP_PROOF: mode=bounded; reason=The caller fixes the finite sample count.;
    for _ in 0..count {
        let start = clock();
        operation()?;
        samples.record(clock().wrapping_sub(start));
    }
    samples.report(name, 1, bytes);
    Ok(())
}

#[derive(Default)]
struct Signal {
    value: AtomicU64,
    waker: AtomicWaker,
}

impl Signal {
    fn notify(&self, value: u64) {
        self.value.store(value, Ordering::Release);
        self.waker.wake();
    }

    async fn changed(&self, previous: u64) -> u64 {
        poll_fn(|cx| {
            self.waker.register(cx.waker());
            let current = self.value.load(Ordering::Acquire);
            if current != previous {
                Poll::Ready(current)
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

async fn scheduler() -> Result<(), &'static str> {
    let cpu = CurrentCpu::acquire()
        .ok_or("scheduler benchmark needs a CPU")?
        .id();
    // Keep registered but sleeping tasks around to exercise a sparse ready set.
    let sleepers = Arc::new((AtomicU64::new(0), WakerQueue::new()));
    for _ in 0..32 {
        let sleepers = Arc::clone(&sleepers);
        task::spawn(
            async move {
                poll_fn(|cx| {
                    sleepers.1.register(cx.waker());
                    if sleepers.0.load(Ordering::Acquire) != 0 {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            },
            TaskOptions::pinned(cpu),
        )
        .map_err(|_| "scheduler benchmark sleeper admission failed")?;
    }

    let result = task::with_timeout(scheduler_handoff(cpu), PEER_TIMEOUT_MS).await;
    sleepers.0.store(1, Ordering::Release);
    sleepers.1.wake_all();
    match result {
        TimeoutResult::Completed(result) => result,
        _ => Err("scheduler benchmark peer timed out"),
    }
}

async fn scheduler_handoff(cpu: crate::cpu::CpuId) -> Result<(), &'static str> {
    for _ in 0..WARMUP {
        task::yield_now().await;
    }
    let mut samples = Samples::new(SAMPLES);
    for _ in 0..SAMPLES {
        let start = clock();
        task::yield_now().await;
        samples.record(clock().wrapping_sub(start));
    }
    samples.report("scheduler_yield_resume", 1, 0);

    let channels = Arc::new((Signal::default(), Signal::default()));
    let peer = Arc::clone(&channels);
    task::spawn(
        async move {
            let mut previous = 0;
            for _ in 0..WARMUP + SAMPLES {
                let started = peer.0.changed(previous).await;
                let resumed = clock();
                previous = started;
                peer.1.notify(resumed);
            }
        },
        TaskOptions::pinned(cpu),
    )
    .map_err(|_| "scheduler benchmark peer admission failed")?;

    let mut previous = 0;
    let mut samples = Samples::new(SAMPLES);
    for index in 0..WARMUP + SAMPLES {
        let start = clock();
        channels.0.notify(start);
        let resumed = channels.1.changed(previous).await;
        previous = resumed;
        if index >= WARMUP {
            samples.record(resumed.wrapping_sub(start));
        }
    }
    samples.report("scheduler_wake_resume", 1, 0);
    Ok(())
}

async fn remote_handoff() -> Result<(), &'static str> {
    // The runtime test task stays pinned to its launch CPU for every sample.
    let source = CurrentCpu::acquire()
        .ok_or("remote handoff requires a bound source CPU")?
        .id();
    let topology = crate::cpu::snapshot();
    let destination = topology
        .online()
        .iter()
        .find(|&cpu| cpu != source)
        .ok_or("remote handoff requires a second online CPU")?;

    let signals = Arc::new((Signal::default(), Signal::default()));
    let peer = Arc::clone(&signals);
    task::spawn(
        async move {
            let mut previous = 0;
            for _ in 0..WARMUP + SAMPLES {
                let request = peer.0.changed(previous).await;
                if request == u64::MAX {
                    return;
                }
                previous = request;
                peer.1.notify(request);
            }
        },
        TaskOptions::pinned(destination),
    )
    .map_err(|_| "remote handoff peer admission failed")?;

    let measurement = async {
        let mut samples = Samples::new(SAMPLES);
        for index in 0..WARMUP + SAMPLES {
            let previous = index as u64;
            let start = clock();
            signals.0.notify(previous + 1);
            if signals.1.changed(previous).await != previous + 1 {
                return Err("remote handoff reply did not match the request");
            }
            if index >= WARMUP {
                samples.record(clock().wrapping_sub(start));
            }
        }
        samples.report("scheduler_remote_wake_roundtrip", 1, 0);
        Ok(())
    };
    let result = task::with_timeout(measurement, PEER_TIMEOUT_MS).await;
    signals.0.notify(u64::MAX);
    match result {
        TimeoutResult::Completed(result) => result,
        _ => Err("remote handoff peer timed out"),
    }
}

fn heap() -> Result<(), &'static str> {
    const ALLOCATION_BYTES: usize = 64;
    measure(
        "heap_alloc_free_64b",
        ALLOC_WARMUP,
        ALLOC_SAMPLES,
        ALLOCATION_BYTES,
        || {
            let mut allocation = Vec::<u8>::new();
            allocation
                .try_reserve_exact(ALLOCATION_BYTES)
                .map_err(|_| "small heap allocation failed")?;
            black_box(allocation.as_mut_ptr());
            Ok(())
        },
    )
}

async fn memory() -> Result<(), &'static str> {
    measure(
        "frame_alloc_free",
        ALLOC_WARMUP,
        ALLOC_SAMPLES,
        4096,
        || {
            let owner = pmm::alloc_frame().map_err(|_| "frame allocation failed")?;
            black_box(owner.as_u64());
            pmm::dealloc_frame(owner);
            Ok(())
        },
    )?;
    measure(
        "contiguous_alloc_free",
        ALLOC_WARMUP,
        ALLOC_SAMPLES,
        8 * 4096,
        || {
            let owner =
                pmm::alloc_contiguous_frames(8).map_err(|_| "contiguous allocation failed")?;
            black_box(owner.as_u64());
            owner.release();
            Ok(())
        },
    )?;

    let virt = vm::allocate_kernel_virt(8);
    let owner = pmm::alloc_contiguous_frames(8).map_err(|_| "mapping backing allocation failed")?;
    let phys = vm::PhysAddr::new(owner.as_u64());
    let bytes = owner.size_bytes();
    let result = measure("map_unmap_range", WARMUP, SAMPLES, bytes as usize, || {
        // SAFETY: the fixture exclusively reserves the virtual range and retains
        // the RAM. No code or device uses the temporary mapping.
        unsafe {
            vm::global_map_range(virt, phys, bytes, vm::PageFlags::kernel_data())
                .map_err(|_| "range map failed")?;
            vm::global_unmap_range(virt, bytes).map_err(|_| "range unmap failed")
        }
    });
    // On failure the physical owner is never returned: a translation may remain.
    result?;
    owner.release();
    local_page_table_updates()?;
    let cpu = CurrentCpu::acquire()
        .ok_or("memory benchmark needs a CPU")?
        .id();
    let topology = crate::cpu::snapshot();
    if let Some(peer) = topology.online().iter().find(|&id| id != cpu) {
        match task::with_timeout(cross_cpu_return(peer), PEER_TIMEOUT_MS).await {
            TimeoutResult::Completed(result) => result?,
            _ => return Err("cross-CPU frame return timed out"),
        }
    } else {
        log::info!("[kernel-perf] workload=cross_cpu_frame_return status=requires_smp");
    }
    Ok(())
}

fn local_page_table_updates() -> Result<(), &'static str> {
    const PAGES: usize = 64;
    const PAGE_BYTES: u64 = vm::PageSize::Size4KiB.as_bytes();

    let data = pmm::alloc_contiguous_frames(PAGES).map_err(|_| "private data allocation failed")?;
    let tables = match pmm::alloc_contiguous_frames(4) {
        Ok(tables) => tables,
        Err(_) => {
            data.release();
            return Err("private table allocation failed");
        }
    };
    let root = crate::mm::virt::mapping::phys_to_virt(tables.start_address())
        .as_mut_ptr::<vm::PageTable>();
    let parent_flags = vm::PageFlags::new(vm::PageFlags::PRESENT | vm::PageFlags::WRITABLE);
    // SAFETY: this owner retains four aligned, contiguous tables. The tree
    // stays private throughout measurement and is never installed in CR3.
    unsafe {
        root.write_bytes(0, 4);
        for level in 0..3 {
            let child = vm::PhysAddr::new(tables.as_u64() + (level as u64 + 1) * PAGE_BYTES);
            *(*root.add(level)).entry_mut(0) = vm::PageTableEntry::new(child, parent_flags);
        }
    }
    let result = (|| {
        // SAFETY: all backing belongs to the two retained physical owners,
        // and the tree has no hardware or concurrent software observer.
        let mut manager = unsafe {
            vm::PageTableManager::new(
                vm::PhysAddr::new(tables.as_u64()),
                crate::heap::physical_memory_offset(),
            )
        };
        let address = vm::VirtAddr::new(PAGE_BYTES);
        let physical = vm::PhysAddr::new(data.as_u64());
        let bytes = data.size_bytes();
        let writable = vm::PageFlags::kernel_data();
        measure(
            "map_unmap_64_pages_local",
            WARMUP,
            SAMPLES,
            bytes as usize,
            || {
                // SAFETY: the linked tables already cover this range, and no
                // translation escapes the private hierarchy during either call.
                unsafe {
                    manager
                        .map_range(address, physical, bytes, writable)
                        .map_err(|_| "private range map failed")?;
                    manager
                        .unmap_range(address, bytes)
                        .map_err(|_| "private range unmap failed")
                }
            },
        )?;
        // SAFETY: the private root and its leaf backing remain retained.
        unsafe { manager.map_range(address, physical, bytes, writable) }
            .map_err(|_| "private permission fixture failed")?;
        let read_only = writable.clear(vm::PageFlags::WRITABLE);
        measure(
            "update_flags_64_pages_local",
            WARMUP,
            SAMPLES,
            bytes as usize,
            || {
                // SAFETY: all leaves are mapped and no observer uses this root.
                unsafe { manager.update_flags_range(address, bytes, black_box(read_only)) }
                    .map_err(|_| "private permission update failed")
            },
        )
    })();
    // No live address space can retain a translation from this private tree.
    tables.release();
    data.release();
    result
}

async fn cross_cpu_return(peer_cpu: crate::cpu::CpuId) -> Result<(), &'static str> {
    type Batch = arrayvec::ArrayVec<pmm::PhysicalAllocation, RETURN_BATCH>;
    let handoff = Arc::new((
        crate::sync::Mutex::new(Batch::new()),
        Signal::default(),
        Signal::default(),
    ));
    let peer = Arc::clone(&handoff);
    task::spawn(
        async move {
            for sequence in 1..=WARMUP + SAMPLES {
                let _ = peer.1.changed((sequence - 1) as u64).await;
                let batch = core::mem::take(&mut *peer.0.lock());
                let start = clock();
                for frame in batch {
                    pmm::dealloc_frame(frame);
                }
                peer.2.notify(clock().wrapping_sub(start));
            }
        },
        TaskOptions::pinned(peer_cpu),
    )
    .map_err(|_| "cannot admit cross-CPU frame return worker")?;

    let mut samples = None;
    for index in 0..WARMUP + SAMPLES {
        let mut batch = Batch::new();
        for _ in 0..RETURN_BATCH {
            let owner = pmm::alloc_frame().map_err(|_| "remote return allocation failed")?;
            batch.push(owner);
        }
        *handoff.0.lock() = batch;
        // Zero is reserved for unpublished. The completed-cycle sample is read
        // with its generation below so equal consecutive latencies are valid.
        handoff.2.value.store(0, Ordering::Relaxed);
        handoff.1.notify(index as u64 + 1);
        let elapsed = handoff.2.changed(0).await;
        if let Some(samples) = samples.as_mut() {
            Samples::record(samples, elapsed);
        } else if index + 1 == WARMUP {
            samples = Some(Samples::new(SAMPLES));
        }
    }
    samples.ok_or("remote return has no samples")?.report(
        "cross_cpu_frame_return",
        RETURN_BATCH,
        4096,
    );
    Ok(())
}

fn iommu() -> Result<(), &'static str> {
    use crate::io::iommu::runtime::command::queue::{CommandQueue, IommuCommandKind};

    let queue = CommandQueue::new(None).map_err(|_| "IOMMU command queue admission failed")?;
    measure("iommu_command_roundtrip", WARMUP, SAMPLES, 0, || {
        let completion = queue
            .submit(IommuCommandKind::InvalidateIotlbDomain { domain: 1 })
            .map_err(|_| "IOMMU command publication failed")?;
        // Exercise the actual ring and completion slots without issuing a
        // device invalidation. Keep hardware mappings outside this fixture.
        if queue.process_once(|command| {
            black_box(command);
            Ok(0)
        }) != 1
            || completion.wait_blocking() != 0
        {
            return Err("IOMMU command completion failed");
        }
        Ok(())
    })
}

fn ipc() -> Result<(), &'static str> {
    use kernel_api::ipc::{ChannelHandle, RRef, close_channel, create_channel, current_domain};
    let (out, receive_out) =
        create_channel(current_domain()).map_err(|_| "IPC channel creation failed")?;
    let result = (|| {
        let (back, receive_back) =
            create_channel(current_domain()).map_err(|_| "IPC reply channel creation failed")?;
        let result = measure("typed_ipc_roundtrip", WARMUP, SAMPLES, 64, || {
            let value = RRef::new(black_box([0x5Au8; 64])).map_err(|_| "IPC allocation failed")?;
            value
                .send(ChannelHandle::new(out.id()))
                .map_err(|_| "IPC send failed")?;
            let value = RRef::<[u8; 64]>::recv(ChannelHandle::new(receive_out.id()))
                .map_err(|_| "IPC receive failed")?;
            value
                .send(ChannelHandle::new(back.id()))
                .map_err(|_| "IPC reply failed")?;
            let mut value = RRef::<[u8; 64]>::recv(ChannelHandle::new(receive_back.id()))
                .map_err(|_| "IPC reply receive failed")?;
            if !value
                .with_mut(|bytes| black_box(*bytes) == [0x5A; 64])
                .map_err(|_| "IPC visit failed")?
            {
                return Err("IPC payload changed");
            }
            Ok(())
        });
        let close_back = close_channel(back).and(close_channel(receive_back));
        result.and(close_back.map_err(|_| "IPC reply close failed"))
    })();
    let close_out = close_channel(out).and(close_channel(receive_out));
    result.and(close_out.map_err(|_| "IPC channel close failed"))
}

async fn measure_async<F>(
    name: &str,
    warmup: usize,
    count: usize,
    bytes: usize,
    mut operation: impl FnMut() -> F,
) -> Result<(), &'static str>
where
    F: Future<Output = Result<(), &'static str>>,
{
    for _ in 0..warmup {
        operation().await?;
    }
    let mut samples = Samples::new(count);
    for _ in 0..count {
        let start = clock();
        operation().await?;
        samples.record(clock().wrapping_sub(start));
    }
    samples.report(name, 1, bytes);
    Ok(())
}

async fn storage() -> Result<(), &'static str> {
    use crate::fs::{AsyncInode, AsyncMemoryInode, FileMode, Inode, MemoryInode, PAGE_SIZE};
    use kernel_api::service::storage::StorageTransport;

    let file = Arc::new(MemoryInode::new_file(1, FileMode::DEFAULT_FILE));
    let payload = alloc::vec![0x5Au8; 4 * PAGE_SIZE];
    file.write(0, &payload)
        .map_err(|_| "MemFS fixture write failed")?;
    let first_page = file.get_page(0).ok_or("MemFS fixture has no page")?;
    let inode = AsyncMemoryInode::new(file);
    let bytes = payload.len();
    measure_async("memfs_snapshot", WARMUP, SAMPLES, bytes, || async {
        let snapshot = inode
            .read_zero_copy(0, bytes)
            .await
            .map_err(|_| "MemFS read failed")?;
        if snapshot.len() != bytes
            || snapshot.chunks().next().map(<[u8]>::as_ptr) != Some(first_page.as_ptr())
        {
            return Err("MemFS snapshot length or page identity changed");
        }
        Ok(())
    })
    .await?;

    // The QEMU storage profile attaches exactly one standalone block device
    // (VirtIO, ABI transport Other) beside its inbox NVMe controller.
    for (transport, name) in [
        (StorageTransport::Nvme, "nvme_dma_read_retire"),
        (StorageTransport::Other, "virtio_dma_read_retire"),
    ] {
        let (device, geometry) =
            super::integration::block_device(transport)
                .await
                .map_err(|error| {
                    log::error!("{name}: {error}");
                    "benchmark block device unavailable"
                })?;
        let block_size = geometry.block_size.get() as usize;
        measure_async(name, 16, 256, block_size, move || async move {
            super::integration::read_dma_block(device, geometry)
                .await
                .map_err(|error| {
                    log::error!("{name}: {error}");
                    "benchmark block read failed"
                })?;
            Ok(())
        })
        .await?;
    }
    Ok(())
}
