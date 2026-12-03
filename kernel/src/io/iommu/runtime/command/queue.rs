// ============================================================================
// kernel/src/io/iommu/runtime/command/queue.rs
// ============================================================================

//!
// Per-controller command ownership and preallocated completion records.
// The service host processes bounded batches and wakes admitted waiters.
// Completion metadata is CPU-only and is never published to a device.

use crate::sync::atomic_waker::AtomicWaker;
use crate::sync::lockfree::Backoff;
use crate::sync::lockfree::DEFAULT_QUEUE_SIZE;
use crate::sync::{Mutex, PoisonLock, WakerQueue};
use core::future::poll_fn;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::io::iommu::types::IommuError;

/// Command kinds (initial subset)
#[derive(Debug, Clone)]
pub enum IommuCommandKind {
    InvalidateIotlbDomain { domain: u16 },
    InvalidateIotlbGlobal,
    // TODO: PRQ/QR ops etc.
}

#[derive(Debug)]
struct IommuCommand {
    kind: IommuCommandKind,
    slot: CompletionSlotId,
}

#[derive(Clone, Copy, Debug)]
struct CompletionSlotId(usize);

enum Observer {
    Attached(Option<Waker>),
    Abandoned,
}

enum CompletionState {
    Free,
    Queued(Option<Waker>),
    Cancelled(Observer),
    Running(Observer),
    Finished(i32),
}

struct CompletionSlot(Mutex<CompletionState>);

impl CompletionSlot {
    fn new() -> Self {
        Self(Mutex::new(CompletionState::Free))
    }
}

// Result codes
const RESULT_OK: i32 = 0;
const RESULT_HW_ERR: i32 = -1;
const RESULT_CANCELLED: i32 = -2;
const RESULT_TIMEOUT: i32 = -3;
const RESULT_POISONED: i32 = -4;
const RESULT_INTERRUPTED: i32 = -5;
const MAX_COMPLETION_SPINS: usize = DEFAULT_QUEUE_SIZE * 256;
const MAX_SUBMIT_RETRIES: usize = DEFAULT_QUEUE_SIZE * 4;
const WAIT_WARN_INTERVAL: usize = DEFAULT_QUEUE_SIZE * 16;
const SLOTS_PER_WORD: usize = u64::BITS as usize;
const FREE_SLOT_WORDS: usize = DEFAULT_QUEUE_SIZE.div_ceil(SLOTS_PER_WORD);
const PENDING_CAPACITY: usize = DEFAULT_QUEUE_SIZE - 1;

/// Free bits can be claimed by competing producers. Only a transition to
/// CompletionState::Free returns capacity, after the worker and observer have
/// relinquished access to the record.
struct FreeCompletionSlots([AtomicU64; FREE_SLOT_WORDS]);

impl FreeCompletionSlots {
    fn new() -> Self {
        Self(core::array::from_fn(|index| {
            let slots = (DEFAULT_QUEUE_SIZE - index * SLOTS_PER_WORD).min(SLOTS_PER_WORD);
            AtomicU64::new(u64::MAX >> (SLOTS_PER_WORD - slots))
        }))
    }

    fn reserve(&self) -> Option<CompletionSlotId> {
        self.0.iter().enumerate().find_map(|(index, word)| {
            let previous = word
                .try_update(Ordering::Acquire, Ordering::Relaxed, |free| {
                    free.checked_sub(1).map(|remaining| free & remaining)
                })
                .ok()?;
            Some(CompletionSlotId(
                index * SLOTS_PER_WORD + previous.trailing_zeros() as usize,
            ))
        })
    }

    fn release(&self, slot: CompletionSlotId) {
        let bit = 1 << (slot.0 % SLOTS_PER_WORD);
        let previous = self.0[slot.0 / SLOTS_PER_WORD].fetch_or(bit, Ordering::Release);
        assert_eq!(previous & bit, 0, "completion slot released twice");
    }
}

enum CompletionNotice {
    Observe(Option<Waker>),
    Release,
}

enum CommandStart {
    Execute,
    Cancel(CompletionNotice),
    Closed,
}

enum SubmitFailure {
    Full(IommuCommandKind),
    Closed,
}

/// Returning from the handler is the execution boundary. Unwinding through
/// that boundary preserves the uncertain outcome and closes the queue.
struct RunningCommand<'a> {
    queue: &'a CommandQueue,
    slot: Option<CompletionSlotId>,
}

impl RunningCommand<'_> {
    fn complete(mut self, result: i32) {
        let slot = self.slot.take().expect("running command slot");
        self.queue.finish_command(slot, result);
    }
}

impl Drop for RunningCommand<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            self.queue.poison();
            self.queue.finish_command(slot, RESULT_INTERRUPTED);
        }
    }
}

/// One observer owns the result until it is consumed or explicitly abandoned.
/// The worker independently retains its slot until processing terminates.
pub struct CommandCompletion<'a> {
    slot: Option<CompletionSlotId>,
    queue: &'a CommandQueue,
}

impl CommandCompletion<'_> {
    fn observe(&mut self, waker: Option<Waker>) -> Poll<i32> {
        let Some(slot) = self.slot else {
            panic!("a consumed completion cannot be polled");
        };
        let mut state = self.queue.slots[slot.0].0.lock();
        let stored_waker = match &mut *state {
            CompletionState::Finished(result) => {
                let result = *result;
                *state = CompletionState::Free;
                drop(state);
                self.slot = None;
                self.queue.release_slot(slot);
                return Poll::Ready(result);
            }
            CompletionState::Queued(stored)
            | CompletionState::Cancelled(Observer::Attached(stored))
            | CompletionState::Running(Observer::Attached(stored)) => stored,
            _ => panic!("completion observer lost its slot"),
        };
        let old_waker = waker.and_then(|waker| stored_waker.replace(waker));
        drop(state);
        drop(old_waker);
        Poll::Pending
    }

    /// Consumes the completion. A timed-out command that already started
    /// retains its worker-owned slot until the handler returns.
    pub fn wait_blocking(self) -> i32 {
        self.wait(|| false)
    }

    fn wait(mut self, mut drive_worker: impl FnMut() -> bool) -> i32 {
        let mut backoff = Backoff::new();
        for spins in 0..MAX_COMPLETION_SPINS {
            if let Poll::Ready(result) = self.observe(None) {
                return result;
            }
            if drive_worker() {
                backoff.reset();
            } else {
                if spins > 0 && spins % WAIT_WARN_INTERVAL == 0 {
                    crate::io::log::early_print("[IOMMU] command completion still pending\n");
                }
                backoff.spin();
            }
        }
        RESULT_TIMEOUT
    }

    /// Requests cancellation before the worker takes execution ownership.
    pub fn cancel(&self) -> bool {
        let Some(slot) = self.slot else {
            return false;
        };
        self.queue.cancel_attempts.fetch_add(1, Ordering::Relaxed);
        let mut state = self.queue.slots[slot.0].0.lock();
        let CompletionState::Queued(waker) = &mut *state else {
            return false;
        };
        *state = CompletionState::Cancelled(Observer::Attached(waker.take()));
        true
    }
}

impl Drop for CommandCompletion<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            self.queue.abandon(slot);
        }
    }
}

impl core::future::Future for CommandCompletion<'_> {
    type Output = i32;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<i32> {
        self.get_mut().observe(Some(cx.waker().clone()))
    }
}

/// CPU-owned completion storage has no hardware publication. Queue borrowing
/// retains every initialized atomic slot through futures, workers and waiters;
/// destroying the queue drops wakers before releasing the backing. Ordinary
/// metadata uses the heap; explicit NUMA placement reserves node-local RAM.
enum CompletionRecords {
    Heap(Vec<CompletionSlot>),
    Numa(NodeLocalRecords),
}

struct NodeLocalRecords {
    pointer: core::ptr::NonNull<CompletionSlot>,
    backing: Option<crate::mm::phys::frame_allocator::PhysicalAllocation>,
}
// SAFETY: records expose only shared atomic slot operations; initialization and
// destruction require exclusive ownership, retained by CommandQueue borrows.
unsafe impl Send for NodeLocalRecords {}
unsafe impl Sync for NodeLocalRecords {}
impl CompletionRecords {
    fn new(numa_node: Option<usize>) -> Result<Self, IommuError> {
        if let Some(node) = numa_node {
            return NodeLocalRecords::new(node).map(Self::Numa);
        }
        let mut records = Vec::new();
        records
            .try_reserve_exact(DEFAULT_QUEUE_SIZE)
            .map_err(|_| IommuError::MetadataAllocation)?;
        for _ in 0..DEFAULT_QUEUE_SIZE {
            records.push(CompletionSlot::new());
        }
        Ok(Self::Heap(records))
    }

    fn placed_node(&self) -> Option<usize> {
        match self {
            Self::Heap(_) => None,
            Self::Numa(records) => records
                .backing
                .as_ref()
                .map(|backing| backing.node().as_usize()),
        }
    }
}

impl core::ops::Deref for CompletionRecords {
    type Target = [CompletionSlot];
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Heap(records) => records,
            Self::Numa(records) => records,
        }
    }
}

impl NodeLocalRecords {
    fn new(node: usize) -> Result<Self, IommuError> {
        let bytes = core::mem::size_of::<CompletionSlot>() * DEFAULT_QUEUE_SIZE;
        let frames = bytes.div_ceil(crate::mm::types::PAGE_SIZE_4K);
        let alignment = core::mem::align_of::<CompletionSlot>().max(crate::mm::types::PAGE_SIZE_4K);
        let node = u8::try_from(node).map_err(|_| IommuError::InvalidAddress)?;
        let backing = crate::mm::phys::frame_allocator::alloc_contiguous_frames_aligned_on_node(
            crate::mm::types::NumaNodeId::new(node),
            frames,
            alignment,
        )
        .map_err(IommuError::PhysicalAllocation)?;
        let address = crate::mm::virt::mapping::phys_to_virt(backing.start_address());
        // SAFETY: the PMM owner admits nonzero aligned RAM and the HHDM retains
        // its mapping. Every slot is initialized before any shared publication.
        let pointer =
            unsafe { core::ptr::NonNull::new_unchecked(address.as_u64() as *mut CompletionSlot) };
        for index in 0..DEFAULT_QUEUE_SIZE {
            unsafe { pointer.as_ptr().add(index).write(CompletionSlot::new()) };
        }
        Ok(Self {
            pointer,
            backing: Some(backing),
        })
    }
}
impl core::ops::Deref for NodeLocalRecords {
    type Target = [CompletionSlot];
    fn deref(&self) -> &Self::Target {
        // SAFETY: the owner retains exactly DEFAULT_QUEUE_SIZE initialized slots.
        unsafe { core::slice::from_raw_parts(self.pointer.as_ptr(), DEFAULT_QUEUE_SIZE) }
    }
}
impl Drop for NodeLocalRecords {
    fn drop(&mut self) {
        // SAFETY: no queue borrower remains; all slots and stored wakers retire
        // before consuming RAM release authority. This metadata is never DMA-visible.
        unsafe {
            core::ptr::drop_in_place(core::ptr::slice_from_raw_parts_mut(
                self.pointer.as_ptr(),
                DEFAULT_QUEUE_SIZE,
            ))
        };
        if let Some(backing) = self.backing.take() {
            backing.release();
        }
    }
}

/// The queue owns its channel and completion slots. A completion/future cannot
/// outlive, move or destroy the queue; bounded submission does not leak backing.
pub struct CommandQueue {
    pending: PoisonLock<VecDeque<IommuCommand>>,
    slots: CompletionRecords,
    free_slots: FreeCompletionSlots,
    poisoned: AtomicBool,
    submit_waiters: WakerQueue,
    recv_waiter: AtomicWaker,
    processed_count: AtomicUsize,
    cancelled_count: AtomicUsize,
    cancel_attempts: AtomicUsize,
    send_backpressure_count: AtomicUsize,
}

impl core::fmt::Debug for CommandQueue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CommandQueue")
            .field("poisoned", &self.is_poisoned())
            .field("placed_numa_node", &self.slots.placed_node())
            .field("processed_count", &self.processed_total())
            .field("cancelled_count", &self.cancelled_total())
            .finish()
    }
}

impl CommandQueue {
    /// An explicit node applies to the completion records. The pending ring
    /// and its capacity are established before any command can be submitted.
    pub fn new(numa_node: Option<usize>) -> Result<Self, IommuError> {
        let mut pending = VecDeque::new();
        pending
            .try_reserve_exact(PENDING_CAPACITY)
            .map_err(|_| IommuError::MetadataAllocation)?;
        let slots = CompletionRecords::new(numa_node)?;
        Ok(Self {
            pending: PoisonLock::new(pending),
            slots,
            free_slots: FreeCompletionSlots::new(),
            poisoned: AtomicBool::new(false),
            submit_waiters: WakerQueue::new(),
            recv_waiter: AtomicWaker::new(),
            processed_count: AtomicUsize::new(0),
            cancelled_count: AtomicUsize::new(0),
            cancel_attempts: AtomicUsize::new(0),
            send_backpressure_count: AtomicUsize::new(0),
        })
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::Acquire)
    }

    fn poison(&self) {
        if self.poisoned.swap(true, Ordering::AcqRel) {
            return;
        }

        // Close queued operations. An already running handler still owns its
        // completion and must report its actual outcome before reuse.
        for (index, slot) in self.slots.iter().enumerate() {
            let mut state = slot.0.lock();
            let observer = match &mut *state {
                CompletionState::Queued(waker) => Observer::Attached(waker.take()),
                CompletionState::Cancelled(observer) => {
                    core::mem::replace(observer, Observer::Abandoned)
                }
                _ => continue,
            };
            let notice = Self::finish(&mut state, observer, RESULT_POISONED);
            drop(state);
            self.deliver(CompletionSlotId(index), notice);
        }

        self.submit_waiters.wake_all();
        self.recv_waiter.wake();
    }

    fn with_pending<R>(&self, f: impl FnOnce(&mut VecDeque<IommuCommand>) -> R) -> Result<R, ()> {
        if self.is_poisoned() {
            return Err(());
        }
        match self.pending.lock() {
            Ok(mut pending) => Ok(f(&mut pending)),
            Err(poisoned) => {
                drop(poisoned.into_inner());
                self.poison();
                Err(())
            }
        }
    }

    fn release_slot(&self, slot: CompletionSlotId) {
        self.free_slots.release(slot);
        self.submit_waiters.wake_all();
    }

    fn abandon(&self, slot: CompletionSlotId) {
        let mut state = self.slots[slot.0].0.lock();
        let old_waker = match &mut *state {
            CompletionState::Queued(waker) => {
                self.cancel_attempts.fetch_add(1, Ordering::Relaxed);
                let previous = waker.take();
                *state = CompletionState::Cancelled(Observer::Abandoned);
                previous
            }
            CompletionState::Cancelled(observer) | CompletionState::Running(observer) => {
                let Observer::Attached(previous) =
                    core::mem::replace(observer, Observer::Abandoned)
                else {
                    panic!("command observer abandoned twice");
                };
                previous
            }
            CompletionState::Finished(_) => {
                *state = CompletionState::Free;
                drop(state);
                self.release_slot(slot);
                return;
            }
            CompletionState::Free => panic!("cannot abandon a released command slot"),
        };
        drop(state);
        drop(old_waker);
    }

    fn finish(state: &mut CompletionState, observer: Observer, result: i32) -> CompletionNotice {
        match observer {
            Observer::Attached(waker) => {
                *state = CompletionState::Finished(result);
                CompletionNotice::Observe(waker)
            }
            Observer::Abandoned => {
                *state = CompletionState::Free;
                CompletionNotice::Release
            }
        }
    }

    fn deliver(&self, slot: CompletionSlotId, notice: CompletionNotice) {
        match notice {
            CompletionNotice::Observe(Some(waker)) => waker.wake(),
            CompletionNotice::Observe(None) => {}
            CompletionNotice::Release => self.release_slot(slot),
        }
    }

    fn try_submit(&self, kind: IommuCommandKind) -> Result<CommandCompletion<'_>, SubmitFailure> {
        let slot = self
            .with_pending(|pending| {
                if self.is_poisoned() {
                    return Err(SubmitFailure::Closed);
                }
                if pending.len() == PENDING_CAPACITY {
                    self.send_backpressure_count.fetch_add(1, Ordering::Relaxed);
                    return Err(SubmitFailure::Full(kind));
                }
                let Some(slot) = self.free_slots.reserve() else {
                    return Err(SubmitFailure::Full(kind));
                };
                let mut state = self.slots[slot.0].0.lock();
                if self.is_poisoned() {
                    drop(state);
                    // Admission never reached the ring. The poison transition
                    // wakes submitters after closing their available capacity.
                    self.free_slots.release(slot);
                    return Err(SubmitFailure::Closed);
                }
                assert!(matches!(*state, CompletionState::Free));
                *state = CompletionState::Queued(None);
                pending.push_back(IommuCommand { kind, slot });
                Ok(slot)
            })
            .map_err(|()| SubmitFailure::Closed)??;
        self.recv_waiter.wake();
        Ok(CommandCompletion {
            slot: Some(slot),
            queue: self,
        })
    }

    fn submit_with(
        &self,
        mut kind: IommuCommandKind,
        mut drive_worker: impl FnMut() -> bool,
    ) -> Result<CommandCompletion<'_>, ()> {
        let mut backoff = Backoff::new();
        for _ in 0..MAX_SUBMIT_RETRIES {
            match self.try_submit(kind) {
                Ok(completion) => return Ok(completion),
                Err(SubmitFailure::Closed) => return Err(()),
                Err(SubmitFailure::Full(pending)) => kind = pending,
            }
            if drive_worker() {
                backoff.reset();
            } else {
                backoff.snooze();
            }
        }
        Err(())
    }

    /// Returns a completion for an admitted command. Admission fails after a
    /// bounded retry when either the ring or the completion storage is full.
    pub fn submit(&self, kind: IommuCommandKind) -> Result<CommandCompletion<'_>, ()> {
        self.submit_with(kind, || false)
    }

    /// Asynchronously waits for command admission under backpressure.
    pub fn submit_async(&self, kind: IommuCommandKind) -> SubmitFuture<'_> {
        SubmitFuture {
            queue: self,
            kind: Some(kind),
        }
    }

    /// Waits synchronously for a separate worker to finish the command.
    pub fn submit_sync(&self, kind: IommuCommandKind) -> Result<(), ()> {
        if self.submit(kind)?.wait_blocking() == RESULT_OK {
            Ok(())
        } else {
            Err(())
        }
    }

    /// Processes queued work when admission or completion needs progress.
    pub fn submit_sync_with_worker<F>(
        &self,
        kind: IommuCommandKind,
        mut handler: F,
    ) -> Result<(), ()>
    where
        F: FnMut(&IommuCommandKind) -> Result<i32, ()>,
    {
        let mut drive_worker = || self.process_up_to(&mut handler, 1) != 0;
        let completion = self.submit_with(kind, &mut drive_worker)?;
        if completion.wait(drive_worker) == RESULT_OK {
            Ok(())
        } else {
            Err(())
        }
    }

    /// Waits for pending work or for queue closure to become observable.
    pub async fn wait_for_work(&self) {
        poll_fn(|cx| {
            match self.with_pending(|pending| pending.is_empty()) {
                Ok(true) => {}
                _ => return Poll::Ready(()),
            }
            self.recv_waiter.register(cx.waker());
            match self.with_pending(|pending| pending.is_empty()) {
                Ok(true) => Poll::Pending,
                _ => {
                    self.recv_waiter.clear();
                    Poll::Ready(())
                }
            }
        })
        .await;
    }

    fn start_command(&self, slot: CompletionSlotId) -> CommandStart {
        let mut state = self.slots[slot.0].0.lock();
        if self.is_poisoned() {
            return CommandStart::Closed;
        }
        match &mut *state {
            CompletionState::Queued(waker) => {
                *state = CompletionState::Running(Observer::Attached(waker.take()));
                CommandStart::Execute
            }
            CompletionState::Cancelled(observer) => {
                let observer = core::mem::replace(observer, Observer::Abandoned);
                CommandStart::Cancel(Self::finish(&mut state, observer, RESULT_CANCELLED))
            }
            _ => panic!("pending command has no queued completion slot"),
        }
    }

    fn finish_command(&self, slot: CompletionSlotId, result: i32) {
        let mut state = self.slots[slot.0].0.lock();
        let CompletionState::Running(observer) = &mut *state else {
            panic!("handler finished a command without execution ownership");
        };
        let observer = core::mem::replace(observer, Observer::Abandoned);
        let notice = Self::finish(&mut state, observer, result);
        drop(state);
        self.deliver(slot, notice);
    }

    /// Processes pending commands until the queue is empty or execution is gated.
    pub fn process_once<F>(&self, handler: F) -> usize
    where
        F: FnMut(&IommuCommandKind) -> Result<i32, ()>,
    {
        self.process_up_to(handler, usize::MAX)
    }

    /// Processes at most `max` admitted commands.
    pub fn process_up_to<F>(&self, mut handler: F, max: usize) -> usize
    where
        F: FnMut(&IommuCommandKind) -> Result<i32, ()>,
    {
        let mut processed = 0;
        // LOOP_PROOF: mode=condition; reason=Each consumed command advances the finite processing budget, and an empty or closed queue stops the drain.;
        while processed < max {
            #[cfg(all(test, not(target_os = "none")))]
            if crate::task::fuel::Fuel::is_active() {
                match self.with_pending(|pending| pending.is_empty()) {
                    Ok(false) => {}
                    _ => break,
                }
                if !crate::task::fuel::Fuel::consume(1) {
                    break;
                }
            }

            let Ok(Some(command)) = self.with_pending(VecDeque::pop_front) else {
                break;
            };
            self.submit_waiters.wake_all();

            match self.start_command(command.slot) {
                CommandStart::Execute => {
                    let running = RunningCommand {
                        queue: self,
                        slot: Some(command.slot),
                    };
                    let code = if handler(&command.kind).is_ok() {
                        RESULT_OK
                    } else {
                        RESULT_HW_ERR
                    };
                    running.complete(code);
                }
                CommandStart::Cancel(notice) => {
                    self.cancelled_count.fetch_add(1, Ordering::Relaxed);
                    self.deliver(command.slot, notice);
                }
                CommandStart::Closed => break,
            }
            processed += 1;
            self.processed_count.fetch_add(1, Ordering::Relaxed);
        }

        processed
    }

    /// Diagnostics: total number of processed commands
    pub fn processed_total(&self) -> usize {
        self.processed_count.load(Ordering::Relaxed)
    }

    /// Diagnostics: total number of cancelled commands (completed by worker)
    pub fn cancelled_total(&self) -> usize {
        self.cancelled_count.load(Ordering::Relaxed)
    }

    /// Diagnostics: total number of cancel attempts (calls to cancel()/drops)
    pub fn cancel_attempts_total(&self) -> usize {
        self.cancel_attempts.load(Ordering::Relaxed)
    }

    /// Diagnostics: total send backpressure events observed
    pub fn send_backpressure_total(&self) -> usize {
        self.send_backpressure_count.load(Ordering::Relaxed)
    }
}

/// Pending admission owns the command until the ring accepts it.
pub struct SubmitFuture<'a> {
    queue: &'a CommandQueue,
    kind: Option<IommuCommandKind>,
}

impl<'a> core::future::Future for SubmitFuture<'a> {
    type Output = Result<CommandCompletion<'a>, ()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let kind = this.kind.take().expect("submission was already resolved");
        let kind = match this.queue.try_submit(kind) {
            Ok(completion) => return Poll::Ready(Ok(completion)),
            Err(SubmitFailure::Closed) => return Poll::Ready(Err(())),
            Err(SubmitFailure::Full(kind)) => kind,
        };

        this.queue.submit_waiters.register(cx.waker());
        match this.queue.try_submit(kind) {
            Ok(completion) => Poll::Ready(Ok(completion)),
            Err(SubmitFailure::Closed) => Poll::Ready(Err(())),
            Err(SubmitFailure::Full(kind)) => {
                this.kind = Some(kind);
                Poll::Pending
            }
        }
    }
}

#[cfg(feature = "qemu-test-export")]
pub(crate) fn qemu_smoke_retire_abandoned_completion() -> bool {
    let Some(current) = crate::cpu::CurrentCpu::acquire() else {
        return false;
    };
    let Some(node) = current.memory_node().map(|node| node.as_usize()) else {
        return false;
    };
    let Ok(queue) = CommandQueue::new(Some(node)) else {
        return false;
    };
    if queue.slots.placed_node() != Some(node) {
        return false;
    }

    let mut observed = Vec::new();
    for _ in 1..DEFAULT_QUEUE_SIZE {
        let Ok(completion) = queue.submit(IommuCommandKind::InvalidateIotlbGlobal) else {
            return false;
        };
        if queue.process_once(|_| Ok(0)) != 1 {
            return false;
        }
        observed.push(completion);
    }

    let Ok(abandoned) = queue.submit(IommuCommandKind::InvalidateIotlbGlobal) else {
        return false;
    };
    drop(abandoned);
    if queue.process_once(|_| panic!("abandoned queued command ran")) != 1 {
        return false;
    }
    let Ok(replacement) = queue.submit(IommuCommandKind::InvalidateIotlbGlobal) else {
        return false;
    };
    queue.process_once(|_| Ok(0)) == 1 && replacement.wait_blocking() == RESULT_OK
}

#[cfg(feature = "qemu-test-export")]
pub(crate) async fn qemu_smoke_cancel_queued_command() -> bool {
    let q = CommandQueue::new(None).expect("queue admission");

    let comp = q
        .submit(IommuCommandKind::InvalidateIotlbDomain { domain: 3 })
        .expect("submit");
    if !comp.cancel() {
        return false;
    }

    let processed = q.process_once(|_k| Ok(0));
    if processed != 1 {
        return false;
    }

    let rc = (async { comp.await }).await;
    rc == RESULT_CANCELLED
}

#[cfg(feature = "qemu-test-export")]
pub(crate) fn qemu_smoke_drop_triggers_cancel() -> bool {
    let queue = CommandQueue::new(None).expect("queue admission");
    let completion = queue
        .submit(IommuCommandKind::InvalidateIotlbDomain { domain: 4 })
        .expect("submit");
    drop(completion);

    queue.process_once(|_| panic!("abandoned queued command ran")) == 1
        && queue.cancelled_total() == 1
}

#[cfg(feature = "qemu-test-export")]
pub(crate) fn qemu_smoke_process_up_to_respects_fuel() -> bool {
    let q = CommandQueue::new(None).expect("queue admission");

    let mut comps: Vec<CommandCompletion<'_>> = Vec::new();
    for i in 0..5 {
        comps.push(
            q.submit(IommuCommandKind::InvalidateIotlbDomain { domain: i as u16 })
                .expect("submit"),
        );
    }

    // process_up_to() always enforces `max`; fuel gating is compiled only in #[cfg(test)] paths.
    let first = q.process_up_to(|_k| Ok(0), 2);
    let second = q.process_up_to(|_k| Ok(0), 2);
    let third = q.process_up_to(|_k| Ok(0), 2);
    let _ = comps;
    first == 2 && second == 2 && third == 1
}

#[cfg(feature = "qemu-test-export")]
pub(crate) fn qemu_smoke_metrics_counts() -> bool {
    let q = CommandQueue::new(None).expect("queue admission");
    if q.processed_total() != 0 || q.cancelled_total() != 0 || q.cancel_attempts_total() != 0 {
        return false;
    }

    let comp = q
        .submit(IommuCommandKind::InvalidateIotlbDomain { domain: 1 })
        .expect("submit");
    if !comp.cancel() {
        return false;
    }
    if q.cancel_attempts_total() < 1 {
        return false;
    }

    let processed = q.process_once(|_k| Ok(0));
    processed == 1 && q.cancelled_total() >= 1 && q.processed_total() == 1
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate alloc;

    #[cfg(feature = "std")]
    #[derive(Default)]
    struct CompletionWake(AtomicUsize);

    #[cfg(feature = "std")]
    impl std::task::Wake for CompletionWake {
        fn wake(self: alloc::sync::Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[cfg(feature = "std")]
    fn poison_receiver_lock(q: &CommandQueue) {
        {
            let _guard = q.pending.lock().unwrap();
            crate::sync::set_panicking(true);
        }
        crate::sync::set_panicking(false);
        assert!(q.pending.is_poisoned());
    }

    #[cfg(feature = "std")]
    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn test_cmd_queue_basic() {
        let q = CommandQueue::new(None).expect("queue admission");
        let completion = q
            .submit(IommuCommandKind::InvalidateIotlbDomain { domain: 1 })
            .expect("submit");
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| q.process_once(|_| Ok(RESULT_OK)));
            assert_eq!(completion.wait_blocking(), RESULT_OK);
            assert_eq!(worker.join().expect("worker join failed"), 1);
        });
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn completion_keeps_its_result_until_observed() {
        use core::future::Future;
        let queue = CommandQueue::new(None).expect("queue admission");
        let mut first = queue
            .submit(IommuCommandKind::InvalidateIotlbDomain { domain: 1 })
            .expect("first submission");
        assert_eq!(queue.process_once(|_| Err(())), 1);
        let second = queue
            .submit(IommuCommandKind::InvalidateIotlbDomain { domain: 2 })
            .expect("second submission");
        assert_eq!(queue.process_once(|_| Ok(0)), 1);
        assert_eq!(second.wait_blocking(), RESULT_OK);
        let mut context = Context::from_waker(core::task::Waker::noop());
        assert_eq!(
            Pin::new(&mut first).poll(&mut context),
            Poll::Ready(RESULT_HW_ERR)
        );
    }

    // Ensure `CommandCompletion` works as a Future (wakes properly)
    #[cfg(feature = "std")]
    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn test_cmd_completion_future() {
        use core::future::Future;
        let q = CommandQueue::new(None).expect("queue admission");
        let observer = alloc::sync::Arc::new(CompletionWake::default());
        let waker = core::task::Waker::from(observer.clone());
        let mut context = Context::from_waker(&waker);
        let mut completion = core::pin::pin!(
            q.submit(IommuCommandKind::InvalidateIotlbDomain { domain: 42 })
                .expect("submit")
        );
        assert_eq!(completion.as_mut().poll(&mut context), Poll::Pending);
        assert_eq!(
            q.process_once(|kind| {
                assert!(matches!(
                    kind,
                    IommuCommandKind::InvalidateIotlbDomain { domain: 42 }
                ));
                Ok(0)
            }),
            1
        );
        assert_eq!(observer.0.load(Ordering::Relaxed), 1);
        assert_eq!(
            completion.as_mut().poll(&mut context),
            Poll::Ready(RESULT_OK)
        );
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn completion_records_initialize_before_queue_publication() {
        let q = CommandQueue::new(None).expect("queue admission");
        assert_eq!(q.slots.len(), DEFAULT_QUEUE_SIZE);
        let completion = q
            .submit(IommuCommandKind::InvalidateIotlbGlobal)
            .expect("submit");
        assert_eq!(q.process_once(|_| Ok(0)), 1);
        assert_eq!(completion.wait_blocking(), RESULT_OK);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn completion_admission_rejects_unrepresentable_node_hint() {
        let error = CommandQueue::new(Some(usize::MAX)).unwrap_err();
        assert_eq!(error, IommuError::InvalidAddress);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn timeout_during_execution_retains_worker_slot_until_completion() {
        let queue = CommandQueue::new(None).expect("queue admission");
        let mut retained_results = Vec::new();
        for _ in 1..DEFAULT_QUEUE_SIZE {
            let completion = queue
                .submit(IommuCommandKind::InvalidateIotlbGlobal)
                .expect("submit");
            assert_eq!(queue.process_once(|_| Ok(0)), 1);
            retained_results.push(completion);
        }
        let mut timed = Some(
            queue
                .submit(IommuCommandKind::InvalidateIotlbGlobal)
                .expect("submit"),
        );
        assert_eq!(
            queue.process_once(|_| {
                assert_eq!(
                    timed.take().expect("running observer").wait_blocking(),
                    RESULT_TIMEOUT
                );
                assert!(matches!(
                    queue.try_submit(IommuCommandKind::InvalidateIotlbGlobal),
                    Err(SubmitFailure::Full(_))
                ));
                Ok(0)
            }),
            1
        );
        assert!(
            queue
                .try_submit(IommuCommandKind::InvalidateIotlbGlobal)
                .is_ok()
        );
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn full_ring_recovers_admission_without_reusing_completed_results() {
        let queue = CommandQueue::new(None).expect("queue admission");
        let retained: Vec<_> = (0..PENDING_CAPACITY)
            .map(|_| {
                queue
                    .submit(IommuCommandKind::InvalidateIotlbGlobal)
                    .expect("submit")
            })
            .collect();
        assert!(matches!(
            queue.try_submit(IommuCommandKind::InvalidateIotlbGlobal),
            Err(SubmitFailure::Full(_))
        ));
        assert_eq!(queue.process_up_to(|_| Ok(0), 1), 1);
        assert!(
            queue
                .try_submit(IommuCommandKind::InvalidateIotlbGlobal)
                .is_ok()
        );
        assert_eq!(
            retained
                .into_iter()
                .next()
                .expect("first submission")
                .wait_blocking(),
            RESULT_OK
        );
    }

    #[cfg(feature = "std")]
    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn handler_unwind_reports_unknown_execution_and_closes_pending_commands() {
        let queue = CommandQueue::new(None).expect("queue admission");
        let running = queue
            .submit(IommuCommandKind::InvalidateIotlbDomain { domain: 1 })
            .expect("first submission");
        let pending = queue
            .submit(IommuCommandKind::InvalidateIotlbDomain { domain: 2 })
            .expect("second submission");
        let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            queue.process_once(|_| panic!("interrupted handler"));
        }));
        assert!(failure.is_err());
        assert_eq!(running.wait_blocking(), RESULT_INTERRUPTED);
        assert_eq!(pending.wait_blocking(), RESULT_POISONED);
        assert!(queue.is_poisoned());
    }

    #[cfg(feature = "std")]
    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn test_submit_detects_receiver_poison() {
        let q = CommandQueue::new(None).expect("queue admission");
        poison_receiver_lock(&q);

        assert!(
            q.submit(IommuCommandKind::InvalidateIotlbDomain { domain: 0xbeef })
                .is_err()
        );
        assert!(q.is_poisoned());
    }

    #[cfg(feature = "std")]
    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn test_submit_async_detects_receiver_poison() {
        use core::future::Future;
        let q = CommandQueue::new(None).expect("queue admission");
        poison_receiver_lock(&q);
        let mut context = Context::from_waker(core::task::Waker::noop());
        let mut submission = core::pin::pin!(
            q.submit_async(IommuCommandKind::InvalidateIotlbDomain { domain: 0xcafe })
        );
        assert!(matches!(
            submission.as_mut().poll(&mut context),
            Poll::Ready(Err(()))
        ));
        assert!(q.is_poisoned());
    }

    #[cfg(feature = "std")]
    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn test_wait_for_work_returns_when_queue_poisoned() {
        use core::future::Future;
        let q = CommandQueue::new(None).expect("queue admission");
        let observer = alloc::sync::Arc::new(CompletionWake::default());
        let waker = core::task::Waker::from(observer.clone());
        let mut context = Context::from_waker(&waker);
        let mut wait = core::pin::pin!(q.wait_for_work());
        assert_eq!(wait.as_mut().poll(&mut context), Poll::Pending);
        q.poison();
        assert_eq!(observer.0.load(Ordering::Relaxed), 1);
        assert_eq!(wait.as_mut().poll(&mut context), Poll::Ready(()));
    }

    #[cfg(feature = "std")]
    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn test_submit_async_basic() {
        use core::future::Future;
        let q = CommandQueue::new(None).expect("queue admission");
        let mut context = Context::from_waker(core::task::Waker::noop());
        let mut submission =
            core::pin::pin!(q.submit_async(IommuCommandKind::InvalidateIotlbDomain { domain: 7 }));
        let Poll::Ready(Ok(completion)) = submission.as_mut().poll(&mut context) else {
            panic!("empty queue did not admit a submission");
        };
        let mut completion = core::pin::pin!(completion);
        assert_eq!(completion.as_mut().poll(&mut context), Poll::Pending);
        assert_eq!(
            q.process_once(|kind| {
                assert!(matches!(
                    kind,
                    IommuCommandKind::InvalidateIotlbDomain { domain: 7 }
                ));
                Ok(0)
            }),
            1
        );
        assert_eq!(
            completion.as_mut().poll(&mut context),
            Poll::Ready(RESULT_OK)
        );
    }
}
