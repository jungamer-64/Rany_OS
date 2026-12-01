// ============================================================================
// kernel/src/net/runtime/device/tx.rs - Per-port transmit admission
// ============================================================================
//! Per-port transmit admission and DMA lease state.
//!
//! An admitted frame is held only as device-visible regions. Owned packets are
//! consumed into regions and retained payloads are frozen, so no CPU handle can
//! write the transmitted bytes while a region exists. The regions keep the
//! backing out of its allocator until the driver's exactly-once completion, or
//! a successful port stop, releases them. Nothing is returned to a sender: a
//! sender that must retransmit keeps its own retained handle.
//!
//! Each lease moves through `Queued -> Submitting -> DeviceOwned -> Free` in
//! one slab owned by its port. The worker retains the descriptor regions
//! across the driver call and applies its result at the batch boundary.
//!
//! A port with several TX queues keeps one FIFO and one worker per queue.
//! A frame's flow hash selects its queue, so the frames of one flow, and the
//! fragments of one datagram, stay in submission order.

extern crate alloc;

use crate::sync::PoisonLock;
use crate::sync::atomic_waker::AtomicWaker;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use arrayvec::ArrayVec;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::Waker;
use exorust_sync::Mutex;
use kernel_api::resource::net::{
    PacketByteCount, PacketDmaRegion, PacketPayload, PacketPayloadFront, PacketRef,
    RetainedPayload, RetainedPayloadFront,
};
use kernel_api::service::netdev::{NetTxMeta, TxDeviceOutcome, TxLeaseId};

/// Number of frames a port may hold between admission and completion.
pub(crate) const TX_LEASE_CAPACITY: usize = 1024;

/// Upper bound on descriptors per frame, independent of what a device reports,
/// so lease storage stays bounded per port.
pub(crate) const TX_FRAME_MAX_SEGMENTS: usize = 16;

/// Leading body bytes that may be moved into a frame header to fit a device's
/// descriptor fan-out. Only protocol headers held in their own segment fit.
const TX_HEADER_COALESCE_MAX: usize = 64;

/// Upper bound on the TX queues a port drives, independent of the device.
pub(crate) const TX_MAX_QUEUES: usize = 8;

pub(super) const TX_SUBMISSION_BATCH: usize = 16;

/// L3 body of a frame.
#[derive(Debug)]
pub(crate) enum TxBody {
    /// The sender gives up these bytes; they may still be extended in place.
    Owned(PacketPayload),
    /// Frozen bytes whose owner keeps a handle of its own.
    Retained(RetainedPayload),
}

impl TxBody {
    pub(crate) const fn payload(&self) -> &PacketPayload {
        match self {
            Self::Owned(payload) => payload,
            Self::Retained(retained) => retained.payload(),
        }
    }

    pub(crate) const fn total_len(&self) -> usize {
        self.payload().total_len()
    }

    pub(crate) fn into_retained(self) -> RetainedPayload {
        match self {
            Self::Owned(payload) => payload.into_retained(),
            Self::Retained(retained) => retained,
        }
    }

    fn segment_count(&self) -> usize {
        self.payload().segments().len()
    }

    /// Split off the first `len` bytes, keeping the variant of each part.
    fn try_take_front(self, len: PacketByteCount) -> Result<(Self, Self), Self> {
        match self {
            Self::Owned(payload) => match payload.try_take_front(len) {
                Ok(PacketPayloadFront::Prefix { front, remainder }) => {
                    Ok((Self::Owned(front), Self::Owned(remainder)))
                }
                Ok(PacketPayloadFront::Whole(payload)) => Err(Self::Owned(payload)),
                Err(error) => Err(Self::Owned(error.into_owner())),
            },
            Self::Retained(retained) => match retained.try_take_front(len) {
                Ok(RetainedPayloadFront::Prefix { front, remainder }) => {
                    Ok((Self::Retained(front), Self::Retained(remainder)))
                }
                Ok(RetainedPayloadFront::Whole(retained)) => Err(Self::Retained(retained)),
                Err(error) => Err(Self::Retained(error.into_owner())),
            },
        }
    }

    fn push_dma_regions(self, regions: &mut ArrayVec<PacketDmaRegion, TX_FRAME_MAX_SEGMENTS>) {
        match self {
            Self::Owned(payload) => regions.extend(payload.into_dma_regions()),
            Self::Retained(retained) => regions.extend(retained.into_dma_regions()),
        }
    }
}

/// The outcome observed by the owner of a control frame. The completion time
/// uses the same clock as protocol timers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxObservation {
    Pending,
    Transmitted { at: u64 },
    Unconfirmed,
}

#[derive(Clone, Debug)]
pub(crate) struct TxReceipt(Arc<Mutex<TxObservation>>);

impl TxReceipt {
    pub(crate) fn reserve() -> Result<(Self, TxReporter), crate::net::types::NetworkError> {
        let status = Arc::try_new(Mutex::new(TxObservation::Pending))
            .map_err(|_| crate::net::types::NetworkError::ResourceExhausted)?;
        Ok((Self(Arc::clone(&status)), TxReporter(Some(status))))
    }

    pub(crate) fn observe(&self) -> TxObservation {
        *self.0.lock()
    }
}

/// A lease owns the only publisher. Dropping it covers rejected admission,
/// driver rejection and leases retired by stop.
#[derive(Debug)]
pub(crate) struct TxReporter(Option<Arc<Mutex<TxObservation>>>);

impl TxReporter {
    pub(crate) fn finish(mut self, outcome: TxDeviceOutcome, at: u64) {
        if let Some(status) = self.0.take() {
            *status.lock() = match outcome {
                TxDeviceOutcome::Transmitted => TxObservation::Transmitted { at },
                TxDeviceOutcome::NotTransmitted | TxDeviceOutcome::OutcomeUnknown => {
                    TxObservation::Unconfirmed
                }
            };
        }
    }
}

impl Drop for TxReporter {
    fn drop(&mut self) {
        if let Some(status) = self.0.take() {
            *status.lock() = TxObservation::Unconfirmed;
        }
    }
}

/// One wire frame: an optional generated header followed by its body.
#[derive(Debug)]
pub(crate) struct TxFrame {
    header: Option<PacketRef>,
    body: TxBody,
    /// Selects the TX queue; frames without one use the port's first queue.
    flow_hash: Option<u32>,
    completion: Option<TxReporter>,
}

impl TxFrame {
    /// A frame whose bytes, headers included, are all in `payload`.
    pub(crate) const fn whole(payload: PacketPayload) -> Self {
        Self {
            header: None,
            body: TxBody::Owned(payload),
            flow_hash: None,
            completion: None,
        }
    }

    /// A generated header packet followed by `body`.
    pub(crate) fn with_header(header: PacketRef, body: TxBody) -> Self {
        Self {
            header: (!header.is_empty()).then_some(header),
            body,
            flow_hash: None,
            completion: None,
        }
    }

    /// Keep this frame on the TX queue of `flow_hash`.
    pub(crate) const fn in_flow(mut self, flow_hash: u32) -> Self {
        self.flow_hash = Some(flow_hash);
        self
    }

    pub(crate) fn observe_completion(mut self, completion: TxReporter) -> Self {
        self.completion = Some(completion);
        self
    }

    pub(crate) fn total_len(&self) -> usize {
        self.header.as_ref().map_or(0, PacketRef::len) + self.body.total_len()
    }

    pub(crate) fn into_parts(self) -> (Option<PacketRef>, TxBody) {
        (self.header, self.body)
    }

    /// Prepare a single-buffer IPv4/IPv6 TCP or UDP frame for device checksum
    /// offload. Frames with a generated header or retained body stay on the
    /// software checksum path because their bytes are not safely mutable here.
    pub(crate) fn prepare_checksum_offload(&mut self) -> Option<NetTxMeta> {
        if self.header.is_some() {
            return None;
        }
        let TxBody::Owned(payload) = &mut self.body else {
            return None;
        };
        let [segment] = payload.segments() else {
            return None;
        };
        let bytes = segment.data();
        let (l4_offset, checksum_offset) =
            if bytes.len() >= 34 && u16::from_be_bytes([bytes[12], bytes[13]]) == 0x0800 {
                let ihl = usize::from(bytes[14] & 0x0f) * 4;
                if ihl < 20 || 14 + ihl + 8 > bytes.len() {
                    return None;
                }
                let protocol = bytes[23];
                let checksum_offset = match protocol {
                    6 => 16,
                    17 => 6,
                    _ => return None,
                };
                (14 + ihl, checksum_offset)
            } else if bytes.len() >= 62 && u16::from_be_bytes([bytes[12], bytes[13]]) == 0x86dd {
                let checksum_offset = match bytes[20] {
                    6 => 16,
                    17 => 6,
                    _ => return None,
                };
                (54, checksum_offset)
            } else {
                return None;
            };
        if l4_offset
            .checked_add(checksum_offset)
            .and_then(|offset| offset.checked_add(2))
            .is_none_or(|end| end > bytes.len())
        {
            return None;
        }
        let mut chunks = payload.chunks_mut();
        let bytes = chunks.next()?;
        bytes[l4_offset + checksum_offset..l4_offset + checksum_offset + 2].fill(0);
        Some(NetTxMeta {
            checksum_start: u16::try_from(l4_offset).ok(),
            checksum_offset: u16::try_from(checksum_offset).ok(),
            ..NetTxMeta::default()
        })
    }

    fn segment_count(&self) -> usize {
        usize::from(self.header.is_some()) + self.body.segment_count()
    }

    /// Fit the frame to `max_segments` descriptors by moving its smallest
    /// leading body segments into the header's tailroom. At most
    /// `TX_HEADER_COALESCE_MAX` bytes are copied; every other body byte stays
    /// in its segment. A frame that cannot fit is returned unchanged.
    fn fit_segments(mut self, max_segments: usize) -> Result<Self, Self> {
        let excess = self.segment_count().saturating_sub(max_segments);
        if excess == 0 {
            return Ok(self);
        }
        let Some(header) = self.header.as_ref() else {
            return Err(self);
        };
        let segments = self.body.payload().segments();
        // The body must keep at least one segment of its own.
        if excess >= segments.len() {
            return Err(self);
        }
        let moved_len: usize = segments[..excess].iter().map(PacketRef::len).sum();
        if moved_len > TX_HEADER_COALESCE_MAX || moved_len > header.tailroom() {
            return Err(self);
        }
        let Some(take) = PacketByteCount::new(moved_len) else {
            return Err(self);
        };
        let (front, remainder) = match self.body.try_take_front(take) {
            Ok(parts) => parts,
            Err(body) => {
                self.body = body;
                return Err(self);
            }
        };
        let Some(header) = self.header.as_mut() else {
            unreachable!("header presence was checked before splitting the body");
        };
        let header_len = header.len();
        if header.try_resize(header_len + moved_len).is_err() {
            unreachable!("header tailroom was checked before splitting the body");
        }
        let mut cursor = header_len;
        for segment in front.payload().segments() {
            let data = segment.data();
            header.data_mut()[cursor..cursor + data.len()].copy_from_slice(data);
            cursor += data.len();
        }
        self.body = remainder;
        Ok(self)
    }

    fn push_dma_regions(self, regions: &mut ArrayVec<PacketDmaRegion, TX_FRAME_MAX_SEGMENTS>) {
        if let Some(header) = self.header
            && let Ok(region) = header.into_dma_region()
        {
            regions.push(region);
        }
        self.body.push_dma_regions(regions);
    }
}

/// Why a frame was not admitted. A rejected frame carries no device access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TxAdmissionCause {
    /// The routed interface is not operational.
    InterfaceDown,
    /// No port is bound to the routed interface.
    PortUnavailable,
    /// The port is stopping or stopped and admits no new DMA work.
    PortStopped,
    /// Every lease of the port is outstanding.
    QueueFull,
    /// The frame needs more descriptors than the port accepts.
    TooManySegments,
}

impl TxAdmissionCause {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::InterfaceDown => "network interface is not operational",
            Self::PortUnavailable => "no device port is bound to the interface",
            Self::PortStopped => "device port admits no new transmissions",
            Self::QueueFull => "device TX leases are exhausted",
            Self::TooManySegments => "frame exceeds the device descriptor limit",
        }
    }
}

/// A rejected frame, returned unchanged with its cause.
pub(crate) struct TxAdmissionError {
    cause: TxAdmissionCause,
    frame: TxFrame,
}

impl TxAdmissionError {
    pub(crate) const fn new(cause: TxAdmissionCause, frame: TxFrame) -> Self {
        Self { cause, frame }
    }

    pub(crate) const fn cause(&self) -> TxAdmissionCause {
        self.cause
    }

    pub(crate) fn into_frame(self) -> TxFrame {
        self.frame
    }
}

/// A completion that did not match an outstanding lease of this port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TxCompletionError {
    /// The identifier names no outstanding lease of this port.
    UnknownLease,
    /// The lease is still queued and was never handed to the driver.
    NotSubmitted,
    /// The lease already received its completion.
    AlreadyCompleted,
}

impl TxCompletionError {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownLease => "TX lease does not belong to this port",
            Self::NotSubmitted => "TX lease was not submitted to the device",
            Self::AlreadyCompleted => "TX lease was already completed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxSlotState {
    Free,
    Queued,
    /// The worker has removed the lease from the FIFO but has not offered it
    /// to the driver yet. Completion is still rejected in this state.
    Batching,
    /// The worker holds the regions. A completion before the batch publishes
    /// the driver's decision is recorded here.
    Submitting {
        completed: Option<TxCompletion>,
    },
    DeviceOwned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TxCompletion {
    outcome: TxDeviceOutcome,
    at: u64,
}

struct SubmittingLease {
    id: TxLeaseId,
    regions: ArrayVec<PacketDmaRegion, TX_FRAME_MAX_SEGMENTS>,
}

pub(crate) enum TxSubmissionOutcome {
    Accepted,
    Rejected,
    PortStopping,
}

struct TxSlot {
    generation: u32,
    state: TxSlotState,
    regions: ArrayVec<PacketDmaRegion, TX_FRAME_MAX_SEGMENTS>,
    meta: NetTxMeta,
    completion: Option<TxReporter>,
}

struct TxSlab {
    slots: Vec<TxSlot>,
    free: Vec<u32>,
    /// Admitted leases of each TX queue, oldest first.
    queued: Vec<VecDeque<u32>>,
    closed: bool,
}

impl TxSlab {
    fn lease_id(&self, index: u32) -> TxLeaseId {
        let raw = (u64::from(self.slots[index as usize].generation) << 32) | (u64::from(index) + 1);
        TxLeaseId::new(raw).unwrap_or_else(|| unreachable!("slot index encoding is non-zero"))
    }

    fn slot_index(&self, lease_id: TxLeaseId) -> Option<u32> {
        let raw = lease_id.get();
        let index = u32::try_from((raw & u64::from(u32::MAX)).checked_sub(1)?).ok()?;
        let generation = (raw >> 32) as u32;
        let slot = self.slots.get(index as usize)?;
        (slot.generation == generation && slot.state != TxSlotState::Free).then_some(index)
    }

    /// Release the slot's regions, returning backing to its allocators.
    fn free_slot(&mut self, index: u32) {
        let slot = &mut self.slots[index as usize];
        slot.regions.clear();
        slot.completion = None;
        slot.state = TxSlotState::Free;
        slot.generation = slot.generation.wrapping_add(1);
        self.free.push(index);
    }
}

/// Outcome counts of this port's leases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TxLeaseStats {
    pub admitted: u64,
    pub transmitted: u64,
    pub not_transmitted: u64,
    pub outcome_unknown: u64,
    pub driver_rejected: u64,
    pub released_unsubmitted: u64,
    pub released_by_stop: u64,
}

#[derive(Default)]
struct TxLeaseCounters {
    admitted: AtomicU64,
    transmitted: AtomicU64,
    not_transmitted: AtomicU64,
    outcome_unknown: AtomicU64,
    driver_rejected: AtomicU64,
    released_unsubmitted: AtomicU64,
    released_by_stop: AtomicU64,
}

impl TxLeaseCounters {
    fn record_outcome(&self, outcome: TxDeviceOutcome) {
        let counter = match outcome {
            TxDeviceOutcome::Transmitted => &self.transmitted,
            TxDeviceOutcome::NotTransmitted => &self.not_transmitted,
            TxDeviceOutcome::OutcomeUnknown => &self.outcome_unknown,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// Lease storage could not be allocated when the port was created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TxPortAllocationError;

/// Transmit state of one port.
pub(crate) struct NetPortTx {
    slab: PoisonLock<TxSlab>,
    /// One per TX queue, woken when that queue gains a lease or the port closes.
    wakers: Vec<AtomicWaker>,
    active_submissions: [AtomicU64; TX_SUBMISSION_BATCH],
    max_segments: usize,
    counters: TxLeaseCounters,
}

impl NetPortTx {
    /// # Errors
    /// Fails when the lease table cannot be reserved.
    pub(crate) fn new(
        device_max_segments: usize,
        device_queues: usize,
    ) -> Result<Self, TxPortAllocationError> {
        let queues = device_queues.clamp(1, TX_MAX_QUEUES);
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(TX_LEASE_CAPACITY)
            .map_err(|_| TxPortAllocationError)?;
        let mut free = Vec::new();
        free.try_reserve_exact(TX_LEASE_CAPACITY)
            .map_err(|_| TxPortAllocationError)?;
        let mut queued = Vec::new();
        queued
            .try_reserve_exact(queues)
            .map_err(|_| TxPortAllocationError)?;
        let mut wakers = Vec::new();
        wakers
            .try_reserve_exact(queues)
            .map_err(|_| TxPortAllocationError)?;
        for _ in 0..queues {
            let mut fifo = VecDeque::new();
            fifo.try_reserve_exact(TX_LEASE_CAPACITY)
                .map_err(|_| TxPortAllocationError)?;
            queued.push(fifo);
            wakers.push(AtomicWaker::new());
        }
        for index in (0..TX_LEASE_CAPACITY as u32).rev() {
            slots.push(TxSlot {
                generation: 0,
                state: TxSlotState::Free,
                regions: ArrayVec::new(),
                meta: NetTxMeta::default(),
                completion: None,
            });
            free.push(index);
        }
        Ok(Self {
            slab: PoisonLock::new(TxSlab {
                slots,
                free,
                queued,
                closed: false,
            }),
            wakers,
            active_submissions: [const { AtomicU64::new(0) }; TX_SUBMISSION_BATCH],
            max_segments: device_max_segments.clamp(1, TX_FRAME_MAX_SEGMENTS),
            counters: TxLeaseCounters::default(),
        })
    }

    pub(crate) const fn max_segments(&self) -> usize {
        self.max_segments
    }

    pub(crate) fn queue_count(&self) -> usize {
        self.wakers.len()
    }

    fn activate_submission(&self, lease: TxLeaseId) {
        let raw = lease.get();
        if self.active_submissions.iter().any(|slot| {
            slot.compare_exchange(0, raw, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        }) {
            return;
        }
        unreachable!("TX submission batch has a fixed active lease capacity");
    }

    fn active_submission(&self, lease: TxLeaseId) -> bool {
        let raw = lease.get();
        self.active_submissions
            .iter()
            .any(|slot| slot.load(Ordering::Acquire) == raw)
    }

    fn clear_active_submissions(&self) {
        for slot in &self.active_submissions {
            slot.store(0, Ordering::Release);
        }
    }

    pub(crate) fn stats(&self) -> TxLeaseStats {
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        TxLeaseStats {
            admitted: load(&self.counters.admitted),
            transmitted: load(&self.counters.transmitted),
            not_transmitted: load(&self.counters.not_transmitted),
            outcome_unknown: load(&self.counters.outcome_unknown),
            driver_rejected: load(&self.counters.driver_rejected),
            released_unsubmitted: load(&self.counters.released_unsubmitted),
            released_by_stop: load(&self.counters.released_by_stop),
        }
    }

    /// Admit `frame` for transmission.
    ///
    /// # Errors
    /// Returns the unchanged frame when the port is closed, every lease is
    /// outstanding, the frame cannot fit the descriptor limit, or descriptor
    /// storage cannot be reserved.
    pub(crate) fn admit(&self, frame: TxFrame, meta: NetTxMeta) -> Result<(), TxAdmissionError> {
        let queue = frame
            .flow_hash
            .map_or(0, |hash| hash as usize % self.queue_count());
        let mut slab = self.slab.lock().unwrap_or_else(|error| error.into_inner());
        if slab.closed {
            return Err(TxAdmissionError::new(TxAdmissionCause::PortStopped, frame));
        }
        let Some(&index) = slab.free.last() else {
            return Err(TxAdmissionError::new(TxAdmissionCause::QueueFull, frame));
        };
        let slot = &mut slab.slots[index as usize];
        let mut frame = frame
            .fit_segments(self.max_segments)
            .map_err(|frame| TxAdmissionError::new(TxAdmissionCause::TooManySegments, frame))?;
        slot.completion = frame.completion.take();
        frame.push_dma_regions(&mut slot.regions);
        slot.meta = NetTxMeta {
            queue_index: Some(queue as u16),
            ..meta
        };
        slot.state = TxSlotState::Queued;
        slab.free.pop();
        let fifo = &mut slab.queued[queue];
        let was_empty = fifo.is_empty();
        fifo.push_back(index);
        drop(slab);
        self.counters.admitted.fetch_add(1, Ordering::Relaxed);
        if was_empty {
            self.wakers[queue].wake();
        }
        Ok(())
    }

    fn take_queued_batch(
        &self,
        queue: usize,
    ) -> ArrayVec<(SubmittingLease, NetTxMeta), TX_SUBMISSION_BATCH> {
        let mut slab = self.slab.lock().unwrap_or_else(|error| error.into_inner());
        let mut pending = ArrayVec::new();
        if queue >= slab.queued.len() {
            return pending;
        }
        // LOOP_PROOF: mode=condition; reason=The fixed submission batch bounds the number of queued leases removed from the FIFO.;
        while pending.len() < TX_SUBMISSION_BATCH {
            let Some(index) = slab.queued[queue].pop_front() else {
                break;
            };
            let id = slab.lease_id(index);
            let slot = &mut slab.slots[index as usize];
            slot.state = TxSlotState::Batching;
            let regions = core::mem::take(&mut slot.regions);
            pending.push((SubmittingLease { id, regions }, slot.meta));
        }
        pending
    }

    fn requeue_submitting(
        &self,
        queue: usize,
        pending: ArrayVec<(SubmittingLease, NetTxMeta), TX_SUBMISSION_BATCH>,
    ) {
        if pending.is_empty() {
            return;
        }
        let mut slab = self.slab.lock().unwrap_or_else(|error| error.into_inner());
        let mut leases = pending;
        // LOOP_PROOF: mode=condition; reason=Each iteration consumes one lease from the fixed pending batch.;
        while let Some((lease, meta)) = leases.pop() {
            let index = slab
                .slot_index(lease.id)
                .expect("requeued submission must remain outstanding");
            let slot = &mut slab.slots[index as usize];
            slot.regions = lease.regions;
            slot.meta = meta;
            slot.state = TxSlotState::Queued;
            slab.queued[queue].push_front(index);
        }
    }

    /// Offer up to one batch in queue order and publish the outcomes together.
    /// The port worker holds the driver gate from the first offer through
    /// publication. No lease-table lock is held during a driver call, which
    /// may complete the current lease synchronously.
    pub(crate) fn submit_batch(
        &self,
        queue: usize,
        mut submit: impl FnMut(TxLeaseId, &[PacketDmaRegion], NetTxMeta) -> TxSubmissionOutcome,
    ) -> usize {
        let pending = self.take_queued_batch(queue);
        let mut submitted = ArrayVec::<_, TX_SUBMISSION_BATCH>::new();
        let mut unsubmitted = ArrayVec::<_, TX_SUBMISSION_BATCH>::new();
        let mut pending = pending.into_iter();
        // LOOP_PROOF: mode=condition; reason=The iterator owns at most one fixed submission batch and each iteration consumes one lease.;
        while let Some((lease, meta)) = pending.next() {
            self.activate_submission(lease.id);
            let outcome = submit(lease.id, &lease.regions, meta);
            let stopping = matches!(outcome, TxSubmissionOutcome::PortStopping);
            submitted.push((lease, outcome));
            if stopping {
                unsubmitted.extend(&mut pending);
                break;
            }
        }
        if !unsubmitted.is_empty() {
            self.requeue_submitting(queue, unsubmitted);
        }
        let count = submitted.len();
        if count != 0 {
            let mut slab = self.slab.lock().unwrap_or_else(|error| error.into_inner());
            for (lease, outcome) in submitted {
                self.publish_submission(&mut slab, lease, outcome);
            }
        }
        self.clear_active_submissions();
        count
    }

    fn publish_submission(
        &self,
        slab: &mut TxSlab,
        lease: SubmittingLease,
        outcome: TxSubmissionOutcome,
    ) {
        let index = slab
            .slot_index(lease.id)
            .expect("only the submitting worker can retire its lease");
        let slot = &mut slab.slots[index as usize];
        let completed = match slot.state {
            TxSlotState::Batching => None,
            TxSlotState::Submitting { completed } => completed,
            _ => unreachable!(
                "completion during submission records an outcome without retiring the lease"
            ),
        };
        slot.regions = lease.regions;
        match outcome {
            TxSubmissionOutcome::Accepted => {
                if let Some(completed) = completed {
                    self.counters.record_outcome(completed.outcome);
                    if let Some(reporter) = slot.completion.take() {
                        reporter.finish(completed.outcome, completed.at);
                    }
                } else {
                    slot.state = TxSlotState::DeviceOwned;
                    return;
                }
            }
            TxSubmissionOutcome::Rejected => {
                self.counters
                    .driver_rejected
                    .fetch_add(1, Ordering::Relaxed);
            }
            TxSubmissionOutcome::PortStopping => {
                self.counters
                    .released_unsubmitted
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        slab.free_slot(index);
    }

    /// Record the driver's exactly-once completion of an accepted lease.
    ///
    /// # Errors
    /// A lease of another port, a queued lease or a repeated completion is
    /// rejected without changing any lease.
    pub(crate) fn complete(
        &self,
        lease_id: TxLeaseId,
        outcome: TxDeviceOutcome,
    ) -> Result<(), TxCompletionError> {
        let mut slab = self.slab.lock().unwrap_or_else(|error| error.into_inner());
        let index = slab
            .slot_index(lease_id)
            .ok_or(TxCompletionError::UnknownLease)?;
        match slab.slots[index as usize].state {
            TxSlotState::Submitting { completed: None } => {
                slab.slots[index as usize].state = TxSlotState::Submitting {
                    completed: Some(TxCompletion {
                        outcome,
                        at: crate::task::current_tick(),
                    }),
                };
                Ok(())
            }
            TxSlotState::Submitting { completed: Some(_) } => {
                Err(TxCompletionError::AlreadyCompleted)
            }
            TxSlotState::Batching if self.active_submission(lease_id) => {
                slab.slots[index as usize].state = TxSlotState::Submitting {
                    completed: Some(TxCompletion {
                        outcome,
                        at: crate::task::current_tick(),
                    }),
                };
                Ok(())
            }
            TxSlotState::Batching => Err(TxCompletionError::NotSubmitted),
            TxSlotState::DeviceOwned => {
                self.counters.record_outcome(outcome);
                if let Some(completion) = slab.slots[index as usize].completion.take() {
                    completion.finish(outcome, crate::task::current_tick());
                }
                slab.free_slot(index);
                Ok(())
            }
            TxSlotState::Queued => Err(TxCompletionError::NotSubmitted),
            TxSlotState::Free => Err(TxCompletionError::UnknownLease),
        }
    }

    /// Stop admitting frames and release every lease not yet handed to the
    /// driver. Leases the driver may access are kept.
    pub(crate) fn close_and_release_queued(&self) {
        let mut slab = self.slab.lock().unwrap_or_else(|error| error.into_inner());
        slab.closed = true;
        for queue in 0..slab.queued.len() {
            // LOOP_PROOF: mode=condition; reason=Each iteration removes one index from the finite queued list under the slab lock, which no producer holds.;
            while let Some(index) = slab.queued[queue].pop_front() {
                slab.free_slot(index);
                self.counters
                    .released_unsubmitted
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        drop(slab);
        for waker in &self.wakers {
            waker.wake();
        }
    }

    /// Release every accepted lease after the driver proved that device
    /// access to them has ended. A lease still being submitted is released by
    /// its worker when the submission returns.
    pub(crate) fn release_after_stop(&self) {
        let mut slab = self.slab.lock().unwrap_or_else(|error| error.into_inner());
        for index in 0..slab.slots.len() as u32 {
            if slab.slots[index as usize].state == TxSlotState::DeviceOwned {
                slab.free_slot(index);
                self.counters
                    .released_by_stop
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn has_queued(&self, queue: usize) -> bool {
        self.slab
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .queued
            .get(queue)
            .is_some_and(|fifo| !fifo.is_empty())
    }

    pub(crate) fn register_waker(&self, queue: usize, waker: &Waker) {
        if let Some(queue_waker) = self.wakers.get(queue) {
            queue_waker.register(waker);
        }
    }
}
