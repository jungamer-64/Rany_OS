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

use crate::net::l3::ipv4::{IpProtocol, Ipv4Address, pseudo_header_checksum};
use crate::net::l3::ipv6::{Ipv6Address, ipv6_pseudo_header_checksum};
use crate::sync::PoisonLock;
use crate::sync::atomic_waker::AtomicWaker;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use arrayvec::ArrayVec;
use core::ops::Range;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use core::task::Waker;
use exorust_sync::Mutex;
use kernel_api::resource::net::{
    PacketByteCount, PacketDmaRegion, PacketPayload, PacketPayloadFront, PacketRef,
    RetainedPayload, RetainedPayloadFront,
};
use kernel_api::service::netdev::{
    NETDEV_FLAG_TX_CSUM_OFFLOAD, NETDEV_FLAG_TX_CSUM_PARTIAL, NetTxMeta, TxDeviceOutcome, TxLeaseId,
};

/// Number of frames a port may hold between admission and completion.
const TX_SLOT_BITS: u32 = 10;
pub(crate) const TX_LEASE_CAPACITY: usize = 1 << TX_SLOT_BITS;
const TX_SLOT_MASK: u64 = TX_LEASE_CAPACITY as u64 - 1;
// Give each port disjoint sequence ranges. The shared allocator is touched
// once per range, so submission need not contend on a global counter.
const TX_SEQUENCE_BATCH: u64 = 1 << 16;
const TX_SEQUENCE_END: u64 = 1 << (u64::BITS - TX_SLOT_BITS);
static NEXT_TX_SEQUENCE: AtomicU64 = AtomicU64::new(TX_SEQUENCE_BATCH);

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
    /// All globally unique submission identities have been consumed.
    IdentityExhausted,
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
            Self::IdentityExhausted => "device TX lease identity space is exhausted",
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
    Queued(TxLeaseId),
    /// The worker owns the regions. Its queue cursor tells which entries
    /// have been offered to the driver during this batch.
    Submitting {
        id: TxLeaseId,
        queue: usize,
        position: usize,
        completed: Option<TxCompletion>,
    },
    DeviceOwned(TxLeaseId),
}

impl TxSlotState {
    fn id(self) -> Option<TxLeaseId> {
        match self {
            Self::Free => None,
            Self::Queued(id) | Self::Submitting { id, .. } | Self::DeviceOwned(id) => Some(id),
        }
    }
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
    state: TxSlotState,
    regions: ArrayVec<PacketDmaRegion, TX_FRAME_MAX_SEGMENTS>,
    meta: NetTxMeta,
    completion: Option<TxReporter>,
}

struct TxSlab {
    slots: Vec<TxSlot>,
    free: Vec<u32>,
    sequences: Range<u64>,
    /// Admitted leases of each TX queue, oldest first.
    queued: Vec<VecDeque<u32>>,
    closed: bool,
}

impl TxSlab {
    fn reserve_sequence(&mut self) -> Option<u64> {
        if self.sequences.is_empty() {
            let start = NEXT_TX_SEQUENCE
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |start| {
                    (start < TX_SEQUENCE_END).then_some(start + TX_SEQUENCE_BATCH)
                })
                .ok()?;
            self.sequences = start..start + TX_SEQUENCE_BATCH;
        }
        self.sequences.next()
    }

    fn slot_index(&self, id: TxLeaseId) -> Option<u32> {
        let index = (id.get() & TX_SLOT_MASK) as u32;
        (self.slots.get(index as usize)?.state.id() == Some(id)).then_some(index)
    }

    /// Release the slot's regions, returning backing to its allocators.
    fn free_slot(&mut self, index: u32) {
        let slot = &mut self.slots[index as usize];
        slot.regions.clear();
        slot.completion = None;
        slot.state = TxSlotState::Free;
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
    queues: Vec<TxQueueWorker>,
    max_segments: usize,
    checksum: TxChecksumOffload,
    counters: TxLeaseCounters,
}

#[derive(Clone, Copy)]
pub(crate) enum TxChecksumOffload {
    Disabled,
    Transport,
    Partial,
}

impl TxChecksumOffload {
    pub(super) const fn from_port_flags(flags: u32) -> Self {
        if flags & NETDEV_FLAG_TX_CSUM_PARTIAL != 0 {
            Self::Partial
        } else if flags & NETDEV_FLAG_TX_CSUM_OFFLOAD != 0 {
            Self::Transport
        } else {
            Self::Disabled
        }
    }

    fn prepare(self, frame: &TxFrame) -> Option<TxChecksumPreparation> {
        if matches!(self, Self::Disabled) || frame.header.is_some() {
            return None;
        }
        let TxBody::Owned(payload) = &frame.body else {
            return None;
        };
        let [segment] = payload.segments() else {
            return None;
        };
        let bytes = segment.data();
        let protocol_at = |offset| match *bytes.get(offset)? {
            6 => Some(IpProtocol::Tcp),
            17 => Some(IpProtocol::Udp),
            _ => None,
        };
        let (start, length, protocol, sum) = match (bytes.get(12..14)?, bytes.get(14)? >> 4) {
            ([0x08, 0x00], 4) if bytes.len() >= 34 => {
                let ihl = usize::from(bytes[14] & 0x0f) * 4;
                let total = u16::from_be_bytes([bytes[16], bytes[17]]);
                let fragment = u16::from_be_bytes([bytes[20], bytes[21]]);
                if ihl < 20 || fragment & 0x3fff != 0 {
                    return None;
                }
                let length = total.checked_sub(ihl as u16)?;
                let protocol = protocol_at(23)?;
                let sum = pseudo_header_checksum(
                    Ipv4Address::new(bytes[26..30].try_into().ok()?),
                    Ipv4Address::new(bytes[30..34].try_into().ok()?),
                    protocol,
                    length,
                );
                (14 + ihl, length, protocol, sum)
            }
            ([0x86, 0xdd], 6) if bytes.len() >= 54 => {
                let length = u16::from_be_bytes([bytes[18], bytes[19]]);
                let protocol = protocol_at(20)?;
                let sum = ipv6_pseudo_header_checksum(
                    &Ipv6Address::new(bytes[22..38].try_into().ok()?),
                    &Ipv6Address::new(bytes[38..54].try_into().ok()?),
                    protocol,
                    u32::from(length),
                );
                (54, length, protocol, sum)
            }
            _ => return None,
        };
        // Partial offload covers every byte after start, including any
        // trailing data. Require an exact transport span.
        let transport = bytes.get(start..)?;
        if transport.len() != usize::from(length) {
            return None;
        }
        let offset: u16 = match protocol {
            IpProtocol::Tcp if transport.len() >= 20 => 16,
            IpProtocol::Udp
                if transport.len() >= 8
                    && u16::from_be_bytes([transport[4], transport[5]]) == length =>
            {
                6
            }
            _ => return None,
        };
        let seed = match self {
            Self::Partial => {
                let sum = (sum & 0xffff) + (sum >> 16);
                ((sum & 0xffff) + (sum >> 16)) as u16
            }
            Self::Transport => 0,
            Self::Disabled => return None,
        };
        Some(TxChecksumPreparation {
            start: u16::try_from(start).ok()?,
            offset,
            seed,
        })
    }
}

struct TxChecksumPreparation {
    start: u16,
    offset: u16,
    seed: u16,
}

impl TxChecksumPreparation {
    fn apply(self, frame: &mut TxFrame, meta: &mut NetTxMeta) {
        let TxBody::Owned(payload) = &mut frame.body else {
            unreachable!("checksum preparation requires exclusive frame bytes");
        };
        let mut chunks = payload.chunks_mut();
        let bytes = chunks
            .next()
            .expect("prepared a non-empty single-buffer frame");
        let destination = usize::from(self.start) + usize::from(self.offset);
        bytes[destination..destination + 2].copy_from_slice(&self.seed.to_be_bytes());
        meta.checksum_start = Some(self.start);
        meta.checksum_offset = Some(self.offset);
    }
}

struct TxQueueWorker {
    waker: AtomicWaker,
    // One worker writes this cursor. Completion callbacks read it under
    // the slab lock, which also protects publication and cursor reset.
    offered: AtomicUsize,
}

impl NetPortTx {
    /// # Errors
    /// Fails when the lease table cannot be reserved.
    pub(crate) fn new(
        device_max_segments: usize,
        device_queues: usize,
        checksum: TxChecksumOffload,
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
        let mut workers = Vec::new();
        workers
            .try_reserve_exact(queues)
            .map_err(|_| TxPortAllocationError)?;
        for _ in 0..queues {
            let mut fifo = VecDeque::new();
            fifo.try_reserve_exact(TX_LEASE_CAPACITY)
                .map_err(|_| TxPortAllocationError)?;
            queued.push(fifo);
            workers.push(TxQueueWorker {
                waker: AtomicWaker::new(),
                offered: AtomicUsize::new(0),
            });
        }
        for index in (0..TX_LEASE_CAPACITY as u32).rev() {
            slots.push(TxSlot {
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
                sequences: 0..0,
                queued,
                closed: false,
            }),
            queues: workers,
            checksum,
            max_segments: device_max_segments.clamp(1, TX_FRAME_MAX_SEGMENTS),
            counters: TxLeaseCounters::default(),
        })
    }

    pub(crate) const fn max_segments(&self) -> usize {
        self.max_segments
    }

    pub(crate) fn queue_count(&self) -> usize {
        self.queues.len()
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
    /// outstanding, the frame cannot fit the descriptor limit, or identities
    /// are exhausted.
    pub(crate) fn admit(
        &self,
        frame: TxFrame,
        mut meta: NetTxMeta,
    ) -> Result<(), TxAdmissionError> {
        let checksum = if meta.checksum_start.is_none() && meta.checksum_offset.is_none() {
            self.checksum.prepare(&frame)
        } else {
            None
        };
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
        let Some(sequence) = slab.reserve_sequence() else {
            return Err(TxAdmissionError::new(
                TxAdmissionCause::IdentityExhausted,
                frame,
            ));
        };
        let mut frame = frame
            .fit_segments(self.max_segments)
            .map_err(|frame| TxAdmissionError::new(TxAdmissionCause::TooManySegments, frame))?;
        let id = TxLeaseId::new((sequence << TX_SLOT_BITS) | u64::from(index))
            .expect("the global allocation sequence starts above zero");
        // All rejection paths have returned. The frame is exclusively
        // owned here and will become read-only before DMA publication.
        if let Some(checksum) = checksum {
            checksum.apply(&mut frame, &mut meta);
        }
        let slot = &mut slab.slots[index as usize];
        slot.completion = frame.completion.take();
        frame.push_dma_regions(&mut slot.regions);
        slot.meta = NetTxMeta {
            queue_index: Some(queue as u16),
            ..meta
        };
        slot.state = TxSlotState::Queued(id);
        slab.free.pop();
        let fifo = &mut slab.queued[queue];
        let was_empty = fifo.is_empty();
        fifo.push_back(index);
        drop(slab);
        self.counters.admitted.fetch_add(1, Ordering::Relaxed);
        if was_empty {
            self.queues[queue].waker.wake();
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
            let slot = &mut slab.slots[index as usize];
            let TxSlotState::Queued(id) = slot.state else {
                unreachable!("only queued slots belong to the TX FIFO");
            };
            slot.state = TxSlotState::Submitting {
                id,
                queue,
                position: pending.len(),
                completed: None,
            };
            let regions = core::mem::take(&mut slot.regions);
            pending.push((SubmittingLease { id, regions }, slot.meta));
        }
        pending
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
        let mut pending = pending.into_iter();
        // LOOP_PROOF: mode=condition; reason=The iterator owns at most one fixed submission batch and each iteration consumes one lease.;
        while let Some((lease, meta)) = pending.next() {
            self.queues[queue]
                .offered
                .store(submitted.len() + 1, Ordering::Release);
            let outcome = submit(lease.id, &lease.regions, meta);
            let stopping = matches!(outcome, TxSubmissionOutcome::PortStopping);
            submitted.push((lease, outcome));
            if stopping {
                break;
            }
        }
        let count = submitted.len();
        if count != 0 {
            let mut slab = self.slab.lock().unwrap_or_else(|error| error.into_inner());
            for (lease, outcome) in submitted {
                self.publish_submission(&mut slab, lease, outcome);
            }
            // Shutdown drains the FIFOs. The worker retires the remaining
            // leases it already removed from its FIFO before the stop.
            for (lease, _) in pending {
                self.publish_submission(&mut slab, lease, TxSubmissionOutcome::PortStopping);
            }
            self.queues[queue].offered.store(0, Ordering::Release);
        }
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
            TxSlotState::Submitting { completed, .. } => completed,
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
                    slot.state = TxSlotState::DeviceOwned(lease.id);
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
        let slot = &mut slab.slots[index as usize];
        match &mut slot.state {
            TxSlotState::Submitting {
                queue,
                position,
                completed,
                ..
            } => {
                if *position >= self.queues[*queue].offered.load(Ordering::Acquire) {
                    return Err(TxCompletionError::NotSubmitted);
                }
                if completed.is_some() {
                    return Err(TxCompletionError::AlreadyCompleted);
                }
                *completed = Some(TxCompletion {
                    outcome,
                    at: crate::task::current_tick(),
                });
                Ok(())
            }
            TxSlotState::DeviceOwned(_) => {
                self.counters.record_outcome(outcome);
                if let Some(completion) = slot.completion.take() {
                    completion.finish(outcome, crate::task::current_tick());
                }
                slab.free_slot(index);
                Ok(())
            }
            TxSlotState::Queued(_) => Err(TxCompletionError::NotSubmitted),
            TxSlotState::Free => Err(TxCompletionError::UnknownLease),
        }
    }

    /// Stop admitting frames and drain the FIFOs. A worker that already took a
    /// batch releases its unsubmitted leases before leaving the driver gate.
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
        for queue in &self.queues {
            queue.waker.wake();
        }
    }

    /// Release every accepted lease after the driver proved that device
    /// access to them has ended. A lease still being submitted is released by
    /// its worker when the submission returns.
    pub(crate) fn release_after_stop(&self) {
        let mut slab = self.slab.lock().unwrap_or_else(|error| error.into_inner());
        for index in 0..slab.slots.len() as u32 {
            if matches!(
                slab.slots[index as usize].state,
                TxSlotState::DeviceOwned(_)
            ) {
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
        if let Some(worker) = self.queues.get(queue) {
            worker.waker.register(waker);
        }
    }
}

#[cfg(feature = "qemu-test-export")]
pub(super) mod tests {
    use super::super::qemu_tests::packet_fixture;
    use super::*;
    use crate::net::runtime::NetRuntimeHandle;

    pub(in crate::net::runtime::device) fn queued_lease_cannot_be_completed_before_submission(
        _runtime: NetRuntimeHandle,
    ) {
        let tx = NetPortTx::new(8, 1, TxChecksumOffload::Disabled).expect("TX queue");
        let payload = PacketPayload::try_single(packet_fixture(8, 0x9350)).expect("payload");
        assert!(
            tx.admit(TxFrame::whole(payload), NetTxMeta::default())
                .is_ok()
        );
        let queued = tx
            .slab
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .slots[0]
            .state
            .id()
            .expect("queued ID");
        assert_eq!(
            tx.complete(queued, TxDeviceOutcome::Transmitted),
            Err(TxCompletionError::NotSubmitted)
        );
        assert_eq!(
            tx.submit_batch(0, |id, _, _| {
                assert_eq!(id, queued);
                tx.complete(id, TxDeviceOutcome::Transmitted)
                    .expect("completion of the offered lease");
                TxSubmissionOutcome::Accepted
            }),
            1
        );
    }

    pub(in crate::net::runtime::device) fn checksum_offload_seeds_only_admitted_frames(
        _runtime: NetRuntimeHandle,
    ) {
        let tx = NetPortTx::new(1, 1, TxChecksumOffload::Partial).expect("TX queue");
        let frame = || {
            let mut packet = packet_fixture(54, 0xb000);
            let bytes = packet.data_mut();
            bytes.fill(0);
            bytes[12..14].copy_from_slice(&[0x08, 0x00]);
            bytes[14] = 0x45;
            bytes[16..18].copy_from_slice(&40u16.to_be_bytes());
            bytes[23] = 6;
            bytes[26..34].copy_from_slice(&[192, 0, 2, 1, 198, 51, 100, 2]);
            bytes[46] = 0x50;
            bytes[50..52].copy_from_slice(&[0x12, 0x34]);
            TxFrame::whole(PacketPayload::try_single(packet).expect("TCP frame"))
        };
        assert!(tx.admit(frame(), NetTxMeta::default()).is_ok());
        assert_eq!(
            tx.submit_batch(0, |id, regions, meta| {
                assert_eq!(meta.checksum_start, Some(34));
                assert_eq!(meta.checksum_offset, Some(16));
                // SAFETY: submission holds the initialized frame bytes through this visit.
                let bytes = unsafe { core::slice::from_raw_parts(regions[0].cpu_ptr(), 54) };
                assert_eq!(bytes[50..52], [0xec, 0x51]);
                tx.complete(id, TxDeviceOutcome::Transmitted)
                    .expect("completion");
                TxSubmissionOutcome::Accepted
            }),
            1
        );
        tx.close_and_release_queued();
        let rejected = tx
            .admit(frame(), NetTxMeta::default())
            .expect_err("closed queue");
        let (_, body) = rejected.into_frame().into_parts();
        assert_eq!(body.payload().segments()[0].data()[50..52], [0x12, 0x34]);
    }
}
