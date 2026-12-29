// ============================================================================
// kernel/src/net/l4/socket/state.rs - L4 / ソケット / 状態
// ============================================================================
//! Internal socket state and protocol-specific entries.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::task::Waker;

use crate::net::l3::igmp::MAX_MULTICAST_GROUPS;
use crate::net::l4::tcp::TcpStats;
use crate::net::l4::types::{EndpointAddr, EndpointError, SocketId, SocketResult};
use crate::net::l4::udp::UdpMulticastGroup;
use crate::net::runtime::manager::NetIfId;
use crate::net::types::InterfaceScope;
use kernel_api::resource::net::{PacketByteCount, PacketPayload, PacketPayloadFront};

/// Application-visible state of a TCP socket.
///
/// A connection socket is finished by exactly one owner. Until `Closing` the
/// application handle owns it; `Closing` records that the handle released the
/// connection through a graceful close, after which the runtime unregisters
/// the socket when the connection's TCB ends. `Closed` records that the TCB
/// ended while the handle still owned the socket, which the handle's release
/// then unregisters. A passive child is owned by the listener until accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpSocketState {
    Listening,
    Connecting,
    AwaitingAccept { listener: SocketId },
    Connected,
    Closing,
    Closed,
}

/// What releasing a TCP connection handle through `close` must do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpCloseRequest {
    /// The socket is now `Closing`: the runtime sends the queued data and the
    /// FIN, and unregisters the socket when the TCB ends.
    Graceful,
    /// The connection already ended or was released; the handle unregisters
    /// the socket.
    Release,
    /// The handshake has not completed, so there is no connection to close
    /// gracefully; the handle aborts it.
    Abort,
}

/// Who unregisters a TCP socket whose connection's TCB ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpConnectionEnd {
    /// The handle had released the socket: the ending path unregisters it.
    Unregister,
    /// The listener has not handed this child to a connection handle.
    DiscardPending { listener: SocketId },
    /// The handle still owns the socket, now `Closed`; its release unregisters
    /// it.
    HandleOwned,
    /// The TCB belonged to a listener (an embryonic passive open), whose
    /// socket is not affected by the TCB ending.
    NotConnection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpSocketState {
    Bound,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawSocketState {
    Open,
    Closed,
}

/// The socket lock serializes checking readiness and registering a waiter.
/// No executor callback (including clone and drop) may run under that lock.
#[derive(Default)]
pub(crate) struct SocketWaiter {
    registered: Option<Waker>,
    requested: bool,
}

impl SocketWaiter {
    /// The caller clones before locking and drops the displaced waker after
    /// unlocking. No wake is lost because the readiness check is serialized.
    pub(crate) fn register(&mut self, replacement: &mut Option<Waker>) {
        core::mem::swap(&mut self.registered, replacement);
    }

    pub(in crate::net::l4) fn cancel(&mut self) -> Option<Waker> {
        self.registered.take()
    }

    pub(crate) fn request_wake(&mut self) {
        self.requested = true;
    }

    pub(super) fn take_requested(&mut self) -> Option<Waker> {
        if core::mem::take(&mut self.requested) {
            self.registered.take()
        } else {
            None
        }
    }
}

pub(crate) struct SocketCommon {
    pub local_addr: Option<EndpointAddr>,
    pub remote_addr: Option<EndpointAddr>,
    pub scope: InterfaceScope,
    pub recv_buffer_limit: usize,
    pub send_buffer_limit: usize,
    pub last_error: Option<EndpointError>,
    pub recv_waker: IoWaitQueue,
    pub send_waker: IoWaitQueue,
    pub connect_waker: SocketWaiter,
    pub accept_waker: SocketWaiter,
    pub priority: u8,
}

impl SocketCommon {
    pub const MAX_BUFFER_SIZE: usize = 65536;

    fn new() -> Self {
        Self {
            local_addr: None,
            remote_addr: None,
            scope: InterfaceScope::Any,
            recv_buffer_limit: Self::MAX_BUFFER_SIZE,
            send_buffer_limit: Self::MAX_BUFFER_SIZE,
            last_error: None,
            recv_waker: IoWaitQueue::default(),
            send_waker: IoWaitQueue::default(),
            connect_waker: SocketWaiter::default(),
            accept_waker: SocketWaiter::default(),
            priority: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TcpReceiveState {
    Open,
    PeerFinished,
}

pub(crate) struct TcpSocketEntry {
    pub state: TcpSocketState,
    // Set only by a local admission failure while draining a released
    // socket, never by flow control or by an unacknowledged segment.
    close_failure_since_ms: Option<u64>,
    pub accept_queue: VecDeque<SocketId>,
    pub accept_backlog: usize,
    pub recv_payload_queue: VecDeque<QueuedPayload>,
    pub recv_payload_bytes: usize,
    receive: TcpReceiveState,
    pub send_buffer: TcpSendBuffer,
    pub nodelay: bool,
    pub urgent_pending: bool,
    pub stats: TcpStats,
}

pub(crate) struct QueuedPayload {
    payload: Option<PacketPayload>,
}

pub(crate) struct TcpSendBuffer {
    chunks: VecDeque<QueuedPayload>,
    len: usize,
}

impl QueuedPayload {
    pub fn new(payload: PacketPayload) -> Self {
        Self {
            payload: Some(payload),
        }
    }

    fn remaining_len(&self) -> usize {
        self.payload.as_ref().map_or(0, PacketPayload::total_len)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.remaining_len() == 0
    }

    fn into_remaining_payload(self) -> Option<PacketPayload> {
        self.payload
    }

    /// Split off the first `len` bytes. A failed split keeps every byte here.
    fn take_front(&mut self, len: usize) -> Option<PacketPayload> {
        if len == 0 || len > self.remaining_len() {
            return None;
        }

        let count = PacketByteCount::new(len)?;
        let payload = self.payload.take()?;
        match payload.try_take_front(count) {
            Ok(PacketPayloadFront::Whole(front)) => Some(front),
            Ok(PacketPayloadFront::Prefix { front, remainder }) => {
                self.payload = Some(remainder);
                Some(front)
            }
            Err(error) => {
                self.payload = Some(error.into_owner());
                None
            }
        }
    }
}

impl TcpSendBuffer {
    fn new() -> Self {
        Self {
            chunks: VecDeque::new(),
            len: 0,
        }
    }

    fn len(&self) -> usize {
        self.len
    }

    fn clear(&mut self) {
        self.chunks.clear();
        self.len = 0;
    }

    fn push(
        &mut self,
        payload: PacketPayload,
        limit: usize,
    ) -> Result<(), (EndpointError, PacketPayload)> {
        let payload_len = payload.total_len();
        let available = limit.saturating_sub(self.len);
        if payload_len > available {
            return Err((EndpointError::BufferFull, payload));
        }
        if self.chunks.try_reserve(1).is_err() {
            return Err((EndpointError::ResourceExhausted, payload));
        }
        self.len = self.len.saturating_add(payload_len);
        self.chunks.push_back(QueuedPayload::new(payload));
        Ok(())
    }

    fn trim_empty(&mut self) {
        // LOOP_PROOF: mode=condition; reason=Each pop removes one empty front payload from the exclusively borrowed finite send deque.;
        while matches!(self.chunks.front(), Some(payload) if payload.is_empty()) {
            self.chunks.pop_front();
        }
    }

    /// Take up to `max_len` leading bytes, spanning queued payloads, and at
    /// most `max_segments` packet segments. Bytes that cannot be taken stay
    /// queued in order, so the window may be shorter than requested.
    fn take_segment_window(
        &mut self,
        max_len: usize,
        max_segments: usize,
    ) -> Option<PacketPayload> {
        if max_len == 0 || max_segments == 0 || self.len == 0 {
            return None;
        }
        // A split or a failed segment build may have to put an extra entry
        // in front of a partially consumed payload. Reserve before consuming.
        self.chunks.try_reserve(1).ok()?;
        self.trim_empty();
        let mut remaining = self.len.min(max_len);
        let mut window: Option<PacketPayload> = None;

        // LOOP_PROOF: mode=bounded; reason=Each iteration moves a nonempty front window into the result or stops, and no producer can extend the exclusively borrowed deque.;
        while remaining > 0 {
            let used_segments = window.as_ref().map_or(0, |window| window.segments().len());
            let Some(front) = self.chunks.front_mut() else {
                break;
            };
            let Some(front_payload) = front.payload.as_ref() else {
                break;
            };
            // Bytes of the front payload that fit the remaining segment budget.
            let mut fitting = 0usize;
            for segment in front_payload
                .segments()
                .iter()
                .take(max_segments.saturating_sub(used_segments))
            {
                fitting += segment.len();
            }
            let front_take = remaining.min(fitting);
            if front_take == 0 {
                break;
            }
            let Some(part) = front.take_front(front_take) else {
                break;
            };
            if front.is_empty() {
                self.chunks.pop_front();
            }
            let part_len = part.total_len();
            window = match window {
                None => Some(part),
                Some(window) => match window.try_append(part) {
                    Ok(window) => Some(window),
                    Err(error) => {
                        let (window, part) = error.into_owner();
                        self.chunks.push_front(QueuedPayload::new(part));
                        self.len = self.len.saturating_sub(window.total_len());
                        return Some(window);
                    }
                },
            };
            remaining -= part_len;
        }

        let window = window?;
        self.len = self.len.saturating_sub(window.total_len());
        Some(window)
    }

    fn restore_front(&mut self, payload: PacketPayload) {
        self.len += payload.total_len();
        self.chunks.push_front(QueuedPayload::new(payload));
    }
}

impl TcpSocketEntry {
    pub const DEFAULT_BACKLOG: usize = 128;

    pub fn new(state: TcpSocketState) -> Self {
        Self {
            state,
            close_failure_since_ms: None,
            accept_queue: VecDeque::with_capacity(Self::DEFAULT_BACKLOG),
            accept_backlog: Self::DEFAULT_BACKLOG,
            recv_payload_queue: VecDeque::new(),
            recv_payload_bytes: 0,
            receive: TcpReceiveState::Open,
            send_buffer: TcpSendBuffer::new(),
            nodelay: false,
            urgent_pending: false,
            stats: TcpStats::default(),
        }
    }
}

/// A received datagram waiting in a socket.
pub(crate) struct ReceivedDatagram {
    pub if_id: NetIfId,
    pub source: EndpointAddr,
    pub ttl: u8,
    pub payload: crate::net::l4::udp::UdpPayload,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::net::l4) struct IoWaiterId(u64);

/// One waiting I/O future needs no allocation. Futures sharing a task
/// waker still own independent registrations and cancel separately.
#[derive(Default)]
pub(super) struct IoWaiters {
    first: Option<(IoWaiterId, Waker)>,
    others: alloc::vec::Vec<(IoWaiterId, Waker)>,
}

impl IoWaiters {
    fn cancel(&mut self, id: IoWaiterId) -> Option<Waker> {
        if self.first.as_ref().is_some_and(|(key, _)| *key == id) {
            return core::mem::replace(&mut self.first, self.others.pop()).map(|(_, waker)| waker);
        }
        let index = self.others.iter().position(|(key, _)| *key == id)?;
        Some(self.others.swap_remove(index).1)
    }

    pub(super) fn wake(self) {
        for (_, waker) in self.first.into_iter().chain(self.others) {
            waker.wake();
        }
    }
}

#[derive(Default)]
pub(crate) struct IoWaitQueue {
    next_waiter: u64,
    waiters: IoWaiters,
    requested: bool,
}

impl IoWaitQueue {
    pub(crate) fn request_wake(&mut self) {
        self.requested = true;
    }

    pub(super) fn take_requested(&mut self) -> IoWaiters {
        if core::mem::take(&mut self.requested) {
            core::mem::take(&mut self.waiters)
        } else {
            IoWaiters::default()
        }
    }

    pub(in crate::net::l4) fn cancel(&mut self, id: IoWaiterId) -> Option<Waker> {
        self.waiters.cancel(id)
    }

    pub(in crate::net::l4) fn register(
        &mut self,
        waker: &mut Option<Waker>,
    ) -> SocketResult<IoWaiterId> {
        let id = IoWaiterId(self.next_waiter);
        self.next_waiter = self
            .next_waiter
            .checked_add(1)
            .ok_or(EndpointError::ResourceExhausted)?;
        if self.waiters.first.is_some() {
            self.waiters
                .others
                .try_reserve(1)
                .map_err(|_| EndpointError::ResourceExhausted)?;
        }
        let waker = waker.take().expect("an I/O poll supplies one waker");
        if self.waiters.first.is_none() {
            self.waiters.first = Some((id, waker));
        } else {
            self.waiters.others.push((id, waker));
        }
        Ok(id)
    }
}

pub(crate) struct UdpSocketEntry {
    pub state: UdpSocketState,
    // Sole receive authority, read under this socket's lock on every CPU.
    multicast: Vec<(NetIfId, UdpMulticastGroup)>,
    pub pending_packets: VecDeque<ReceivedDatagram>,
    pub send_ttl: u8,
    pub grant: Option<crate::security::capability::TokenUse<'static>>,
}

impl UdpSocketEntry {
    pub fn new(state: UdpSocketState) -> Self {
        Self {
            state,
            pending_packets: VecDeque::with_capacity(16),
            multicast: Vec::new(),
            send_ttl: 64,
            grant: None,
        }
    }
}

pub(crate) struct RawSocketEntry {
    pub state: RawSocketState,
    pub pending_payloads: VecDeque<(NetIfId, PacketPayload)>,
}

impl RawSocketEntry {
    pub fn new(state: RawSocketState) -> Self {
        Self {
            state,
            pending_payloads: VecDeque::with_capacity(16),
        }
    }
}

pub(crate) enum SocketEntry {
    Tcp(TcpSocketEntry),
    Udp(UdpSocketEntry),
    Raw(RawSocketEntry),
}

pub(crate) struct SocketState {
    pub common: SocketCommon,
    pub entry: SocketEntry,
}

impl Deref for SocketState {
    type Target = SocketCommon;

    fn deref(&self) -> &Self::Target {
        &self.common
    }
}

impl DerefMut for SocketState {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.common
    }
}

impl SocketState {
    pub fn new_tcp(state: TcpSocketState) -> Self {
        Self {
            common: SocketCommon::new(),
            entry: SocketEntry::Tcp(TcpSocketEntry::new(state)),
        }
    }

    pub fn new_udp() -> Self {
        Self {
            common: SocketCommon::new(),
            entry: SocketEntry::Udp(UdpSocketEntry::new(UdpSocketState::Bound)),
        }
    }

    pub fn new_raw() -> Self {
        Self {
            common: SocketCommon::new(),
            entry: SocketEntry::Raw(RawSocketEntry::new(RawSocketState::Open)),
        }
    }

    #[inline]
    pub fn is_tcp(&self) -> bool {
        matches!(self.entry, SocketEntry::Tcp(_))
    }

    #[inline]
    pub fn is_udp(&self) -> bool {
        matches!(self.entry, SocketEntry::Udp(_))
    }

    #[inline]
    pub fn is_raw(&self) -> bool {
        matches!(self.entry, SocketEntry::Raw(_))
    }

    #[inline]
    pub fn tcp(&self) -> Option<&TcpSocketEntry> {
        match &self.entry {
            SocketEntry::Tcp(tcp) => Some(tcp),
            _ => None,
        }
    }

    #[inline]
    pub fn tcp_mut(&mut self) -> Option<&mut TcpSocketEntry> {
        match &mut self.entry {
            SocketEntry::Tcp(tcp) => Some(tcp),
            _ => None,
        }
    }

    #[inline]
    pub fn udp(&self) -> Option<&UdpSocketEntry> {
        match &self.entry {
            SocketEntry::Udp(udp) => Some(udp),
            _ => None,
        }
    }

    #[inline]
    pub fn udp_mut(&mut self) -> Option<&mut UdpSocketEntry> {
        match &mut self.entry {
            SocketEntry::Udp(udp) => Some(udp),
            _ => None,
        }
    }

    #[inline]
    pub fn raw(&self) -> Option<&RawSocketEntry> {
        match &self.entry {
            SocketEntry::Raw(raw) => Some(raw),
            _ => None,
        }
    }

    #[inline]
    pub fn raw_mut(&mut self) -> Option<&mut RawSocketEntry> {
        match &mut self.entry {
            SocketEntry::Raw(raw) => Some(raw),
            _ => None,
        }
    }

    #[inline]
    pub fn tcp_state(&self) -> Option<TcpSocketState> {
        self.tcp().map(|tcp| tcp.state)
    }

    #[inline]
    pub fn udp_state(&self) -> Option<UdpSocketState> {
        self.udp().map(|udp| udp.state)
    }

    #[inline]
    pub fn raw_state(&self) -> Option<RawSocketState> {
        self.raw().map(|raw| raw.state)
    }

    #[inline]
    pub fn set_tcp_state(&mut self, state: TcpSocketState) -> SocketResult<()> {
        let Some(tcp) = self.tcp_mut() else {
            return Err(EndpointError::InvalidArgument);
        };
        tcp.state = state;
        Ok(())
    }

    #[inline]
    pub fn is_tcp_listening(&self) -> bool {
        matches!(self.tcp_state(), Some(TcpSocketState::Listening))
    }

    #[inline]
    pub fn is_tcp_closing_or_closed(&self) -> bool {
        matches!(
            self.tcp_state(),
            Some(TcpSocketState::Closing | TcpSocketState::Closed)
        )
    }

    pub(crate) fn finish_tcp_receive(&mut self) {
        if let Some(tcp) = self.tcp_mut() {
            tcp.receive = TcpReceiveState::PeerFinished;
            self.recv_waker.request_wake();
        }
    }

    pub(crate) fn tcp_receive_finished(&self) -> bool {
        self.is_tcp_closing_or_closed()
            || self
                .tcp()
                .is_some_and(|tcp| tcp.receive == TcpReceiveState::PeerFinished)
    }

    #[inline]
    pub fn is_udp_bound(&self) -> bool {
        matches!(self.udp_state(), Some(UdpSocketState::Bound))
    }

    pub(crate) fn is_multicast_member(
        &self,
        if_id: NetIfId,
        group: impl Into<UdpMulticastGroup>,
    ) -> bool {
        self.is_udp_bound()
            && self.scope.matches_if(if_id)
            && self.multicast_link(group) == Some(if_id)
    }

    pub(crate) fn multicast_link(&self, group: impl Into<UdpMulticastGroup>) -> Option<NetIfId> {
        let group = group.into();
        self.udp()?
            .multicast
            .iter()
            .find_map(|&(id, joined)| (group == joined).then_some(id))
    }

    /// The bootstrap stack reserves its reverse index and admits IGMP before
    /// publishing the receive permission. No fallible work follows admission.
    pub(crate) fn admit_multicast(
        &mut self,
        if_id: NetIfId,
        group: impl Into<UdpMulticastGroup>,
        admit: impl FnOnce() -> bool,
    ) -> bool {
        let Some(udp) = self.udp_mut() else {
            return false;
        };
        if udp.multicast.len() >= MAX_MULTICAST_GROUPS
            || udp.multicast.try_reserve(1).is_err()
            || !admit()
        {
            return false;
        }
        udp.multicast.push((if_id, group.into()));
        true
    }

    pub(crate) fn revoke_multicast(
        &mut self,
        if_id: NetIfId,
        group: impl Into<UdpMulticastGroup>,
    ) -> bool {
        let group = group.into();
        let Some(udp) = self.udp_mut() else {
            return false;
        };
        let Some(index) = udp
            .multicast
            .iter()
            .position(|&entry| entry == (if_id, group))
        else {
            return false;
        };
        udp.multicast.swap_remove(index);
        true
    }

    pub(super) fn clear_multicast(&mut self) -> bool {
        let Some(udp) = self.udp_mut() else {
            return false;
        };
        // Only IGMP memberships have a stack-side reverse index to reap.
        let subscribed = udp
            .multicast
            .iter()
            .any(|(_, group)| matches!(group, UdpMulticastGroup::V4(_)));
        udp.multicast.clear();
        subscribed
    }

    #[inline]
    pub fn is_raw_open(&self) -> bool {
        matches!(self.raw_state(), Some(RawSocketState::Open))
    }

    #[inline]
    pub fn mark_closed(&mut self) {
        match &mut self.entry {
            SocketEntry::Tcp(tcp) => {
                tcp.state = TcpSocketState::Closed;
                tcp.recv_payload_queue.clear();
                tcp.recv_payload_bytes = 0;
                tcp.send_buffer.clear();
            }
            SocketEntry::Udp(udp) => {
                udp.state = UdpSocketState::Closed;
                udp.pending_packets.clear();
                // The registry drains waiters only after publishing Closed.
            }
            SocketEntry::Raw(raw) => {
                raw.state = RawSocketState::Closed;
                raw.pending_payloads.clear();
            }
        }
    }

    /// Release a connection handle through a graceful close. Queued send data
    /// is kept for the runtime to transmit ahead of the FIN.
    pub fn request_tcp_close(&mut self) -> TcpCloseRequest {
        let Some(tcp) = self.tcp_mut() else {
            return TcpCloseRequest::Release;
        };
        match tcp.state {
            TcpSocketState::Connected => {
                tcp.state = TcpSocketState::Closing;
                TcpCloseRequest::Graceful
            }
            TcpSocketState::Connecting
            | TcpSocketState::Listening
            | TcpSocketState::AwaitingAccept { .. } => TcpCloseRequest::Abort,
            TcpSocketState::Closing | TcpSocketState::Closed => TcpCloseRequest::Release,
        }
    }

    /// Bound local failures before data/FIN admission. Repeated failures
    /// cannot postpone expiry. A successful admission restarts the budget.
    pub(crate) fn record_close_failure(&mut self) {
        if let Some(tcp) = self.tcp_mut()
            && tcp.state == TcpSocketState::Closing
        {
            tcp.close_failure_since_ms
                .get_or_insert_with(crate::time::get_uptime_ms);
        }
    }

    pub(crate) fn clear_close_failure(&mut self) {
        if let Some(tcp) = self.tcp_mut() {
            tcp.close_failure_since_ms = None;
        }
    }

    pub(crate) fn close_failure_expired(&self, now_ms: u64) -> bool {
        const CLOSE_ADMISSION_TIMEOUT_MS: u64 = 60_000;
        self.tcp().is_some_and(|tcp| {
            tcp.state == TcpSocketState::Closing
                && tcp
                    .close_failure_since_ms
                    .is_some_and(|since| now_ms.saturating_sub(since) >= CLOSE_ADMISSION_TIMEOUT_MS)
        })
    }

    /// Record that the TCB of this socket's connection ended. A handle-owned
    /// connection observes `error` and the closed state on its next operation;
    /// all waiters are woken.
    pub fn end_tcp_connection(&mut self, error: Option<EndpointError>) -> TcpConnectionEnd {
        let end = match self.tcp_state() {
            None | Some(TcpSocketState::Listening) => return TcpConnectionEnd::NotConnection,
            Some(TcpSocketState::Closing) => TcpConnectionEnd::Unregister,
            Some(TcpSocketState::AwaitingAccept { listener }) => {
                TcpConnectionEnd::DiscardPending { listener }
            }
            Some(TcpSocketState::Connecting | TcpSocketState::Connected) => {
                if let Some(error) = error {
                    self.last_error = Some(error);
                }
                TcpConnectionEnd::HandleOwned
            }
            Some(TcpSocketState::Closed) => TcpConnectionEnd::HandleOwned,
        };
        self.mark_closed();
        self.recv_waker.request_wake();
        self.send_waker.request_wake();
        self.connect_waker.request_wake();
        end
    }

    #[inline]
    fn trim_empty_payloads(queue: &mut VecDeque<QueuedPayload>) {
        // LOOP_PROOF: mode=condition; reason=Each iteration removes an empty front payload from the finite exclusively borrowed receive deque.;
        while matches!(queue.front(), Some(payload) if payload.is_empty()) {
            queue.pop_front();
        }
    }

    #[inline]
    pub fn set_urgent_pending(&mut self, pending: bool) {
        if let Some(tcp) = self.tcp_mut() {
            tcp.urgent_pending = pending;
        }
    }

    #[inline]
    pub fn recv_payload_bytes(&self) -> usize {
        self.tcp().map_or(0, |tcp| tcp.recv_payload_bytes)
    }

    #[inline]
    pub fn send_payload_bytes(&self) -> usize {
        self.tcp().map_or(0, |tcp| tcp.send_buffer.len())
    }

    #[inline]
    pub fn has_send_data(&self) -> bool {
        self.send_payload_bytes() > 0
    }

    #[inline]
    pub fn recv_payload(&mut self, max_len: Option<usize>) -> Option<PacketPayload> {
        let tcp = self.tcp_mut()?;
        Self::trim_empty_payloads(&mut tcp.recv_payload_queue);

        let payload = match max_len {
            Some(limit) => {
                let front = tcp.recv_payload_queue.pop_front()?;
                if front.remaining_len() > limit {
                    tcp.recv_payload_queue.push_front(front);
                    return None;
                }
                front.into_remaining_payload()?
            }
            None => tcp
                .recv_payload_queue
                .pop_front()?
                .into_remaining_payload()?,
        };

        tcp.recv_payload_bytes = tcp.recv_payload_bytes.saturating_sub(payload.total_len());
        Self::trim_empty_payloads(&mut tcp.recv_payload_queue);

        if payload.total_len() > 0 {
            self.send_waker.request_wake();
        }

        Some(payload)
    }

    #[inline]
    pub fn send_payload(
        &mut self,
        payload: PacketPayload,
    ) -> Result<(), (EndpointError, PacketPayload)> {
        let limit = self.send_buffer_limit;
        let Some(tcp) = self.tcp_mut() else {
            return Err((EndpointError::InvalidArgument, payload));
        };
        tcp.send_buffer.push(payload, limit)
    }

    /// Take the next send window of at most `max_len` bytes in at most
    /// `max_segments` packet segments.
    #[inline]
    pub fn take_send_segment_window(
        &mut self,
        max_len: usize,
        max_segments: usize,
    ) -> Option<PacketPayload> {
        let tcp = self.tcp_mut()?;
        tcp.send_buffer.take_segment_window(max_len, max_segments)
    }

    /// Restore a window rejected during segment preparation. The caller
    /// must still own the same socket guard that took the window.
    pub(crate) fn restore_send_segment_window(&mut self, payload: PacketPayload) {
        self.tcp_mut()
            .expect("send window belongs to a TCP socket")
            .send_buffer
            .restore_front(payload);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_waiter_exhaustion_preserves_existing_receive_and_empty_datagram() {
        use crate::net::l4::udp::{UdpEndpoint, UdpPayload};
        use crate::net::types::NetworkError;
        use core::future::Future;
        use core::task::{Context, Poll};

        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        let endpoint = UdpEndpoint::bind_in(runtime, InterfaceScope::Any, 42123, None).unwrap();
        let if_id = NetIfId(3);
        let socket = crate::net::l4::socket::find_udp_by_port_in(runtime, 42123, if_id).unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut first = core::pin::pin!(endpoint.recv());
        assert!(first.as_mut().poll(&mut cx).is_pending());

        // Exhaust the ID counter, not host memory, at the same registration boundary.
        socket
            .with_inner_mut(|state| state.recv_waker.next_waiter = u64::MAX)
            .unwrap();
        let mut second = core::pin::pin!(endpoint.recv());
        assert!(matches!(
            second.as_mut().poll(&mut cx),
            Poll::Ready(Err(NetworkError::ResourceExhausted))
        ));

        let peer = EndpointAddr::new([192, 0, 2, 2], 4567);
        socket
            .deliver_udp_payload(if_id, None, peer, 63, UdpPayload::Empty)
            .unwrap();
        assert!(matches!(
            first.as_mut().poll(&mut cx),
            Poll::Ready(Ok((_, _, 63, UdpPayload::Empty)))
        ));
        let mut after_close = core::pin::pin!(endpoint.recv());
        drop(endpoint);
        assert!(matches!(
            after_close.as_mut().poll(&mut cx),
            Poll::Ready(Err(NetworkError::ConnectionClosed))
        ));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn rejected_send_window_is_restored_in_order() {
        use crate::net::l4::test_support::packet_fixture_with_data;
        use crate::net::payload::PacketPayloadView;

        let mut socket = SocketState::new_tcp(TcpSocketState::Connected);
        for data in [b"abc", b"def"] {
            socket
                .send_payload(PacketPayload::try_single(packet_fixture_with_data(data)).unwrap())
                .unwrap();
        }
        let prefix = socket.take_send_segment_window(4, 2).unwrap();
        assert_eq!(socket.send_payload_bytes(), 2);
        socket.restore_send_segment_window(prefix);
        assert_eq!(socket.send_payload_bytes(), 6);
        let restored = socket.take_send_segment_window(6, 3).unwrap();
        assert_eq!(
            PacketPayloadView::new(&restored).read_array::<6>(0),
            Some(*b"abcdef")
        );
        assert!(!socket.has_send_data());
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn peer_fin_records_receive_end_without_releasing_the_socket() {
        let mut socket = SocketState::new_tcp(TcpSocketState::Connected);
        assert!(!socket.tcp_receive_finished());
        socket.finish_tcp_receive();
        assert!(socket.tcp_receive_finished());
        assert_eq!(socket.tcp_state(), Some(TcpSocketState::Connected));
        assert_eq!(socket.request_tcp_close(), TcpCloseRequest::Graceful);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn closed_connection_is_unregistered_by_the_end_of_its_tcb() {
        let mut socket = SocketState::new_tcp(TcpSocketState::Connected);
        assert_eq!(socket.request_tcp_close(), TcpCloseRequest::Graceful);
        assert_eq!(socket.tcp_state(), Some(TcpSocketState::Closing));
        assert_eq!(
            socket.end_tcp_connection(Some(EndpointError::ConnectionReset)),
            TcpConnectionEnd::Unregister
        );
        assert_eq!(socket.tcp_state(), Some(TcpSocketState::Closed));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn connection_ended_under_its_handle_is_released_by_close() {
        let mut socket = SocketState::new_tcp(TcpSocketState::Connected);
        assert_eq!(
            socket.end_tcp_connection(Some(EndpointError::ConnectionReset)),
            TcpConnectionEnd::HandleOwned
        );
        assert_eq!(socket.last_error, Some(EndpointError::ConnectionReset));
        assert_eq!(socket.tcp_state(), Some(TcpSocketState::Closed));
        assert_eq!(socket.request_tcp_close(), TcpCloseRequest::Release);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn handshake_close_aborts_and_listener_ignores_embryonic_ends() {
        let mut connecting = SocketState::new_tcp(TcpSocketState::Connecting);
        assert_eq!(connecting.request_tcp_close(), TcpCloseRequest::Abort);
        assert_eq!(connecting.tcp_state(), Some(TcpSocketState::Connecting));

        let mut listener = SocketState::new_tcp(TcpSocketState::Listening);
        assert_eq!(
            listener.end_tcp_connection(Some(EndpointError::ConnectionRefused)),
            TcpConnectionEnd::NotConnection
        );
        assert_eq!(listener.tcp_state(), Some(TcpSocketState::Listening));
        assert_eq!(listener.last_error, None);
    }
}
