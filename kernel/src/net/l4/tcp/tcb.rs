// ============================================================================
// kernel/src/net/l4/tcp/tcb.rs - TCP Control Block - 接続状態管理
// ============================================================================
//! # TCP Control Block - 接続状態管理
//!
//! TcpConnectionState, TcpControlBlock, TcbTable, tcp_flags

use crate::sync::{PoisonLock, PoisonRwLock};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use super::congestion::{CongestionAction, TcpCongestionController};
use super::flow_control::FlowController;
use super::window_scale::WindowScaleOption;
use crate::net::l4::types::{
    EndpointAddr, EndpointError, SocketId, conn_key_hash, seq_after, seq_before, seq_leq,
};
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::manager::NetIfId;

/// TCPフラグ
pub mod tcp_flags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;
    pub const ECE: u8 = 0x40;
    pub const CWR: u8 = 0x80;
}

pub use crate::net::l4::tcp::TcpState as TcpConnectionState;

/// TCP制御ブロック（RFC 5681/7323準拠）
#[derive(Debug)]
pub struct TcpControlBlock {
    socket_id: SocketId,
    if_id: NetIfId,
    local: EndpointAddr,
    remote: EndpointAddr,
    state: TcpTcbState,
    pending_error: Option<EndpointError>,
    // Exact (FIN sequence, ACK) of a crossed close, never a general ACK range.
    crossed_fin: Option<(u32, u32)>,
    ooo: super::ooo_queue::ConnectionOooQueue,
}

/// Bind FIN metadata at ingress, before a gap-filling segment can advance
/// SND.UNA or move FIN-WAIT-1 to FIN-WAIT-2.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PeerFin {
    pub(super) seq: u32,
    socket_id: SocketId,
    crossed_ack: Option<u32>,
}

impl PeerFin {
    pub(super) fn admitted(tcb: &TcpControlBlockSnapshot, seq: u32, ack: u32) -> Self {
        let crossed = tcb.state == TcpConnectionState::FinWait1
            && seq_leq(tcb.snd_una, ack)
            && seq_before(ack, tcb.snd_nxt);
        Self {
            seq,
            socket_id: tcb.socket_id,
            crossed_ack: crossed.then_some(ack),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct TcpSequenceSpace {
    snd_nxt: u32,
    snd_una: u32,
    rcv_nxt: u32,
}

/// Peer receive window (SND.WND) with the RFC 9293 update guard.
///
/// Only segments carrying an acceptable ACK (`SND.UNA <= SEG.ACK <= SND.NXT`)
/// may update the window, and only when they are not older than the segment
/// that last updated it (`SND.WL1` / `SND.WL2`). Reordered or out-of-window
/// segments therefore cannot shrink or reopen the window.
#[derive(Debug, Clone, Copy)]
struct PeerWindow {
    /// Window in bytes after applying the peer's window scale.
    bytes: u32,
    /// SEG.SEQ of the segment that last updated the window (SND.WL1).
    wl1: u32,
    /// SEG.ACK of the segment that last updated the window (SND.WL2).
    wl2: u32,
    /// Largest window the peer has offered (RFC 5961 MAX.SND.WND).
    max_bytes: u32,
}

impl PeerWindow {
    fn from_segment(bytes: u32, seg_seq: u32, seg_ack: u32) -> Self {
        Self {
            bytes,
            wl1: seg_seq,
            wl2: seg_ack,
            max_bytes: bytes,
        }
    }

    fn admits_update(&self, seg_seq: u32, seg_ack: u32) -> bool {
        seq_before(self.wl1, seg_seq) || (self.wl1 == seg_seq && seq_leq(self.wl2, seg_ack))
    }

    fn update(&mut self, bytes: u32, seg_seq: u32, seg_ack: u32) {
        self.bytes = bytes;
        self.wl1 = seg_seq;
        self.wl2 = seg_ack;
        self.max_bytes = self.max_bytes.max(bytes);
    }
}

/// Acknowledgment-bearing segment fields that drive ACK and window processing.
#[derive(Debug, Clone, Copy)]
pub(in crate::net::l4::tcp) struct AckSegment {
    pub seq: u32,
    pub ack: u32,
    /// Unscaled window field from the TCP header.
    pub window: u16,
    /// The segment occupies sequence space (payload, SYN or FIN), so it can
    /// never count as a duplicate ACK (RFC 5681 Section 2).
    pub occupies_sequence_space: bool,
}

#[derive(Debug)]
struct HandshakeTimer {
    next_ms: u64,
    interval_ms: u64,
    expires_ms: u64,
}

impl HandshakeTimer {
    fn new(now_ms: u64, lifetime_ms: u64) -> Self {
        Self {
            next_ms: now_ms.saturating_add(1000),
            interval_ms: 1000,
            expires_ms: now_ms.saturating_add(lifetime_ms),
        }
    }

    fn due(&self, now_ms: u64) -> bool {
        now_ms >= self.next_ms.min(self.expires_ms)
    }

    fn take_retry(&mut self, now_ms: u64) -> bool {
        if now_ms < self.next_ms || now_ms >= self.expires_ms {
            return false;
        }
        self.interval_ms = (self.interval_ms * 2).min(60_000);
        self.next_ms = now_ms.saturating_add(self.interval_ms);
        true
    }
}

#[derive(Debug)]
struct TcpHandshakeData {
    seq: TcpSequenceSpace,
    rcv_wnd: u16,
    timer: HandshakeTimer,
    window_scale: WindowScaleOption,
    mss: u32,
    sack_enabled: bool,
    ts_enabled: bool,
    ts_val: u32,
    ts_ecr: u32,
    nagle_enabled: bool,
}

#[derive(Debug)]
struct TcpConnectionData {
    seq: TcpSequenceSpace,
    peer_window: PeerWindow,
    retransmit_count: u8,
    congestion: TcpCongestionController,
    window_scale: WindowScaleOption,
    flow_control: FlowController,
    mss: u32,
    rcv_up: u32,
    rcv_urg: bool,
    sack_enabled: bool,
    ts_enabled: bool,
    ts_val: u32,
    ts_ecr: u32,
    nagle_enabled: bool,
    delayed_ack_pending: u8,
    delayed_ack_timer: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::net::l4::tcp) enum SynReceivedOrigin {
    Passive,
    Simultaneous,
}

#[derive(Debug)]
enum TcpTcbState {
    Closed,
    SynSent(TcpHandshakeData),
    SynReceived {
        data: TcpHandshakeData,
        origin: SynReceivedOrigin,
    },
    Established(TcpConnectionData),
    FinWait1(TcpConnectionData),
    FinWait2(TcpConnectionData, u64),
    CloseWait(TcpConnectionData),
    Closing(TcpConnectionData),
    LastAck(TcpConnectionData),
    TimeWait(TcpConnectionData, u64),
}

impl TcpTcbState {
    fn kind(&self) -> TcpConnectionState {
        match self {
            Self::Closed => TcpConnectionState::Closed,
            Self::SynSent(_) => TcpConnectionState::SynSent,
            Self::SynReceived { .. } => TcpConnectionState::SynReceived,
            Self::Established(_) => TcpConnectionState::Established,
            Self::FinWait1(_) => TcpConnectionState::FinWait1,
            Self::FinWait2(..) => TcpConnectionState::FinWait2,
            Self::CloseWait(_) => TcpConnectionState::CloseWait,
            Self::Closing(_) => TcpConnectionState::Closing,
            Self::LastAck(_) => TcpConnectionState::LastAck,
            Self::TimeWait(..) => TcpConnectionState::TimeWait,
        }
    }

    fn sequence(&self) -> Option<TcpSequenceSpace> {
        match self {
            Self::Closed => None,
            Self::SynSent(data) | Self::SynReceived { data, .. } => Some(data.seq),
            Self::Established(data)
            | Self::FinWait1(data)
            | Self::FinWait2(data, _)
            | Self::CloseWait(data)
            | Self::Closing(data)
            | Self::LastAck(data)
            | Self::TimeWait(data, _) => Some(data.seq),
        }
    }

    fn sequence_mut(&mut self) -> Option<&mut TcpSequenceSpace> {
        match self {
            Self::Closed => None,
            Self::SynSent(data) | Self::SynReceived { data, .. } => Some(&mut data.seq),
            Self::Established(data)
            | Self::FinWait1(data)
            | Self::FinWait2(data, _)
            | Self::CloseWait(data)
            | Self::Closing(data)
            | Self::LastAck(data)
            | Self::TimeWait(data, _) => Some(&mut data.seq),
        }
    }

    fn connection_data(&self) -> Option<&TcpConnectionData> {
        match self {
            Self::Established(data)
            | Self::FinWait1(data)
            | Self::FinWait2(data, _)
            | Self::CloseWait(data)
            | Self::Closing(data)
            | Self::LastAck(data)
            | Self::TimeWait(data, _) => Some(data),
            _ => None,
        }
    }

    fn connection_data_mut(&mut self) -> Option<&mut TcpConnectionData> {
        match self {
            Self::Established(data)
            | Self::FinWait1(data)
            | Self::FinWait2(data, _)
            | Self::CloseWait(data)
            | Self::Closing(data)
            | Self::LastAck(data)
            | Self::TimeWait(data, _) => Some(data),
            _ => None,
        }
    }

    fn handshake_data(&self) -> Option<&TcpHandshakeData> {
        match self {
            Self::SynSent(data) | Self::SynReceived { data, .. } => Some(data),
            _ => None,
        }
    }

    fn handshake_data_mut(&mut self) -> Option<&mut TcpHandshakeData> {
        match self {
            Self::SynSent(data) | Self::SynReceived { data, .. } => Some(data),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TcpControlBlockSnapshot {
    pub socket_id: SocketId,
    pub if_id: NetIfId,
    pub local: EndpointAddr,
    pub remote: EndpointAddr,
    pub state: TcpConnectionState,
    pub(super) syn_received_origin: Option<SynReceivedOrigin>,
    pub snd_nxt: u32,
    pub snd_una: u32,
    pub rcv_nxt: u32,
    /// Peer receive window in bytes (scaled SND.WND).
    pub snd_wnd: u32,
    pub max_snd_wnd: u32,
    pub effective_send_window: u32,
    pub advertised_recv_window: u16,
    pub effective_recv_window: u32,
    /// Payload bytes per full-sized segment after per-segment options.
    pub max_segment_payload: u32,
    pub sack_enabled: bool,
    pub ts_enabled: bool,
    pub ts_ecr: u32,
    pub nagle_enabled: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub(in crate::net::l4::tcp) struct TcpHandshakeOptions {
    pub peer_ts_val: Option<u32>,
    pub local_ts_val: Option<u32>,
    pub sack_permitted: bool,
    pub peer_mss: Option<u16>,
    pub peer_window_scale: Option<u8>,
}

/// SYN-ACK options derived from the SYN-RECEIVED TCB, so the offer and the
/// state that later interprets the peer's segments come from one authority.
#[derive(Debug, Clone, Copy)]
pub(in crate::net::l4::tcp) struct PassiveOpenSynAck {
    /// Our receive window shift, offered only when the peer offered WSopt.
    pub window_scale: Option<u8>,
    pub sack_enabled: bool,
    /// `(TSval, TSecr)` when timestamps were negotiated.
    pub timestamp: Option<(u32, u32)>,
    pub isn: u32,
}

#[derive(Debug, Clone, Copy)]
pub(in crate::net::l4::tcp) struct DelayedAckDue {
    pub if_id: NetIfId,
    pub local: EndpointAddr,
    pub remote: EndpointAddr,
    pub rcv_nxt: u32,
    pub snd_nxt: u32,
    pub window: u16,
    pub timestamp_enabled: bool,
    pub timestamp_echo: u32,
}

impl TcpHandshakeData {
    fn new(isn: u32, nodelay: bool, lifetime_ms: u64) -> Self {
        Self {
            seq: TcpSequenceSpace {
                snd_nxt: isn.wrapping_add(1),
                snd_una: isn,
                rcv_nxt: 0,
            },
            rcv_wnd: 65535,
            timer: HandshakeTimer::new(crate::time::get_uptime_ms(), lifetime_ms),
            window_scale: WindowScaleOption::default_enabled(),
            mss: 536,
            sack_enabled: false,
            ts_enabled: false,
            ts_val: 0,
            ts_ecr: 0,
            nagle_enabled: !nodelay,
        }
    }

    fn apply_options(&mut self, options: TcpHandshakeOptions) {
        if let Some(mss) = options.peer_mss {
            self.mss = mss as u32;
        }
        self.sack_enabled = options.sack_permitted;
        if let (Some(peer_ts), Some(local_ts)) = (options.peer_ts_val, options.local_ts_val) {
            self.ts_enabled = true;
            self.ts_val = local_ts;
            self.ts_ecr = peer_ts;
        } else {
            self.ts_enabled = false;
        }
        if let Some(ws) = options.peer_window_scale {
            self.window_scale.set_snd_scale(ws);
        } else {
            self.window_scale.enabled = false;
        }
    }

    /// Enter a synchronized state. `peer_window` comes from the segment that
    /// completed the handshake: the SYN-ACK window is never scaled
    /// (RFC 7323 Section 2.2), while the ACK completing a passive open is.
    fn into_connection(self, peer_window: PeerWindow) -> TcpConnectionData {
        let mut congestion = TcpCongestionController::with_iss(self.seq.snd_una);
        congestion.update_mss(self.mss);
        let mut flow_control = FlowController::new();
        flow_control.update_peer_window(peer_window.bytes, crate::time::get_uptime_ms());
        TcpConnectionData {
            seq: self.seq,
            peer_window,
            retransmit_count: 0,
            congestion,
            window_scale: self.window_scale,
            flow_control,
            mss: self.mss,
            rcv_up: 0,
            rcv_urg: false,
            sack_enabled: self.sack_enabled,
            ts_enabled: self.ts_enabled,
            ts_val: self.ts_val,
            ts_ecr: self.ts_ecr,
            nagle_enabled: self.nagle_enabled,
            delayed_ack_pending: 0,
            delayed_ack_timer: 0,
        }
    }
}

impl TcpConnectionData {
    /// Connection reconstructed from a SYN cookie. The cookie carries only the
    /// MSS index, so the stateless SYN-ACK offered no window scaling, SACK or
    /// timestamps, and none of them may be assumed here.
    fn from_syncookie(iss: u32, rcv_nxt: u32, mss: u32, peer_window: PeerWindow) -> Self {
        let mut congestion = TcpCongestionController::with_iss(iss);
        congestion.update_mss(mss);
        let mut flow_control = FlowController::new();
        flow_control.update_peer_window(peer_window.bytes, crate::time::get_uptime_ms());
        Self {
            seq: TcpSequenceSpace {
                snd_nxt: iss.wrapping_add(1),
                snd_una: iss.wrapping_add(1),
                rcv_nxt,
            },
            peer_window,
            retransmit_count: 0,
            congestion,
            window_scale: WindowScaleOption::new(),
            flow_control,
            mss,
            rcv_up: 0,
            rcv_urg: false,
            sack_enabled: false,
            ts_enabled: false,
            ts_val: 0,
            ts_ecr: 0,
            nagle_enabled: true,
            delayed_ack_pending: 0,
            delayed_ack_timer: 0,
        }
    }

    fn effective_send_window(&self) -> u32 {
        self.congestion.available_window(self.peer_window.bytes)
    }

    fn effective_recv_window(&self) -> u32 {
        self.flow_control.advertised_window()
    }

    /// Window field for outgoing segments: the receive window shifted by our
    /// negotiated scale and clamped to the 16-bit header field.
    fn advertised_recv_window(&self) -> u16 {
        self.window_scale
            .advertised_window(self.flow_control.advertised_window())
    }

    /// Apply an acceptable ACK (RFC 9293 Section 3.10.7.4 / RFC 5681).
    ///
    /// Duplicate-ACK classification uses the window before this segment's
    /// update. `SEG.ACK < SND.UNA` is an old ACK and changes nothing; an ACK
    /// of unsent data is rejected by the caller before reaching this point.
    fn on_acceptable_ack(&mut self, segment: AckSegment, current_time_ms: u64) -> CongestionAction {
        if seq_before(segment.ack, self.seq.snd_una) || seq_after(segment.ack, self.seq.snd_nxt) {
            return CongestionAction::None;
        }
        let window_bytes = self.window_scale.scale_snd_window(segment.window);
        let is_dup = segment.ack == self.seq.snd_una
            && !segment.occupies_sequence_space
            && window_bytes != 0
            && window_bytes == self.peer_window.bytes
            && self.seq.snd_nxt != self.seq.snd_una;
        let bytes_acked = if is_dup {
            0
        } else {
            segment.ack.wrapping_sub(self.seq.snd_una)
        };

        let action = self.congestion.on_ack(
            bytes_acked,
            is_dup,
            segment.ack,
            self.seq.snd_nxt,
            current_time_ms,
            0,
        );
        if bytes_acked > 0 {
            self.seq.snd_una = segment.ack;
        }
        if !is_dup {
            self.retransmit_count = 0;
        }

        if self.peer_window.admits_update(segment.seq, segment.ack) {
            self.peer_window
                .update(window_bytes, segment.seq, segment.ack);
            self.flow_control
                .update_peer_window(window_bytes, current_time_ms);
        }
        action
    }

    fn take_fin_sequence(&mut self) -> FinTransmission {
        let fin = FinTransmission {
            seq: self.seq.snd_nxt,
            ack: self.seq.rcv_nxt,
            window: self.advertised_recv_window(),
            timestamp_echo: self.ts_enabled.then_some(self.ts_ecr),
        };
        self.seq.snd_nxt = self.seq.snd_nxt.wrapping_add(1);
        fin
    }

    /// Bytes of payload a full-sized segment may carry once per-segment
    /// options (timestamps) are accounted against the peer's MSS.
    fn max_segment_payload(&self) -> u32 {
        if self.ts_enabled {
            self.mss.saturating_sub(TIMESTAMP_OPTION_SPACE)
        } else {
            self.mss
        }
    }
}

/// Header fields of the FIN that a close transition committed to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FinTransmission {
    pub seq: u32,
    pub ack: u32,
    pub window: u16,
    /// TS.Recent to echo when timestamps are enabled.
    pub timestamp_echo: Option<u32>,
}

/// Header space consumed by the NOP-padded timestamp option on every
/// segment of a timestamp-enabled connection (RFC 7323 Appendix A).
pub(in crate::net::l4::tcp) const TIMESTAMP_OPTION_SPACE: u32 = 12;

impl From<&TcpControlBlock> for TcpControlBlockSnapshot {
    fn from(value: &TcpControlBlock) -> Self {
        let state = value.state.kind();
        let seq = value.state.sequence().unwrap_or(TcpSequenceSpace {
            snd_nxt: 0,
            snd_una: 0,
            rcv_nxt: 0,
        });
        // Handshake states have no synchronized peer window yet: nothing may
        // be sent beyond the SYN, so the send-side quantities are zero.
        let (
            snd_wnd,
            max_snd_wnd,
            effective_send_window,
            advertised_recv_window,
            effective_recv_window,
            max_segment_payload,
            sack_enabled,
            ts_enabled,
            ts_ecr,
            nagle_enabled,
        ) = match (value.state.handshake_data(), value.state.connection_data()) {
            (Some(data), _) => (
                0,
                0,
                0,
                data.rcv_wnd,
                data.rcv_wnd as u32,
                data.mss,
                data.sack_enabled,
                data.ts_enabled,
                data.ts_ecr,
                data.nagle_enabled,
            ),
            (_, Some(data)) => (
                data.peer_window.bytes,
                data.peer_window.max_bytes,
                data.effective_send_window(),
                data.advertised_recv_window(),
                data.effective_recv_window(),
                data.max_segment_payload(),
                data.sack_enabled,
                data.ts_enabled,
                data.ts_ecr,
                data.nagle_enabled,
            ),
            _ => (0, 0, 0, 0, 0, 536, false, false, 0, true),
        };
        Self {
            socket_id: value.socket_id,
            if_id: value.if_id,
            local: value.local,
            remote: value.remote,
            state,
            syn_received_origin: match value.state {
                TcpTcbState::SynReceived { origin, .. } => Some(origin),
                _ => None,
            },
            snd_nxt: seq.snd_nxt,
            snd_una: seq.snd_una,
            rcv_nxt: seq.rcv_nxt,
            snd_wnd,
            max_snd_wnd,
            effective_send_window,
            advertised_recv_window,
            effective_recv_window,
            max_segment_payload,
            sack_enabled,
            ts_enabled,
            ts_ecr,
            nagle_enabled,
        }
    }
}

impl TcpControlBlockSnapshot {
    pub fn effective_send_window(self) -> u32 {
        self.effective_send_window
    }

    pub fn advertised_recv_window(self) -> u16 {
        self.advertised_recv_window
    }

    pub fn effective_recv_window(self) -> u32 {
        self.effective_recv_window
    }

    pub fn is_outstanding(self) -> bool {
        self.snd_nxt != self.snd_una
    }

    pub fn should_delay_send(self, data_len: usize) -> bool {
        if data_len >= self.max_segment_payload as usize {
            return false;
        }
        let sws_threshold = self.max_snd_wnd / 2;
        let scaled_rwnd = self.snd_wnd;
        if scaled_rwnd >= sws_threshold && scaled_rwnd > 0 && data_len > 0 {
        } else if self.is_outstanding() {
            return true;
        }
        if !self.nagle_enabled {
            return false;
        }
        if self.is_outstanding() {
            return true;
        }
        false
    }
}

impl TcpControlBlock {
    fn closed(
        socket_id: SocketId,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
    ) -> Self {
        Self {
            socket_id,
            if_id,
            local,
            remote,
            state: TcpTcbState::Closed,
            pending_error: None,
            crossed_fin: None,
            ooo: super::ooo_queue::ConnectionOooQueue::new(),
        }
    }

    pub(crate) fn start_connect(
        socket_id: SocketId,
        local: EndpointAddr,
        remote: EndpointAddr,
        isn: u32,
        nodelay: bool,
        if_id: NetIfId,
    ) -> Self {
        let mut tcb = Self::closed(socket_id, if_id, local, remote);
        tcb.state = TcpTcbState::SynSent(TcpHandshakeData::new(isn, nodelay, 183_000));
        tcb
    }

    pub fn state(&self) -> TcpConnectionState {
        self.state.kind()
    }

    fn is_state(&self, state: TcpConnectionState) -> bool {
        self.state.kind() == state
    }

    fn is_syn_received(&self) -> bool {
        self.is_state(TcpConnectionState::SynReceived)
    }

    /// Establish from the ACK that returned a valid SYN cookie. The ACK
    /// acknowledges the cookie ISS, so `SEG.ACK` is ISS + 1 and `SEG.SEQ` is
    /// the peer's next sequence number.
    pub(in crate::net::l4::tcp) fn established_from_syncookie(
        socket_id: SocketId,
        local: EndpointAddr,
        remote: EndpointAddr,
        segment: AckSegment,
        mss: u32,
        if_id: NetIfId,
    ) -> Self {
        let peer_window =
            PeerWindow::from_segment(u32::from(segment.window), segment.seq, segment.ack);
        let data = TcpConnectionData::from_syncookie(
            segment.ack.wrapping_sub(1),
            segment.seq,
            mss,
            peer_window,
        );
        let mut tcb = Self::closed(socket_id, if_id, local, remote);
        tcb.state = TcpTcbState::Established(data);
        tcb
    }

    pub(in crate::net::l4::tcp) fn passive_open(
        socket_id: SocketId,
        local: EndpointAddr,
        remote: EndpointAddr,
        isn: u32,
        seq_num: u32,
        nodelay: bool,
        if_id: NetIfId,
        options: TcpHandshakeOptions,
    ) -> Self {
        let mut handshake = TcpHandshakeData::new(isn, nodelay, 3_000);
        handshake.seq.rcv_nxt = seq_num.wrapping_add(1);
        handshake.apply_options(options);
        let mut tcb = Self::closed(socket_id, if_id, local, remote);
        tcb.state = TcpTcbState::SynReceived {
            data: handshake,
            origin: SynReceivedOrigin::Passive,
        };
        tcb
    }

    pub(in crate::net::l4::tcp) fn passive_open_syn_ack(&self) -> Option<PassiveOpenSynAck> {
        let data = self.state.handshake_data()?;
        Some(PassiveOpenSynAck {
            window_scale: data
                .window_scale
                .enabled
                .then_some(data.window_scale.rcv_scale),
            sack_enabled: data.sack_enabled,
            timestamp: data.ts_enabled.then_some((data.ts_val, data.ts_ecr)),
            isn: data.seq.snd_nxt.wrapping_sub(1),
        })
    }

    pub(in crate::net::l4::tcp) fn delayed_ack_due(
        &self,
        now: u64,
        timeout_ms: u64,
    ) -> Option<DelayedAckDue> {
        let data = self.state.connection_data()?;
        if !data.flow_control.window_update_needed()
            && (data.delayed_ack_pending == 0
                || now.saturating_sub(data.delayed_ack_timer) < timeout_ms)
        {
            return None;
        }
        Some(DelayedAckDue {
            if_id: self.if_id,
            local: self.local,
            remote: self.remote,
            rcv_nxt: data.seq.rcv_nxt,
            snd_nxt: data.seq.snd_nxt,
            window: self.advertised_recv_window(),
            timestamp_enabled: data.ts_enabled,
            timestamp_echo: data.ts_ecr,
        })
    }

    pub fn effective_send_window(&self) -> u32 {
        self.state
            .connection_data()
            .map_or(0, TcpConnectionData::effective_send_window)
    }

    pub(crate) fn zero_window_probe_due(&self, current_tick: u64) -> bool {
        matches!(
            self.state.kind(),
            TcpConnectionState::Established | TcpConnectionState::CloseWait
        ) && self.state.connection_data().is_some_and(|data| {
            data.seq.snd_nxt == data.seq.snd_una
                && data.flow_control.should_send_probe(current_tick)
        })
    }

    pub fn advertised_recv_window(&self) -> u16 {
        self.state
            .connection_data()
            .map_or(65535, TcpConnectionData::advertised_recv_window)
    }

    /// RTOタイムアウト発生時の輻輳制御更新 (RFC 6582 §3.2: recover = snd_nxt)
    pub fn on_retransmit_timeout(&mut self, current_time_ms: u64) {
        if let Some(data) = self.state.connection_data_mut() {
            data.congestion
                .on_timeout(data.seq.snd_nxt, current_time_ms);
        }
    }

    pub fn on_data_received(&mut self, bytes: u32) {
        if let Some(data) = self.state.connection_data_mut() {
            data.flow_control.on_receive(bytes);
        }
    }

    pub fn on_data_consumed(&mut self, bytes: u32) {
        if let Some(data) = self.state.connection_data_mut() {
            data.flow_control.on_consume(bytes);
        }
    }

    pub fn on_send(&mut self, bytes: u32) {
        if let Some(data) = self.state.connection_data_mut() {
            data.congestion.on_send(bytes, crate::time::get_uptime_ms());
            data.delayed_ack_pending = 0;
        }
    }

    pub fn on_urgent_received(&mut self, seg_seq: u32, urgent_ptr: u16) -> bool {
        let Some(data) = self.state.connection_data_mut() else {
            return false;
        };
        let new_up = seg_seq.wrapping_add(urgent_ptr as u32);
        let is_newer = seq_after(new_up, data.rcv_up);
        if is_newer && new_up != data.rcv_up {
            data.rcv_up = new_up;
            data.rcv_urg = true;
            return true;
        }
        false
    }

    pub fn on_icmp_error(&mut self, error: EndpointError) {
        self.pending_error = Some(error);
    }
}

const TCB_BUCKET_COUNT: usize = 1024;

const INGRESS_STRIPES: usize = 128;

pub struct TcbTable {
    ingress: [PoisonLock<()>; INGRESS_STRIPES],
    storage: PoisonLock<Option<TcbStorage>>,
    seq_counter: AtomicU32,
    total_count: AtomicUsize,
    syn_recv_count: AtomicUsize,
    /// SYN Cookie 用のシークレットキー
    syncookie_secret: PoisonRwLock<[u8; 32]>,
    /// ISN 生成用の安定したシークレットキー (RFC 6528)
    isn_secret: PoisonRwLock<[u8; 32]>,
    secrets_initialized: AtomicBool,
}

const MAX_TCB_ENTRIES: usize = 8192;
const MAX_SYN_RECEIVED_ENTRIES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TcpFlowKey {
    pub(crate) if_id: NetIfId,
    pub(crate) local: EndpointAddr,
    pub(crate) remote: EndpointAddr,
}

impl TcpFlowKey {
    pub(crate) const fn new(if_id: NetIfId, local: EndpointAddr, remote: EndpointAddr) -> Self {
        Self {
            if_id,
            local,
            remote,
        }
    }
}

struct TcbBucketEntry {
    key: TcpFlowKey,
    entry: TcpControlBlock,
    next: Option<usize>,
}

struct TcbStorage {
    entries: Vec<TcbBucketEntry>,
    buckets: [Option<usize>; TCB_BUCKET_COUNT],
}

impl TcbStorage {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            buckets: [None; TCB_BUCKET_COUNT],
        }
    }

    fn bucket_for(key: TcpFlowKey) -> usize {
        (conn_key_hash(&key.local, &key.remote) ^ u32::from(key.if_id.0)) as usize
            % TCB_BUCKET_COUNT
    }

    fn find_index(&self, key: TcpFlowKey) -> Option<usize> {
        let bucket = Self::bucket_for(key);
        let mut cursor = self.buckets[bucket];
        // LOOP_PROOF: mode=condition; reason=Each flow bucket links to an earlier table entry and lookup visits at most the finite entry count before None.;
        while let Some(index) = cursor {
            let entry = &self.entries[index];
            if entry.key == key {
                return Some(index);
            }
            cursor = entry.next;
        }
        None
    }

    fn get(&self, key: TcpFlowKey) -> Option<&TcpControlBlock> {
        self.find_index(key).map(|index| &self.entries[index].entry)
    }

    fn get_mut(&mut self, key: TcpFlowKey) -> Option<&mut TcpControlBlock> {
        let index = self.find_index(key)?;
        Some(&mut self.entries[index].entry)
    }

    fn insert(
        &mut self,
        key: TcpFlowKey,
        entry: TcpControlBlock,
    ) -> Result<Option<TcpControlBlock>, TcpControlBlock> {
        if let Some(index) = self.find_index(key) {
            let old = core::mem::replace(&mut self.entries[index].entry, entry);
            return Ok(Some(old));
        }
        // Each runtime owns a table. Grow only on admission of a new flow,
        // before publishing its bucket link or changing connection counts.
        if self.entries.len() >= MAX_TCB_ENTRIES || self.entries.try_reserve(1).is_err() {
            return Err(entry);
        }
        let bucket = Self::bucket_for(key);
        let next = self.buckets[bucket];
        self.entries.push(TcbBucketEntry { key, entry, next });
        self.buckets[bucket] = Some(self.entries.len() - 1);
        Ok(None)
    }

    fn remove(&mut self, key: TcpFlowKey) -> Option<TcpControlBlock> {
        let index = self.find_index(key)?;
        let removed = self.entries.swap_remove(index).entry;
        self.rebuild_index();
        Some(removed)
    }

    fn remove_by_socket_id(&mut self, socket_id: SocketId) -> Option<TcpControlBlock> {
        let index = self
            .entries
            .iter()
            .position(|entry| entry.entry.socket_id == socket_id)?;
        let removed = self.entries.swap_remove(index).entry;
        self.rebuild_index();
        Some(removed)
    }

    fn rebuild_index(&mut self) {
        self.buckets = [None; TCB_BUCKET_COUNT];
        for index in 0..self.entries.len() {
            let key = self.entries[index].key;
            let bucket = Self::bucket_for(key);
            self.entries[index].next = self.buckets[bucket];
            self.buckets[bucket] = Some(index);
        }
    }
}

impl TcbTable {
    pub const fn new() -> Self {
        Self {
            ingress: [const { PoisonLock::new(()) }; INGRESS_STRIPES],
            storage: PoisonLock::new(None),
            seq_counter: AtomicU32::new(0),
            total_count: AtomicUsize::new(0),
            syn_recv_count: AtomicUsize::new(0),
            syncookie_secret: PoisonRwLock::new([0u8; 32]),
            isn_secret: PoisonRwLock::new([0u8; 32]),
            secrets_initialized: AtomicBool::new(false),
        }
    }

    /// シークレットキーを初期化する
    pub fn init_syncookies(&self) -> Result<(), crate::net::security::tls::crypto::RandomError> {
        if self
            .secrets_initialized
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(());
        }

        if let Ok(mut secret) = self.syncookie_secret.write() {
            let random_bytes = match crate::net::security::tls::crypto::generate_random() {
                Ok(random_bytes) => random_bytes,
                Err(error) => {
                    self.secrets_initialized.store(false, Ordering::Release);
                    return Err(error);
                }
            };
            secret.copy_from_slice(&random_bytes[0..32]);
        }
        if let Ok(mut secret) = self.isn_secret.write() {
            let random_bytes = match crate::net::security::tls::crypto::generate_random() {
                Ok(random_bytes) => random_bytes,
                Err(error) => {
                    self.secrets_initialized.store(false, Ordering::Release);
                    return Err(error);
                }
            };
            secret.copy_from_slice(&random_bytes[0..32]);
        }
        log::info!("[TCP] SYN Cookies and ISN secrets initialized.");
        Ok(())
    }

    /// SYN Cookie を生成する (RFC 4987)
    pub fn generate_syncookie(
        &self,
        local: EndpointAddr,
        remote: EndpointAddr,
        client_isn: u32,
        mss_idx: u8,
    ) -> u32 {
        use crate::net::security::tls::crypto::hmac::hmac_sha256;

        let mut data = Vec::with_capacity(64);
        data.extend_from_slice(&local.as_bytes());
        data.extend_from_slice(&remote.as_bytes());
        data.extend_from_slice(&client_isn.to_be_bytes());

        // 5ビットのタイムスタンプ（分単位、32分でループ）
        let time_bits = ((crate::time::get_uptime_ms() / 60000) & 0x1F) as u32;
        data.extend_from_slice(&time_bits.to_be_bytes());

        // HMAC-SHA256 でハッシュ生成 (RFC 4987)
        let hash_val = if let Ok(secret) = self.syncookie_secret.read() {
            let h = hmac_sha256(&*secret, &data);
            u32::from_be_bytes([h[0], h[1], h[2], h[3]])
        } else {
            0 // フォールバック（通常は起こらない）
        };

        // Cookie 構造: [ Hash(24 bits) | Time(5 bits) | MSS Index(3 bits) ]
        (hash_val & 0xFFFFFF00) | (time_bits << 3) | (mss_idx as u32 & 0x07)
    }

    /// SYN Cookie を検証し、有効なら MSS インデックスを返す
    pub fn verify_syncookie(
        &self,
        local: EndpointAddr,
        remote: EndpointAddr,
        ack_num: u32,
        client_isn: u32,
    ) -> Option<u8> {
        use crate::net::security::tls::crypto::hmac::hmac_sha256;

        let cookie = ack_num.wrapping_sub(1);
        let mss_idx = (cookie & 0x07) as u8;
        let time_bits_received = (cookie >> 3) & 0x1F;

        let current_tick = crate::time::get_uptime_ms();
        let time_bits_now = (current_tick / 60000) & 0x1F;

        // タイムスタンプ有効期限チェック（最大数分間）
        let diff = (time_bits_now as i32 - time_bits_received as i32).rem_euclid(32);
        if diff > 4 {
            return None;
        }

        // ハッシュ再計算
        let mut data = Vec::with_capacity(64);
        data.extend_from_slice(&local.as_bytes());
        data.extend_from_slice(&remote.as_bytes());
        data.extend_from_slice(&client_isn.to_be_bytes());
        data.extend_from_slice(&time_bits_received.to_be_bytes());

        let hash_val = if let Ok(secret) = self.syncookie_secret.read() {
            let h = hmac_sha256(&*secret, &data);
            u32::from_be_bytes([h[0], h[1], h[2], h[3]])
        } else {
            return None;
        };

        if (cookie & 0xFFFFFF00) == (hash_val & 0xFFFFFF00) {
            Some(mss_idx)
        } else {
            None
        }
    }

    /// RFC 6528 準拠の初期シーケンス番号 (ISN) 生成
    pub fn generate_isn(&self, local: EndpointAddr, remote: EndpointAddr) -> u32 {
        use crate::net::security::tls::crypto::hmac::hmac_sha256;

        // ISN = M + F(local, remote, secret)
        // M: 4マイクロ秒精度のタイマー (ここでは tick * 250 で近似)
        let m = (crate::time::get_uptime_ms() as u32).wrapping_mul(250);

        let mut data = Vec::with_capacity(64);
        data.extend_from_slice(&local.as_bytes());
        data.extend_from_slice(&remote.as_bytes());

        let hash_f = if let Ok(secret) = self.isn_secret.read() {
            let h = hmac_sha256(&*secret, &data);
            u32::from_be_bytes([h[0], h[1], h[2], h[3]])
        } else {
            0
        };

        let counter = self.seq_counter.fetch_add(1, Ordering::Relaxed);
        m.wrapping_add(hash_f).wrapping_add(counter)
    }

    // A reassembled segment can arrive on a different worker from ordinary
    // traffic. Serialize before reading sequence state, never under a socket
    // or table lock. No entry borrow crosses socket delivery or transmission.
    pub(super) fn lock_ingress(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
    ) -> impl Drop + '_ {
        let bucket = TcbStorage::bucket_for(TcpFlowKey::new(if_id, local, remote));
        self.ingress[bucket % INGRESS_STRIPES]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn maintain(&self, runtime: NetRuntimeHandle, now_ms: u64) {
        use super::termination::{TcpTermination, finish_connection_in};

        super::retransmit::check_retransmit_timeouts(runtime, now_ms);
        self.maintain_handshakes(runtime, now_ms);
        self.schedule_pending_sends(runtime, now_ms);
        for removed in self.scavenge_time_wait(now_ms) {
            finish_connection_in(runtime, removed, TcpTermination::Completed);
        }
        for removed in self.scavenge_fin_wait_2(now_ms) {
            finish_connection_in(runtime, removed, TcpTermination::Completed);
        }
    }

    fn maintain_handshakes(&self, runtime: NetRuntimeHandle, now_ms: u64) {
        use super::tcp_rx::{active_syn, send_control_segment, syn_ack_segment};
        use super::termination::{TcpTermination, finish_connection_in};

        let due: Vec<_> = {
            let guard = self.storage.lock().unwrap_or_else(|e| e.into_inner());
            let Some(storage) = guard.as_ref() else {
                return;
            };
            storage
                .entries
                .iter()
                .filter(|item| {
                    item.entry
                        .state
                        .handshake_data()
                        .is_some_and(|data| data.timer.due(now_ms))
                })
                .map(|item| item.key)
                .collect()
        };
        for TcpFlowKey {
            if_id,
            local,
            remote,
        } in due
        {
            let _flow = self.lock_ingress(if_id, local, remote);
            if let Some(removed) = self.remove_matching(if_id, local, remote, |entry| {
                entry
                    .state
                    .handshake_data()
                    .is_some_and(|data| now_ms >= data.timer.expires_ms)
            }) {
                finish_connection_in(runtime, removed, TcpTermination::TimedOut);
                continue;
            }
            let mut retry = None;
            self.mutate_entry(if_id, local, remote, |entry| {
                let Some(data) = entry.state.handshake_data_mut() else {
                    return;
                };
                if !data.timer.take_retry(now_ms) {
                    return;
                }
                let seq = data.seq;
                retry = if entry.is_syn_received() {
                    entry
                        .passive_open_syn_ack()
                        .map(|offer| syn_ack_segment(local, remote, seq.rcv_nxt, offer))
                } else {
                    Some(active_syn(local, remote, seq.snd_una))
                };
            });
            if let Some(segment) = retry {
                send_control_segment(runtime, if_id, local, remote, segment);
            }
        }
    }

    /// Remove up to `limit` TCBs selected by `expired`, keeping the table
    /// counters consistent. The removed TCBs are returned so that the caller
    /// finishes them outside the table lock.
    fn remove_expired(
        &self,
        limit: usize,
        expired: impl Fn(&TcpControlBlock) -> bool,
    ) -> Vec<TcpControlBlock> {
        let mut guard = self.storage.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entries) = guard.as_mut() else {
            return Vec::new();
        };
        let keys: Vec<TcpFlowKey> = entries
            .entries
            .iter()
            .filter(|bucket_entry| expired(&bucket_entry.entry))
            .map(|bucket_entry| bucket_entry.key)
            .take(limit)
            .collect();
        let mut removed = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(entry) = entries.remove(key) {
                self.total_count.fetch_sub(1, Ordering::Relaxed);
                if entry.is_syn_received() {
                    self.syn_recv_count.fetch_sub(1, Ordering::Relaxed);
                }
                removed.push(entry);
            }
        }
        removed
    }

    fn scavenge_fin_wait_2(&self, current_tick: u64) -> Vec<TcpControlBlock> {
        const FIN_WAIT_2_TIMEOUT_MS: u64 = 60_000;
        const MAX_SCAVENGE_FIN_WAIT_2: usize = 128;
        self.remove_expired(MAX_SCAVENGE_FIN_WAIT_2, |entry| {
            matches!(&entry.state, TcpTcbState::FinWait2(_, since) if current_tick.saturating_sub(*since) > FIN_WAIT_2_TIMEOUT_MS)
        })
    }

    /// Retry pending sends after transient allocation/command failures and
    /// drive persist probes. Never acquire a socket lock under the TCB lock:
    /// receive accounting takes those locks in the opposite order.
    fn schedule_pending_sends(&self, runtime: NetRuntimeHandle, current_tick: u64) {
        use crate::net::l4::socket::{TcpSocketState, lookup_socket_in, unregister_socket_in};
        use crate::net::runtime::command::{
            RuntimeCommand, TransportCommand, try_enqueue_command_in,
        };
        let candidates: Vec<_> = {
            let guard = self.storage.lock().unwrap_or_else(|e| e.into_inner());
            let Some(storage) = guard.as_ref() else {
                return;
            };
            storage
                .entries
                .iter()
                .filter_map(|bucket| {
                    let entry = &bucket.entry;
                    matches!(
                        entry.state.kind(),
                        TcpConnectionState::Established | TcpConnectionState::CloseWait
                    )
                    .then(|| {
                        (
                            bucket.key,
                            entry.socket_id,
                            entry.effective_send_window() > 0,
                            entry.zero_window_probe_due(current_tick),
                        )
                    })
                })
                .collect()
        };
        let mut queue_full = false;
        for (key, socket_id, can_send, probe) in candidates {
            let Some(socket) = lookup_socket_in(runtime, socket_id) else {
                continue;
            };
            // Socket Closing precedes the wire FIN. Only local failures in
            // that interval count; a closed window is not such a failure.
            let Some((pending, expired)) = socket.with_inner_mut(|inner| {
                let data = inner.has_send_data();
                if data && !can_send {
                    inner.clear_close_failure();
                }
                let pending = if data {
                    can_send || probe
                } else {
                    inner.tcp_state() == Some(TcpSocketState::Closing)
                };
                (pending, inner.close_failure_expired(current_tick))
            }) else {
                continue;
            };
            if expired {
                // Recheck both owners under the same lock order as send.
                // Never abort a replacement flow or an already admitted FIN.
                let flow = self.lock_ingress(key.if_id, key.local, key.remote);
                let removed = socket.with_inner(|inner| {
                    if !inner.close_failure_expired(current_tick) {
                        return None;
                    }
                    self.remove_matching(key.if_id, key.local, key.remote, |entry| {
                        entry.socket_id == socket_id
                            && matches!(
                                entry.state.kind(),
                                TcpConnectionState::Established | TcpConnectionState::CloseWait
                            )
                            && (!inner.has_send_data() || entry.effective_send_window() > 0)
                    })
                });
                if let Some(Some(removed)) = removed {
                    super::termination::abort_connection_in(runtime, removed);
                    drop(flow);
                    // Retained-handle operations can still have waiters.
                    // Settle them outside the ingress and table locks.
                    let _ = socket.with_inner_mut(|inner| {
                        inner.end_tcp_connection(Some(EndpointError::Timeout))
                    });
                    let _ = unregister_socket_in(runtime, socket_id);
                    continue;
                }
            }
            if pending
                && (queue_full
                    || try_enqueue_command_in(
                        runtime,
                        RuntimeCommand::Transport(TransportCommand::TcpDataReady { socket_id }),
                    )
                    .is_err())
            {
                // Keep scanning for expiring closes even when the queue is
                // saturated. Do not let a busy earlier socket starve them.
                queue_full = true;
                let _ = socket.with_inner_mut(|inner| inner.record_close_failure());
            }
        }
    }

    const TIME_WAIT_TIMEOUT_MS: u64 = 240_000;

    // RFC 9293 §3.10.7.4. Timestamp admission has already succeeded for
    // this snapshot. The FIN must occupy exactly the last consumed sequence
    // number, even if its retransmission includes already-delivered data.
    pub(super) fn refresh_time_wait_on_duplicate_fin(
        &self,
        snapshot: &TcpControlBlockSnapshot,
        flags: u8,
        seq: u32,
        payload_len: u32,
        ack: u32,
        now_ms: u64,
    ) -> bool {
        let required = tcp_flags::ACK | tcp_flags::FIN;
        if snapshot.state != TcpConnectionState::TimeWait
            || flags & (required | tcp_flags::SYN | tcp_flags::RST) != required
            || seq.wrapping_add(payload_len).wrapping_add(1) != snapshot.rcv_nxt
        {
            return false;
        }

        let mut refreshed = false;
        self.mutate_entry(snapshot.if_id, snapshot.local, snapshot.remote, |entry| {
            let TcpTcbState::TimeWait(data, since) = &mut entry.state else {
                return;
            };
            // Recheck identity and the admitted sequence/timestamp state
            // under the same lock as expiry. Never revive an expired TCB.
            if entry.socket_id == snapshot.socket_id
                && data.seq.rcv_nxt == snapshot.rcv_nxt
                && data.seq.snd_nxt == snapshot.snd_nxt
                && data.seq.snd_una == data.seq.snd_nxt
                && (ack == data.seq.snd_nxt
                    || entry.crossed_fin == Some((data.seq.rcv_nxt.wrapping_sub(1), ack)))
                && data.ts_enabled == snapshot.ts_enabled
                && data.ts_ecr == snapshot.ts_ecr
                && now_ms >= *since
                && now_ms - *since <= Self::TIME_WAIT_TIMEOUT_MS
            {
                *since = now_ms;
                refreshed = true;
            }
        });
        refreshed
    }

    fn scavenge_time_wait(&self, current_tick: u64) -> Vec<TcpControlBlock> {
        const MAX_SCAVENGE_TIME_WAIT: usize = 256;
        self.remove_expired(MAX_SCAVENGE_TIME_WAIT, |entry| {
            matches!(&entry.state, TcpTcbState::TimeWait(_, since) if current_tick.saturating_sub(*since) > Self::TIME_WAIT_TIMEOUT_MS)
        })
    }

    /// 受信済みの SYN の数
    pub fn syn_recv_count(&self) -> usize {
        self.syn_recv_count.load(Ordering::Relaxed)
    }

    pub fn insert(&self, entry: TcpControlBlock) -> Result<(), &'static str> {
        if self.total_count.load(Ordering::Relaxed) >= MAX_TCB_ENTRIES {
            return Err("TCB table full");
        }
        if entry.is_syn_received()
            && self.syn_recv_count.load(Ordering::Relaxed) >= MAX_SYN_RECEIVED_ENTRIES
        {
            return Err("Too many SYN-RECV connections");
        }
        let key = TcpFlowKey::new(entry.if_id, entry.local, entry.remote);
        let mut shard = self.storage.lock().unwrap_or_else(|e| e.into_inner());
        let storage = shard.get_or_insert_with(TcbStorage::new);
        let is_syn_recv = entry.is_syn_received();
        match storage.insert(key, entry) {
            Ok(None) => {
                self.total_count.fetch_add(1, Ordering::Relaxed);
                if is_syn_recv {
                    self.syn_recv_count.fetch_add(1, Ordering::Relaxed);
                }
            }
            Ok(Some(old)) => {
                if old.is_syn_received() && !is_syn_recv {
                    self.syn_recv_count.fetch_sub(1, Ordering::Relaxed);
                } else if !old.is_syn_received() && is_syn_recv {
                    self.syn_recv_count.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(_) => return Err("TCP connection capacity exhausted"),
        }
        Ok(())
    }

    pub fn read<R, F>(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        f: F,
    ) -> Option<R>
    where
        F: FnOnce(&TcpControlBlock) -> R,
    {
        let shard = self.storage.lock().unwrap_or_else(|e| e.into_inner());
        shard
            .as_ref()?
            .get(TcpFlowKey::new(if_id, local, remote))
            .map(f)
    }

    pub fn read_by_socket_id<R, F>(&self, socket_id: SocketId, f: F) -> Option<R>
    where
        F: FnOnce(&TcpControlBlock) -> R,
    {
        let shard = self.storage.lock().unwrap_or_else(|e| e.into_inner());
        shard
            .as_ref()?
            .entries
            .iter()
            .find(|bucket_entry| bucket_entry.entry.socket_id == socket_id)
            .map(|bucket_entry| f(&bucket_entry.entry))
    }

    pub(in crate::net::l4::tcp) fn read_ooo_queue<R>(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        read: impl FnOnce(&super::ooo_queue::ConnectionOooQueue) -> R,
    ) -> Option<R> {
        self.read(if_id, local, remote, |entry| read(&entry.ooo))
    }

    pub(in crate::net::l4::tcp) fn mutate_ooo_queue<R>(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        mutate: impl FnOnce(&mut super::ooo_queue::ConnectionOooQueue) -> R,
    ) -> Option<R> {
        let mut result = None;
        self.mutate_entry(if_id, local, remote, |entry| {
            result = Some(mutate(&mut entry.ooo));
        })
        .then_some(())?;
        result
    }

    fn mutate_entry<F>(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        f: F,
    ) -> bool
    where
        F: FnOnce(&mut TcpControlBlock),
    {
        let mut shard = self.storage.lock().unwrap_or_else(|e| e.into_inner());
        let Some(storage) = shard.as_mut() else {
            return false;
        };
        if let Some(entry) = storage.get_mut(TcpFlowKey::new(if_id, local, remote)) {
            let old_state = entry.state.kind();
            f(entry);
            let new_state = entry.state.kind();
            if old_state != new_state {
                if old_state == TcpConnectionState::SynReceived {
                    self.syn_recv_count.fetch_sub(1, Ordering::Relaxed);
                }
                if new_state == TcpConnectionState::SynReceived {
                    self.syn_recv_count.fetch_add(1, Ordering::Relaxed);
                }
            }
            true
        } else {
            false
        }
    }

    fn mutate_by_socket_id<F>(&self, socket_id: SocketId, f: F) -> bool
    where
        F: FnOnce(&mut TcpControlBlock),
    {
        let mut shard = self.storage.lock().unwrap_or_else(|e| e.into_inner());
        let Some(storage) = shard.as_mut() else {
            return false;
        };
        let Some(entry) = storage
            .entries
            .iter_mut()
            .find(|bucket_entry| bucket_entry.entry.socket_id == socket_id)
            .map(|bucket_entry| &mut bucket_entry.entry)
        else {
            return false;
        };
        let old_state = entry.state.kind();
        f(entry);
        let new_state = entry.state.kind();
        if old_state != new_state {
            if old_state == TcpConnectionState::SynReceived {
                self.syn_recv_count.fetch_sub(1, Ordering::Relaxed);
            }
            if new_state == TcpConnectionState::SynReceived {
                self.syn_recv_count.fetch_add(1, Ordering::Relaxed);
            }
        }
        true
    }

    pub(crate) fn record_data_received_by_socket_id(
        &self,
        socket_id: SocketId,
        bytes: u32,
    ) -> bool {
        self.mutate_by_socket_id(socket_id, |entry| entry.on_data_received(bytes))
    }

    pub(crate) fn record_data_consumed_by_socket_id(
        &self,
        socket_id: SocketId,
        bytes: u32,
    ) -> bool {
        self.mutate_by_socket_id(socket_id, |entry| entry.on_data_consumed(bytes))
    }

    pub(in crate::net::l4::tcp) fn record_receive_progress(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        rcv_nxt: u32,
    ) -> bool {
        self.mutate_entry(if_id, local, remote, |entry| {
            if let Some(seq) = entry.state.sequence_mut() {
                seq.rcv_nxt = rcv_nxt;
            }
        })
    }

    pub(in crate::net::l4::tcp) fn record_receive_progress_with_delayed_ack(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        rcv_nxt: u32,
        current_tick: u64,
        timestamp_echo: Option<(u32, u32)>,
    ) -> Option<u8> {
        let mut pending = None;
        self.mutate_entry(if_id, local, remote, |entry| {
            let Some(data) = entry.state.connection_data_mut() else {
                return;
            };
            data.seq.rcv_nxt = rcv_nxt;
            if data.delayed_ack_pending == 0 {
                data.delayed_ack_timer = current_tick;
            }
            data.delayed_ack_pending = data.delayed_ack_pending.saturating_add(1);

            if data.ts_enabled
                && let Some((peer_ts_val, local_ts_val)) = timestamp_echo
            {
                data.ts_ecr = peer_ts_val;
                data.ts_val = local_ts_val;
            }
            pending = Some(data.delayed_ack_pending);
        })
        .then_some(())?;
        pending
    }

    pub(in crate::net::l4::tcp) fn clear_delayed_ack(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
    ) -> bool {
        self.mutate_entry(if_id, local, remote, |entry| {
            if let Some(data) = entry.state.connection_data_mut() {
                data.delayed_ack_pending = 0;
            }
        })
    }

    /// An admitted ACK confirms only the window it actually advertised.
    /// A concurrent application read may have opened it further meanwhile.
    pub(in crate::net::l4::tcp) fn confirm_window_update(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        window: u16,
    ) {
        self.mutate_entry(if_id, local, remote, |entry| {
            if let Some(data) = entry.state.connection_data_mut()
                && data.advertised_recv_window() == window
            {
                data.flow_control.confirm_window_update();
            }
        });
    }

    pub(in crate::net::l4::tcp) fn record_timestamp_echo(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        peer_ts_val: u32,
        local_ts_val: u32,
    ) -> bool {
        self.mutate_entry(if_id, local, remote, |entry| {
            if let Some(data) = entry.state.connection_data_mut() {
                data.ts_ecr = peer_ts_val;
                data.ts_val = local_ts_val;
            } else if let Some(data) = entry.state.handshake_data_mut() {
                data.ts_ecr = peer_ts_val;
                data.ts_val = local_ts_val;
            }
        })
    }

    pub(in crate::net::l4::tcp) fn enter_simultaneous_syn_received(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        seq_num: u32,
        options: TcpHandshakeOptions,
    ) -> bool {
        let mut accepted = false;
        self.mutate_entry(if_id, local, remote, |entry| {
            let old = core::mem::replace(&mut entry.state, TcpTcbState::Closed);
            match old {
                TcpTcbState::SynSent(mut data) => {
                    data.seq.rcv_nxt = seq_num.wrapping_add(1);
                    data.apply_options(options);
                    entry.state = TcpTcbState::SynReceived {
                        data,
                        origin: SynReceivedOrigin::Simultaneous,
                    };
                    accepted = true;
                }
                other => {
                    entry.state = other;
                }
            }
        });
        accepted
    }

    /// SYN-RECEIVED -> ESTABLISHED on the ACK of our SYN. The caller has
    /// verified `SND.UNA < SEG.ACK <= SND.NXT`. A crossing SYN-ACK advertises
    /// an unscaled window.
    pub(in crate::net::l4::tcp) fn establish_syn_received(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        segment: AckSegment,
        crossing_syn_ack: bool,
    ) -> bool {
        let mut accepted = false;
        self.mutate_entry(if_id, local, remote, |entry| {
            let old = core::mem::replace(&mut entry.state, TcpTcbState::Closed);
            match old {
                TcpTcbState::SynReceived { mut data, .. } => {
                    data.seq.snd_una = segment.ack;
                    let bytes = if crossing_syn_ack {
                        u32::from(segment.window)
                    } else {
                        data.window_scale.scale_snd_window(segment.window)
                    };
                    let peer_window = PeerWindow::from_segment(bytes, segment.seq, segment.ack);
                    entry.state = TcpTcbState::Established(data.into_connection(peer_window));
                    accepted = true;
                }
                other => {
                    entry.state = other;
                }
            }
        });
        accepted
    }

    /// SYN-SENT -> ESTABLISHED on a SYN-ACK. `segment.window` is the SYN-ACK
    /// window, which is never scaled (RFC 7323 Section 2.2).
    pub(in crate::net::l4::tcp) fn establish_from_syn_ack(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        segment: AckSegment,
        options: TcpHandshakeOptions,
    ) -> bool {
        let mut accepted = false;
        self.mutate_entry(if_id, local, remote, |entry| {
            let old = core::mem::replace(&mut entry.state, TcpTcbState::Closed);
            match old {
                TcpTcbState::SynSent(mut data) => {
                    data.seq.rcv_nxt = segment.seq.wrapping_add(1);
                    data.seq.snd_una = segment.ack;
                    data.apply_options(options);
                    let peer_window = PeerWindow::from_segment(
                        u32::from(segment.window),
                        segment.seq,
                        segment.ack,
                    );
                    entry.state = TcpTcbState::Established(data.into_connection(peer_window));
                    accepted = true;
                }
                other => {
                    entry.state = other;
                }
            }
        });
        accepted
    }

    pub(in crate::net::l4::tcp) fn record_icmp_error(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        error: EndpointError,
    ) -> Option<SocketId> {
        let mut failed_socket = None;
        self.mutate_entry(if_id, local, remote, |entry| {
            if entry.is_state(TcpConnectionState::SynSent) {
                match error {
                    EndpointError::ConnectionRefused | EndpointError::ProtocolUnreachable => {
                        failed_socket = Some(entry.socket_id);
                    }
                    _ => {}
                }
            }
            entry.on_icmp_error(error);
        })
        .then_some(())?;
        failed_socket
    }

    /// Process an acceptable ACK and the close-state transitions it completes
    /// (our FIN acknowledged). Returns whether the TCB reached CLOSED and must
    /// be removed, plus the congestion response.
    pub(in crate::net::l4::tcp) fn record_ack_and_close_progress(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        segment: AckSegment,
        current_time_ms: u64,
    ) -> Option<(bool, CongestionAction)> {
        let mut should_remove = false;
        let mut congestion_action = CongestionAction::None;
        let mutated = self.mutate_entry(if_id, local, remote, |entry| {
            let Some(data) = entry.state.connection_data_mut() else {
                return;
            };
            congestion_action = data.on_acceptable_ack(segment, current_time_ms);
            let fin_acked = data.seq.snd_una == data.seq.snd_nxt;

            let old = core::mem::replace(&mut entry.state, TcpTcbState::Closed);
            entry.state = match old {
                TcpTcbState::FinWait1(data) if fin_acked => {
                    TcpTcbState::FinWait2(data, current_time_ms)
                }
                TcpTcbState::Closing(data) if fin_acked => {
                    TcpTcbState::TimeWait(data, current_time_ms)
                }
                TcpTcbState::LastAck(_) if fin_acked => {
                    should_remove = true;
                    TcpTcbState::Closed
                }
                other => other,
            };
        });
        if mutated {
            Some((should_remove, congestion_action))
        } else {
            None
        }
    }

    pub(in crate::net::l4::tcp) fn record_retransmit_timeout(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        current_time_ms: u64,
    ) -> bool {
        self.mutate_entry(if_id, local, remote, |entry| {
            entry.on_retransmit_timeout(current_time_ms);
        })
    }

    pub(in crate::net::l4::tcp) fn attach_passive_socket(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        listener: SocketId,
        child: SocketId,
    ) -> bool {
        let mut attached = false;
        self.mutate_entry(if_id, local, remote, |entry| {
            if entry.socket_id == listener && matches!(entry.state, TcpTcbState::Established(_)) {
                entry.socket_id = child;
                attached = true;
            }
        });
        attached
    }

    pub(in crate::net::l4::tcp) fn record_fin_received(
        &self,
        ingress: &TcpControlBlockSnapshot,
        fin: PeerFin,
        current_tick: u64,
    ) -> Option<(u32, bool)> {
        let mut should_ack = false;
        let final_rcv_nxt = fin.seq.wrapping_add(1);
        self.mutate_entry(ingress.if_id, ingress.local, ingress.remote, |entry| {
            // A retransmission can itself fill the gap. Keep the first
            // accepted FIN's authority even on that direct-delivery path.
            let original = entry.ooo.fin_at(fin.seq).unwrap_or(fin);
            if entry.socket_id != ingress.socket_id
                || entry.socket_id != fin.socket_id
                || entry.socket_id != original.socket_id
            {
                return;
            }
            if !matches!(
                entry.state,
                TcpTcbState::Established(_) | TcpTcbState::FinWait1(_) | TcpTcbState::FinWait2(..)
            ) {
                return;
            }
            // This ingress owns the contiguous cursor, including any gap
            // it just filled. Only window accounting is committed so far.
            let Some(seq) = entry.state.sequence_mut() else {
                return;
            };
            if seq.rcv_nxt != ingress.rcv_nxt || seq_before(fin.seq, seq.rcv_nxt) {
                return;
            }
            seq.rcv_nxt = final_rcv_nxt;
            entry.crossed_fin = original.crossed_ack.map(|ack| (original.seq, ack));

            entry.ooo.clear();
            let old = core::mem::replace(&mut entry.state, TcpTcbState::Closed);
            entry.state = match old {
                TcpTcbState::Established(data) => {
                    should_ack = true;
                    log::info!(
                        "[TCP] FIN received in ESTABLISHED: {} <- {} -> CLOSE_WAIT",
                        entry.local,
                        entry.remote
                    );
                    TcpTcbState::CloseWait(data)
                }
                TcpTcbState::FinWait1(data) => {
                    should_ack = true;
                    log::info!(
                        "[TCP] FIN received in FIN_WAIT_1: {} <- {} -> CLOSING",
                        entry.local,
                        entry.remote
                    );
                    TcpTcbState::Closing(data)
                }
                TcpTcbState::FinWait2(data, _) => {
                    should_ack = true;
                    log::info!(
                        "[TCP] FIN received in FIN_WAIT_2: {} <- {} -> TIME_WAIT",
                        entry.local,
                        entry.remote
                    );
                    TcpTcbState::TimeWait(data, current_tick)
                }
                other => {
                    should_ack = true;
                    other
                }
            };
        });
        should_ack.then_some((final_rcv_nxt, true))
    }

    pub(in crate::net::l4::tcp) fn record_urgent_received(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        seq_num: u32,
        urgent_ptr: u16,
    ) -> Option<SocketId> {
        let mut socket_id = None;
        self.mutate_entry(if_id, local, remote, |entry| {
            if entry.on_urgent_received(seq_num, urgent_ptr) {
                socket_id = Some(entry.socket_id);
            }
        })
        .then_some(())?;
        socket_id
    }

    pub(crate) fn mark_payload_sent(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        bytes: u32,
        probe: bool,
    ) -> bool {
        self.mutate_entry(if_id, local, remote, |entry| {
            entry.on_send(bytes);
            if probe && let Some(data) = entry.state.connection_data_mut() {
                data.flow_control
                    .on_probe_sent(crate::time::get_uptime_ms());
            }
            if let Some(seq) = entry.state.sequence_mut() {
                seq.snd_nxt = seq.snd_nxt.wrapping_add(bytes);
            }
        })
    }

    /// Consume one sequence number for our FIN: ESTABLISHED -> FIN-WAIT-1 or
    /// CLOSE-WAIT -> LAST-ACK. The caller transmits the returned FIN, which
    /// follows every byte already sent, and hands it to the retransmit queue.
    /// `None` means the connection is not in a state that may send a FIN.
    pub(crate) fn begin_close(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
    ) -> Option<FinTransmission> {
        let mut fin = None;
        self.mutate_entry(if_id, local, remote, |entry| {
            let old = core::mem::replace(&mut entry.state, TcpTcbState::Closed);
            entry.state = match old {
                TcpTcbState::Established(mut data) => {
                    fin = Some(data.take_fin_sequence());
                    TcpTcbState::FinWait1(data)
                }
                TcpTcbState::CloseWait(mut data) => {
                    fin = Some(data.take_fin_sequence());
                    TcpTcbState::LastAck(data)
                }
                other => other,
            };
        });
        fin
    }

    pub fn remove(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
    ) -> Option<TcpControlBlock> {
        self.remove_matching(if_id, local, remote, |_| true)
    }

    pub(in crate::net::l4::tcp) fn remove_unadmitted_passive_open(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        listener: SocketId,
    ) -> Option<TcpControlBlock> {
        self.remove_matching(if_id, local, remote, |entry| {
            entry.socket_id == listener && matches!(entry.state, TcpTcbState::Established(_))
        })
    }

    fn remove_matching(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        matches: impl FnOnce(&TcpControlBlock) -> bool,
    ) -> Option<TcpControlBlock> {
        let mut shard = self.storage.lock().unwrap_or_else(|e| e.into_inner());
        let storage = shard.as_mut()?;
        let key = TcpFlowKey::new(if_id, local, remote);
        if !matches(storage.get(key)?) {
            return None;
        }
        let entry = storage.remove(key)?;
        self.total_count.fetch_sub(1, Ordering::Relaxed);
        if entry.is_syn_received() {
            self.syn_recv_count.fetch_sub(1, Ordering::Relaxed);
        }
        Some(entry)
    }

    pub fn remove_by_socket_id(&self, socket_id: SocketId) -> Option<TcpControlBlock> {
        let mut guard = self.storage.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(storage) = guard.as_mut()
            && let Some(entry) = storage.remove_by_socket_id(socket_id)
        {
            self.total_count.fetch_sub(1, Ordering::Relaxed);
            if entry.is_syn_received() {
                self.syn_recv_count.fetch_sub(1, Ordering::Relaxed);
            }
            return Some(entry);
        }
        None
    }

    pub fn list_connections(&self) -> alloc::vec::Vec<TcpConnectionSnapshot> {
        let mut result = alloc::vec::Vec::new();
        let guard = self.storage.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(storage) = guard.as_ref() {
            result.extend(storage.entries.iter().map(|bucket_entry| {
                let entry = &bucket_entry.entry;
                TcpConnectionSnapshot {
                    local: entry.local,
                    remote: entry.remote,
                    state: entry.state.kind(),
                }
            }));
        }
        result
    }

    pub fn validate_icmp_sequence(
        &self,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        seq: u32,
    ) -> bool {
        if let Some(snapshot) = self.read(if_id, local, remote, |entry| {
            TcpControlBlockSnapshot::from(entry)
        }) {
            if snapshot.state == TcpConnectionState::SynSent {
                return seq == snapshot.snd_una;
            }
            match snapshot.state {
                TcpConnectionState::Closed => return false,
                _ => {}
            }
            let una = snapshot.snd_una;
            let nxt = snapshot.snd_nxt;
            let diff_una = seq.wrapping_sub(una);
            let diff_nxt = nxt.wrapping_sub(una);
            return diff_una <= diff_nxt;
        }
        false
    }

    pub fn for_each_connected<F>(&self, mut f: F)
    where
        F: FnMut(&TcpControlBlock),
    {
        let guard = self.storage.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(storage) = guard.as_ref() {
            for bucket_entry in &storage.entries {
                let entry = &bucket_entry.entry;
                if entry.state.connection_data().is_some() {
                    f(entry);
                }
            }
        }
    }
}

#[derive(Debug)]
pub struct TcpConnectionSnapshot {
    pub local: EndpointAddr,
    pub remote: EndpointAddr,
    pub state: TcpConnectionState,
}

#[cfg(test)]
pub mod tests {
    use super::*;

    const TEST_IF: NetIfId = NetIfId(7);

    fn ack_segment(seq: u32, ack: u32, window: u16) -> AckSegment {
        AckSegment {
            seq,
            ack,
            window,
            occupies_sequence_space: false,
        }
    }

    fn test_endpoints() -> (EndpointAddr, EndpointAddr) {
        (
            EndpointAddr::new([192, 168, 1, 1], 12345),
            EndpointAddr::new([192, 168, 1, 2], 80),
        )
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_tcp_connection_state() {
        let state = TcpConnectionState::Closed;
        assert!(matches!(state, TcpConnectionState::Closed));
        let state = TcpConnectionState::Established;
        assert!(matches!(state, TcpConnectionState::Established));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_tcp_closed_has_no_sequence_space() {
        let socket_id = SocketId::from_raw(1);
        let local = EndpointAddr::new([192, 168, 1, 1], 12345);
        let remote = EndpointAddr::new([192, 168, 1, 2], 80);
        let tcb = TcpControlBlock::closed(socket_id, TEST_IF, local, remote);
        assert_eq!(tcb.state(), TcpConnectionState::Closed);
        let snapshot = TcpControlBlockSnapshot::from(&tcb);
        assert_eq!(snapshot.snd_nxt, 0);
        assert_eq!(snapshot.snd_una, 0);
        assert_eq!(snapshot.rcv_nxt, 0);
    }

    #[test]
    fn table_growth_preserves_flows_and_reuses_a_vacated_slot_at_the_limit() {
        let table = TcbTable::new();
        let (local, remote) = test_endpoints();
        let limit = u16::try_from(MAX_TCB_ENTRIES).unwrap();
        let flow = |port: u16| {
            TcpControlBlock::closed(
                SocketId::from_raw(u32::from(port)),
                TEST_IF,
                local.with_port(port),
                remote,
            )
        };
        for port in 1..=limit {
            table.insert(flow(port)).unwrap();
        }
        assert!(table.insert(flow(limit + 1)).is_err());
        assert_eq!(
            table
                .remove(TEST_IF, local.with_port(1), remote)
                .unwrap()
                .socket_id,
            SocketId::from_raw(1)
        );
        table.insert(flow(limit + 1)).unwrap();
        for port in 2..=limit + 1 {
            let address = local.with_port(port);
            let socket = table.read(TEST_IF, address, remote, |entry| entry.socket_id);
            assert_eq!(socket, Some(SocketId::from_raw(u32::from(port))));
        }
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_tcp_tcb_table_syn_sent_to_established() {
        let table = TcbTable::new();
        let (local, remote) = test_endpoints();
        let tcb = TcpControlBlock::start_connect(
            SocketId::from_raw(2),
            local,
            remote,
            1000,
            false,
            TEST_IF,
        );
        table.insert(tcb).expect("insert syn-sent tcb");

        assert!(table.establish_from_syn_ack(
            TEST_IF,
            local,
            remote,
            ack_segment(2000, 1001, 65535),
            TcpHandshakeOptions::default(),
        ));

        let snapshot = table
            .read(TEST_IF, local, remote, |entry| {
                TcpControlBlockSnapshot::from(entry)
            })
            .expect("established tcb snapshot");
        assert_eq!(snapshot.state, TcpConnectionState::Established);
        assert_eq!(snapshot.snd_una, 1001);
        assert_eq!(snapshot.rcv_nxt, 2001);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_tcp_tcb_table_syn_received_count_tracks_establish() {
        let table = TcbTable::new();
        let (local, remote) = test_endpoints();
        let tcb = TcpControlBlock::passive_open(
            SocketId::from_raw(3),
            local,
            remote,
            7000,
            3000,
            false,
            TEST_IF,
            TcpHandshakeOptions::default(),
        );
        table.insert(tcb).expect("insert syn-received tcb");

        assert_eq!(table.syn_recv_count(), 1);
        assert!(table.establish_syn_received(
            TEST_IF,
            local,
            remote,
            ack_segment(3001, 7001, 512),
            false
        ));
        assert_eq!(table.syn_recv_count(), 0);

        let state = table
            .read(TEST_IF, local, remote, |entry| {
                TcpControlBlockSnapshot::from(entry).state
            })
            .expect("established tcb state");
        assert_eq!(state, TcpConnectionState::Established);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_tcp_tcb_table_rejects_invalid_transition() {
        let table = TcbTable::new();
        let (local, remote) = test_endpoints();
        let tcb = TcpControlBlock::closed(SocketId::from_raw(4), TEST_IF, local, remote);
        table.insert(tcb).expect("insert closed tcb");

        assert!(!table.establish_syn_received(TEST_IF, local, remote, ack_segment(0, 1, 0), false));
        assert!(table.begin_close(TEST_IF, local, remote).is_none());

        let state = table
            .read(TEST_IF, local, remote, |entry| {
                TcpControlBlockSnapshot::from(entry).state
            })
            .expect("closed tcb state");
        assert_eq!(state, TcpConnectionState::Closed);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_tcp_tcb_table_established_close_transitions() {
        let table = TcbTable::new();
        let (local, remote) = test_endpoints();
        let tcb = TcpControlBlock::start_connect(
            SocketId::from_raw(5),
            local,
            remote,
            9000,
            false,
            TEST_IF,
        );
        table.insert(tcb).expect("insert syn-sent tcb");
        assert!(table.establish_from_syn_ack(
            TEST_IF,
            local,
            remote,
            ack_segment(4000, 9001, 65535),
            TcpHandshakeOptions::default(),
        ));

        let fin = table
            .begin_close(TEST_IF, local, remote)
            .expect("established connection sends FIN");
        assert_eq!(fin.seq, 9001);
        assert_eq!(fin.ack, 4001);
        assert_eq!(fin.timestamp_echo, None);
        let snapshot = table
            .read(TEST_IF, local, remote, |entry| {
                TcpControlBlockSnapshot::from(entry)
            })
            .expect("fin-wait tcb snapshot");
        assert_eq!(snapshot.state, TcpConnectionState::FinWait1);
        assert_eq!(snapshot.snd_nxt, 9002);

        let stale = PeerFin::admitted(&snapshot, snapshot.rcv_nxt.wrapping_sub(1), fin.seq);
        assert!(table.record_fin_received(&snapshot, stale, 122).is_none());
        let (final_rcv_nxt, should_ack) = table
            .record_fin_received(
                &snapshot,
                PeerFin::admitted(&snapshot, snapshot.rcv_nxt, fin.seq),
                123,
            )
            .expect("fin receive transition");
        assert!(should_ack);
        assert_eq!(final_rcv_nxt, snapshot.rcv_nxt.wrapping_add(1));
        let state = table
            .read(TEST_IF, local, remote, |entry| {
                TcpControlBlockSnapshot::from(entry).state
            })
            .expect("closing tcb state");
        assert_eq!(state, TcpConnectionState::Closing);
        table
            .record_ack_and_close_progress(
                TEST_IF,
                local,
                remote,
                ack_segment(final_rcv_nxt, fin.seq.wrapping_add(1), 65535),
                130,
            )
            .unwrap();
        let tw = table
            .read(TEST_IF, local, remote, |entry| {
                TcpControlBlockSnapshot::from(entry)
            })
            .unwrap();
        let flags = tcp_flags::FIN | tcp_flags::ACK;
        let refresh = |ack| {
            table.refresh_time_wait_on_duplicate_fin(&tw, flags, snapshot.rcv_nxt, 0, ack, 140)
        };
        assert!(refresh(fin.seq));
        assert!(refresh(tw.snd_nxt));
        assert!(!refresh(fin.seq.wrapping_sub(1)));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_tcp_time_wait_expiry_hands_out_the_removed_tcb() {
        let table = TcbTable::new();
        let (local, remote) = test_endpoints();
        let socket_id = SocketId::from_raw(6);
        table
            .insert(TcpControlBlock::start_connect(
                socket_id, local, remote, 9000, false, TEST_IF,
            ))
            .expect("insert syn-sent tcb");
        assert!(table.establish_from_syn_ack(
            TEST_IF,
            local,
            remote,
            ack_segment(4000, 9001, 65535),
            TcpHandshakeOptions::default(),
        ));
        table
            .begin_close(TEST_IF, local, remote)
            .expect("established connection sends FIN");
        let (remove, _) = table
            .record_ack_and_close_progress(
                TEST_IF,
                local,
                remote,
                ack_segment(4001, 9002, 65535),
                5,
            )
            .expect("FIN acknowledged");
        assert!(!remove);
        table
            .record_fin_received(
                &snapshot(&table, local, remote),
                PeerFin::admitted(&snapshot(&table, local, remote), 4001, 9002),
                10,
            )
            .expect("peer FIN in FIN-WAIT-2");
        assert_eq!(
            snapshot(&table, local, remote).state,
            TcpConnectionState::TimeWait
        );

        let tw = snapshot(&table, local, remote);
        let flags = tcp_flags::FIN | tcp_flags::ACK;
        let refresh = |view, bits, seq, len, ack, now| {
            table.refresh_time_wait_on_duplicate_fin(view, bits, seq, len, ack, now)
        };
        assert!(refresh(&tw, flags, 4001, 0, 9002, 20));
        assert!(refresh(&tw, flags | tcp_flags::PSH, 3997, 4, 9002, 30));
        assert_eq!(snapshot(&table, local, remote).rcv_nxt, 4002);

        let stale = TcpControlBlockSnapshot {
            socket_id: SocketId::from_raw(7),
            ..tw
        };
        assert!(!refresh(&stale, flags, 4001, 0, 9002, 40));
        assert!(!refresh(&tw, flags, 4000, 0, 9002, 40));
        assert!(!refresh(&tw, flags, 4002, 0, 9002, 40));
        assert!(!refresh(&tw, flags, 4001, 0, 9001, 40));
        assert!(!refresh(&tw, flags, 4001, 0, 9003, 40));
        for bits in [
            tcp_flags::FIN,
            tcp_flags::ACK,
            flags | tcp_flags::SYN,
            flags | tcp_flags::RST,
        ] {
            assert!(!refresh(&tw, bits, 4001, 0, 9002, 40));
        }
        assert!(table.scavenge_time_wait(30 + 240_000).is_empty());
        assert!(!refresh(&tw, flags, 4001, 0, 9002, 30 + 240_001));
        let removed = table.scavenge_time_wait(30 + 240_001);
        assert_eq!(removed.len(), 1);
        assert_eq!(
            TcpControlBlockSnapshot::from(&removed[0]).socket_id,
            socket_id
        );
        assert!(table.read(TEST_IF, local, remote, |_| ()).is_none());
        assert_eq!(table.total_count.load(Ordering::Relaxed), 0);
    }

    fn established_passive(
        table: &TcbTable,
        options: TcpHandshakeOptions,
        completing_window: u16,
    ) -> (EndpointAddr, EndpointAddr) {
        let (local, remote) = test_endpoints();
        table
            .insert(TcpControlBlock::passive_open(
                SocketId::from_raw(20),
                local,
                remote,
                5000,
                8000,
                false,
                TEST_IF,
                options,
            ))
            .expect("insert syn-received tcb");
        assert!(table.establish_syn_received(
            TEST_IF,
            local,
            remote,
            ack_segment(8001, 5001, completing_window),
            false,
        ));
        (local, remote)
    }

    fn snapshot(
        table: &TcbTable,
        local: EndpointAddr,
        remote: EndpointAddr,
    ) -> TcpControlBlockSnapshot {
        table
            .read(TEST_IF, local, remote, |entry| {
                TcpControlBlockSnapshot::from(entry)
            })
            .expect("tcb snapshot")
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn local_window_reopening_does_not_cancel_peer_persist() {
        let table = TcbTable::new();
        let (local, remote) = established_passive(&table, TcpHandshakeOptions::default(), 0);
        let socket_id = SocketId::from_raw(20);
        assert!(table.record_data_received_by_socket_id(socket_id, 65536));
        assert!(table.record_data_consumed_by_socket_id(socket_id, 65536));
        let due = table
            .read(TEST_IF, local, remote, |entry| {
                assert!(entry.zero_window_probe_due(1000));
                entry.delayed_ack_due(1000, 200)
            })
            .flatten()
            .expect("window update needs an ACK without pending receive ACKs");
        assert_eq!(due.window, u16::MAX);
        table.confirm_window_update(TEST_IF, local, remote, 0);
        assert!(
            table
                .read(TEST_IF, local, remote, |entry| entry
                    .delayed_ack_due(1000, 200)
                    .is_some())
                .unwrap()
        );
        table.confirm_window_update(TEST_IF, local, remote, due.window);
        assert!(
            table
                .read(TEST_IF, local, remote, |entry| {
                    entry.delayed_ack_due(1000, 200).is_none() && entry.zero_window_probe_due(1000)
                })
                .unwrap()
        );
        table
            .record_ack_and_close_progress(
                TEST_IF,
                local,
                remote,
                ack_segment(8001, 5001, 4000),
                1001,
            )
            .unwrap();
        assert!(
            !table
                .read(TEST_IF, local, remote, |entry| entry
                    .zero_window_probe_due(2000))
                .unwrap()
        );
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_tcp_advertised_window_applies_receive_scale() {
        let scaled = TcbTable::new();
        let (local, remote) = established_passive(
            &scaled,
            TcpHandshakeOptions {
                peer_window_scale: Some(2),
                ..TcpHandshakeOptions::default()
            },
            1000,
        );
        let view = snapshot(&scaled, local, remote);
        // The full 64 KiB buffer is advertised as 65536 >> DEFAULT_WINDOW_SCALE.
        assert_eq!(view.effective_recv_window, 65536);
        assert_eq!(
            u32::from(view.advertised_recv_window),
            65536 >> super::super::window_scale::DEFAULT_WINDOW_SCALE
        );
        // The peer's window field is scaled by the shift the peer offered.
        assert_eq!(view.snd_wnd, 1000 << 2);

        let unscaled = TcbTable::new();
        let (local, remote) = established_passive(&unscaled, TcpHandshakeOptions::default(), 1000);
        let view = snapshot(&unscaled, local, remote);
        // Without window scaling the 16-bit field is clamped, never truncated.
        assert_eq!(view.advertised_recv_window, u16::MAX);
        assert_eq!(view.snd_wnd, 1000);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_tcp_peer_window_updates_only_from_newer_segments() {
        let table = TcbTable::new();
        let (local, remote) = established_passive(&table, TcpHandshakeOptions::default(), 4000);

        // A reordered segment older than the last window update (SND.WL1)
        // cannot shrink the window.
        table
            .record_ack_and_close_progress(TEST_IF, local, remote, ack_segment(8000, 5001, 0), 1)
            .expect("ack on established tcb");
        assert_eq!(snapshot(&table, local, remote).snd_wnd, 4000);

        // A newer segment updates it, including to zero.
        table
            .record_ack_and_close_progress(TEST_IF, local, remote, ack_segment(8001, 5001, 0), 2)
            .expect("ack on established tcb");
        assert_eq!(snapshot(&table, local, remote).snd_wnd, 0);
        table
            .record_ack_and_close_progress(TEST_IF, local, remote, ack_segment(8101, 5001, 900), 3)
            .expect("ack on established tcb");
        let view = snapshot(&table, local, remote);
        assert_eq!(view.snd_wnd, 900);
        assert_eq!(view.max_snd_wnd, 4000);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_tcp_syncookie_connection_has_no_unnegotiated_options() {
        let (local, remote) = test_endpoints();
        let tcb = TcpControlBlock::established_from_syncookie(
            SocketId::from_raw(30),
            local,
            remote,
            ack_segment(9001, 7001, 1000),
            1460,
            TEST_IF,
        );
        let view = TcpControlBlockSnapshot::from(&tcb);
        assert_eq!(view.state, TcpConnectionState::Established);
        assert_eq!(view.snd_una, 7001);
        assert_eq!(view.snd_nxt, 7001);
        assert_eq!(view.rcv_nxt, 9001);
        // The stateless SYN-ACK offered no window scaling: both directions
        // use raw 16-bit windows.
        assert_eq!(view.snd_wnd, 1000);
        assert_eq!(view.advertised_recv_window, u16::MAX);
        assert!(!view.ts_enabled);
        assert!(!view.sack_enabled);

        let cookie_offer = TcpControlBlock::passive_open(
            SocketId::from_raw(31),
            local,
            remote,
            7000,
            9000,
            false,
            TEST_IF,
            TcpHandshakeOptions {
                peer_mss: Some(1460),
                ..TcpHandshakeOptions::default()
            },
        )
        .passive_open_syn_ack()
        .expect("syn-received offer");
        assert_eq!(cookie_offer.window_scale, None);
        assert_eq!(cookie_offer.timestamp, None);
        assert!(!cookie_offer.sack_enabled);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_tcp_passive_open_offers_negotiated_timestamps() {
        let (local, remote) = test_endpoints();
        let offer = TcpControlBlock::passive_open(
            SocketId::from_raw(32),
            local,
            remote,
            7000,
            9000,
            false,
            TEST_IF,
            TcpHandshakeOptions {
                peer_ts_val: Some(111),
                local_ts_val: Some(222),
                sack_permitted: true,
                peer_mss: Some(1460),
                peer_window_scale: Some(7),
            },
        )
        .passive_open_syn_ack()
        .expect("syn-received offer");
        assert_eq!(offer.isn, 7000);
        assert_eq!(offer.timestamp, Some((222, 111)));
        assert_eq!(
            offer.window_scale,
            Some(super::super::window_scale::DEFAULT_WINDOW_SCALE)
        );
        assert!(offer.sack_enabled);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_tcp_passive_close_completes_on_fin_ack() {
        let table = TcbTable::new();
        let (local, remote) = established_passive(
            &table,
            TcpHandshakeOptions {
                peer_ts_val: Some(40),
                local_ts_val: Some(50),
                ..TcpHandshakeOptions::default()
            },
            4000,
        );
        let established = snapshot(&table, local, remote);
        table
            .record_fin_received(
                &established,
                PeerFin::admitted(&established, established.rcv_nxt, established.snd_nxt),
                10,
            )
            .expect("fin moves to close-wait");

        let fin = table
            .begin_close(TEST_IF, local, remote)
            .expect("close-wait sends FIN");
        assert_eq!(fin.seq, 5001);
        assert_eq!(fin.ack, established.rcv_nxt.wrapping_add(1));
        assert_eq!(fin.timestamp_echo, Some(40));
        assert_eq!(
            snapshot(&table, local, remote).state,
            TcpConnectionState::LastAck
        );
        assert!(table.begin_close(TEST_IF, local, remote).is_none());

        // An ACK below the FIN keeps LAST-ACK; acknowledging the FIN closes.
        let (remove, _) = table
            .record_ack_and_close_progress(
                TEST_IF,
                local,
                remote,
                ack_segment(8002, 5001, 4000),
                11,
            )
            .expect("ack on last-ack tcb");
        assert!(!remove);
        let (remove, _) = table
            .record_ack_and_close_progress(
                TEST_IF,
                local,
                remote,
                ack_segment(8002, 5002, 4000),
                12,
            )
            .expect("ack on last-ack tcb");
        assert!(remove);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_tcp_tcb_table_separates_identical_five_tuple_by_interface() {
        let table = TcbTable::new();
        let (local, remote) = test_endpoints();
        let other_if = NetIfId(8);
        table
            .insert(TcpControlBlock::closed(
                SocketId::from_raw(10),
                TEST_IF,
                local,
                remote,
            ))
            .expect("insert first interface flow");
        table
            .insert(TcpControlBlock::closed(
                SocketId::from_raw(11),
                other_if,
                local,
                remote,
            ))
            .expect("insert second interface flow");

        assert_eq!(
            table.read(TEST_IF, local, remote, |entry| entry.socket_id),
            Some(SocketId::from_raw(10))
        );
        assert_eq!(
            table.read(other_if, local, remote, |entry| entry.socket_id),
            Some(SocketId::from_raw(11))
        );
        assert_eq!(table.total_count.load(Ordering::Relaxed), 2);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_tcp_flags() {
        assert_eq!(tcp_flags::FIN, 0x01);
        assert_eq!(tcp_flags::SYN, 0x02);
        assert_eq!(tcp_flags::RST, 0x04);
        assert_eq!(tcp_flags::PSH, 0x08);
        assert_eq!(tcp_flags::ACK, 0x10);
        let syn_ack = tcp_flags::SYN | tcp_flags::ACK;
        assert_eq!(syn_ack, 0x12);
    }
}

#[cfg(test)]
mod timer_tests {
    use super::*;
    use crate::net::l4::socket::{Socket, TcpSocketState};
    use crate::net::runtime::context::tests::runtime_fixture;
    use crate::net::runtime::transport::tcp_table_in;
    const IF: NetIfId = NetIfId(7);
    const LOCAL: EndpointAddr = EndpointAddr::new([192, 0, 2, 1], 12345);
    const REMOTE: EndpointAddr = EndpointAddr::new([192, 0, 2, 2], 80);
    fn standard_ack(ack: u32) -> AckSegment {
        AckSegment {
            seq: 4000,
            ack,
            window: 65535,
            occupies_sequence_space: false,
        }
    }
    fn establish_for(table: &TcbTable, socket_id: SocketId) {
        table
            .insert(TcpControlBlock::start_connect(
                socket_id, LOCAL, REMOTE, 9000, false, IF,
            ))
            .unwrap();
        assert!(table.establish_from_syn_ack(
            IF,
            LOCAL,
            REMOTE,
            standard_ack(9001),
            TcpHandshakeOptions::default()
        ));
    }

    fn establish(table: &TcbTable) {
        establish_for(table, SocketId::from_raw(4));
    }

    fn close_fixture(runtime: NetRuntimeHandle, with_data: bool) -> Socket {
        use crate::net::l4::test_support::packet_fixture_with_data;
        use kernel_api::resource::net::PacketPayload;

        let socket = Socket::new_registered_tcp_in(runtime, TcpSocketState::Connected);
        socket
            .with_inner_mut(|inner| {
                inner.local_addr = Some(LOCAL);
                inner.remote_addr = Some(REMOTE);
                if with_data {
                    let payload = PacketPayload::try_single(packet_fixture_with_data(b"data"))
                        .expect("fixture packet");
                    assert!(inner.send_payload(payload).is_ok());
                }
            })
            .unwrap();
        establish_for(tcp_table_in(runtime), socket.socket_id());
        socket
    }

    #[test]
    fn rejected_close_and_failed_data_or_fin_admission_are_reclaimed() {
        use crate::net::l4::tcp::TcpConnection;
        use crate::net::runtime::command::{RuntimeCommand, TransportCommand};
        use crate::net::runtime::command_handler::{EventHandleResult, drive_command_in};

        for with_data in [false, true] {
            let runtime = runtime_fixture();
            let table = tcp_table_in(runtime);
            let socket = close_fixture(runtime, with_data);
            let cpu = runtime
                .context()
                .cpu_resources(crate::cpu::CpuId::BOOTSTRAP)
                .unwrap();
            cpu.command_queue.begin_drain();
            // No retransmit queue: admission fails before consuming the
            // queued bytes or FIN. Rejection must drive close inline.
            let start = crate::time::get_uptime_ms();
            TcpConnection::from_socket(socket).close();
            let after = crate::time::get_uptime_ms();
            assert!(cpu.command_queue.is_quiescent());
            assert_eq!(
                socket.with_inner(|inner| (
                    inner.tcp_state(),
                    inner.send_payload_bytes(),
                    inner.close_failure_expired(start + 59_999),
                    inner.close_failure_expired(after + 60_000),
                )),
                Some((
                    Some(TcpSocketState::Closing),
                    if with_data { 4 } else { 0 },
                    false,
                    true
                ))
            );
            assert_eq!(
                table.read(IF, LOCAL, REMOTE, |tcb| TcpControlBlockSnapshot::from(tcb)
                    .snd_nxt),
                Some(9001)
            );
            let retry = || {
                RuntimeCommand::Transport(TransportCommand::TcpDataReady {
                    socket_id: socket.socket_id(),
                })
            };
            assert!(matches!(
                drive_command_in(runtime, retry()),
                EventHandleResult::ProtocolError(EndpointError::NotConnected)
            ));
            table.schedule_pending_sends(runtime, start + 59_999);
            assert!(socket.is_tcp());
            table.schedule_pending_sends(runtime, after + 60_000);
            assert!(!socket.is_tcp());
            assert!(
                table
                    .read_by_socket_id(socket.socket_id(), |_| ())
                    .is_none()
            );
            assert!(matches!(
                drive_command_in(runtime, retry()),
                EventHandleResult::SocketNotFound(_)
            ));
        }
    }

    #[test]
    fn closing_zero_window_is_not_a_local_admission_failure() {
        use crate::net::l4::tcp::TcpConnection;

        let runtime = runtime_fixture();
        let table = tcp_table_in(runtime);
        let socket = close_fixture(runtime, true);
        let now = crate::time::get_uptime_ms();
        table
            .record_ack_and_close_progress(
                IF,
                LOCAL,
                REMOTE,
                AckSegment {
                    window: 0,
                    ..standard_ack(9001)
                },
                now,
            )
            .unwrap();
        TcpConnection::from_socket(socket).close();
        // A prior local failure must not impose a deadline on peer persist.
        socket
            .with_inner_mut(|inner| inner.record_close_failure())
            .unwrap();
        for tick in [now + 120_000, now + 240_000] {
            table.schedule_pending_sends(runtime, tick);
            assert_eq!(
                socket.with_inner(|inner| (inner.tcp_state(), inner.send_payload_bytes())),
                Some((Some(TcpSocketState::Closing), 4))
            );
            assert_eq!(
                table.read(IF, LOCAL, REMOTE, |tcb| tcb.state()),
                Some(TcpConnectionState::Established)
            );
        }
    }

    #[test]
    fn delayed_ack_uses_elapsed_milliseconds() {
        let runtime = runtime_fixture();
        let table = tcp_table_in(runtime);
        establish(table);
        assert_eq!(
            table.record_receive_progress_with_delayed_ack(IF, LOCAL, REMOTE, 4002, 70_000, None),
            Some(1)
        );
        let due = |now| {
            table
                .read(IF, LOCAL, REMOTE, |tcb| {
                    tcb.delayed_ack_due(now, 200).is_some()
                })
                .unwrap()
        };
        assert!(!due(70_199));
        assert!(due(70_200));
    }
    #[test]
    fn lone_passive_open_expires() {
        let runtime = runtime_fixture();
        let table = tcp_table_in(runtime);
        table
            .insert(TcpControlBlock::passive_open(
                SocketId::from_raw(3),
                LOCAL,
                REMOTE,
                9000,
                4000,
                false,
                IF,
                TcpHandshakeOptions::default(),
            ))
            .unwrap();
        let start = crate::time::get_uptime_ms();
        table.maintain_handshakes(runtime, start + 999);
        assert_eq!(table.syn_recv_count(), 1);
        table.maintain_handshakes(runtime, start + 3000);
        assert_eq!(table.syn_recv_count(), 0);
    }
    #[test]
    fn fin_wait_2_survives_first_tick_after_fin_ack() {
        let table = TcbTable::new();
        establish(&table);
        let fin = table.begin_close(IF, LOCAL, REMOTE).unwrap();
        table
            .record_ack_and_close_progress(IF, LOCAL, REMOTE, standard_ack(fin.seq + 1), 70_000)
            .unwrap();
        assert_eq!(
            table.read(IF, LOCAL, REMOTE, |tcb| tcb.state()),
            Some(TcpConnectionState::FinWait2)
        );
        assert!(
            table.scavenge_fin_wait_2(70_001).is_empty(),
            "new FIN-WAIT-2 TCB was removed"
        );
        assert_eq!(table.scavenge_fin_wait_2(130_001).len(), 1);
    }
    #[test]
    fn unanswered_syn_eventually_finishes() {
        let runtime = runtime_fixture();
        let table = tcp_table_in(runtime);
        let socket = Socket::new_registered_tcp_in(runtime, TcpSocketState::Connecting);
        table
            .insert(TcpControlBlock::start_connect(
                socket.socket_id(),
                LOCAL,
                REMOTE,
                9000,
                false,
                IF,
            ))
            .unwrap();
        let now = crate::time::get_uptime_ms();
        table.maintain_handshakes(runtime, now + 999);
        table.maintain_handshakes(runtime, now + 183_000);
        assert_eq!(
            socket.with_inner(|inner| inner.last_error),
            Some(Some(crate::net::l4::types::EndpointError::Timeout))
        );
        assert_eq!(table.read(IF, LOCAL, REMOTE, |tcb| tcb.state()), None);
    }

    #[test]
    fn syn_backoff_is_relative_to_the_send_even_after_late_maintenance() {
        let mut timer = HandshakeTimer::new(90_000, 183_000);
        assert!(!timer.take_retry(90_999));
        for now in [91_000, 93_100, 97_100, 105_100, 121_100, 153_100, 213_100] {
            assert!(timer.take_retry(now));
            assert!(!timer.take_retry(now + 1));
        }
        assert!(!timer.take_retry(273_100));
    }
}
