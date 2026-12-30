// ============================================================================
// kernel/src/net/l4/tcp/tcp_rx.rs - TCP受信処理 - 3ウェイハンドシェイク・データ受信
// ============================================================================
//! # TCP受信処理 - 3ウェイハンドシェイク・データ受信
//!
//! ## 最適化
//! - **TCP Fast Path**: ESTABLISHED状態で期待通りのseq/ackを受信した場合、
//!   フルプロトコル処理をバイパスして高速にデータを受信バッファに投入する。
//! - **Delayed ACK**: RFC 1122/5681準拠。連続データ受信時にACKを遅延させ、
//!   2セグメントごとまたは最大200msでACKを送信してACKトラフィックを半減させる。

// Building block: TCP RX processing helpers

use core::sync::atomic::{AtomicU64, Ordering};

use super::congestion::CongestionAction;
use super::ooo_queue;
use super::retransmit::{
    get_or_create_retransmit_queue, retransmit_queue_ack, retransmit_queue_fast_retransmit,
    retransmit_queue_remove,
};
use super::segment::{TcpSegmentBuilder, send_tcp_segment_payload_in};
use super::tcb::{
    AckSegment, PeerFin, SynReceivedOrigin, TcpConnectionState, TcpControlBlock,
    TcpControlBlockSnapshot, TcpHandshakeOptions, tcp_flags,
};
use super::termination::{
    TcpTermination, abort_connection_handle_in, abort_connection_in, terminate_connection_in,
};
use super::window_scale::TcpOptionParser;
use crate::net::l3::ipv4::{IpProtocol, Ipv4Address, pseudo_header_checksum};
use crate::net::l3::ipv6::{Ipv6Address, ipv6_pseudo_header_checksum};
use crate::net::l4::socket::{
    Socket, TcpSocketState, find_listening_tcp_socket_in, lookup_socket_in, unregister_socket_in,
};
use crate::net::l4::transport_checksum;
use crate::net::l4::types::{
    EndpointAddr, EndpointError, SocketId, seq_after, seq_before, seq_leq,
};
use crate::net::payload::{FixedPayloadBytes, OwnedPayloadWindow};
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::manager::NetIfId;
use crate::net::runtime::transport::tcp_table_in;
use crate::resource_registry::tx::TxBody;
use crate::sync::PoisonLock;
use kernel_api::resource::net::PacketPayload;

// ============================================================================
// TCP Fast Path Statistics
// ============================================================================

/// ファストパスで処理されたパケット数
static FAST_PATH_HITS: AtomicU64 = AtomicU64::new(0);
/// スローパスにフォールバックしたパケット数
static SLOW_PATH_HITS: AtomicU64 = AtomicU64::new(0);

// ============================================================================
// Delayed ACK
// ============================================================================

/// Delayed ACK の最大遅延時間 (ミリ秒, RFC 1122: 最大500ms, 推奨200ms)
const DELAYED_ACK_TIMEOUT_MS: u64 = 200;

/// Delayed ACK が溜まる最大セグメント数 (RFC 5681: 2セグメントごとにACK)
const DELAYED_ACK_SEGMENTS: u8 = 2;

/// RFC 7323準拠のTCPタイムスタンプ生成
pub(crate) fn generate_tcp_timestamp() -> u32 {
    let ms = crate::time::get_uptime_ms();
    (ms / 10) as u32
}

// seq_before は types モジュールの統一実装を使用

/// RFC 793 Step 1: 受信セグメントのシーケンス番号妥当性を検証
///
/// SEG.LEN は SYN および FIN ビットを含むシーケンス空間の長さを指定する必要がある。
fn is_acceptable_sequence(tcb: &TcpControlBlockSnapshot, seq_num: u32, seg_len: usize) -> bool {
    let rcv_nxt = tcb.rcv_nxt;
    let rcv_wnd = tcb.effective_recv_window();

    if seg_len == 0 {
        if rcv_wnd == 0 {
            seq_num == rcv_nxt
        } else {
            // rcv_nxt <= seq_num < rcv_nxt + rcv_wnd
            let diff = seq_num.wrapping_sub(rcv_nxt);
            diff < rcv_wnd
        }
    } else {
        if rcv_wnd == 0 {
            // RFC 1122 Section 4.2.2.17: "The receiver MUST accept a zero-window
            // probe containing a single octet of new data."
            // "a TCP SHOULD accept and process at least the first octet of a zero-window probe"
            seq_num == rcv_nxt
        } else {
            // rcv_nxt <= seq_num < rcv_nxt + rcv_wnd OR
            // rcv_nxt <= seq_num + seg_len - 1 < rcv_nxt + rcv_wnd
            let diff_start = seq_num.wrapping_sub(rcv_nxt);
            let diff_end = seq_num
                .wrapping_add(seg_len as u32)
                .wrapping_sub(1)
                .wrapping_sub(rcv_nxt);
            diff_start < rcv_wnd || diff_end < rcv_wnd
        }
    }
}

/// RFC 7323 timestamp admission (Section 3.2 and PAWS, Section 5.3 R1).
enum TimestampAdmission {
    /// The segment may be processed; carries the peer TSval when present.
    Admit(Option<u32>),
    /// TSval is older than TS.Recent: drop and acknowledge.
    PawsRejected,
    /// A timestamp-enabled connection received a non-RST segment without
    /// TSopt: drop silently.
    MissingTimestamp,
}

fn admit_timestamp(tcb: &TcpControlBlockSnapshot, flags: u8, options: &[u8]) -> TimestampAdmission {
    if !tcb.ts_enabled || (flags & tcp_flags::RST) != 0 {
        return TimestampAdmission::Admit(None);
    }
    let timestamps = if options.is_empty() {
        None
    } else {
        TcpOptionParser::new(options).find_timestamps()
    };
    match timestamps {
        Some((peer_ts_val, _)) if seq_before(peer_ts_val, tcb.ts_ecr) => {
            TimestampAdmission::PawsRejected
        }
        Some((peer_ts_val, _)) => TimestampAdmission::Admit(Some(peer_ts_val)),
        None if tcb.state == TcpConnectionState::SynSent => TimestampAdmission::Admit(None),
        None => TimestampAdmission::MissingTimestamp,
    }
}

/// Apply an ACK that passed RFC 5961 validation: congestion state, the
/// guarded window update, close-state progress, and retransmit queue release.
fn apply_acceptable_ack(
    runtime: NetRuntimeHandle,
    tcb: &TcpControlBlockSnapshot,
    segment: AckSegment,
) {
    let current_time_ms = crate::time::get_uptime_ms();
    let (should_remove, action) = tcp_table_in(runtime)
        .record_ack_and_close_progress(tcb.if_id, tcb.local, tcb.remote, segment, current_time_ms)
        .unwrap_or((false, CongestionAction::None));

    // RFC 6582 Section 3.2: release the cumulatively acknowledged prefix
    // before retransmitting the oldest unacknowledged segment.
    retransmit_queue_ack(runtime, tcb.if_id, tcb.local, tcb.remote, segment.ack);
    if action == CongestionAction::FastRetransmit {
        retransmit_queue_fast_retransmit(runtime, tcb.if_id, tcb.local, tcb.remote);
    }
    if should_remove {
        terminate_connection_in(
            runtime,
            tcb.if_id,
            tcb.local,
            tcb.remote,
            TcpTermination::Completed,
        );
        return;
    }
    resume_pending_transmission(runtime, tcb.socket_id);
}

/// ACKs can open the send window even when the writer has returned. Resume
/// queued data for both open and closing sockets; periodic maintenance
/// retries if the command queue is temporarily full.
fn resume_pending_transmission(runtime: NetRuntimeHandle, socket_id: SocketId) {
    let pending = lookup_socket_in(runtime, socket_id)
        .and_then(|socket| socket.with_inner(|inner| inner.has_send_data()))
        .unwrap_or(false);
    if pending
        && crate::net::runtime::command::try_enqueue_command_in(
            runtime,
            crate::net::runtime::command::RuntimeCommand::Transport(
                crate::net::runtime::command::TransportCommand::TcpDataReady { socket_id },
            ),
        )
        .is_err()
    {
        log::debug!("[TCP] pending transmission resume deferred to maintenance");
    }
}

const RESPONSE_WINDOW_MS: u64 = 1000;
static CHALLENGE_ACK_BUDGET: ResponseBudget = ResponseBudget::new(100);
static CLOSED_PORT_RST_BUDGET: ResponseBudget = ResponseBudget::new(10);

struct ResponseWindow {
    started_ms: u64,
    reserved: u32,
}

impl ResponseWindow {
    const fn new() -> Self {
        Self {
            started_ms: 0,
            reserved: 0,
        }
    }

    fn try_reserve(&mut self, now_ms: u64, limit: u32) -> bool {
        if now_ms.saturating_sub(self.started_ms) >= RESPONSE_WINDOW_MS {
            self.started_ms = now_ms;
            self.reserved = 0;
        }
        if self.reserved >= limit {
            return false;
        }
        self.reserved += 1;
        true
    }
}

/// Kernel-wide control response admission uses the system uptime, independently
/// of each runtime's transport ticks. Window renewal and reservation share one
/// critical section. Rejected requests never increment a wrapping counter, and
/// poisoning denies admission. A reservation remains charged if packet creation
/// or submission subsequently fails, bounding attempted control responses too.
struct ResponseBudget {
    window: PoisonLock<ResponseWindow>,
    limit: u32,
}

impl ResponseBudget {
    const fn new(limit: u32) -> Self {
        Self {
            window: PoisonLock::new(ResponseWindow::new()),
            limit,
        }
    }

    fn try_reserve(&self, uptime_ms: impl FnOnce() -> u64) -> bool {
        let Ok(mut window) = self.window.lock() else {
            return false;
        };
        window.try_reserve(uptime_ms(), self.limit)
    }
}

#[cfg(test)]
mod response_budget_tests {
    use super::*;

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn response_budget_exhaustion_and_exact_window_boundary() {
        let budget = ResponseBudget::new(10);
        for _ in 0..10 {
            assert!(budget.try_reserve(|| 0));
        }
        for _ in 0..5 {
            assert!(!budget.try_reserve(|| 999));
        }
        assert!(budget.try_reserve(|| 1000));
        for _ in 0..9 {
            assert!(budget.try_reserve(|| 1999));
        }
        assert!(!budget.try_reserve(|| 1999));
        assert!(!budget.try_reserve(|| 0));
        assert!(budget.try_reserve(|| 2000));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn response_budget_zero_limit_and_terminal_timestamp() {
        let disabled = ResponseBudget::new(0);
        assert!(!disabled.try_reserve(|| 0));
        assert!(!disabled.try_reserve(|| u64::MAX));
        let budget = ResponseBudget::new(1);
        assert!(budget.try_reserve(|| u64::MAX));
        assert!(!budget.try_reserve(|| u64::MAX));
    }

    #[cfg(any(feature = "std", target_os = "linux"))]
    #[test]
    fn concurrent_window_renewal_admits_exactly_one_budget() {
        let budget = ResponseBudget::new(10);
        for _ in 0..10 {
            assert!(budget.try_reserve(|| 0));
        }
        let barrier = std::sync::Barrier::new(4);
        let admitted = std::thread::scope(|scope| {
            let workers: [_; 4] = core::array::from_fn(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    (0..10).filter(|_| budget.try_reserve(|| 1000)).count()
                })
            });
            workers
                .into_iter()
                .map(|worker| worker.join().expect("response reservation worker"))
                .sum::<usize>()
        });
        assert_eq!(admitted, 10);
        assert!(!budget.try_reserve(|| 1000));
        assert!(budget.try_reserve(|| 2000));
    }
}

/// チャレンジACK（シーケンス番号エラー時の応答）を送信
fn send_challenge_ack(runtime: NetRuntimeHandle, tcb: &TcpControlBlockSnapshot) {
    if !CHALLENGE_ACK_BUDGET.try_reserve(crate::time::get_uptime_ms) {
        log::debug!("[TCP] Challenge ACK rate limit exceeded, dropping");
        return;
    }
    let mut builder = TcpSegmentBuilder::new(tcb.local.port(), tcb.remote.port())
        .seq(tcb.snd_nxt)
        .ack(tcb.rcv_nxt)
        .ack_flag()
        .window(tcb.advertised_recv_window());

    if tcb.ts_enabled {
        builder = builder
            .nop()
            .nop()
            .timestamp(generate_tcp_timestamp(), tcb.ts_ecr);
    }

    let Ok(ack) = builder.build_checked_packet(runtime, tcb.local, tcb.remote) else {
        return;
    };
    // Challenge ACKs are best effort; rejection returns the unsubmitted packet.
    if let Err((cause, _returned)) = send_tcp_segment_payload_in(
        runtime,
        tcb.if_id,
        tcb.local,
        tcb.remote,
        TxBody::Owned(ack),
    ) {
        log::debug!("[TCP] Challenge ACK queue rejection: {:?}", cause);
    }
}

pub(crate) fn active_syn(local: EndpointAddr, remote: EndpointAddr, isn: u32) -> TcpSegmentBuilder {
    TcpSegmentBuilder::new(local.port(), remote.port())
        .seq(isn)
        .syn()
        .window(65535)
        .syn_options(
            1460,
            Some(super::window_scale::DEFAULT_WINDOW_SCALE),
            true,
            Some(generate_tcp_timestamp()),
        )
}

pub(super) fn syn_ack_segment(
    local: EndpointAddr,
    remote: EndpointAddr,
    ack: u32,
    offer: super::tcb::PassiveOpenSynAck,
) -> TcpSegmentBuilder {
    let mut builder = TcpSegmentBuilder::new(local.port(), remote.port())
        .seq(offer.isn)
        .ack(ack)
        .syn()
        .ack_flag()
        .window(65535)
        .syn_options(1460, offer.window_scale, offer.sack_enabled, None);
    if let Some((_, peer)) = offer.timestamp {
        builder = builder
            .nop()
            .nop()
            .timestamp(generate_tcp_timestamp(), peer);
    }
    builder
}

pub(super) fn send_control_segment(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    local: EndpointAddr,
    remote: EndpointAddr,
    builder: TcpSegmentBuilder,
) -> bool {
    let Ok(segment) = builder.build_checked_packet(runtime, local, remote) else {
        return false;
    };
    if let Err((cause, _returned)) =
        send_tcp_segment_payload_in(runtime, if_id, local, remote, TxBody::Owned(segment))
    {
        log::debug!("[TCP] Control segment queue rejection: {:?}", cause);
        return false;
    }
    true
}

#[derive(Clone, Copy)]
struct ParsedTcpHeader {
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    flags: u8,
    window: u16,
    urgent_ptr: u16,
}

pub(crate) enum TcpAddresses {
    V4 {
        source: Ipv4Address,
        destination: Ipv4Address,
    },
    V6 {
        source: Ipv6Address,
        destination: Ipv6Address,
    },
}

struct ReceivedSegment {
    header: ParsedTcpHeader,
    options: Option<FixedPayloadBytes<40>>,
    data: Option<PacketPayload>,
}

impl ReceivedSegment {
    fn parse(transport: OwnedPayloadWindow, pseudo: u32) -> Option<Self> {
        let span = transport.span();
        let header = span.read_array::<20>(0)?;
        if transport_checksum(span, pseudo) != 0 {
            log::warn!("[TCP] Checksum verification failed, dropping segment");
            return None;
        }
        let data_offset = usize::from(header[12] >> 4) * 4;
        let options_len = data_offset.checked_sub(header.len())?;
        let data_len = span.total_len().checked_sub(data_offset)?;
        let options = if options_len == 0 {
            None
        } else {
            Some(
                span.subspan(header.len(), options_len)?
                    .read_fixed_bytes(options_len)?,
            )
        };
        // Control segments have no body. For data, consume the IP window
        // once, after the checksum and all header bounds have been checked.
        let data = if data_len == 0 {
            None
        } else {
            Some(transport.try_into_subpayload(data_offset, data_len).ok()?)
        };
        Some(Self {
            header: ParsedTcpHeader {
                src_port: u16::from_be_bytes([header[0], header[1]]),
                dst_port: u16::from_be_bytes([header[2], header[3]]),
                seq_num: u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
                ack_num: u32::from_be_bytes([header[8], header[9], header[10], header[11]]),
                flags: header[13],
                window: u16::from_be_bytes([header[14], header[15]]),
                urgent_ptr: u16::from_be_bytes([header[18], header[19]]),
            },
            options,
            data,
        })
    }
}

pub(crate) fn process_tcp_window_on(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    addresses: TcpAddresses,
    transport: OwnedPayloadWindow,
) {
    let len = transport.span().total_len();
    let pseudo = match addresses {
        TcpAddresses::V4 {
            source,
            destination,
        } => {
            let Ok(len) = u16::try_from(len) else { return };
            pseudo_header_checksum(source, destination, IpProtocol::Tcp, len)
        }
        TcpAddresses::V6 {
            source,
            destination,
        } => {
            let Ok(len) = u32::try_from(len) else { return };
            ipv6_pseudo_header_checksum(&source, &destination, IpProtocol::Tcp, len)
        }
    };
    let Some(ReceivedSegment {
        header,
        options,
        data,
    }) = ReceivedSegment::parse(transport, pseudo)
    else {
        return;
    };
    let (local, remote) = match addresses {
        TcpAddresses::V4 {
            source,
            destination,
        } => (
            EndpointAddr::new(destination.octets(), header.dst_port),
            EndpointAddr::new(source.octets(), header.src_port),
        ),
        TcpAddresses::V6 {
            source,
            destination,
        } => (
            EndpointAddr::new_v6(destination.octets(), header.dst_port),
            EndpointAddr::new_v6(source.octets(), header.src_port),
        ),
    };
    process_parsed_tcp_segment(
        runtime,
        local,
        remote,
        if_id,
        header,
        options.as_ref().map_or(&[], FixedPayloadBytes::as_slice),
        data,
    );
}

// Header prediction skips the SACK scoreboard. When SACK is negotiated,
// only bypass option processing if there cannot be any SACK blocks.
fn options_allow_fast_path(sack_enabled: bool, options: &[u8]) -> bool {
    use super::window_scale::tcp_option_kind::{NOP, TIMESTAMP};

    !sack_enabled
        || options.is_empty()
        || (options.len() == 12 && options.starts_with(&[NOP, NOP, TIMESTAMP, 10]))
}

fn process_parsed_tcp_segment(
    runtime: NetRuntimeHandle,
    local: EndpointAddr,
    remote: EndpointAddr,
    ingress_if_id: NetIfId,
    header: ParsedTcpHeader,
    options: &[u8],
    data_payload: Option<PacketPayload>,
) {
    let _flow = tcp_table_in(runtime).lock_ingress(ingress_if_id, local, remote);
    if let Some(tcb) = tcp_table_in(runtime).read(ingress_if_id, local, remote, |entry| {
        TcpControlBlockSnapshot::from(entry)
    }) {
        let mut data_payload = data_payload;
        let payload_len = data_payload.as_ref().map_or(0, PacketPayload::total_len);

        let Some(timestamp) = check_segment_timestamp(runtime, &tcb, header.flags, options) else {
            SLOW_PATH_HITS.fetch_add(1, Ordering::Relaxed);
            return;
        };
        // The fast path admits only in-order data on ESTABLISHED that passes
        // the same timestamp admission as the slow path; every other segment
        // goes through the full RFC 9293 pipeline in process_admitted_segment.
        let base_flags = header.flags & !(tcp_flags::CWR | tcp_flags::ECE);
        let can_try_fast_path = tcb.state == TcpConnectionState::Established
            && header.seq_num == tcb.rcv_nxt
            && payload_len > 0
            && options_allow_fast_path(tcb.sack_enabled, options)
            && (base_flags == tcp_flags::ACK || base_flags == (tcp_flags::ACK | tcp_flags::PSH));
        if can_try_fast_path {
            let payload = data_payload
                .take()
                .expect("fast path requires a non-empty TCP payload");
            let segment = AckSegment {
                seq: header.seq_num,
                ack: header.ack_num,
                window: header.window,
                occupies_sequence_space: true,
            };
            match try_fast_path(runtime, &tcb, segment, &timestamp, payload) {
                Ok(()) => {
                    FAST_PATH_HITS.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Err(payload) => {
                    data_payload = Some(payload);
                }
            }
        }

        SLOW_PATH_HITS.fetch_add(1, Ordering::Relaxed);
        process_admitted_segment(runtime, tcb, header, options, data_payload, timestamp);
        return;
    }

    let is_syn = (header.flags & tcp_flags::SYN) != 0;
    let is_ack = (header.flags & tcp_flags::ACK) != 0;
    let is_rst = (header.flags & tcp_flags::RST) != 0;

    if is_syn && !is_ack && !is_rst {
        process_tcp_new_connection(
            runtime,
            local,
            remote,
            ingress_if_id,
            header.flags,
            header.seq_num,
            header.ack_num,
            header.urgent_ptr,
            options,
            data_payload,
        );
    } else if is_ack && !is_rst {
        let client_isn = header.seq_num.wrapping_sub(1);
        if let Some(mss_idx) =
            tcp_table_in(runtime).verify_syncookie(local, remote, header.ack_num, client_isn)
        {
            log::info!(
                "[TCP] SYN Cookie verified for {}, creating connection",
                remote
            );

            if let Some(socket) = find_listening_tcp_socket_in(runtime, local, ingress_if_id) {
                let mss = match mss_idx {
                    2 => 1460,
                    1 => 536,
                    _ => 64,
                };

                let tcb = TcpControlBlock::established_from_syncookie(
                    socket.socket_id(),
                    local,
                    remote,
                    AckSegment {
                        seq: header.seq_num,
                        ack: header.ack_num,
                        window: header.window,
                        occupies_sequence_space: data_payload.is_some(),
                    },
                    mss,
                    ingress_if_id,
                );

                if let Err(e) = admit_passive_open(socket, tcb) {
                    log::warn!(
                        "[TCP] Failed to insert TCB after SYN Cookie verification: {}",
                        e
                    );
                    return;
                }

                if !complete_passive_open(runtime, ingress_if_id, local, remote, socket.socket_id())
                {
                    return;
                }

                if (data_payload.is_some() || header.flags & tcp_flags::FIN != 0)
                    && let Some(snapshot) =
                        tcp_table_in(runtime).read(ingress_if_id, local, remote, |entry| {
                            TcpControlBlockSnapshot::from(entry)
                        })
                {
                    if let Some(timestamp) =
                        check_segment_timestamp(runtime, &snapshot, header.flags, options)
                    {
                        process_admitted_segment(
                            runtime,
                            snapshot,
                            header,
                            options,
                            data_payload,
                            timestamp,
                        );
                    }
                }
                return;
            }
        }

        // RFC 9293 Section 3.10.7.1: If no TCB and SYN Cookie validation fails, send stateless RST
        send_stateless_rst(
            runtime,
            ingress_if_id,
            local,
            remote,
            header.flags,
            header.seq_num,
            header.ack_num,
            data_payload.as_ref().map_or(0, PacketPayload::total_len),
        );
    } else if !is_rst {
        // RFC 9293 Section 3.10.7.1: Incoming segment (e.g. FIN, DATA) on CLOSED connection
        send_stateless_rst(
            runtime,
            ingress_if_id,
            local,
            remote,
            header.flags,
            header.seq_num,
            header.ack_num,
            data_payload.as_ref().map_or(0, PacketPayload::total_len),
        );
    }
}

/// Header-prediction path for in-order data on ESTABLISHED.
///
/// Rejection returns the untouched payload and leaves the connection state
/// unchanged, so the slow path processes the same segment from scratch. The
/// payload is admitted to the socket before the ACK is applied, and nothing
/// after that point can reject the segment.
fn try_fast_path(
    runtime: NetRuntimeHandle,
    tcb: &TcpControlBlockSnapshot,
    segment: AckSegment,
    timestamp: &AcceptedTimestamp,
    data_payload: PacketPayload,
) -> Result<(), PacketPayload> {
    let payload_len = data_payload.total_len();
    if payload_len > tcb.effective_recv_window() as usize {
        return Err(data_payload);
    }

    if seq_before(segment.ack, tcb.snd_una) || seq_after(segment.ack, tcb.snd_nxt) {
        return Err(data_payload);
    }

    if ooo_queue::has_ooo_segments(runtime, tcb.if_id, tcb.local, tcb.remote) {
        return Err(data_payload);
    }

    let new_rcv_nxt = tcb.rcv_nxt.wrapping_add(payload_len as u32);

    let Some(socket) = get_socket_by_socket_id(runtime, tcb.socket_id) else {
        return Err(data_payload);
    };
    socket.try_push_payload(data_payload)?;

    apply_acceptable_ack(runtime, tcb, segment);

    let timestamp_echo = timestamp.0.map(|peer| (peer, generate_tcp_timestamp()));
    complete_receive_progress(runtime, tcb, new_rcv_nxt, timestamp_echo);

    Ok(())
}

/// ファストパス用の軽量ACK送信
///
/// TCPオプション(Timestamps等)が有効なら含めるが、
/// SACKブロック等の複雑な処理は行わない。
#[inline]
fn send_ack_for_fast_path(
    runtime: NetRuntimeHandle,
    tcb: &TcpControlBlockSnapshot,
    rcv_nxt: u32,
) -> bool {
    // Receive accounting or application consumption can change the window
    // after the ingress snapshot was taken. Advertise the current value.
    let table = tcp_table_in(runtime);
    let Some(tcb) = table.read(tcb.if_id, tcb.local, tcb.remote, |entry| {
        TcpControlBlockSnapshot::from(entry)
    }) else {
        return false;
    };
    let window = tcb.advertised_recv_window();
    let mut builder = TcpSegmentBuilder::new(tcb.local.port(), tcb.remote.port())
        .seq(tcb.snd_nxt)
        .ack(rcv_nxt)
        .ack_flag()
        .window(window);

    if tcb.ts_enabled {
        builder = builder
            .nop()
            .nop()
            .timestamp(generate_tcp_timestamp(), tcb.ts_ecr);
    }

    if send_control_segment(runtime, tcb.if_id, tcb.local, tcb.remote, builder) {
        table.confirm_window_update(tcb.if_id, tcb.local, tcb.remote, window);
        true
    } else {
        false
    }
}

/// Delayed ACK タイマー処理
///
/// 定期的に呼び出され、遅延中のACKを送信する。
/// `DELAYED_ACK_TIMEOUT_MS` 経過した接続の保留ACKをフラッシュする。
pub fn flush_delayed_acks_in(runtime: NetRuntimeHandle, now: u64) {
    let table = tcp_table_in(runtime);
    let mut pending = alloc::vec::Vec::new();
    table.for_each_connected(|entry| {
        if let Some(due) = entry.delayed_ack_due(now, DELAYED_ACK_TIMEOUT_MS) {
            pending.push((due.if_id, due.local, due.remote));
        }
    });
    for (if_id, local, remote) in pending {
        let _flow = table.lock_ingress(if_id, local, remote);
        let Some(due) = table
            .read(if_id, local, remote, |entry| {
                entry.delayed_ack_due(now, DELAYED_ACK_TIMEOUT_MS)
            })
            .flatten()
        else {
            continue;
        };
        let super::tcb::DelayedAckDue {
            rcv_nxt,
            snd_nxt,
            window,
            timestamp_enabled: ts_enabled,
            timestamp_echo: ts_ecr,
            ..
        } = due;
        let mut builder = TcpSegmentBuilder::new(local.port(), remote.port())
            .seq(snd_nxt)
            .ack(rcv_nxt)
            .ack_flag()
            .window(window);

        if ts_enabled {
            builder = builder
                .nop()
                .nop()
                .timestamp(generate_tcp_timestamp(), ts_ecr);
        }

        if send_control_segment(runtime, if_id, local, remote, builder) {
            tcp_table_in(runtime).clear_delayed_ack(if_id, local, remote);
            tcp_table_in(runtime).confirm_window_update(if_id, local, remote, window);
        }
    }
}

/// SYN-SENT状態でのセグメント処理（RFC 9293 Section 3.10.7.3 準拠パイプライン）
fn handle_syn_sent_segment(
    runtime: NetRuntimeHandle,
    tcb: TcpControlBlockSnapshot,
    flags: u8,
    seq_num: u32,
    ack_num: u32,
    window: u16,
    options: &[u8],
) {
    let is_syn = (flags & tcp_flags::SYN) != 0;
    let is_ack = (flags & tcp_flags::ACK) != 0;
    let is_rst = (flags & tcp_flags::RST) != 0;

    // 1. First, check the ACK bit
    let mut ack_acceptable = false;
    if is_ack {
        // Acceptable ACK condition: SND.UNA < SEG.ACK <= SND.NXT
        // (SYN-SENT では SND.UNA == ISS)
        let is_invalid_ack = ack_num.wrapping_sub(tcb.snd_una) as i32 <= 0
            || (ack_num.wrapping_sub(tcb.snd_nxt) as i32) > 0;

        if is_invalid_ack {
            if !is_rst {
                send_rst_for_unexpected_ack(runtime, &tcb, ack_num);
            }
            return;
        }
        ack_acceptable = true;
    }

    // 2. Second, check the RST bit
    if is_rst {
        if ack_acceptable {
            // RFC 9293 Section 3.10.7.3: a RST with an acceptable ACK refuses
            // the connection; its sequence number is not checked.
            terminate_connection_in(
                runtime,
                tcb.if_id,
                tcb.local,
                tcb.remote,
                TcpTermination::Refused,
            );
        }
        // Unacceptable ACK or bare RST in SYN-SENT: drop segment
        return;
    }

    // 3. Third, check the SYN bit
    if is_syn {
        if is_ack {
            // RFC 9293: SYN-ACK (3-way handshake completion)
            handle_syn_ack_received(runtime, tcb, seq_num, ack_num, window, options);
        } else {
            // RFC 9293: Simultaneous Open (双方からSYNを送信した場合)
            // SYN-SENT -> SYN-RECEIVED 遷移し、SYN-ACKを返送する
            handle_simultaneous_syn_received(runtime, tcb, seq_num, options);
        }
        return;
    }

    // 4. If neither SYN nor RST, drop or handle bare acceptable ACK
    if is_ack {
        // SYNなしの素のACKセグメントは不正
        send_rst_for_unexpected_ack(runtime, &tcb, ack_num);
    }
}

/// 同時オープン(Simultaneous Open)時のSYN受信処理
fn handle_simultaneous_syn_received(
    runtime: NetRuntimeHandle,
    tcb: TcpControlBlockSnapshot,
    seq_num: u32,
    options: &[u8],
) {
    // TCPオプション解析
    let (peer_ts, sack_permitted) = if !options.is_empty() {
        let mut parser = TcpOptionParser::new(options);
        (parser.find_timestamps(), parser.find_sack_permitted())
    } else {
        (None, false)
    };

    tcp_table_in(runtime).enter_simultaneous_syn_received(
        tcb.if_id,
        tcb.local,
        tcb.remote,
        seq_num,
        TcpHandshakeOptions {
            peer_ts_val: peer_ts.map(|(peer_ts_val, _)| peer_ts_val),
            local_ts_val: peer_ts.map(|_| generate_tcp_timestamp()),
            sack_permitted,
            peer_mss: None,
            peer_window_scale: None,
        },
    );

    let Some(offer) = tcp_table_in(runtime)
        .read(tcb.if_id, tcb.local, tcb.remote, |entry| {
            entry.passive_open_syn_ack()
        })
        .flatten()
    else {
        return;
    };
    let builder = syn_ack_segment(tcb.local, tcb.remote, seq_num.wrapping_add(1), offer);
    send_control_segment(runtime, tcb.if_id, tcb.local, tcb.remote, builder);
}

/// 予期しないACKに対するRST送信 (RFC 793)
fn send_rst_for_unexpected_ack(
    runtime: NetRuntimeHandle,
    tcb: &TcpControlBlockSnapshot,
    ack_num: u32,
) {
    let builder = TcpSegmentBuilder::new(tcb.local.port(), tcb.remote.port())
        .seq(ack_num)
        .rst();
    send_control_segment(runtime, tcb.if_id, tcb.local, tcb.remote, builder);
}

/// 既存TCBに対するTCPセグメント処理（RFC 793 / 9293 / 5961 準拠）
fn handle_synchronized_segment(
    runtime: NetRuntimeHandle,
    tcb: TcpControlBlockSnapshot,
    flags: u8,
    seq_num: u32,
    ack_num: u32,
    window: u16,
    urgent_ptr: u16,
    peer_timestamp: Option<u32>,
    options: &[u8],
    data_payload: Option<PacketPayload>,
) {
    let is_syn = (flags & tcp_flags::SYN) != 0;
    let is_ack = (flags & tcp_flags::ACK) != 0;
    let is_fin = (flags & tcp_flags::FIN) != 0;
    let is_urg = (flags & tcp_flags::URG) != 0;
    let payload_len = data_payload.as_ref().map_or(0, PacketPayload::total_len);

    // 2. Check SYN bit (RFC 5961 Section 4.2)
    // Synchronized states: ESTABLISHED, FIN-WAIT-1, FIN-WAIT-2, CLOSE-WAIT, CLOSING, LAST-ACK, TIME-WAIT
    // SynReceived は必要に応じて別経路で扱い、ここでは同期済み状態だけを対象にする。
    if is_syn {
        log::warn!(
            "[TCP] SYN in synchronized state {:?} from {} (seq={}), sending Challenge ACK (RFC 5961)",
            tcb.state,
            tcb.remote,
            seq_num
        );
        send_challenge_ack(runtime, &tcb);
        return;
    }

    // 3. Check ACK bit (RFC 793 / RFC 5961 Section 5.2)
    if !is_ack {
        // All segments in synchronized states MUST have ACK bit set (except RST)
        return;
    }

    // RFC 5961 Section 5.2: ACK validation
    // SND.UNA - MAX.SND.WND <= SEG.ACK <= SND.NXT
    let diff_nxt = ack_num.wrapping_sub(tcb.snd_nxt) as i32;
    let diff_una = tcb.snd_una.wrapping_sub(ack_num) as i32;
    let max_wnd = tcb.max_snd_wnd as i32;

    if diff_nxt > 0 || diff_una > max_wnd {
        log::warn!(
            "[TCP] ACK value outside acceptable range (ack={}, una={}, nxt={}, max_wnd={}), sending Challenge ACK (RFC 5961)",
            ack_num,
            tcb.snd_una,
            tcb.snd_nxt,
            max_wnd
        );
        send_challenge_ack(runtime, &tcb);
        return;
    }

    // Only a segment that passed RST, SYN and ACK validation may move
    // TS.Recent or the retransmit scoreboard.
    //
    // RFC 7323 Section 4.3: record TSval when SEG.SEQ <= Last.ACK.sent <
    // SEG.SEQ + SEG.LEN (Last.ACK.sent is RCV.NXT here), or for a zero-length
    // segment at RCV.NXT.
    if let Some(peer_ts_val) = peer_timestamp {
        let seg_len = payload_len as u32 + u32::from(is_fin);
        let covers_last_ack =
            seq_leq(seq_num, tcb.rcv_nxt) && seq_before(tcb.rcv_nxt, seq_num.wrapping_add(seg_len));
        if covers_last_ack || seq_num == tcb.rcv_nxt {
            tcp_table_in(runtime).record_timestamp_echo(
                tcb.if_id,
                tcb.local,
                tcb.remote,
                peer_ts_val,
                generate_tcp_timestamp(),
            );
        }
    }
    if tcb.sack_enabled
        && !options.is_empty()
        && let Some(blocks) = TcpOptionParser::new(options).find_sack_blocks()
        && !blocks.is_empty()
    {
        crate::net::l4::tcp::retransmit::retransmit_queue_process_sack(
            runtime, tcb.if_id, tcb.local, tcb.remote, &blocks,
        );
    }

    // Acceptable ACK: Process it
    apply_acceptable_ack(
        runtime,
        &tcb,
        AckSegment {
            seq: seq_num,
            ack: ack_num,
            window,
            occupies_sequence_space: payload_len > 0 || is_fin,
        },
    );

    // 4. Check URG bit (RFC 793 / RFC 6093)
    if is_urg && urgent_ptr > 0 {
        handle_urgent_received(runtime, tcb, seq_num, urgent_ptr);
    }

    // 5. Process segment data and FIN (RFC 793)
    if payload_len > 0 || is_fin {
        if matches!(
            tcb.state,
            TcpConnectionState::Established
                | TcpConnectionState::FinWait1
                | TcpConnectionState::FinWait2
        ) {
            handle_data_received_with_delayed_ack(
                runtime,
                tcb,
                seq_num,
                data_payload,
                is_fin.then_some(ack_num),
            );
        } else {
            send_ack_for_fast_path(runtime, &tcb, tcb.rcv_nxt);
        }
    }
}

/// Byte offsets within a segment's intersection with the receive window.
fn receive_window_slice(
    rcv_nxt: u32,
    window: u32,
    seq: u32,
    len: usize,
) -> core::ops::Range<usize> {
    let start = i64::from(seq.wrapping_sub(rcv_nxt) as i32);
    let limit = len as i64;
    let first = (-start).clamp(0, limit) as usize;
    let end = (i64::from(window) - start).clamp(first as i64, limit) as usize;
    first..end
}

/// Admit the bytes and FIN covered by the current receive window.
fn handle_data_received_with_delayed_ack(
    runtime: NetRuntimeHandle,
    tcb: TcpControlBlockSnapshot,
    seq: u32,
    data: Option<PacketPayload>,
    fin_ack: Option<u32>,
) {
    let segment_len = data.as_ref().map_or(0, PacketPayload::total_len);
    let window = tcb.effective_recv_window();
    let fin = fin_ack
        .map(|ack| PeerFin::admitted(&tcb, seq.wrapping_add(segment_len as u32), ack))
        .filter(|fin| fin.seq.wrapping_sub(tcb.rcv_nxt) < window);
    let slice = receive_window_slice(tcb.rcv_nxt, window, seq, segment_len);
    let payload_len = slice.len();
    let (seq_num, mut data_payload) = if payload_len == 0 {
        let Some(fin) = fin else {
            send_ack_for_fast_path(runtime, &tcb, tcb.rcv_nxt);
            return;
        };
        (fin.seq, None)
    } else {
        let payload = data.expect("nonempty receive window intersection has a payload");
        let first_seq = seq.wrapping_add(slice.start as u32);
        let Ok(payload) = payload.try_into_range(slice) else {
            send_ack_for_fast_path(runtime, &tcb, tcb.rcv_nxt);
            return;
        };
        (first_seq, Some(payload))
    };

    if seq_num != tcb.rcv_nxt {
        // Out-of-order: OOOキューに追加して即座に重複ACKを送信 (RFC 5681)
        ooo_queue::insert_ooo_segment(
            runtime,
            tcb.if_id,
            tcb.local,
            tcb.remote,
            seq_num,
            data_payload,
            fin,
        );
        send_ack_for_fast_path(runtime, &tcb, tcb.rcv_nxt);
        return;
    }

    let mut new_rcv_nxt = tcb.rcv_nxt;

    // ソケットの受信バッファにデータ追加
    if let Some(socket) = get_socket_by_socket_id(runtime, tcb.socket_id) {
        if payload_len > 0 {
            let payload = data_payload
                .take()
                .expect("positive TCP payload length requires an owner");
            match socket.try_push_payload(payload) {
                Ok(pushed) => new_rcv_nxt = new_rcv_nxt.wrapping_add(pushed as u32),
                Err(_) => {
                    send_ack_for_fast_path(runtime, &tcb, new_rcv_nxt);
                    return;
                }
            }
        }

        if let Some(fin) = fin.filter(|fin| fin.seq == new_rcv_nxt) {
            handle_fin_in_order(runtime, tcb, fin);
            return;
        }

        // OOOキューから連続セグメントをドレインしてバッファに追加
        // Keep the socket-to-TCB lock order shared with send admission. The
        // drain callback only touches the already borrowed receive queue.
        let (drained_nxt, ooo_fin) = socket
            .with_inner_mut(|inner| {
                let (next, drained_fin) = ooo_queue::drain_ooo_contiguous(
                    runtime,
                    tcb.if_id,
                    tcb.local,
                    tcb.remote,
                    new_rcv_nxt,
                    |_, payload| socket.queue_tcp_receive(inner, payload),
                );
                let drained_bytes = next.wrapping_sub(new_rcv_nxt);
                if drained_bytes != 0 {
                    let _ = tcp_table_in(runtime)
                        .record_data_received_by_socket_id(socket.socket_id(), drained_bytes);
                    inner.recv_waker.request_wake();
                }
                (next, drained_fin)
            })
            .unwrap_or((new_rcv_nxt, None));
        new_rcv_nxt = drained_nxt;
        if let Some(fin) = ooo_fin {
            handle_fin_in_order(runtime, tcb, fin);
            return;
        }
    }

    complete_receive_progress(runtime, &tcb, new_rcv_nxt, None);
}

fn complete_receive_progress(
    runtime: NetRuntimeHandle,
    tcb: &TcpControlBlockSnapshot,
    new_rcv_nxt: u32,
    timestamp_echo: Option<(u32, u32)>,
) {
    // Delayed ACK 判定 (RFC 1122 / 5681)
    // TIME_WAIT 状態では常に即座にACKを返す (RFC 793)
    let should_ack_now = if tcb.state == TcpConnectionState::TimeWait {
        tcp_table_in(runtime).record_receive_progress(
            tcb.if_id,
            tcb.local,
            tcb.remote,
            new_rcv_nxt,
        );
        true
    } else {
        tcp_table_in(runtime)
            .record_receive_progress_with_delayed_ack(
                tcb.if_id,
                tcb.local,
                tcb.remote,
                new_rcv_nxt,
                crate::time::get_uptime_ms(),
                timestamp_echo,
            )
            .map(|pending| pending >= DELAYED_ACK_SEGMENTS)
            .unwrap_or(true)
    };

    if should_ack_now && send_ack_for_fast_path(runtime, tcb, new_rcv_nxt) {
        tcp_table_in(runtime).clear_delayed_ack(tcb.if_id, tcb.local, tcb.remote);
    }
}

struct AcceptedTimestamp(Option<u32>);

fn check_segment_timestamp(
    runtime: NetRuntimeHandle,
    tcb: &TcpControlBlockSnapshot,
    flags: u8,
    options: &[u8],
) -> Option<AcceptedTimestamp> {
    match admit_timestamp(tcb, flags, options) {
        TimestampAdmission::Admit(peer_timestamp) => Some(AcceptedTimestamp(peer_timestamp)),
        TimestampAdmission::PawsRejected => {
            log::warn!(
                "[TCP] PAWS check failed (TSrecent {}) for {} - dropping segment (RFC 7323)",
                tcb.ts_ecr,
                tcb.remote
            );
            send_challenge_ack(runtime, tcb);
            None
        }
        TimestampAdmission::MissingTimestamp => {
            log::warn!(
                "[TCP] Missing required Timestamp option on timestamp-enabled connection to {} - silently dropping (RFC 7323)",
                tcb.remote
            );
            None
        }
    }
}

fn process_admitted_segment(
    runtime: NetRuntimeHandle,
    tcb: TcpControlBlockSnapshot,
    header: ParsedTcpHeader,
    options: &[u8],
    data_payload: Option<PacketPayload>,
    timestamp: AcceptedTimestamp,
) {
    let ParsedTcpHeader {
        flags,
        seq_num,
        ack_num,
        window,
        urgent_ptr,
        ..
    } = header;
    let peer_timestamp = timestamp.0;
    let payload_len = data_payload.as_ref().map_or(0, PacketPayload::total_len);

    // RFC 793 / 9293 Section 3.10.7.1: 受信セグメントのシーケンス番号妥当性を検証
    let mut seg_len = payload_len;
    if (flags & tcp_flags::SYN) != 0 {
        seg_len += 1;
    }
    if (flags & tcp_flags::FIN) != 0 {
        seg_len += 1;
    }

    // A retransmitted FIN is just outside the receive window. Restart
    // 2MSL independently of the best-effort ACK's budget or TX admission.
    if tcb.state == TcpConnectionState::TimeWait
        && flags & tcp_flags::FIN != 0
        && tcp_table_in(runtime).refresh_time_wait_on_duplicate_fin(
            &tcb,
            flags,
            seq_num,
            payload_len as u32,
            ack_num,
            crate::time::get_uptime_ms(),
        )
    {
        send_challenge_ack(runtime, &tcb);
        return;
    }

    let crossing_syn_ack = tcb.syn_received_origin == Some(SynReceivedOrigin::Simultaneous)
        && (flags & (tcp_flags::SYN | tcp_flags::ACK | tcp_flags::RST))
            == (tcp_flags::SYN | tcp_flags::ACK)
        && seq_num.wrapping_add(1) == tcb.rcv_nxt;
    if tcb.state != TcpConnectionState::SynSent
        && !crossing_syn_ack
        && !is_acceptable_sequence(&tcb, seq_num, seg_len)
    {
        if (flags & tcp_flags::RST) == 0 {
            log::warn!(
                "[TCP] Incoming segment out of window (seq={}, len={}) for connection to {}, sending Challenge ACK",
                seq_num,
                seg_len,
                tcb.remote
            );
            send_challenge_ack(runtime, &tcb);
        }
        return;
    }

    if tcb.state != TcpConnectionState::SynSent && flags & tcp_flags::RST != 0 {
        handle_rst_received(runtime, tcb, seq_num);
        return;
    }

    match tcb.state {
        TcpConnectionState::SynSent => {
            handle_syn_sent_segment(runtime, tcb, flags, seq_num, ack_num, window, options);
        }
        TcpConnectionState::SynReceived => {
            if flags & tcp_flags::SYN != 0 && !crossing_syn_ack {
                send_challenge_ack(runtime, &tcb);
                return;
            }
            if (flags & tcp_flags::ACK) != 0 {
                if seq_after(ack_num, tcb.snd_una) && seq_leq(ack_num, tcb.snd_nxt) {
                    let established = tcp_table_in(runtime).establish_syn_received(
                        tcb.if_id,
                        tcb.local,
                        tcb.remote,
                        AckSegment {
                            seq: seq_num,
                            ack: ack_num,
                            window,
                            occupies_sequence_space: seg_len > 0,
                        },
                        crossing_syn_ack,
                    );
                    if !established {
                        return;
                    }
                    let published = match tcb.syn_received_origin {
                        Some(SynReceivedOrigin::Passive) => complete_passive_open(
                            runtime,
                            tcb.if_id,
                            tcb.local,
                            tcb.remote,
                            tcb.socket_id,
                        ),
                        Some(SynReceivedOrigin::Simultaneous) => {
                            complete_active_open(runtime, &tcb)
                        }
                        None => unreachable!("SYN-RECEIVED records its opening origin"),
                    };
                    if !published {
                        return;
                    }

                    // Continue processing in Established state
                    if let Some(established_tcb) =
                        tcp_table_in(runtime).read(tcb.if_id, tcb.local, tcb.remote, |entry| {
                            TcpControlBlockSnapshot::from(entry)
                        })
                    {
                        if crossing_syn_ack {
                            if payload_len > 0 || flags & tcp_flags::FIN != 0 {
                                handle_data_received_with_delayed_ack(
                                    runtime,
                                    established_tcb,
                                    tcb.rcv_nxt,
                                    data_payload,
                                    (flags & tcp_flags::FIN != 0).then_some(ack_num),
                                );
                            } else {
                                send_ack_for_fast_path(runtime, &established_tcb, tcb.rcv_nxt);
                            }
                            return;
                        }
                        handle_synchronized_segment(
                            runtime,
                            established_tcb,
                            flags,
                            seq_num,
                            ack_num,
                            window,
                            urgent_ptr,
                            peer_timestamp,
                            options,
                            data_payload,
                        );
                    }
                } else {
                    send_rst_for_unexpected_ack(runtime, &tcb, ack_num);
                }
            }
        }
        TcpConnectionState::Established
        | TcpConnectionState::FinWait1
        | TcpConnectionState::FinWait2
        | TcpConnectionState::CloseWait
        | TcpConnectionState::Closing
        | TcpConnectionState::LastAck
        | TcpConnectionState::TimeWait => {
            handle_synchronized_segment(
                runtime,
                tcb,
                flags,
                seq_num,
                ack_num,
                window,
                urgent_ptr,
                peer_timestamp,
                options,
                data_payload,
            );
        }
        _ => {}
    }
}

/// Stateless RST 送信（RFC 793 / RFC 9293 Section 3.10.7.1）
fn send_stateless_rst(
    runtime: NetRuntimeHandle,
    ingress_if_id: NetIfId,
    local: EndpointAddr,
    remote: EndpointAddr,
    flags: u8,
    seq_num: u32,
    ack_num: u32,
    payload_len: usize,
) {
    if (flags & tcp_flags::RST) != 0 {
        return;
    }
    if !CLOSED_PORT_RST_BUDGET.try_reserve(crate::time::get_uptime_ms) {
        return;
    }

    let is_ack = (flags & tcp_flags::ACK) != 0;
    let mut builder = TcpSegmentBuilder::new(local.port(), remote.port()).rst();

    if is_ack {
        // <SEQ=SEG.ACK><CTL=RST>
        builder = builder.seq(ack_num);
    } else {
        // <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>
        let is_syn = (flags & tcp_flags::SYN) != 0;
        let is_fin = (flags & tcp_flags::FIN) != 0;
        let seg_len = (if is_syn { 1 } else { 0 }) + (if is_fin { 1 } else { 0 });
        let ack = seq_num
            .wrapping_add(seg_len as u32)
            .wrapping_add(payload_len as u32);
        builder = builder.seq(0).ack(ack).ack_flag();
    }

    send_control_segment(runtime, ingress_if_id, local, remote, builder);
}

/// Handle ICMP Error (RFC 1122 Section 4.2.3.9)
pub fn handle_icmp_error(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    local: EndpointAddr,
    remote: EndpointAddr,
    icmp_type: crate::net::l3::icmp::IcmpType,
    code: u8,
) {
    use crate::net::l3::icmp::{DestUnreachCode, IcmpType};

    let error = if icmp_type == IcmpType::DestinationUnreachable {
        match DestUnreachCode::from(code) {
            DestUnreachCode::PortUnreachable => EndpointError::ConnectionRefused,
            DestUnreachCode::ProtocolUnreachable => EndpointError::ProtocolUnreachable,
            DestUnreachCode::HostUnreachable => EndpointError::HostUnreachable,
            DestUnreachCode::NetworkUnreachable => EndpointError::NetworkUnreachable,
            _ => return, // Ignore other errors for now
        }
    } else {
        return;
    };

    let socket_id = tcp_table_in(runtime).record_icmp_error(if_id, local, remote, error);

    if let Some(id) = socket_id {
        log::info!(
            "[TCP] Connection failed due to ICMP error ({:?}) in SYN-SENT",
            error
        );
        if let Some(socket) = get_socket_by_socket_id(runtime, id) {
            let _ = socket.with_inner_mut(|inner| {
                inner.last_error = Some(error);
                inner.connect_waker.request_wake();
            });
        }
    }
}

/// Handle ICMPv6 Error (RFC 4443 Section 3)
pub fn handle_icmpv6_error(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    local: EndpointAddr,
    remote: EndpointAddr,
    icmp_type: crate::net::l3::icmpv6::Icmpv6Type,
    code: u8,
) {
    use crate::net::l3::icmpv6::Icmpv6Type;

    let error = if icmp_type == Icmpv6Type::DestinationUnreachable {
        match code {
            0 => EndpointError::NetworkUnreachable, // No route to destination
            1 => EndpointError::ConnectionRefused, // Communication with destination administratively prohibited
            3 => EndpointError::HostUnreachable,   // Address unreachable
            4 => EndpointError::ConnectionRefused, // Port unreachable
            _ => return,                           // Ignore other codes
        }
    } else {
        return; // Ignore other error types for now
    };

    let socket_id = tcp_table_in(runtime).record_icmp_error(if_id, local, remote, error);

    if let Some(id) = socket_id {
        log::info!(
            "[TCP-V6] Connection failed due to ICMPv6 error ({:?}) in SYN-SENT",
            error
        );
        if let Some(socket) = get_socket_by_socket_id(runtime, id) {
            let _ = socket.with_inner_mut(|inner| {
                inner.last_error = Some(error);
                inner.connect_waker.request_wake();
            });
        }
    }
}
/// SYN-ACK受信処理（クライアント側3ウェイハンドシェイク）
fn handle_syn_ack_received(
    runtime: NetRuntimeHandle,
    tcb: TcpControlBlockSnapshot,
    seq_num: u32,
    ack_num: u32,
    window: u16,
    options: &[u8],
) {
    // ACK番号を検証 (RFC 793 / RFC 9293 Section 3.10.7.3)
    // SYN-SENT状態で不正なACK番号を受信した場合はRSTを返送する
    if ack_num != tcb.snd_nxt {
        log::info!(
            "TCP: Invalid SYN-ACK ack_num: expected {}, got {}, sending RST (RFC 9293)",
            tcb.snd_nxt,
            ack_num
        );
        send_rst_for_unexpected_ack(runtime, &tcb, ack_num);
        return;
    }

    // SYN-ACKのTCPオプションを解析（TSopt / SACK-Permitted / MSS / WSCALE検出）
    let (peer_ts, sack_permitted, peer_mss, peer_ws) = if !options.is_empty() {
        let mut parser = TcpOptionParser::new(options);
        (
            parser.find_timestamps(),
            parser.find_sack_permitted(),
            parser.find_mss(),
            parser.find_window_scale(),
        )
    } else {
        (None, false, None, None)
    };

    let updated = tcp_table_in(runtime).establish_from_syn_ack(
        tcb.if_id,
        tcb.local,
        tcb.remote,
        AckSegment {
            seq: seq_num,
            ack: ack_num,
            window,
            occupies_sequence_space: true,
        },
        TcpHandshakeOptions {
            peer_ts_val: peer_ts.map(|(peer_ts_val, _)| peer_ts_val),
            local_ts_val: peer_ts.map(|_| generate_tcp_timestamp()),
            sack_permitted,
            peer_mss,
            peer_window_scale: peer_ws,
        },
    );

    if !updated || !complete_active_open(runtime, &tcb) {
        return;
    }
    let Some(established) = tcp_table_in(runtime).read(tcb.if_id, tcb.local, tcb.remote, |entry| {
        TcpControlBlockSnapshot::from(entry)
    }) else {
        return;
    };

    // The handshake-completing ACK is the first segment whose window is
    // scaled, and it carries TSopt when timestamps were negotiated.
    send_ack_for_fast_path(runtime, &established, established.rcv_nxt);
    log::info!(
        "TCP: Connection established {} <-> {}",
        tcb.local,
        tcb.remote
    );
}

fn complete_active_open(runtime: NetRuntimeHandle, tcb: &TcpControlBlockSnapshot) -> bool {
    let connected = lookup_socket_in(runtime, tcb.socket_id).is_some_and(|socket| {
        socket
            .with_inner_mut(|inner| {
                if inner.tcp_state() != Some(TcpSocketState::Connecting) {
                    return false;
                }
                // Publish the connected handle only after its retransmit
                // queue exists, just as for a passive open.
                get_or_create_retransmit_queue(runtime, tcb.if_id, tcb.local, tcb.remote);
                if inner.set_tcp_state(TcpSocketState::Connected).is_err() {
                    return false;
                }
                inner.connect_waker.request_wake();
                true
            })
            .unwrap_or(false)
    });
    if !connected {
        terminate_connection_in(
            runtime,
            tcb.if_id,
            tcb.local,
            tcb.remote,
            TcpTermination::Reset,
        );
    }
    connected
}

/// Helper to get a socket by its file descriptor.
fn get_socket_by_socket_id(runtime: NetRuntimeHandle, socket_id: SocketId) -> Option<Socket> {
    lookup_socket_in(runtime, socket_id)
}

/// 新規接続処理（SYN受信 - サーバー側、またはCLOSED状態へのセグメント受信）
fn process_tcp_new_connection(
    runtime: NetRuntimeHandle,
    local: EndpointAddr,
    remote: EndpointAddr,
    ingress_if_id: NetIfId,
    flags: u8,
    seq_num: u32,
    ack_num: u32,
    _urgent_ptr: u16,
    options: &[u8],
    data_payload: Option<PacketPayload>,
) {
    let is_syn = (flags & tcp_flags::SYN) != 0;
    let is_rst = (flags & tcp_flags::RST) != 0;

    // RFC 793: If the connection does not exist (CLOSED) then a reset is sent
    // in response to any incoming segment except another reset.
    if is_rst {
        return;
    }

    // リッスン中のソケットを探す
    let socket = find_listening_tcp_socket_in(runtime, local, ingress_if_id);

    // リッスン中のソケットがない場合、または SYN 以外を受信した場合
    if socket.is_none() || !is_syn {
        send_stateless_rst(
            runtime,
            ingress_if_id,
            local,
            remote,
            flags,
            seq_num,
            ack_num,
            data_payload.as_ref().map_or(0, PacketPayload::total_len),
        );
        return;
    }

    let Some(socket) = socket else {
        return;
    };
    let Some(nodelay) = socket
        .with_inner(|inner| {
            if !inner.is_tcp_listening() {
                return None;
            }
            Some(inner.tcp().map_or(false, |t| t.nodelay))
        })
        .flatten()
    else {
        return;
    };

    // TCPオプション解析 (Timestamps / SACK Permitted / MSS / WSCALE)
    let (peer_ts, sack_permitted, peer_mss, peer_ws) = if !options.is_empty() {
        let mut parser = TcpOptionParser::new(options);
        (
            parser.find_timestamps(),
            parser.find_sack_permitted(),
            parser.find_mss(),
            parser.find_window_scale(),
        )
    } else {
        (None, false, None, None)
    };

    // TCB作成
    // SECURITY: SYN Flood 対策として SYN Cookie を使用
    // SYN キューが半分以上埋まっている場合に発動
    let use_syncookies = tcp_table_in(runtime).syn_recv_count() > 2048;

    let (isn, handshake_options) = if use_syncookies {
        // MSS インデックスを選択 (簡易版: 相手の MSS を見て適切なものを選択)
        let mss_idx = match peer_mss {
            Some(m) if m >= 1460 => 2, // 1460 (Ethernet)
            Some(m) if m >= 536 => 1,  // 536 (Default)
            _ => 0,                    // 64
        };
        // The cookie encodes only the MSS index. Window scaling, SACK and
        // timestamps cannot be reconstructed from the returning ACK, so the
        // stateless SYN-ACK must not offer them.
        (
            tcp_table_in(runtime).generate_syncookie(local, remote, seq_num, mss_idx),
            TcpHandshakeOptions {
                peer_mss,
                ..TcpHandshakeOptions::default()
            },
        )
    } else {
        (
            tcp_table_in(runtime).generate_isn(local, remote),
            TcpHandshakeOptions {
                peer_ts_val: peer_ts.map(|(peer_ts_val, _)| peer_ts_val),
                local_ts_val: peer_ts.map(|_| generate_tcp_timestamp()),
                sack_permitted,
                peer_mss,
                peer_window_scale: peer_ws,
            },
        )
    };

    let tcb = TcpControlBlock::passive_open(
        socket.socket_id(),
        local,
        remote,
        isn,
        seq_num,
        nodelay,
        ingress_if_id,
        handshake_options,
    );

    // SYN-ACK送信に必要な値をinsertの前にキャプチャ
    let Some(syn_ack) = tcb.passive_open_syn_ack() else {
        return;
    };

    // SYN Cookie 使用時は TCB をテーブルに挿入しない (Stateless)
    if !use_syncookies {
        // TCBをテーブルに挿入 (リソース制限チェック)
        if let Err(e) = admit_passive_open(socket, tcb) {
            log::warn!(
                "[NET] TCP: Failed to accept new connection from {}: {}",
                remote,
                e
            );
            return;
        }
    } else {
        log::info!("[TCP] SYN Cookie sent to {} (SYN flood protection)", remote);
    }

    let builder = syn_ack_segment(local, remote, seq_num.wrapping_add(1), syn_ack);
    // パケット送信
    send_control_segment(runtime, ingress_if_id, local, remote, builder);
    log::info!("TCP: SYN-ACK sent {} -> {}", local, remote);
}

/// RST受信処理 (RFC 5961準拠)
///
/// RFC 5961: RSTパケットのシーケンス番号がrcv_nxtと完全一致する場合のみ受理する。
/// ウィンドウ内だが不一致の場合はChallenge ACKを送信する。
/// ウィンドウ外の場合は黙って破棄する。
fn handle_rst_received(runtime: NetRuntimeHandle, tcb: TcpControlBlockSnapshot, seq_num: u32) {
    if seq_num == tcb.rcv_nxt {
        // RFC 5961: 完全一致 → 接続をリセット。SYN-RECEIVED からのリセットは、
        // passive open ならリスナーに影響せず、active open なら接続拒否となる。
        let termination = if tcb.state == TcpConnectionState::SynReceived {
            TcpTermination::Refused
        } else {
            TcpTermination::Reset
        };
        terminate_connection_in(runtime, tcb.if_id, tcb.local, tcb.remote, termination);
    } else {
        // RFC 5961: ウィンドウ内ならChallenge ACKを送信
        let rcv_wnd = tcb.effective_recv_window();
        let diff = seq_num.wrapping_sub(tcb.rcv_nxt);
        if diff < rcv_wnd {
            log::warn!(
                "[TCP] RST with in-window but non-exact seq_num ({} != {}), sending Challenge ACK",
                seq_num,
                tcb.rcv_nxt
            );
            send_challenge_ack(runtime, &tcb);
        }
        // ウィンドウ外のRSTは黙って破棄（RFC 5961）
    }
}

// Closing first stops admission under the listener lock, then removes its
// handshakes. A lookup made before close cannot publish a TCB after that sweep.
fn admit_passive_open(listener: Socket, tcb: TcpControlBlock) -> Result<(), &'static str> {
    listener
        .with_inner(|inner| {
            if !inner.is_tcp_listening() {
                return Err("listener closed");
            }
            tcp_table_in(listener.runtime()).insert(tcb)
        })
        .unwrap_or(Err("listener released"))
}

/// Attach the child before publishing it to accept. Failed publication aborts
/// the connection so no established TCB survives without an owner.
fn complete_passive_open(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    local: EndpointAddr,
    remote: EndpointAddr,
    listener_id: SocketId,
) -> bool {
    let table = tcp_table_in(runtime);
    let admission = lookup_socket_in(runtime, listener_id)
        .ok_or(EndpointError::NotFound)
        .and_then(|listener| {
            let child = listener.prepare_passive_child(local, remote, if_id)?;
            let queue_created = get_or_create_retransmit_queue(runtime, if_id, local, remote);
            // Register the child before attaching it. Only publish to accept
            // after the TCB and retransmit queue are ready to serve the handle.
            if !table.attach_passive_socket(if_id, local, remote, listener_id, child.socket_id()) {
                if queue_created {
                    retransmit_queue_remove(runtime, if_id, local, remote);
                }
                let _ = unregister_socket_in(runtime, child.socket_id());
                return Err(EndpointError::NotConnected);
            }
            listener.publish_passive_child(child).inspect_err(|_| {
                abort_connection_handle_in(runtime, child.socket_id());
            })
        });

    match admission {
        Ok(()) => true,
        Err(error) => {
            log::info!(
                "[TCP] Passive open rejected {} -> {}: {:?}",
                remote,
                local,
                error
            );
            if let Some(removed) =
                table.remove_unadmitted_passive_open(if_id, local, remote, listener_id)
            {
                abort_connection_in(runtime, removed);
            }
            false
        }
    }
}

/// 順序通りに到達した（またはOOOから復元された）FINを処理
fn handle_fin_in_order(runtime: NetRuntimeHandle, tcb: TcpControlBlockSnapshot, fin: PeerFin) {
    let Some((final_rcv_nxt, should_ack)) =
        tcp_table_in(runtime).record_fin_received(&tcb, fin, crate::time::get_uptime_ms())
    else {
        return;
    };

    if should_ack {
        // FINに対するACKを送信 (rcv_nxtは既に+1済み)
        send_ack_for_fast_path(runtime, &tcb, final_rcv_nxt);
    }

    if let Some(socket) = lookup_socket_in(runtime, tcb.socket_id) {
        let _ = socket.with_inner_mut(|inner| inner.finish_tcp_receive());
    }
}

/// Urgent data受信処理 (RFC 793/6093)
///
/// URGフラグが設定されたセグメントを受信した際の処理。
/// urgent pointerは、セグメント開始からurgent dataの最後のバイトまでのオフセットを示す。
fn handle_urgent_received(
    runtime: NetRuntimeHandle,
    tcb: TcpControlBlockSnapshot,
    seq_num: u32,
    urgent_ptr: u16,
) {
    if let Some(socket_id) = tcp_table_in(runtime)
        .record_urgent_received(tcb.if_id, tcb.local, tcb.remote, seq_num, urgent_ptr)
    {
        notify_socket_urgent(runtime, socket_id);
    }
}

/// ソケットにurgent data到着を通知
fn notify_socket_urgent(runtime: NetRuntimeHandle, socket_id: SocketId) {
    if let Some(socket) = lookup_socket_in(runtime, socket_id) {
        let _ = socket.with_inner_mut(|inner| {
            // urgent flagを設定
            inner.set_urgent_pending(true);
            // recv wakerを起こす（OOBデータ待ちの可能性）
            inner.recv_waker.request_wake();
        });
    }
}

#[cfg(feature = "qemu-test-export")]
pub(crate) fn tcp_passive_queue_connection_lifetime_smoke() -> bool {
    active_and_simultaneous_open_publish_the_connecting_socket();
    passive_open_reset_releases_only_the_handshake();
    use crate::net::l4::socket::SocketRegistry;
    use crate::net::types::InterfaceScope;
    use core::future::Future;
    use core::task::{Context, Poll, Waker};

    let runtime = crate::net::runtime::create_runtime().expect("passive open runtime");
    let if_id = NetIfId(8);
    let local = EndpointAddr::new([192, 0, 2, 1], 80);
    let listener = SocketRegistry::listen(runtime, local, InterfaceScope::Pinned(if_id), 1)
        .expect("passive listener");
    let mut acceptor = super::TcpAcceptor::from_socket(listener);
    let mut cx = Context::from_waker(Waker::noop());
    let table = tcp_table_in(runtime);
    for remote_port in [52000, 52001] {
        let remote = EndpointAddr::new([192, 0, 2, 2], remote_port);
        table
            .insert(TcpControlBlock::established_from_syncookie(
                listener.socket_id(),
                local,
                remote,
                AckSegment {
                    seq: 2001,
                    ack: 1001,
                    window: 65535,
                    occupies_sequence_space: false,
                },
                1460,
                if_id,
            ))
            .expect("established passive open");
        assert!(complete_passive_open(
            runtime,
            if_id,
            local,
            remote,
            listener.socket_id()
        ));
        let child = table
            .read(if_id, local, remote, |tcb| {
                TcpControlBlockSnapshot::from(tcb).socket_id
            })
            .expect("live passive child");
        assert!(lookup_socket_in(runtime, child).is_some());
        if remote_port == 52000 {
            assert!(terminate_connection_in(
                runtime,
                if_id,
                local,
                remote,
                TcpTermination::Reset
            ));
            assert!(lookup_socket_in(runtime, child).is_none());
            assert!(
                core::pin::pin!(acceptor.next_connection())
                    .as_mut()
                    .poll(&mut cx)
                    .is_pending()
            );
        } else {
            let Poll::Ready(Ok((accepted, peer))) = core::pin::pin!(acceptor.next_connection())
                .as_mut()
                .poll(&mut cx)
            else {
                panic!("live pending child must be accepted");
            };
            assert_eq!(peer, remote);
            assert!(lookup_socket_in(runtime, child).is_some());
            assert!(terminate_connection_in(
                runtime,
                if_id,
                local,
                remote,
                TcpTermination::Reset
            ));
            assert!(matches!(
                core::pin::pin!(accepted.recv_payload())
                    .as_mut()
                    .poll(&mut cx),
                Poll::Ready(Err(super::TcpError::ConnectionReset))
            ));
            drop(accepted);
            assert!(lookup_socket_in(runtime, child).is_none());
        }
    }
    drop(acceptor);
    assert!(find_listening_tcp_socket_in(runtime, local, if_id).is_none());
    true
}

#[cfg(feature = "qemu-test-export")]
fn active_and_simultaneous_open_publish_the_connecting_socket() {
    let runtime = crate::net::runtime::create_runtime().expect("TCP handshake runtime");
    let table = tcp_table_in(runtime);
    let if_id = NetIfId(8);
    let local = EndpointAddr::new([192, 0, 2, 1], 80);
    for (port, simultaneous) in [(52000, false), (52001, true)] {
        let remote = EndpointAddr::new([192, 0, 2, 2], port);
        let socket = Socket::new_tcp_in(runtime, TcpSocketState::Connecting);
        table
            .insert(TcpControlBlock::start_connect(
                socket.socket_id(),
                local,
                remote,
                1000,
                true,
                if_id,
            ))
            .unwrap();
        let snapshot = || {
            table
                .read(if_id, local, remote, |entry| {
                    TcpControlBlockSnapshot::from(entry)
                })
                .unwrap()
        };
        if simultaneous {
            process_parsed_tcp_segment(
                runtime,
                local,
                remote,
                if_id,
                ParsedTcpHeader {
                    src_port: remote.port(),
                    dst_port: local.port(),
                    flags: tcp_flags::SYN,
                    seq_num: 2000,
                    ack_num: 0,
                    window: 512,
                    urgent_ptr: 0,
                },
                &[],
                None,
            );
            assert_eq!(
                snapshot().syn_received_origin,
                Some(SynReceivedOrigin::Simultaneous)
            );
        }
        process_parsed_tcp_segment(
            runtime,
            local,
            remote,
            if_id,
            ParsedTcpHeader {
                src_port: remote.port(),
                dst_port: local.port(),
                flags: tcp_flags::SYN | tcp_flags::ACK,
                seq_num: 2000,
                ack_num: 1001,
                window: 512,
                urgent_ptr: 0,
            },
            &[],
            None,
        );
        assert_eq!(snapshot().state, TcpConnectionState::Established);
        assert_eq!(
            socket.with_inner(|inner| inner.tcp_state()),
            Some(Some(TcpSocketState::Connected))
        );
    }
}

#[cfg(feature = "qemu-test-export")]
fn passive_open_reset_releases_only_the_handshake() {
    let runtime = crate::net::runtime::create_runtime().expect("TCP handshake runtime");
    let table = tcp_table_in(runtime);
    let if_id = NetIfId(8);
    let local = EndpointAddr::new([192, 0, 2, 1], 80);
    let remote = EndpointAddr::new([192, 0, 2, 2], 52000);
    let listener = Socket::new_tcp_in(runtime, TcpSocketState::Listening);
    table
        .insert(TcpControlBlock::passive_open(
            listener.socket_id(),
            local,
            remote,
            1000,
            2000,
            true,
            if_id,
            TcpHandshakeOptions::default(),
        ))
        .unwrap();
    let read = || {
        table.read(if_id, local, remote, |entry| {
            TcpControlBlockSnapshot::from(entry)
        })
    };
    process_parsed_tcp_segment(
        runtime,
        local,
        remote,
        if_id,
        ParsedTcpHeader {
            src_port: remote.port(),
            dst_port: local.port(),
            flags: tcp_flags::RST,
            seq_num: 2001,
            ack_num: 0,
            window: 0,
            urgent_ptr: 0,
        },
        &[],
        None,
    );
    assert!(read().is_none());
    assert_eq!(
        listener.with_inner(|inner| inner.tcp_state()),
        Some(Some(TcpSocketState::Listening))
    );
}

#[cfg(test)]
#[test]
fn piggybacked_sack_requires_scoreboard_processing() {
    let timestamp = [1, 1, 8, 10, 0, 0, 0, 5, 0, 0, 0, 3];
    let sack = [1, 1, 5, 10, 0, 0, 0, 20, 0, 0, 0, 30];
    let mut combined = [0; 24];
    combined[..12].copy_from_slice(&timestamp);
    combined[12..].copy_from_slice(&sack);

    assert!(options_allow_fast_path(true, &[]));
    assert!(options_allow_fast_path(true, &timestamp));
    assert!(!options_allow_fast_path(true, &sack));
    assert!(!options_allow_fast_path(true, &combined));
    assert_eq!(
        TcpOptionParser::new(&combined)
            .find_sack_blocks()
            .as_deref(),
        Some(&[(20, 30)][..])
    );
}

#[cfg(test)]
#[test]
fn receive_window_intersects_both_edges_and_wraps() {
    assert_eq!(receive_window_slice(100, 10, 95, 20), 5..15);
    assert_eq!(receive_window_slice(100, 10, 108, 20), 0..2);
    assert_eq!(receive_window_slice(100, 10, 110, 20), 0..0);
    assert_eq!(receive_window_slice(100, 0, 100, 1), 0..0);
    assert_eq!(receive_window_slice(u32::MAX - 2, 5, 0, 4), 0..2);
}

#[cfg(test)]
#[test]
fn tcp_header_bounds_exclude_frame_padding() {
    use crate::net::l4::test_support::packet_fixture_with_data;
    use crate::net::payload::OwnedPayloadBounds;

    let parse = |words: u8, len: usize| {
        let mut frame = [0xa5; 72];
        let tcp = &mut frame[5..5 + len];
        tcp.fill(0);
        tcp[12] = words << 4;
        tcp[13] = tcp_flags::ACK;
        if len >= 60 {
            tcp[20..50].fill(1);
            tcp[50..60].copy_from_slice(&[8, 10, 0, 0, 0, 7, 0, 0, 0, 3]);
        }
        let pseudo = 0x1_ffff;
        let checksum = crate::net::l3::ipv4::data_checksum(tcp, pseudo);
        tcp[16..18].copy_from_slice(&checksum.to_be_bytes());
        let payload = PacketPayload::try_from_segments(
            frame.chunks(3).map(packet_fixture_with_data).collect(),
        )
        .unwrap();
        let transport = OwnedPayloadBounds::checked(&payload, 5, len)
            .unwrap()
            .take_from(payload)
            .unwrap();
        ReceivedSegment::parse(transport, pseudo)
    };

    assert!(parse(5, 19).is_none());
    assert!(parse(4, 20).is_none());
    assert!(parse(15, 59).is_none());
    let ack = parse(5, 20).expect("fixed header only");
    assert!(ack.options.is_none() && ack.data.is_none());
    let ack = parse(15, 60).expect("maximum options, no body");
    assert!(ack.data.is_none());
    assert_eq!(
        TcpOptionParser::new(ack.options.unwrap().as_slice()).find_timestamps(),
        Some((7, 3))
    );
    let body = parse(15, 61).unwrap().data.unwrap();
    assert_eq!(body.total_len(), 1);
    assert_eq!(body.segments()[0].data(), &[0]);
}

#[test]
fn crossed_ooo_fin_keeps_its_ack_across_wrap_and_gap_fill() {
    check_crossed_ooo_fin(false);
}

#[test]
fn duplicate_payload_before_queued_fin_keeps_eof_and_original_ack() {
    check_crossed_ooo_fin(true);
}

#[cfg(test)]
fn check_crossed_ooo_fin(repeat_data: bool) {
    use crate::net::l4::test_support::packet_fixture_with_data;
    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    let table = tcp_table_in(runtime);
    let if_id = NetIfId(7);
    let local = EndpointAddr::new([192, 0, 2, 1], 12346);
    let remote = EndpointAddr::new([192, 0, 2, 2], 80);
    let socket = Socket::new_tcp_in(runtime, TcpSocketState::Connected);
    let original_ack = u32::MAX - 2;
    table
        .insert(TcpControlBlock::start_connect(
            socket.socket_id(),
            local,
            remote,
            original_ack - 1,
            false,
            if_id,
        ))
        .unwrap();
    assert!(table.establish_from_syn_ack(
        if_id,
        local,
        remote,
        AckSegment {
            seq: u32::MAX - 2,
            ack: original_ack,
            window: 65535,
            occupies_sequence_space: true,
        },
        TcpHandshakeOptions::default()
    ));
    assert!(table.mark_payload_sent(if_id, local, remote, 4, false));
    let local_fin = table.begin_close(if_id, local, remote).unwrap();
    let receive = |seq_num, ack_num, flags, body| {
        process_parsed_tcp_segment(
            runtime,
            local,
            remote,
            if_id,
            ParsedTcpHeader {
                src_port: remote.port(),
                dst_port: local.port(),
                flags,
                seq_num,
                ack_num,
                window: 65535,
                urgent_ptr: 0,
            },
            &[],
            body,
        );
    };
    let flags = tcp_flags::ACK | tcp_flags::FIN;
    // A two-byte gap precedes FIN. Neither a duplicate nor the
    // gap-filler acknowledging our FIN owns the first FIN's ACK.
    receive(0, original_ack, flags, None);
    if repeat_data {
        // The same last byte arrives twice, without a second FIN. Even
        // if the overlap discards both copies, the FIN is independent.
        for _ in 0..2 {
            let byte = PacketPayload::try_single(packet_fixture_with_data(b"b")).unwrap();
            receive(u32::MAX, local_fin.seq, tcp_flags::ACK, Some(byte));
        }
    } else {
        receive(0, local_fin.seq, flags, None);
    }
    let body = PacketPayload::try_single(packet_fixture_with_data(b"ab")).unwrap();
    receive(
        u32::MAX - 1,
        local_fin.seq.wrapping_add(1),
        tcp_flags::ACK,
        Some(body),
    );
    let tw = table
        .read(if_id, local, remote, |entry| {
            TcpControlBlockSnapshot::from(entry)
        })
        .unwrap();
    assert_eq!(tw.state, TcpConnectionState::TimeWait);
    assert_eq!(tw.rcv_nxt, 1);
    let now = crate::time::get_uptime_ms();
    let refresh = |ack| table.refresh_time_wait_on_duplicate_fin(&tw, flags, 0, 0, ack, now);
    assert!(refresh(original_ack));
    assert!(refresh(tw.snd_nxt));
    assert!(!refresh(local_fin.seq));
    assert!(!refresh(original_ack.wrapping_sub(1)));
}

#[test]
fn concurrent_copies_of_a_tcp_segment_deliver_once() {
    use crate::net::l4::test_support::packet_fixture_with_data;
    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    let table = tcp_table_in(runtime);
    let if_id = NetIfId(7);
    let local = EndpointAddr::new([192, 0, 2, 1], 12345);
    let remote = EndpointAddr::new([192, 0, 2, 2], 80);
    let socket = Socket::new_tcp_in(runtime, TcpSocketState::Connected);
    let segment = AckSegment {
        seq: 4001,
        ack: 9001,
        window: 65535,
        occupies_sequence_space: true,
    };
    table
        .insert(TcpControlBlock::established_from_syncookie(
            socket.socket_id(),
            local,
            remote,
            segment,
            1460,
            if_id,
        ))
        .unwrap();
    let snapshot = || {
        table
            .read(if_id, local, remote, |entry| {
                TcpControlBlockSnapshot::from(entry)
            })
            .unwrap()
    };
    let header = ParsedTcpHeader {
        src_port: remote.port(),
        dst_port: local.port(),
        seq_num: segment.seq,
        ack_num: segment.ack,
        flags: tcp_flags::ACK,
        window: segment.window,
        urgent_ptr: 0,
    };
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                let body =
                    PacketPayload::try_single(packet_fixture_with_data(b"abcdefgh")).unwrap();
                barrier.wait();
                process_parsed_tcp_segment(runtime, local, remote, if_id, header, &[], Some(body));
            });
        }
    });
    assert_eq!(snapshot().rcv_nxt, 4009);
    assert_eq!(
        socket.with_inner(|inner| inner.recv_payload_bytes()),
        Some(8),
        "TCP queued bytes after overlapping snapshots of one data segment"
    );
}

#[cfg(test)]
#[test]
fn bound_listener_accepts_handshake_and_releases_its_port() {
    use crate::net::runtime::{
        command::{RuntimeCommand, TransportCommand, new_command_channel_in},
        command_handler::RuntimeCommandHandler,
        stack::NetworkStack,
    };
    use crate::net::types::InterfaceScope;
    use core::task::{Context, Poll, Waker};
    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    let mut stack = NetworkStack::new_in(runtime);
    let mut bind = |local, scope| {
        let (reply, result) = new_command_channel_in(runtime);
        RuntimeCommandHandler::new().dispatch(
            runtime,
            RuntimeCommand::Transport(TransportCommand::TcpBind {
                local,
                scope,
                backlog: 1,
                reply,
            }),
            Some(&mut stack),
        );
        let Poll::Ready(value) = core::future::Future::poll(
            core::pin::pin!(result),
            &mut Context::from_waker(Waker::noop()),
        ) else {
            panic!("dispatch completes the bind reply");
        };
        value
    };
    let if_id = NetIfId(3);
    let local = EndpointAddr::new([192, 0, 2, 1], 8080);
    let remote = EndpointAddr::new([192, 0, 2, 2], 50001);
    let scope = InterfaceScope::Pinned(if_id);
    let mut owner: kernel_api::resource::net::TcpAcceptor =
        alloc::boxed::Box::new(bind(local, scope).unwrap());
    let listener = find_listening_tcp_socket_in(runtime, local, if_id).unwrap();
    assert!(matches!(
        bind(local, scope),
        Err(crate::net::l4::tcp::TcpError::AddressInUse)
    ));
    assert!(bind(EndpointAddr::new([0; 4], 8080), InterfaceScope::Any).is_err());
    assert!(find_listening_tcp_socket_in(runtime, local, NetIfId(4)).is_none());
    assert!(
        find_listening_tcp_socket_in(runtime, EndpointAddr::new([192, 0, 2, 3], 8080), if_id)
            .is_none()
    );
    drop(bind(local, InterfaceScope::Pinned(NetIfId(4))).unwrap());
    let v6 = bind(EndpointAddr::new_v6([0; 16], 8080), InterfaceScope::Any).unwrap();
    assert!(
        find_listening_tcp_socket_in(runtime, EndpointAddr::new_v6([1; 16], 8080), if_id).is_some()
    );
    drop(v6);
    let segment = |flags, seq_num, ack_num| {
        process_parsed_tcp_segment(
            runtime,
            local,
            remote,
            if_id,
            ParsedTcpHeader {
                src_port: remote.port(),
                dst_port: local.port(),
                flags,
                seq_num,
                ack_num,
                window: 4096,
                urgent_ptr: 0,
            },
            &[],
            None,
        )
    };
    segment(tcp_flags::SYN, 100, 0);
    let table = tcp_table_in(runtime);
    let pending = table
        .read(if_id, local, remote, |tcb| {
            TcpControlBlockSnapshot::from(tcb)
        })
        .unwrap();
    assert_eq!(pending.socket_id, listener.socket_id());
    segment(tcp_flags::ACK, 101, pending.snd_nxt);
    let Poll::Ready(Ok(child)) = owner
        .next_connection()
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("completed handshake must be accepted");
    };
    drop(owner);
    assert!(lookup_socket_in(runtime, listener.socket_id()).is_none());
    drop(bind(local, scope).unwrap());
    assert!(table.read(if_id, local, remote, |_| ()).is_some());
    drop(child);
    assert!(table.read(if_id, local, remote, |_| ()).is_none());
}
