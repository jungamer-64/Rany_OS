// ============================================================================
// kernel/src/net/l4/tcp/retransmit.rs - 再送タイマー・キュー
// ============================================================================
//! # 再送タイマー・キュー
//!
//! RtoCalculator, RetransmitQueue, UnackedSegment

use crate::sync::PoisonLock;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use kernel_api::resource::net::{PacketPayload, RetainedPayload};

use super::segment::send_tcp_segment_payload_in;
use super::tcb::TcpFlowKey;
use super::timer_wheel::TimingWheel;
use crate::net::l4::types::{EndpointAddr, EndpointError, conn_key_hash, seq_leq as seq_leq_fn};
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::manager::NetIfId;
use crate::net::runtime::transport::{tcp_runtime_in, tcp_table_in};
use crate::resource_registry::tx::TxBody;

/// 未確認セグメント（再送用）
#[derive(Debug)]
pub struct UnackedSegment {
    /// シーケンス番号
    pub seq: u32,
    /// TCP sequence space consumed by this segment body/control flags.
    pub seq_len: u32,
    /// Segment bytes including the TCP header. Every transmission sends a
    /// retained handle, so this owner stays here until the segment is ACKed.
    pub data: RetainedPayload,
    /// 送信時刻（tick）
    pub send_tick: u64,
    /// 再送回数
    pub retransmit_count: u8,
    /// RTOサンプル用フラグ（再送済みはRTTサンプルに使わない）
    pub is_retransmit: bool,
    /// SACK（Selective ACK）済みフラグ (RFC 2018)
    /// 受信側からSACKで通知されたが、累積ACKは届いていない状態。
    pub is_sacked: bool,
}

/// RTO（Retransmission Timeout）計算器
/// RFC 6298準拠
#[derive(Debug)]
pub struct RtoCalculator {
    /// 平滑化RTT (Smoothed RTT)
    srtt: Option<u64>,
    /// RTT偏差 (RTT Variation)
    rttvar: Option<u64>,
    /// 現在のRTO（ミリ秒相当tick）
    rto: u64,
    /// 最小RTO
    rto_min: u64,
    /// 最大RTO
    rto_max: u64,
}

impl RtoCalculator {
    /// 新規作成
    pub const fn new() -> Self {
        Self {
            srtt: None,
            rttvar: None,
            rto: 1000, // 初期値: 1秒 (1000 tick ≒ 1秒)
            // NOTE: RFC 6298 §2.4 SHOULD round up to 1 second, but many implementations
            // (including Linux) use a lower minimum. 200ms is chosen for responsiveness,
            // intentionally deviating from the SHOULD.
            rto_min: 200,   // 最小: 200ms
            rto_max: 60000, // 最大: 60秒
        }
    }

    /// RTTサンプルからRTOを更新（RFC 6298）
    pub fn update(&mut self, rtt: u64) {
        const ALPHA: u64 = 8; // 1/8
        const BETA: u64 = 4; // 1/4

        match (self.srtt, self.rttvar) {
            (None, None) => {
                // 初回測定
                self.srtt = Some(rtt);
                self.rttvar = Some(rtt / 2);
            }
            (Some(srtt), Some(rttvar)) => {
                // 更新
                let diff = if rtt > srtt { rtt - srtt } else { srtt - rtt };
                let new_rttvar = ((BETA - 1) * rttvar + diff) / BETA;
                let new_srtt = ((ALPHA - 1) * srtt + rtt) / ALPHA;
                self.srtt = Some(new_srtt);
                self.rttvar = Some(new_rttvar);
            }
            _ => unreachable!(),
        }

        // RTO = SRTT + max(G, 4*RTTVAR) where G ≒ 1
        if let (Some(srtt), Some(rttvar)) = (self.srtt, self.rttvar) {
            self.rto = srtt + core::cmp::max(1, 4 * rttvar);
            self.rto = self.rto.clamp(self.rto_min, self.rto_max);
        }
    }

    /// 再送時のバックオフ（指数バックオフ）
    pub fn backoff(&mut self) {
        self.rto = (self.rto * 2).min(self.rto_max);
    }

    /// 現在のRTO取得
    pub fn get_rto(&self) -> u64 {
        self.rto
    }
}

/// 再送キュー（接続ごと）
#[derive(Debug)]
pub struct RetransmitQueue {
    /// 未確認セグメントのリスト（シーケンス番号順）
    unacked: VecDeque<UnackedSegment>,
    /// Cumulative progress can end inside the retained front segment.
    /// Both fields are seeded on the empty-to-nonempty transition.
    ack_frontier: u32,
    timer_start: u64,
    /// RTO計算器
    rto_calc: RtoCalculator,
    /// 最大再送回数
    max_retries: u8,
}

impl RetransmitQueue {
    /// 新規作成
    pub fn new() -> Self {
        Self {
            unacked: VecDeque::new(),
            ack_frontier: 0,
            timer_start: 0,
            rto_calc: RtoCalculator::new(),
            max_retries: 5,
        }
    }

    /// セグメントを追加
    pub fn push(&mut self, seq: u32, seq_len: u32, data: PacketPayload, current_tick: u64) {
        if self.is_empty() {
            self.ack_frontier = seq;
            self.timer_start = current_tick;
        }
        self.unacked.push_back(UnackedSegment {
            seq,
            seq_len,
            data: data.into_retained(),
            send_tick: current_tick,
            retransmit_count: 0,
            is_retransmit: false,
            is_sacked: false,
        });
    }

    /// ACK受信時の処理（累積ACK）
    /// 確認されたセグメントを削除し、RTTサンプルを収集。
    /// 戻り値: 新規データがACKされたかどうか
    pub fn ack_received(&mut self, ack_num: u32, current_tick: u64) -> bool {
        if self.is_empty() || Self::seq_leq(ack_num, self.ack_frontier) {
            return false;
        }
        // RFC 6298 §5.3: restart even for a partial ACK. Keep the original
        // wire image and send time intact for retransmission and RTT sampling.
        self.ack_frontier = ack_num;
        self.timer_start = current_tick;
        // 累積ACKによって完全に確認されたセグメントを全て削除
        // LOOP_PROOF: mode=condition; reason=Loop termination is governed by the while condition and exits when it becomes false.;
        while let Some(seg) = self.unacked.front_mut() {
            let seg_end = seg.seq.wrapping_add(seg.seq_len);

            // セグメントの末尾まで確認されているか？
            if Self::seq_leq(seg_end, ack_num) {
                let Some(seg) = self.unacked.pop_front() else {
                    break;
                };
                // 再送でないセグメントのみRTTサンプルとして使用（Karnのアルゴリズム）
                if !seg.is_retransmit {
                    let rtt = current_tick.saturating_sub(seg.send_tick);
                    if rtt > 0 {
                        self.rto_calc.update(rtt);
                    }
                }
            } else {
                break;
            }
        }
        true
    }

    // A stale wheel event and the fallback scan must honor the same deadline.
    // Do not retransmit earlier than one RTO after a fast retransmission.
    fn deadline(&self) -> u64 {
        let sent = self.unacked.front().map_or(0, |seg| seg.send_tick);
        self.timer_start.max(sent).saturating_add(self.get_rto())
    }

    pub fn check_timeout(&self, current_tick: u64) -> Option<&UnackedSegment> {
        self.unacked
            .front()
            .filter(|_| current_tick >= self.deadline())
    }

    pub(crate) fn process_sack(&mut self, blocks: &[(u32, u32)]) {
        for seg in &mut self.unacked {
            let seg_end = seg.seq.wrapping_add(seg.seq_len);
            for &(l, r) in blocks {
                let in_left = (seg.seq.wrapping_sub(l) as i32) >= 0;
                let in_right = (r.wrapping_sub(seg_end) as i32) >= 0;
                if in_left && in_right {
                    seg.is_sacked = true;
                    break;
                }
            }
        }
    }

    fn timeout_segment(&mut self) -> Option<&mut UnackedSegment> {
        // RFC 6675 §5.1: the receiver may have discarded previously SACKed
        // data. Expire the advisory scoreboard, not the retained owners.
        for seg in &mut self.unacked {
            seg.is_sacked = false;
        }
        self.unacked.front_mut()
    }

    pub fn transmit_ready(
        &mut self,
        runtime: NetRuntimeHandle,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        seq: u32,
    ) -> bool {
        let current_tick = crate::time::get_uptime_ms();
        self.transmit_ready_inner(runtime, if_id, local, remote, seq, current_tick, false)
    }

    fn transmit_ready_inner(
        &mut self,
        runtime: NetRuntimeHandle,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        seq: u32,
        current_tick: u64,
        is_retransmit: bool,
    ) -> bool {
        let Some(seg) = self.unacked.iter_mut().find(|seg| seg.seq == seq) else {
            return false;
        };
        // The queue keeps its own handle; a rejected copy is simply released
        // and the segment stays ready for the next transmission attempt.
        let Ok(copy) = seg.data.try_retain() else {
            return false;
        };
        if send_tcp_segment_payload_in(runtime, if_id, local, remote, TxBody::Retained(copy))
            .is_err()
        {
            return false;
        }
        seg.send_tick = current_tick;
        seg.is_retransmit = is_retransmit;
        true
    }

    /// 再送処理
    /// 戻り値: 再送するセグメントデータ、Noneの場合は最大再送回数超過
    pub fn retransmit(
        &mut self,
        runtime: NetRuntimeHandle,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        current_tick: u64,
    ) -> RetransmitAttempt {
        let max_retries = self.max_retries;
        if let Some(seg) = self.timeout_segment() {
            // Persist is flow control, not a failed connection. A peer is
            // allowed to keep its advertised receive window closed.
            let persist = tcp_table_in(runtime)
                .read(if_id, local, remote, |entry| {
                    let tcb = super::tcb::TcpControlBlockSnapshot::from(entry);
                    tcb.snd_wnd == 0
                        && matches!(
                            tcb.state,
                            super::tcb::TcpConnectionState::Established
                                | super::tcb::TcpConnectionState::CloseWait
                                | super::tcb::TcpConnectionState::FinWait1
                                | super::tcb::TcpConnectionState::LastAck
                                | super::tcb::TcpConnectionState::Closing
                        )
                })
                .unwrap_or(false);
            if !persist && seg.retransmit_count >= max_retries {
                // 最大再送回数超過
                return RetransmitAttempt::MaxRetriesExceeded;
            }

            if !persist {
                seg.retransmit_count += 1;
            }
            let seq = seg.seq;
            self.timer_start = current_tick;
            self.rto_calc.backoff();

            // RFC 6582: RTOタイムアウト発生時に輻輳制御状態を更新 (recover = snd_nxt, cwnd = 1 MSS)
            if !persist {
                tcp_table_in(runtime).record_retransmit_timeout(if_id, local, remote, current_tick);
            }

            return if self.transmit_ready_inner(
                runtime,
                if_id,
                local,
                remote,
                seq,
                current_tick,
                true,
            ) {
                RetransmitAttempt::Sent
            } else {
                RetransmitAttempt::NoReadySegment
            };
        }
        RetransmitAttempt::NoReadySegment
    }

    /// Fast Retransmit (RFC 5681 / RFC 6582)
    /// 3重複ACKまたはPartial ACK受信時に、最古の未確認セグメントを即座に再送する。
    /// （RTOの指数バックオフは行わない）
    pub fn fast_retransmit(
        &mut self,
        runtime: NetRuntimeHandle,
        if_id: NetIfId,
        local: EndpointAddr,
        remote: EndpointAddr,
        current_tick: u64,
    ) -> RetransmitAttempt {
        // SACKされていない最古の未確認セグメントを即座に再送
        if let Some(seg) = self.unacked.iter_mut().find(|s| !s.is_sacked) {
            if seg.retransmit_count >= self.max_retries {
                return RetransmitAttempt::MaxRetriesExceeded;
            }

            seg.retransmit_count += 1;
            let seq = seg.seq;

            return if self.transmit_ready_inner(
                runtime,
                if_id,
                local,
                remote,
                seq,
                current_tick,
                true,
            ) {
                RetransmitAttempt::Sent
            } else {
                RetransmitAttempt::NoReadySegment
            };
        }
        RetransmitAttempt::NoReadySegment
    }

    /// キューが空かどうか
    pub fn is_empty(&self) -> bool {
        self.unacked.is_empty()
    }

    /// 現在のRTO取得
    pub fn get_rto(&self) -> u64 {
        self.rto_calc.get_rto()
    }

    /// シーケンス番号比較（以下）
    pub fn seq_leq(a: u32, b: u32) -> bool {
        seq_leq_fn(a, b)
    }
}

pub enum RetransmitAttempt {
    Sent,
    NoReadySegment,
    MaxRetriesExceeded,
}

impl Default for RetransmitQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// シャード数
const RETRANSMIT_SHARDS: usize = 16;

/// シャードインデックスを算出
fn retransmit_shard_index(key: TcpFlowKey) -> usize {
    ((conn_key_hash(&key.local, &key.remote) ^ u32::from(key.if_id.0)) as usize) % RETRANSMIT_SHARDS
}

pub(crate) struct RetransmitRuntimeState {
    queues: [PoisonLock<BTreeMap<TcpFlowKey, RetransmitQueue>>; RETRANSMIT_SHARDS],
    timer_wheel: PoisonLock<Option<TimingWheel>>,
}

impl RetransmitRuntimeState {
    pub(crate) const fn new() -> Self {
        Self {
            queues: [const { PoisonLock::new(BTreeMap::new()) }; RETRANSMIT_SHARDS],
            timer_wheel: PoisonLock::new(None),
        }
    }

    pub(crate) fn init_timer_wheel(&self) {
        let mut timer_wheel = self.timer_wheel.lock().unwrap_or_else(|e| e.into_inner());
        *timer_wheel = Some(TimingWheel::new());
    }
}

/// タイミングホイールにタイマーを登録する
fn schedule_retransmit_timer(runtime: NetRuntimeHandle, key: TcpFlowKey, deadline: u64) {
    if let Some(ref mut tw) = *tcp_runtime_in(runtime)
        .retransmit()
        .timer_wheel
        .lock()
        .unwrap_or_else(|e| e.into_inner())
    {
        tw.reschedule(key, deadline);
    }
}

/// タイミングホイールからタイマーをキャンセルする
fn cancel_retransmit_timer(runtime: NetRuntimeHandle, key: TcpFlowKey) {
    if let Some(ref mut tw) = *tcp_runtime_in(runtime)
        .retransmit()
        .timer_wheel
        .lock()
        .unwrap_or_else(|e| e.into_inner())
    {
        tw.cancel(key);
    }
}

/// 再送キュー取得または作成
pub fn get_or_create_retransmit_queue(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    local: EndpointAddr,
    remote: EndpointAddr,
) -> bool {
    let key = TcpFlowKey::new(if_id, local, remote);
    let idx = retransmit_shard_index(key);
    let state = tcp_runtime_in(runtime).retransmit();
    let mut queues = state.queues[idx].lock().unwrap_or_else(|e| e.into_inner());
    if let alloc::collections::btree_map::Entry::Vacant(entry) = queues.entry(key) {
        entry.insert(RetransmitQueue::new());
        true
    } else {
        false
    }
}

/// Reserve retransmit storage before the caller consumes its send buffer.
/// The preparation callback runs only after admission can succeed.
pub(crate) fn retransmit_queue_admit(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    local: EndpointAddr,
    remote: EndpointAddr,
    seq: u32,
    prepare: impl FnOnce() -> Result<Option<(u32, PacketPayload)>, EndpointError>,
) -> Result<Option<u32>, EndpointError> {
    let key = TcpFlowKey::new(if_id, local, remote);
    let idx = retransmit_shard_index(key);
    let current_tick = crate::time::get_uptime_ms();
    let state = tcp_runtime_in(runtime).retransmit();
    let mut queues = state.queues[idx].lock().unwrap_or_else(|e| e.into_inner());
    let queue = queues.get_mut(&key).ok_or(EndpointError::NotConnected)?;
    queue
        .unacked
        .try_reserve(1)
        .map_err(|_| EndpointError::ResourceExhausted)?;
    let Some((seq_len, data)) = prepare()? else {
        return Ok(None);
    };
    let was_empty = queue.is_empty();
    queue.push(seq, seq_len, data, current_tick);
    if was_empty {
        schedule_retransmit_timer(runtime, key, queue.deadline());
    }
    Ok(Some(seq_len))
}

pub fn retransmit_queue_transmit_ready(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    local: EndpointAddr,
    remote: EndpointAddr,
    seq: u32,
) -> bool {
    let key = TcpFlowKey::new(if_id, local, remote);
    let idx = retransmit_shard_index(key);
    let state = tcp_runtime_in(runtime).retransmit();
    let mut queues = state.queues[idx].lock().unwrap_or_else(|e| e.into_inner());
    queues
        .get_mut(&key)
        .is_some_and(|queue| queue.transmit_ready(runtime, if_id, local, remote, seq))
}

/// ACK受信時の再送キュー更新
pub fn retransmit_queue_ack(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    local: EndpointAddr,
    remote: EndpointAddr,
    ack_num: u32,
) {
    let key = TcpFlowKey::new(if_id, local, remote);
    let idx = retransmit_shard_index(key);
    let current_tick = crate::time::get_uptime_ms();
    let state = tcp_runtime_in(runtime).retransmit();
    let mut queues = state.queues[idx].lock().unwrap_or_else(|e| e.into_inner());
    if let Some(queue) = queues.get_mut(&key) {
        let acked_new_data = queue.ack_received(ack_num, current_tick);
        if queue.is_empty() {
            cancel_retransmit_timer(runtime, key);
        } else if acked_new_data {
            // RFC 6298: 新規データがACKされた場合のみRTOタイマーを再起動（重複ACKでは延長しない）
            schedule_retransmit_timer(runtime, key, queue.deadline());
        }
    }
}

/// SACKオプションで通知された領域をマーク
pub fn retransmit_queue_process_sack(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    local: EndpointAddr,
    remote: EndpointAddr,
    blocks: &[(u32, u32)],
) {
    let key = TcpFlowKey::new(if_id, local, remote);
    let idx = retransmit_shard_index(key);
    let state = tcp_runtime_in(runtime).retransmit();
    let mut queues = state.queues[idx].lock().unwrap_or_else(|e| e.into_inner());
    if let Some(queue) = queues.get_mut(&key) {
        queue.process_sack(blocks);
    }
}

/// 再送キュー削除
pub fn retransmit_queue_remove(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    local: EndpointAddr,
    remote: EndpointAddr,
) {
    let key = TcpFlowKey::new(if_id, local, remote);
    let idx = retransmit_shard_index(key);
    let state = tcp_runtime_in(runtime).retransmit();
    state.queues[idx]
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&key);
    cancel_retransmit_timer(runtime, key);
}

/// Fast Retransmit 即時再送実行 (RFC 5681 / RFC 6582)
pub fn retransmit_queue_fast_retransmit(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    local: EndpointAddr,
    remote: EndpointAddr,
) -> RetransmitAttempt {
    let key = TcpFlowKey::new(if_id, local, remote);
    let idx = retransmit_shard_index(key);
    let current_tick = crate::time::get_uptime_ms();
    let state = tcp_runtime_in(runtime).retransmit();
    let mut queues = state.queues[idx].lock().unwrap_or_else(|e| e.into_inner());
    if let Some(queue) = queues.get_mut(&key) {
        queue.fast_retransmit(runtime, if_id, local, remote, current_tick)
    } else {
        RetransmitAttempt::NoReadySegment
    }
}

/// タイマー駆動の再送チェック
pub fn check_retransmit_timeouts(runtime: NetRuntimeHandle, current_tick: u64) {
    let expired: Vec<TcpFlowKey> = {
        let state = tcp_runtime_in(runtime).retransmit();
        let mut tw_guard = state.timer_wheel.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut tw) = *tw_guard {
            tw.advance(current_tick)
        } else {
            // Queue admission takes the shard before the timer wheel. Drop
            // the wheel guard before scanning shards in the fallback path.
            drop(tw_guard);
            let mut result = Vec::new();
            for i in 0..RETRANSMIT_SHARDS {
                let queues = state.queues[i].lock().unwrap_or_else(|e| e.into_inner());
                for (key, queue) in queues.iter() {
                    if queue.check_timeout(current_tick).is_some() {
                        result.push(*key);
                    }
                }
            }
            result
        }
    };

    let mut exhausted = Vec::new();
    for key in expired {
        let idx = retransmit_shard_index(key);
        let state = tcp_runtime_in(runtime).retransmit();
        let mut queues = state.queues[idx].lock().unwrap_or_else(|e| e.into_inner());

        if let Some(queue) = queues.get_mut(&key) {
            if queue.check_timeout(current_tick).is_some() {
                match queue.retransmit(runtime, key.if_id, key.local, key.remote, current_tick) {
                    RetransmitAttempt::Sent | RetransmitAttempt::NoReadySegment => {
                        // A rejected command still leaves the segment owned
                        // by the queue. Do not lose its only retry timer.
                        schedule_retransmit_timer(runtime, key, queue.deadline());
                    }
                    RetransmitAttempt::MaxRetriesExceeded => {
                        log::info!(
                            "TCP: Max retransmit exceeded for {:?} -> {:?}",
                            key.local,
                            key.remote
                        );
                        queues.remove(&key);
                        exhausted.push(key);
                    }
                }
            } else if !queue.is_empty() {
                schedule_retransmit_timer(runtime, key, queue.deadline());
            }
        }
    }
    // The connection ends outside the retransmit shard lock, which its
    // termination takes to release the queue.
    for key in exhausted {
        super::termination::terminate_connection_in(
            runtime,
            key.if_id,
            key.local,
            key.remote,
            super::termination::TcpTermination::TimedOut,
        );
    }
}
