// ============================================================================
// src/io/io_scheduler.rs - Polling/Executor連携 I/Oスケジューラ
// ============================================================================
//
// 設計目標:
// 1. 負荷適応型のポーリング/割り込み切り替え
// 2. Futureベースの非同期I/O統合
// 3. デバイス横断の統一的なI/Oスケジューリング
// 4. 割り込みからWakerへのブリッジ
// ============================================================================
#![forbid(unsafe_code)]

use crate::sync::{PoisonLock, PoisonRwLock};
use crate::task::current_tick;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
use kernel_api::dma::CpuDmaLease;

// ============================================================================
// I/O Operation Types
// ============================================================================

/// I/O操作の種類
mod scheduler_impl;
pub use scheduler_impl::*;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoOperationType {
    /// 読み取り
    Read,
    /// 書き込み
    Write,
    /// フラッシュ
    Flush,
    /// TRIM/Discard
    Discard,
}

/// I/O操作の優先度
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IoPriority {
    /// バックグラウンド（最低）
    Background = 0,
    /// アイドル
    Idle = 1,
    /// 通常
    #[default]
    Normal = 2,
    /// 高優先度
    High = 3,
    /// リアルタイム（最高）
    Realtime = 4,
}

/// I/O操作の状態
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoState {
    /// キュー待ち
    Pending,
    /// 実行中
    InProgress,
    /// 完了
    Completed,
    /// エラー
    Failed,
    /// キャンセル
    Cancelled,
}

// ============================================================================
// I/O Request
// ============================================================================

/// I/Oリクエスト識別子
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IoRequestId(pub u64);

impl IoRequestId {
    fn next() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        // Identity exhaustion is terminal: wrapping could replace a live owner.
        Self(
            COUNTER
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
                .expect("scheduler request identity space exhausted"),
        )
    }
}

/// デバイス識別子
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeviceId {
    /// NVMe デバイス
    Nvme { controller: u8, namespace: u32 },
    /// AHCI/SATA
    Ahci {
        controller: kernel_api::abi::driver::PackedPciLocation,
        port: u8,
    },
    /// USB
    Usb { bus: u8, device: u8 },
    /// One resource-registry registration. Transport-local port or namespace
    /// numbers cannot identify an independently registered ABI device.
    RegisteredBlock { handle: u64 },
    /// カスタム
    Custom(u32),
}

impl DeviceId {
    // The high byte identifies the locator domain. Registration identities are
    // monotonic, never reused, and limited before publication to the low bits.
    pub(crate) const MAX_STORAGE_REGISTRATION: u64 = (1 << 56) - 1;

    pub(crate) fn storage_id(self) -> Option<u64> {
        match self {
            Self::Nvme {
                controller,
                namespace,
            } if namespace != 0 => {
                Some((1u64 << 56) | (u64::from(controller) << 32) | u64::from(namespace))
            }
            Self::Ahci { controller, port } if controller.is_canonical() && port < 32 => Some(
                (3u64 << 56)
                    | (u64::from(controller.segment()) << 32)
                    | (u64::from(controller.bus()) << 24)
                    | (u64::from(controller.device()) << 16)
                    | (u64::from(controller.function()) << 8)
                    | u64::from(port),
            ),
            Self::RegisteredBlock { handle }
                if handle != 0 && handle <= Self::MAX_STORAGE_REGISTRATION =>
            {
                Some((4u64 << 56) | handle)
            }
            _ => None,
        }
    }

    pub(crate) fn from_storage_id(raw: u64) -> Option<Self> {
        let bytes = raw.to_le_bytes();
        let device = match bytes[7] {
            1 => Self::Nvme {
                controller: bytes[4],
                namespace: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            },
            3 => Self::Ahci {
                controller: kernel_api::abi::driver::PackedPciLocation::new(
                    u16::from_le_bytes([bytes[4], bytes[5]]),
                    bytes[3],
                    bytes[2],
                    bytes[1],
                ),
                port: bytes[0],
            },
            4 => Self::RegisteredBlock {
                handle: raw & Self::MAX_STORAGE_REGISTRATION,
            },
            _ => return None,
        };
        (device.storage_id() == Some(raw)).then_some(device)
    }
}

/// Geometry validated by the device owner. This is a discovery projection,
/// not permission to submit or to reuse a withdrawn device registration.
#[derive(Debug, Clone, Copy)]
pub struct BlockGeometry {
    pub(crate) block_size: core::num::NonZeroU32,
    pub(crate) block_count: core::num::NonZeroU64,
    pub(crate) max_transfer_blocks: core::num::NonZeroU16,
}

impl BlockGeometry {
    pub(crate) fn new(block_size: u32, block_count: u64, max_transfer_blocks: u16) -> Option<Self> {
        block_count.checked_mul(u64::from(block_size))?;
        Some(Self {
            block_size: core::num::NonZeroU32::new(block_size)?,
            block_count: core::num::NonZeroU64::new(block_count)?,
            max_transfer_blocks: core::num::NonZeroU16::new(max_transfer_blocks)?,
        })
    }
}

// ============================================================================
// Device-Neutral I/O Command (新設計)
// ============================================================================

/// デバイス操作トレイト（抽象化レイヤー）
///
/// ドライバはこのトレイトを実装して、具体的なI/O処理を提供する。
/// スケジューラはデバイスの詳細（PCI/MMIO等）を知らずにこのトレイトを通じて操作する。
pub trait DeviceOps: Send + Sync {
    /// Consume one scheduler-owned submission.
    ///
    /// `Rejected` must return the unchanged submission. A finished
    /// `OutcomeUnknown` retains any DMA owner in the driver's quarantine;
    /// a copied request ID is never a completion route.
    fn submit(&self, submission: IoSubmission, cpu_id: crate::cpu::CpuId) -> IoSubmitOutcome;

    /// デバイスが準備完了か
    fn is_ready(&self) -> bool;

    /// Allocate a transfer for this device through its retained DMA capability.
    /// Devices supporting only caller-owned transfers may reject allocation.
    /// This does not submit or publish the buffer to hardware.
    fn allocate_transfer(
        &self,
        _request: kernel_api::dma::DmaAllocationRequest,
    ) -> Result<CpuDmaLease, IoError> {
        Err(IoError::NotSupported)
    }

    fn block_geometry(&self) -> Option<BlockGeometry> {
        None
    }
}

/// I/Oコマンド（デバイス中立）
///
/// `DeviceOps::submit` 内でドライバが変換する。
#[derive(Debug)]
pub enum IoCommand {
    /// ブロック読み取り。キューは CPU-owned lease を一意に所有する。
    BlockRead {
        lba: u64,
        blocks: u16,
        buffer: CpuDmaLease,
    },
    /// ブロック書き込み。キューは CPU-owned lease を一意に所有する。
    BlockWrite {
        lba: u64,
        blocks: u16,
        buffer: CpuDmaLease,
    },
    /// キャッシュフラッシュ
    Flush,
    /// TRIM/Discard
    Discard { lba: u64, blocks: u16 },
}

/// One command transferred from the scheduler to exactly one device owner.
#[derive(Debug)]
pub struct IoSubmission {
    completion: IoCompletionRoute,
    command: IoCommand,
}

impl IoSubmission {
    /// Request identity used for the eventual completion.
    pub const fn request_id(&self) -> IoRequestId {
        self.completion.request_id
    }

    /// Scheduler device selected for this submission.
    pub const fn device(&self) -> DeviceId {
        self.completion.device
    }

    /// Borrow the command without duplicating its transfer ownership.
    pub const fn command(&self) -> &IoCommand {
        &self.command
    }

    /// Consume the submission into its identity and command owner.
    pub fn into_parts(self) -> (IoCompletionRoute, IoCommand) {
        (self.completion, self.command)
    }
}

/// One-use routing authority issued only when a queued command is dispatched.
/// This does not certify a hardware fact: the driver must recover CPU DMA
/// ownership through its validated completion protocol before returning it.
#[derive(Debug)]
pub struct IoCompletionRoute {
    request_id: IoRequestId,
    device: DeviceId,
}

impl IoCompletionRoute {
    /// Restore the command envelope after a pre-acceptance rejection.
    pub fn reject(self, command: IoCommand, cause: IoError) -> IoSubmitOutcome {
        IoSubmitOutcome::Rejected {
            cause,
            submission: IoSubmission {
                completion: self,
                command,
            },
        }
    }

    /// Consume the sole right to deliver this request's terminal outcome.
    pub fn finish(self, completion: IoCompletion) -> DeviceCompletion {
        DeviceCompletion {
            route: self,
            completion,
        }
    }
}

/// Result of crossing a device's command-acceptance boundary.
#[derive(Debug)]
pub enum IoSubmitOutcome {
    /// The device owner now owns the command and any DMA lease it contains.
    Accepted,
    /// No acceptance occurred; the complete scheduler submission is returned.
    Rejected {
        cause: IoError,
        submission: IoSubmission,
    },
    /// A terminal outcome, including a retained/quarantined DMA state, was
    /// reached during submit. The consumed route cannot also complete later.
    Finished(DeviceCompletion),
}

/// Scheduler-owned request state. Each phase owns exactly the resources that
/// can be used in that phase; cancellation and dispatch share one locked move.
struct IoRequest {
    id: IoRequestId,
    device: DeviceId,
    phase: RequestPhase,
    target: Option<Arc<dyn DeviceOps>>,
    submitted_at: u64,
    waker: Option<Waker>,
    hook: Option<CompletionHook>,
    abandoned: bool,
}

enum RequestPhase {
    Queued(IoCommand),
    Dispatched,
    Finished(IoCompletion),
}

impl RequestPhase {
    /// The queued-to-cancelled move is indivisible with respect to dispatch.
    fn cancel(&mut self) -> bool {
        self.reject_queued(IoError::Cancelled)
    }

    fn reject_queued(&mut self, cause: IoError) -> bool {
        if !matches!(self, Self::Queued(_)) {
            return false;
        }
        let Self::Queued(command) = core::mem::replace(self, Self::Dispatched) else {
            unreachable!("queued phase is exclusively borrowed")
        };
        *self = Self::Finished(IoCompletion::rejected(command, cause));
        true
    }

    fn state(&self) -> IoState {
        match self {
            Self::Queued(_) => IoState::Pending,
            Self::Dispatched => IoState::InProgress,
            Self::Finished(completion) => match completion.result() {
                IoResult::Success(_) => IoState::Completed,
                IoResult::Error(IoError::Cancelled) => IoState::Cancelled,
                IoResult::Error(_)
                | IoResult::AuthorityQuarantined(_)
                | IoResult::OutcomeUnknown(_) => IoState::Failed,
            },
        }
    }
}

/// I/O結果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoResult {
    /// 成功（転送バイト数）
    Success(usize),
    /// エラー
    Error(IoError),
    /// The hardware outcome is known, but DMA authority is quarantined.
    AuthorityQuarantined(IoError),
    /// The device may have accepted the operation, so retry is not authorized.
    OutcomeUnknown(IoError),
}

/// Completion ownership returned to the scheduler exactly once.
#[derive(Debug)]
pub enum IoCompletion {
    /// A transfer ended with CPU ownership restored, including on a proved
    /// device error. The caller remains responsible for explicit final close.
    TransferReturned {
        result: Result<usize, IoError>,
        buffer: CpuDmaLease,
    },
    /// A command without a transfer buffer reached a terminal result.
    Control { result: Result<usize, IoError> },
    /// Device acceptance or completion could not be proved. Any transfer owner
    /// remains in the driver/reset-reconciliation owner and is not returned.
    OutcomeUnknown {
        operation: IoOperationType,
        cause: IoError,
    },
    /// A pre-acceptance transition could not restore CPU ownership. The
    /// reconciliation owner, rather than the caller, retains the lease.
    AuthorityQuarantined {
        operation: IoOperationType,
        cause: IoError,
    },
}

impl IoCompletion {
    /// Build a completion for a transfer whose CPU lease was recovered.
    pub fn transfer_returned(result: Result<usize, IoError>, buffer: CpuDmaLease) -> Self {
        Self::TransferReturned { result, buffer }
    }

    /// Build a completion for a command that has no transfer buffer.
    pub const fn control(result: Result<usize, IoError>) -> Self {
        Self::Control { result }
    }

    /// Build an outcome that deliberately returns no retry authority.
    pub const fn outcome_unknown(operation: IoOperationType, cause: IoError) -> Self {
        Self::OutcomeUnknown { operation, cause }
    }

    /// Build a pre-acceptance failure that retained non-CPU authority.
    pub const fn authority_quarantined(operation: IoOperationType, cause: IoError) -> Self {
        Self::AuthorityQuarantined { operation, cause }
    }

    /// Copyable status projection for metrics and notification hooks.
    pub const fn result(&self) -> IoResult {
        match self {
            Self::TransferReturned { result, .. } | Self::Control { result } => match result {
                Ok(bytes) => IoResult::Success(*bytes),
                Err(cause) => IoResult::Error(*cause),
            },
            Self::OutcomeUnknown { cause, .. } => IoResult::OutcomeUnknown(*cause),
            Self::AuthorityQuarantined { cause, .. } => IoResult::AuthorityQuarantined(*cause),
        }
    }

    fn rejected(command: IoCommand, cause: IoError) -> Self {
        match command {
            IoCommand::BlockRead { buffer, .. } | IoCommand::BlockWrite { buffer, .. } => {
                Self::transfer_returned(Err(cause), buffer)
            }
            IoCommand::Flush | IoCommand::Discard { .. } => Self::control(Err(cause)),
        }
    }
}

/// One driver-produced completion associated with its scheduler request.
#[derive(Debug)]
pub struct DeviceCompletion {
    route: IoCompletionRoute,
    completion: IoCompletion,
}

/// I/Oエラー
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoError {
    /// デバイスエラー
    DeviceError,
    /// タイムアウト
    Timeout,
    /// キャンセル
    Cancelled,
    /// 無効なパラメータ
    InvalidParameter,
    /// リソース不足
    NoResources,
    /// デバイスビジー
    Busy,
    /// 未サポート
    NotSupported,
}

/// I/O完了フック
pub trait IoCompletionHook: Send {
    fn run(self: Box<Self>, result: IoResult);
}

impl<F> IoCompletionHook for F
where
    F: FnOnce(IoResult) + Send + 'static,
{
    fn run(self: Box<Self>, result: IoResult) {
        (*self)(result);
    }
}

/// I/O完了フック型
pub type CompletionHook = Box<dyn IoCompletionHook>;

// ============================================================================
// Adaptive I/O Mode Controller
// ============================================================================

/// I/Oモード
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoMode {
    /// 割り込みモード（低負荷時）
    Interrupt,
    /// ポーリングモード（高負荷時）
    Polling,
    /// ハイブリッドモード（適応型）
    Hybrid,
}

/// モード切り替えの閾値設定
#[derive(Debug, Clone)]
pub struct ModeThresholds {
    /// ポーリングへ切り替えるIOPS閾値
    pub polling_threshold_iops: u64,
    /// 割り込みへ切り替えるIOPS閾値
    pub interrupt_threshold_iops: u64,
    /// ポーリングへ切り替えるレイテンシ閾値（μs）
    pub polling_threshold_latency_us: u64,
    /// 割り込みへ切り替えるレイテンシ閾値（μs）
    pub interrupt_threshold_latency_us: u64,
    /// モード切り替え判定間隔（tick）
    pub evaluation_interval: u64,
    /// ヒステリシス回数
    pub hysteresis_count: u32,
}

impl Default for ModeThresholds {
    fn default() -> Self {
        Self {
            polling_threshold_iops: 50_000,      // 50k IOPS
            interrupt_threshold_iops: 10_000,    // 10k IOPS
            polling_threshold_latency_us: 50,    // 50μs
            interrupt_threshold_latency_us: 500, // 500μs
            evaluation_interval: 100,            // 100 tick
            hysteresis_count: 3,
        }
    }
}

/// デバイスごとのI/Oモードコントローラ
pub struct DeviceIoModeController {
    /// 現在のモード
    mode: AtomicU32,
    /// 設定
    thresholds: ModeThresholds,
    /// 統計
    stats: IoModeStats,
    /// ヒステリシスカウンター
    hysteresis: AtomicU32,
    /// 最後の評価時刻
    last_evaluation: AtomicU64,
}

impl DeviceIoModeController {
    pub fn new(_device: DeviceId, thresholds: ModeThresholds) -> Self {
        Self {
            mode: AtomicU32::new(IoMode::Interrupt as u32),
            thresholds,
            stats: IoModeStats::new(),
            hysteresis: AtomicU32::new(0),
            last_evaluation: AtomicU64::new(0),
        }
    }

    /// 現在のモードを取得
    pub fn current_mode(&self) -> IoMode {
        match self.mode.load(Ordering::Acquire) {
            0 => IoMode::Interrupt,
            1 => IoMode::Polling,
            _ => IoMode::Hybrid,
        }
    }

    /// I/O完了を記録
    pub fn record_completion(&self, latency_us: u64) {
        self.stats.record_io(latency_us);
    }

    /// モードを評価し、必要なら切り替え
    pub fn evaluate_mode(&self, current_tick: u64) -> Option<IoMode> {
        let last = self.last_evaluation.load(Ordering::Acquire);
        let elapsed = current_tick.saturating_sub(last);
        if elapsed < self.thresholds.evaluation_interval {
            return None;
        }

        // CAS で更新
        if self
            .last_evaluation
            .compare_exchange(last, current_tick, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return None;
        }

        // No measurements is not a measured latency of zero.
        if self.stats.total_count() == 0 {
            return None;
        }

        let current = self.current_mode();
        let iops = self.stats.iops();
        let avg_latency = self.stats.avg_latency_us();

        let suggested = self.suggest_mode(iops, avg_latency);

        if suggested != current {
            // fetch_add は加算前の値を返すので +1
            let count = self.hysteresis.fetch_add(1, Ordering::Relaxed) + 1;
            if count >= self.thresholds.hysteresis_count {
                self.switch_mode(suggested);
                self.hysteresis.store(0, Ordering::Relaxed);
                return Some(suggested);
            }
        } else {
            self.hysteresis.store(0, Ordering::Relaxed);
        }

        None
    }

    fn suggest_mode(&self, iops: u64, latency_us: u64) -> IoMode {
        // 高負荷 → ポーリング
        if iops >= self.thresholds.polling_threshold_iops
            || latency_us <= self.thresholds.polling_threshold_latency_us
        {
            return IoMode::Polling;
        }

        // 低負荷 → 割り込み
        if iops <= self.thresholds.interrupt_threshold_iops
            || latency_us >= self.thresholds.interrupt_threshold_latency_us
        {
            return IoMode::Interrupt;
        }

        // 中間 → ハイブリッド
        IoMode::Hybrid
    }

    fn switch_mode(&self, new_mode: IoMode) {
        let mode_val = match new_mode {
            IoMode::Interrupt => 0,
            IoMode::Polling => 1,
            IoMode::Hybrid => 2,
        };
        self.mode.store(mode_val, Ordering::Release);
    }

    /// 統計を取得
    pub fn stats(&self) -> &IoModeStats {
        &self.stats
    }
}

/// I/Oモード統計
pub struct IoModeStats {
    /// 完了I/O数
    io_count: AtomicU64,
    /// 累積レイテンシ（μs）
    total_latency: AtomicU64,
    /// 最小レイテンシ（μs）
    min_latency: AtomicU64,
    /// 最大レイテンシ（μs）
    max_latency: AtomicU64,
    /// 直近の時間窓でのI/O数
    recent_count: AtomicU64,
}

impl IoModeStats {
    pub fn new() -> Self {
        Self {
            io_count: AtomicU64::new(0),
            total_latency: AtomicU64::new(0),
            min_latency: AtomicU64::new(u64::MAX),
            max_latency: AtomicU64::new(0),
            recent_count: AtomicU64::new(0),
        }
    }

    pub fn record_io(&self, latency_us: u64) {
        self.io_count.fetch_add(1, Ordering::Relaxed);
        self.total_latency.fetch_add(latency_us, Ordering::Relaxed);
        self.recent_count.fetch_add(1, Ordering::Relaxed);

        // min/max 更新
        // LOOP_PROOF: mode=event; reason=The minimum update stops after publishing this sample or observing an equal or smaller concurrently published latency.;
        loop {
            let current_min = self.min_latency.load(Ordering::Relaxed);
            if latency_us >= current_min {
                break;
            }
            if self
                .min_latency
                .compare_exchange_weak(
                    current_min,
                    latency_us,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                break;
            }
        }

        // LOOP_PROOF: mode=event; reason=The maximum update stops after publishing this sample or observing an equal or larger concurrently published latency.;
        loop {
            let current_max = self.max_latency.load(Ordering::Relaxed);
            if latency_us <= current_max {
                break;
            }
            if self
                .max_latency
                .compare_exchange_weak(
                    current_max,
                    latency_us,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                break;
            }
        }
    }

    pub fn avg_latency_us(&self) -> u64 {
        let count = self.io_count.load(Ordering::Relaxed);
        if count == 0 {
            return 0;
        }
        self.total_latency.load(Ordering::Relaxed) / count
    }

    pub fn iops(&self) -> u64 {
        // 簡易的なIOPS計算（実際には時間窓で計算すべき）
        self.recent_count.swap(0, Ordering::Relaxed)
    }

    pub fn total_count(&self) -> u64 {
        self.io_count.load(Ordering::Relaxed)
    }
}

impl Default for IoModeStats {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// I/O Scheduler
// ============================================================================

/// I/Oスケジューラ
pub struct IoScheduler {
    /// 優先度別キュー
    queues: [PoisonLock<VecDeque<IoRequestId>>; 5],
    /// リクエストマップ
    requests: PoisonLock<BTreeMap<IoRequestId, IoRequest>>,
    /// デバイスごとのモードコントローラ
    mode_controllers: PoisonRwLock<BTreeMap<DeviceId, Arc<DeviceIoModeController>>>,
    /// デバイス操作ハンドラ（依存逆転用）
    device_ops: PoisonRwLock<BTreeMap<DeviceId, Arc<dyn DeviceOps>>>,
    /// グローバルI/O統計
    stats: IoSchedulerStats,
    /// Completions whose future was dropped. This is an explicit owner so a
    /// returned DMA lease is never discarded by cancellation bookkeeping.
    abandoned_completions: PoisonLock<Vec<IoCompletion>>,
    /// Failed finalizations retained until a service turn completes retirement.
    failed_closes: PoisonLock<VecDeque<kernel_api::dma::DmaCloseError>>,
    /// シャットダウンフラグ
    shutdown: AtomicBool,
}

/// スケジューラ統計
pub struct IoSchedulerStats {
    /// 総サブミット数
    pub total_submitted: AtomicU64,
    /// 総完了数
    pub total_completed: AtomicU64,
    /// 総エラー数
    pub total_errors: AtomicU64,
    /// Admitted requests not yet accounted as terminal, including dispatched requests.
    pub current_queue_depth: AtomicU64,
    /// Highest value of that outstanding count observed at admission.
    pub max_queue_depth: AtomicU64,
    /// Events routed to the wrong scheduler or no longer pending. Their
    /// returned leases stay with the scheduler's finalization owner.
    pub unmatched_completions: AtomicU64,
}

impl IoSchedulerStats {
    pub const fn new() -> Self {
        Self {
            total_submitted: AtomicU64::new(0),
            total_completed: AtomicU64::new(0),
            total_errors: AtomicU64::new(0),
            current_queue_depth: AtomicU64::new(0),
            max_queue_depth: AtomicU64::new(0),
            unmatched_completions: AtomicU64::new(0),
        }
    }
}

impl Default for IoSchedulerStats {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Polling Executor
// ============================================================================

type Poller = Arc<dyn PollHandler + Send + Sync>;

/// Device groups own membership and registration order. A round pins one
/// immutable view across callbacks, including a callback that unregisters
/// itself. Writers invalidate the view under the membership lock. Removal
/// never needs to allocate a replacement, even during device rundown.
#[derive(Default)]
struct PollRegistry {
    groups: BTreeMap<DeviceId, Vec<Poller>>,
    snapshot: Option<Arc<Vec<Poller>>>,
}

impl PollRegistry {
    fn insert(&mut self, device: DeviceId, handler: Poller) {
        self.groups.entry(device).or_default().push(handler);
        // Every cached poller is still retained by its group.
        self.snapshot = None;
    }

    fn remove(&mut self, device: DeviceId) -> Option<Vec<Poller>> {
        let retired = self.groups.remove(&device)?;
        // The removed group pins every retiring handler until after unlock.
        self.snapshot = None;
        Some(retired)
    }

    fn snapshot_for_round(&mut self) -> Option<Arc<Vec<Poller>>> {
        if let Some(snapshot) = &self.snapshot {
            return Some(Arc::clone(snapshot));
        }
        if self.groups.is_empty() {
            return None;
        }
        let count = self
            .groups
            .values()
            .try_fold(0usize, |total, group| total.checked_add(group.len()))?;
        let mut ordered = Vec::new();
        ordered.try_reserve_exact(count).ok()?;
        ordered.extend(self.groups.values().flatten().cloned());
        let snapshot = Arc::try_new(ordered).ok()?;
        self.snapshot = Some(Arc::clone(&snapshot));
        Some(snapshot)
    }
}

/// ポーリングエグゼキュータ
///
/// 高負荷時にポーリングベースでI/O完了を処理
pub struct PollingExecutor {
    /// スケジューラ参照
    scheduler: Arc<IoScheduler>,
    poll_handlers: PoisonRwLock<PollRegistry>,
    /// 最大ポーリング反復回数
    max_poll_iterations: u32,
    /// アクティブフラグ
    active: AtomicBool,
}

/// ポーリングハンドラトレイト
pub trait PollHandler {
    /// Poll validated device completions, including returned DMA ownership.
    fn poll_completions(&self) -> Vec<DeviceCompletion>;

    /// デバイスが準備完了か
    fn is_ready(&self) -> bool;

    /// 現在このハンドラを処理できるCPU。
    fn affinity(&self) -> PollAffinity {
        PollAffinity::Any
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollAffinity {
    Any,
    Cpu(crate::cpu::CpuId),
    Unavailable,
}

#[derive(Clone, Copy)]
enum PollOrigin {
    Standalone,
    ServiceTurn,
}

impl PollingExecutor {
    pub fn new(scheduler: Arc<IoScheduler>) -> Self {
        Self {
            scheduler,
            poll_handlers: PoisonRwLock::new(PollRegistry::default()),
            max_poll_iterations: 64,
            active: AtomicBool::new(false),
        }
    }

    /// ポーリングハンドラを登録
    pub fn register_handler(&self, device: DeviceId, handler: Arc<dyn PollHandler + Send + Sync>) {
        self.poll_handlers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(device, handler);
    }

    pub fn unregister_handler(&self, device: DeviceId) -> bool {
        // The group may own the last reference to a poller. Release it only
        // after the registry write guard has gone out of scope.
        let retired = self
            .poll_handlers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(device);
        let removed = retired.is_some();
        drop(retired);
        removed
    }

    /// ポーリングを開始
    pub fn start(&self) {
        self.active.store(true, Ordering::Release);
    }

    /// ポーリングを停止
    pub fn stop(&self) {
        self.active.store(false, Ordering::Release);
    }

    /// Poll only handlers admitted on this CPU. Snapshot Arc owners before
    /// invoking driver code or completion hooks, so reentrant unregistration
    /// cannot deadlock and a concurrent removal cannot invalidate a callback.
    pub fn poll_once(&self) -> usize {
        self.poll_round(PollOrigin::Standalone)
    }

    fn handlers_for_round(&self) -> Option<Arc<Vec<Poller>>> {
        {
            let registry = self.poll_handlers.read().unwrap_or_else(|e| e.into_inner());
            if registry.groups.is_empty() || registry.snapshot.is_some() {
                return registry.snapshot.clone();
            }
        }
        // Recheck membership after upgrading. Only the first reader after a
        // change builds the view. A failed allocation defers this round's
        // callbacks as a unit and leaves the next round free to retry.
        self.poll_handlers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot_for_round()
    }

    fn poll_round(&self, origin: PollOrigin) -> usize {
        if !self.active.load(Ordering::Acquire) {
            return 0;
        }
        let mut current_cpu = None;
        let handlers = self.handlers_for_round();
        let mut completed = 0;
        for handler in handlers.iter().flat_map(|group| group.iter()) {
            match handler.affinity() {
                PollAffinity::Any => {}
                PollAffinity::Cpu(affinity) => {
                    let cpu_id = current_cpu.get_or_insert_with(|| {
                        crate::cpu::CurrentCpu::acquire().map(|current| current.id())
                    });
                    if *cpu_id != Some(affinity) {
                        continue;
                    }
                }
                PollAffinity::Unavailable => continue,
            }
            if handler.is_ready() {
                for completion in handler.poll_completions() {
                    self.scheduler.complete_request(completion);
                    completed += 1;
                }
            }
        }
        if matches!(origin, PollOrigin::Standalone) {
            self.scheduler.reap_abandoned();
        }
        completed
    }

    /// バッチポーリング
    pub fn poll_batch(&self) -> usize {
        self.poll_rounds(PollOrigin::Standalone)
    }

    fn poll_rounds(&self, origin: PollOrigin) -> usize {
        let mut total = 0;

        for _ in 0..self.max_poll_iterations {
            let count = self.poll_round(origin);
            if count == 0 {
                break;
            }
            total += count;
        }

        total
    }

    /// アクティブ状態か
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
}

// ============================================================================
// I/O Future
// ============================================================================

/// I/O操作のFuture
pub struct IoFuture {
    scheduler: Arc<IoScheduler>,
    request_id: IoRequestId,
}

impl IoFuture {
    pub fn request_id(&self) -> IoRequestId {
        self.request_id
    }

    /// Cancel only while queued. False means the driver may already have
    /// accepted the operation; the future still owns its eventual outcome.
    pub fn cancel(&self) -> bool {
        self.scheduler.cancel_request(self.request_id)
    }
}
