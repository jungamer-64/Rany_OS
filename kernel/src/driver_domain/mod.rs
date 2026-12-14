// ============================================================================
// kernel/src/driver_domain/mod.rs - Driver Domain: 統一ドライバ隔離モデル
// ============================================================================
//! DriverDomain owns the loaded cell, runtime domain and registered driver handles.
//! Lifecycle calls reserve one invocation before entering foreign code. Fault
//! notification preserves an active invocation, including a suspended task stack.
//! Restart phases retain removal acknowledgements and a published startup handle.
//! The owner can be removed only after every driver, domain and code owner completes.
pub mod fault;
pub mod hot_swap;
pub mod lifecycle;
pub mod stats;

#[cfg(feature = "qemu-test-export")]
#[path = "tests.rs"]
pub mod qemu_tests;

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::domain::DomainId;
use crate::domain::quota::DomainPriority;
use crate::driver_registry::DriverHandle;
use crate::loader::CellId;
use crate::security::CapabilitySet;
use crate::sync::PoisonLock;
use kernel_api::abi::driver::DriverContext as AbiDriverContext;

pub use fault::{FaultRecord, RestartPolicy};
pub use hot_swap::HotSwapState;
pub use lifecycle::DriverDomainConfig;
pub use stats::DriverDomainStats;

// ============================================================================
// DriverDomain ID
// ============================================================================

/// DriverCellを一意に識別するID
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DriverDomainId(u64);

impl DriverDomainId {
    /// 新しいIDを作成
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// IDを数値として取得
    pub const fn as_u64(&self) -> u64 {
        self.0
    }
}

impl core::fmt::Display for DriverDomainId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "DriverDomain({})", self.0)
    }
}

// ============================================================================
// DriverDomain State
// ============================================================================

/// DriverCellのライフサイクル状態
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverDomainState {
    /// 作成済み（未ロード）
    Created,
    /// コードをロード中
    Loading,
    /// ロード完了、ドライバ初期化待ち
    Loaded,
    /// ドライバを開始中（probe/start）
    Starting,
    /// 正常動作中
    Running,
    /// 停止処理中
    Stopping,
    /// 停止済み（再起動可能）
    Stopped,
    /// 障害発生（パニック/エラー）
    Faulted,
    /// Restart preserves its old owners until removal, then admits one startup.
    Restarting(RestartPhase),
    /// ホットスワップ中
    Updating,
    /// アンロード済み（終了）
    Unloaded,
}

impl DriverDomainState {
    /// 実行中かどうか
    pub fn is_running(&self) -> bool {
        matches!(self, DriverDomainState::Running)
    }

    /// アクティブ（リソースを保持）かどうか
    pub fn is_active(&self) -> bool {
        !matches!(
            self,
            DriverDomainState::Created | DriverDomainState::Unloaded
        )
    }

    /// 停止可能かどうか
    pub fn can_stop(&self) -> bool {
        matches!(
            self,
            DriverDomainState::Running
                | DriverDomainState::Starting
                | DriverDomainState::Restarting(_)
                | DriverDomainState::Faulted
                | DriverDomainState::Stopping
        )
    }

    /// 再起動可能かどうか
    pub fn can_restart(&self) -> bool {
        matches!(
            self,
            DriverDomainState::Stopped | DriverDomainState::Faulted
        )
    }
}

impl core::fmt::Display for DriverDomainState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Created => write!(f, "Created"),
            Self::Loading => write!(f, "Loading"),
            Self::Loaded => write!(f, "Loaded"),
            Self::Starting => write!(f, "Starting"),
            Self::Running => write!(f, "Running"),
            Self::Stopping => write!(f, "Stopping"),
            Self::Stopped => write!(f, "Stopped"),
            Self::Faulted => write!(f, "Faulted"),
            Self::Restarting(phase) => write!(f, "Restarting({phase:?})"),
            Self::Updating => write!(f, "Updating"),
            Self::Unloaded => write!(f, "Unloaded"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartPhase {
    Backoff { not_before: fault::RestartDeadline },
    Removing,
    Registering,
    Starting,
}

#[derive(Clone, Copy)]
enum MaintenancePass {
    Startup,
    Restart,
    Validation,
}

/// Lifecycle work that exclusively owns a DriverDomain while callbacks run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleOperation {
    Load,
    Start,
    Stop,
    Unload,
    Restart,
    Update,
    ResolveUpdate,
}

/// The registry records admission; this stack guard owns the admitted call.
/// Fault notifications may change domain state without revoking this owner.
/// A suspended callback therefore cannot be bypassed by a second lifecycle call.
struct LifecycleCall<'a> {
    manager: &'a DriverDomainManager,
    id: DriverDomainId,
    operation: LifecycleOperation,
}

impl LifecycleCall<'_> {
    fn remove_owner(self) -> Result<DriverDomain, DriverDomainError> {
        let mut cells = self
            .manager
            .cells
            .lock()
            .map_err(|_| DriverDomainError::RegistryPoisoned)?;
        let cell = cells
            .get(&self.id)
            .ok_or(DriverDomainError::NotFound(self.id))?;
        if self.operation != LifecycleOperation::Unload
            || cell.state != DriverDomainState::Unloaded
            || cell.cell_id.is_some()
            || cell.domain_id.is_some()
            || !cell.driver_handles.is_empty()
        {
            return Err(DriverDomainError::OwnerRetained { id: self.id });
        }
        let removed = cells
            .remove(&self.id)
            .ok_or(DriverDomainError::NotFound(self.id))?;
        drop(cells);
        Ok(removed)
    }
}

impl Drop for LifecycleCall<'_> {
    fn drop(&mut self) {
        match self.manager.cells.lock() {
            Ok(mut cells) => {
                if let Some(cell) = cells.get_mut(&self.id) {
                    assert_eq!(cell.active_call, Some(self.operation));
                    cell.active_call = None;
                }
            }
            Err(_) => log::error!(
                "lifecycle invocation {} retains its poisoned owner",
                self.id
            ),
        }
    }
}

// ============================================================================
// DriverDomain - 統合ドライバ隔離モデル
// ============================================================================

/// DriverDomain: Cell + Domain + Driver の統合抽象
///
/// 設計書 3.1: セル(Cell)モデルの完全な実装
/// - コードの分離（Cell/ELFロード）
/// - 実行時の分離（Domain/リソース管理）
/// - デバイスインターフェース（Driver/ライフサイクル）
/// - 障害分離（Proxy/PoisonLock/Exchange Heap）
pub struct DriverDomain {
    // === 識別情報 ===
    /// DriverCellの一意なID
    pub id: DriverDomainId,
    /// ドライバドメイン名
    pub name: String,

    // === コンポーネントID ===
    /// ロード済みセルID（ELFコード）
    pub cell_id: Option<CellId>,
    /// 実行時ドメインID（リソース管理）
    pub domain_id: Option<DomainId>,
    /// 登録されたドライバハンドル
    pub driver_handles: Vec<DriverHandle>,

    // === 状態管理 ===
    /// 現在の状態
    pub state: DriverDomainState,
    /// 前回の状態（遷移追跡用）
    previous_state: Option<DriverDomainState>,
    /// Independent of fault state: only the stack owner can release admission.
    active_call: Option<LifecycleOperation>,

    // === ポリシー・設定 ===
    /// 再起動ポリシー
    pub restart_policy: RestartPolicy,
    /// ドメイン優先度
    pub priority: DomainPriority,
    /// 要求ケイパビリティ
    pub capabilities: CapabilitySet,
    /// unsafeコードを許可するか
    pub allow_unsafe: bool,

    // === リソース管理 ===
    /// CPU使用率上限（%）
    pub cpu_limit_percent: u64,
    /// メモリ使用量上限（バイト）
    pub memory_limit_bytes: u64,
    /// I/O帯域上限（バイト/秒）
    pub io_bandwidth_limit: u64,

    // === 障害追跡 ===
    /// 障害履歴
    pub fault_history: Vec<FaultRecord>,
    /// 連続障害回数
    pub consecutive_faults: u32,

    // === ホットスワップ ===
    /// ホットスワップ状態
    pub hot_swap_state: HotSwapState,
    /// 検証猶予の期限（ティック）
    pub validation_deadline_tick: Option<u64>,
    /// 直近のヘルス失敗理由
    pub last_health_failure: Option<String>,

    // === 統計情報 ===
    /// 統計データ
    pub stats: DriverDomainStats,

    // === NUMAアフィニティ ===
    /// NUMAノード（任意）
    pub numa_node: Option<usize>,
    /// ABIドライバに渡すデバイスコンテキスト
    pub abi_driver_context: AbiDriverContext,

    /// 作成時刻（TSCティック）
    pub created_at: u64,
}

impl DriverDomain {
    /// 新しいDriverCellを作成
    pub fn new(id: DriverDomainId, name: String) -> Self {
        Self {
            id,
            name,
            cell_id: None,
            domain_id: None,
            driver_handles: Vec::new(),
            state: DriverDomainState::Created,
            previous_state: None,
            active_call: None,
            restart_policy: RestartPolicy::default(),
            priority: DomainPriority::Normal,
            capabilities: CapabilitySet::empty(),
            allow_unsafe: false,
            cpu_limit_percent: 100,
            memory_limit_bytes: 64 * 1024 * 1024, // 64MB デフォルト
            io_bandwidth_limit: 0,                // 0 = 制限なし
            fault_history: Vec::new(),
            consecutive_faults: 0,
            hot_swap_state: HotSwapState::Idle,
            validation_deadline_tick: None,
            last_health_failure: None,
            stats: DriverDomainStats::new(),
            numa_node: None,
            abi_driver_context: AbiDriverContext::new(),
            created_at: crate::task::current_tick(),
        }
    }

    /// 設定から作成
    pub fn from_config(id: DriverDomainId, config: &DriverDomainConfig) -> Self {
        Self::from_config_with_name(id, config, config.name.clone())
    }

    fn try_from_config(
        id: DriverDomainId,
        config: &DriverDomainConfig,
    ) -> Result<Self, DriverDomainError> {
        let mut name = String::new();
        name.try_reserve_exact(config.name.len())
            .map_err(|_| DriverDomainError::OutOfMemory)?;
        name.push_str(&config.name);
        Ok(Self::from_config_with_name(id, config, name))
    }

    fn from_config_with_name(
        id: DriverDomainId,
        config: &DriverDomainConfig,
        name: String,
    ) -> Self {
        let mut cell = Self::new(id, name);
        cell.restart_policy = config.restart_policy;
        cell.priority = config.priority;
        cell.capabilities = config.capabilities;
        cell.allow_unsafe = config.allow_unsafe;
        cell.cpu_limit_percent = config.cpu_limit_percent;
        cell.memory_limit_bytes = config.memory_limit_bytes;
        cell.io_bandwidth_limit = config.io_bandwidth_limit;
        cell.numa_node = config.numa_node;
        cell.abi_driver_context = config.abi_driver_context;
        cell
    }

    /// 状態を遷移
    fn transition_to(&mut self, new_state: DriverDomainState) {
        self.previous_state = Some(self.state);
        let old = self.state;
        self.state = new_state;
        log::info!(
            "[DriverDomain] {} state: {} -> {}\n",
            self.name,
            old,
            new_state
        );
    }

    /// CellIDを設定
    pub fn set_cell_id(&mut self, cell_id: CellId) {
        self.cell_id = Some(cell_id);
    }

    /// DomainIDを設定
    pub fn set_domain_id(&mut self, domain_id: DomainId) {
        self.domain_id = Some(domain_id);
    }

    /// DriverHandleを追加
    pub fn add_driver_handle(&mut self, handle: DriverHandle) {
        if !self.driver_handles.contains(&handle) {
            self.driver_handles.push(handle);
        }
    }

    /// DriverHandleを削除
    pub fn remove_driver_handle(&mut self, handle: DriverHandle) {
        self.driver_handles.retain(|h| *h != handle);
    }

    /// 障害回数をリセット（正常動作に復帰した場合）
    pub fn reset_fault_count(&mut self) {
        self.consecutive_faults = 0;
    }

    /// スナップショットを取得（軽量コピー）
    pub fn snapshot(&self) -> DriverDomainSnapshot {
        DriverDomainSnapshot {
            id: self.id,
            name: self.name.clone(),
            state: self.state,
            cell_id: self.cell_id,
            domain_id: self.domain_id,
            driver_count: self.driver_handles.len(),
            priority: self.priority,
            consecutive_faults: self.consecutive_faults,
            total_faults: self.fault_history.len(),
            restart_policy: self.restart_policy,
            cpu_limit_percent: self.cpu_limit_percent,
            memory_limit_bytes: self.memory_limit_bytes,
            numa_node: self.numa_node,
            created_at: self.created_at,
            stats: self.stats.clone(),
            hot_swap_state: self.hot_swap_state,
            validation_deadline_tick: self.validation_deadline_tick,
            last_health_failure: self.last_health_failure.clone(),
        }
    }
}

impl core::fmt::Debug for DriverDomain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DriverDomain")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("state", &self.state)
            .field("cell_id", &self.cell_id)
            .field("domain_id", &self.domain_id)
            .field("driver_handles", &self.driver_handles.len())
            .field("priority", &self.priority)
            .field("faults", &self.consecutive_faults)
            .field("pci_locator", &self.abi_driver_context.pci_locator)
            .finish()
    }
}

// ============================================================================
// DriverDomain Snapshot
// ============================================================================

/// DriverCellの軽量スナップショット（外部公開用）
#[derive(Debug, Clone)]
pub struct DriverDomainSnapshot {
    pub id: DriverDomainId,
    pub name: String,
    pub state: DriverDomainState,
    pub cell_id: Option<CellId>,
    pub domain_id: Option<DomainId>,
    pub driver_count: usize,
    pub priority: DomainPriority,
    pub consecutive_faults: u32,
    pub total_faults: usize,
    pub restart_policy: RestartPolicy,
    pub cpu_limit_percent: u64,
    pub memory_limit_bytes: u64,
    pub numa_node: Option<usize>,
    pub created_at: u64,
    pub stats: DriverDomainStats,
    pub hot_swap_state: HotSwapState,
    pub validation_deadline_tick: Option<u64>,
    pub last_health_failure: Option<String>,
}

// ============================================================================
// DriverDomainManager - グローバル管理
// ============================================================================

/// DriverCell管理システム
///
/// 全てのドライバドメインのライフサイクルを一元管理する。
/// PoisonLockにより、パニック時の安全性を保証する。
pub struct DriverDomainManager {
    /// 全DriverCellのマップ
    cells: PoisonLock<BTreeMap<DriverDomainId, DriverDomain>>,
    /// 次のID
    next_id: AtomicU64,
}

impl DriverDomainManager {
    /// 新しいManagerを作成
    pub const fn new() -> Self {
        Self {
            cells: PoisonLock::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
        }
    }

    /// 新しいIDを生成
    pub fn allocate_id(&self) -> DriverDomainId {
        DriverDomainId::new(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    /// DriverCellを登録
    pub fn register(&self, cell: DriverDomain) -> Result<DriverDomainId, DriverDomainError> {
        let id = cell.id;
        let mut cells = self.cells.lock().map_err(|_| {
            log::error!("[DriverDomainManager] Registry poisoned during register");
            DriverDomainError::RegistryPoisoned
        })?;

        if cells.contains_key(&id) {
            return Err(DriverDomainError::AlreadyExists(id));
        }

        log::info!("[DriverDomainManager] Registered: {} ({})\n", cell.name, id);
        cells.insert(id, cell);
        Ok(id)
    }

    /// DriverCellを取得（読み取り）
    pub fn with_cell<F, R>(&self, id: DriverDomainId, f: F) -> Result<R, DriverDomainError>
    where
        F: FnOnce(&DriverDomain) -> R,
    {
        let cells = self.cells.lock().map_err(|_| {
            log::error!("[DriverDomainManager] Registry poisoned during read");
            DriverDomainError::RegistryPoisoned
        })?;

        cells.get(&id).map(f).ok_or(DriverDomainError::NotFound(id))
    }

    /// DriverCellを変更
    pub fn with_cell_mut<F, R>(&self, id: DriverDomainId, f: F) -> Result<R, DriverDomainError>
    where
        F: FnOnce(&mut DriverDomain) -> R,
    {
        let mut cells = self.cells.lock().map_err(|_| {
            log::error!("[DriverDomainManager] Registry poisoned during write");
            DriverDomainError::RegistryPoisoned
        })?;

        cells
            .get_mut(&id)
            .map(f)
            .ok_or(DriverDomainError::NotFound(id))
    }

    fn reserve_call(
        &self,
        id: DriverDomainId,
        operation: LifecycleOperation,
    ) -> Result<LifecycleCall<'_>, DriverDomainError> {
        self.with_cell_mut(id, |cell| {
            if let Some(operation) = cell.active_call {
                return Err(DriverDomainError::LifecycleInProgress { id, operation });
            }
            cell.active_call = Some(operation);
            Ok(LifecycleCall {
                manager: self,
                id,
                operation,
            })
        })?
    }

    /// DriverCellを削除
    pub fn remove(&self, id: DriverDomainId) -> Result<DriverDomain, DriverDomainError> {
        let mut cells = self.cells.lock().map_err(|_| {
            log::error!("[DriverDomainManager] Registry poisoned during remove");
            DriverDomainError::RegistryPoisoned
        })?;

        let cell = cells.get(&id).ok_or(DriverDomainError::NotFound(id))?;
        if let Some(operation) = cell.active_call {
            return Err(DriverDomainError::LifecycleInProgress { id, operation });
        }
        if cell.cell_id.is_some() || cell.domain_id.is_some() || !cell.driver_handles.is_empty() {
            return Err(DriverDomainError::OwnerRetained { id });
        }
        cells.remove(&id).ok_or(DriverDomainError::NotFound(id))
    }

    // Snapshot each pass separately: an earlier pass can change which cells
    // need work. Only IDs cross the lock boundary; callers recheck live state.
    fn maintenance_ids(
        &self,
        pass: MaintenancePass,
    ) -> Result<Vec<DriverDomainId>, DriverDomainError> {
        let cells = self
            .cells
            .lock()
            .map_err(|_| DriverDomainError::RegistryPoisoned)?;
        let matching = cells.values().filter(|cell| match pass {
            MaintenancePass::Startup => cell.state == DriverDomainState::Starting,
            MaintenancePass::Restart => matches!(cell.state, DriverDomainState::Restarting(_)),
            MaintenancePass::Validation => matches!(
                cell.hot_swap_state,
                HotSwapState::Validating | HotSwapState::Switching | HotSwapState::Error
            ),
        });
        let count = matching.clone().count();
        let mut ids = Vec::new();
        if count != 0 {
            ids.try_reserve_exact(count)
                .map_err(|_| DriverDomainError::OutOfMemory)?;
            for cell in matching {
                ids.push(cell.id);
            }
        }
        Ok(ids)
    }

    /// 全DriverCellのスナップショットを取得
    pub fn list_snapshots(&self) -> Vec<DriverDomainSnapshot> {
        match self.cells.lock() {
            Ok(cells) => cells.values().map(|c| c.snapshot()).collect(),
            Err(_) => {
                log::error!("[DriverDomainManager] Registry poisoned (list_snapshots)");
                Vec::new()
            }
        }
    }

    /// 特定の状態のDriverCellを列挙
    pub fn cells_by_state(&self, state: DriverDomainState) -> Vec<DriverDomainId> {
        match self.cells.lock() {
            Ok(cells) => cells
                .iter()
                .filter(|(_, c)| c.state == state)
                .map(|(id, _)| *id)
                .collect(),
            Err(_) => {
                log::error!("[DriverDomainManager] Registry poisoned (cells_by_state)");
                Vec::new()
            }
        }
    }

    /// DomainIDからDriverCellを検索
    pub fn find_by_domain(&self, domain_id: DomainId) -> Option<DriverDomainId> {
        match self.cells.lock() {
            Ok(cells) => cells
                .iter()
                .find(|(_, c)| c.domain_id == Some(domain_id))
                .map(|(id, _)| *id),
            Err(_) => None,
        }
    }

    /// CellIDからDriverCellを検索
    pub fn find_by_cell(&self, cell_id: CellId) -> Option<DriverDomainId> {
        match self.cells.lock() {
            Ok(cells) => cells
                .iter()
                .find(|(_, c)| c.cell_id == Some(cell_id))
                .map(|(id, _)| *id),
            Err(_) => None,
        }
    }

    /// DriverHandleからDriverCellを検索
    pub fn find_by_driver_handle(&self, handle: DriverHandle) -> Option<DriverDomainId> {
        match self.cells.lock() {
            Ok(cells) => cells
                .iter()
                .find(|(_, c)| c.driver_handles.contains(&handle))
                .map(|(id, _)| *id),
            Err(_) => None,
        }
    }

    /// 名前からDriverCellを検索
    pub fn find_by_name(&self, name: &str) -> Option<DriverDomainId> {
        crate::io::log::early_print("[DCELL-MGR] find_by_name enter locked=");
        crate::io::log::early_print(if self.cells.is_locked() { "1" } else { "0" });
        crate::io::log::early_print("\n");
        match self.cells.lock() {
            Ok(cells) => {
                crate::io::log::early_print("[DCELL-MGR] find_by_name lock ok\n");
                for (id, c) in cells.iter() {
                    crate::io::log::early_print("[DCELL-MGR] candidate id=");
                    crate::io::log::early_print_hex(id.as_u64());
                    crate::io::log::early_print(" name_ptr=");
                    crate::io::log::early_print_hex(c.name.as_ptr() as usize as u64);
                    crate::io::log::early_print(" name_len=");
                    crate::io::log::early_print_hex(c.name.len() as u64);
                    crate::io::log::early_print("\n");
                    if c.name == name {
                        crate::io::log::early_print("[DCELL-MGR] find_by_name hit\n");
                        return Some(*id);
                    }
                }
                crate::io::log::early_print("[DCELL-MGR] find_by_name miss\n");
                None
            }
            Err(_) => None,
        }
    }

    /// 登録数を取得
    pub fn count(&self) -> usize {
        match self.cells.lock() {
            Ok(cells) => cells.len(),
            Err(_) => 0,
        }
    }

    /// 実行中のDriverCell数
    pub fn running_count(&self) -> usize {
        match self.cells.lock() {
            Ok(cells) => cells.values().filter(|c| c.state.is_running()).count(),
            Err(_) => 0,
        }
    }

    /// 障害発生中のDriverCell数
    pub fn faulted_count(&self) -> usize {
        match self.cells.lock() {
            Ok(cells) => cells
                .values()
                .filter(|c| c.state == DriverDomainState::Faulted)
                .count(),
            Err(_) => 0,
        }
    }
}

// ============================================================================
// Errors
// ============================================================================

/// DriverCell操作のエラー
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverDomainError {
    /// DriverCellが見つからない
    NotFound(DriverDomainId),
    /// 既に存在する
    AlreadyExists(DriverDomainId),
    /// 無効な状態遷移
    InvalidStateTransition {
        from: DriverDomainState,
        to: DriverDomainState,
    },
    /// レジストリが毒入れされた
    RegistryPoisoned,
    /// セルのロードに失敗
    LoadFailed(String),
    /// ドメインの作成に失敗
    DomainCreationFailed(String),
    /// Cell/domain creation already committed. Their live identities are
    /// retained for cleanup even if framework policy publication fails.
    PolicyAdmissionFailed {
        cause: crate::domain::DomainPolicyError,
        cell: CellId,
        domain: DomainId,
    },
    CodeAdmissionFailed {
        cause: crate::domain::DomainLifecycleError,
        cell: CellId,
        domain: DomainId,
    },
    /// ドライバの初期化に失敗
    DriverInitFailed(String),
    /// ドライバの停止に失敗
    DriverStopFailed(String),
    /// 再起動ポリシーで再起動回数を超過
    RestartLimitExceeded {
        max_retries: u32,
        current: u32,
    },
    /// ホットスワップ失敗
    HotSwapFailed(String),
    /// リソースクォータ超過
    QuotaExceeded(String),
    /// ケイパビリティ不足
    InsufficientCapabilities,
    /// Unfinished lifecycle operations retain the DriverDomain and loaded code.
    DomainLifecycle(crate::domain::DomainLifecycleError),
    CodeReclamation(crate::loader::LoadError),
    LiveUpdate(crate::loader::LiveUpdateError),
    DriverOperation(crate::driver_registry::DriverError),
    /// Startup is admitted; this existing domain and handle retain all resources.
    StartupPending {
        id: DriverDomainId,
        handle: DriverHandle,
    },
    RestartBackoff {
        not_before: fault::RestartDeadline,
    },
    LifecycleInProgress {
        id: DriverDomainId,
        operation: LifecycleOperation,
    },
    /// A loaded cell, runtime domain, or registered driver still needs shutdown.
    OwnerRetained {
        id: DriverDomainId,
    },
    OutOfMemory,
    /// アンロード時に依存関係がある
    HasDependents,
}

impl core::fmt::Display for DriverDomainError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotFound(id) => write!(f, "DriverDomain not found: {}", id),
            Self::AlreadyExists(id) => write!(f, "DriverDomain already exists: {}", id),
            Self::InvalidStateTransition { from, to } => {
                write!(f, "Invalid state transition: {} -> {}", from, to)
            }
            Self::RegistryPoisoned => write!(f, "DriverDomain registry poisoned"),
            Self::LoadFailed(msg) => write!(f, "Cell load failed: {}", msg),
            Self::DomainCreationFailed(msg) => write!(f, "Domain creation failed: {}", msg),
            Self::PolicyAdmissionFailed {
                cause,
                cell,
                domain,
            } => write!(
                f,
                "Policy admission failed after creating cell {} / domain {}: {}",
                cell.as_u64(),
                domain,
                cause
            ),
            Self::CodeAdmissionFailed {
                cause,
                cell,
                domain,
            } => write!(
                f,
                "Code admission failed with cell {} / domain {} retained: {}",
                cell.as_u64(),
                domain,
                cause
            ),
            Self::DriverInitFailed(msg) => write!(f, "Driver init failed: {}", msg),
            Self::DriverStopFailed(msg) => write!(f, "Driver stop failed: {}", msg),
            Self::RestartLimitExceeded {
                max_retries,
                current,
            } => {
                write!(
                    f,
                    "Restart limit exceeded: {}/{} retries",
                    current, max_retries
                )
            }
            Self::HotSwapFailed(msg) => write!(f, "Hot-swap failed: {}", msg),
            Self::QuotaExceeded(msg) => write!(f, "Quota exceeded: {}", msg),
            Self::InsufficientCapabilities => write!(f, "Insufficient capabilities"),
            Self::DomainLifecycle(error) => write!(f, "{error}"),
            Self::CodeReclamation(error) => write!(f, "{error}"),
            Self::LiveUpdate(error) => write!(f, "{error}"),
            Self::DriverOperation(error) => write!(f, "{error}"),
            Self::StartupPending { id, handle } => write!(
                f,
                "driver startup {id}/{} awaits completion",
                handle.index()
            ),
            Self::RestartBackoff { not_before } => write!(f, "restart awaits {not_before:?}"),
            Self::LifecycleInProgress { id, operation } => {
                write!(
                    f,
                    "driver domain {id} has an active {operation:?} invocation"
                )
            }
            Self::OwnerRetained { id } => write!(f, "driver domain {id} retains loaded resources"),
            Self::OutOfMemory => write!(f, "driver lifecycle allocation failed"),
            Self::HasDependents => write!(f, "Cell has active dependents"),
        }
    }
}

// ============================================================================
// Global Instance
// ============================================================================

/// グローバルDriverCellマネージャ
static DRIVER_DOMAIN_MANAGER: DriverDomainManager = DriverDomainManager::new();

/// グローバルマネージャへのアクセス
pub fn driver_domain_manager() -> &'static DriverDomainManager {
    &DRIVER_DOMAIN_MANAGER
}

/// DriverCellサブシステムを初期化
pub fn init() {
    log::info!("[DriverDomain] Subsystem initialized\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_api::abi::driver::{DriverContext as AbiDriverContext, PackedPciLocation};

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn from_config_preserves_abi_driver_context() {
        let locator = PackedPciLocation::new(0x1234, 0x56, 0x07, 0x01);
        let ctx = AbiDriverContext::for_pci(0xfeed_0000, 9, 0x8086, 0x100e, 0x0200_00, locator);
        let config = DriverDomainConfig::new("仮想NIC").with_abi_driver_context(ctx);

        let domain = DriverDomain::from_config(DriverDomainId::new(1), &config);
        let prepared = DriverDomain::try_from_config(DriverDomainId::new(2), &config)
            .expect("prepare driver domain");
        drop(config);

        assert_eq!(prepared.name, "仮想NIC");
        assert_eq!(prepared.name, domain.name);
        assert_eq!(prepared.id, DriverDomainId::new(2));
        assert_eq!(prepared.abi_driver_context.pci_location(), locator);

        assert_eq!(domain.abi_driver_context.device_address, 0xfeed_0000);
        assert_eq!(domain.abi_driver_context.irq, 9);
        assert_eq!(domain.abi_driver_context.pci_location(), locator);
    }
}

#[cfg(test)]
mod lifecycle_call_tests {
    use super::*;

    #[cfg(any(feature = "std", target_os = "linux"))]
    #[test]
    fn maintenance_ids_preserve_pass_membership_and_order() {
        use DriverDomainState::{Restarting, Running, Starting, Updating};
        use HotSwapState::{Error, Idle, Loading, Switching, Validating};

        let manager = DriverDomainManager::new();
        let id = DriverDomainId::new;
        let ids = |pass| manager.maintenance_ids(pass).unwrap();
        assert!(ids(MaintenancePass::Startup).is_empty());
        for (number, state, swap) in [
            (8, Starting, Idle),
            (7, Running, Error),
            (6, Restarting(RestartPhase::Removing), Idle),
            (5, Updating, Loading),
            (4, Updating, Switching),
            (3, Running, Validating),
            (2, Restarting(RestartPhase::Starting), Idle),
            (1, Starting, Idle),
        ] {
            let mut cell = DriverDomain::new(id(number), String::from("owner"));
            cell.state = state;
            cell.hot_swap_state = swap;
            manager.register(cell).unwrap();
        }
        let startups = ids(MaintenancePass::Startup);
        assert_eq!(ids(MaintenancePass::Restart), [id(2), id(6)]);
        assert_eq!(ids(MaintenancePass::Validation), [id(3), id(4), id(7)]);
        manager
            .with_cell_mut(id(1), |cell| cell.state = Running)
            .unwrap();
        assert_eq!(startups, [id(1), id(8)]);
        assert_eq!(ids(MaintenancePass::Startup), [id(8)]);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn fault_notification_keeps_the_active_invocation_reserved() {
        let manager = DriverDomainManager::new();
        let id = DriverDomainId::new(1);
        manager
            .register(DriverDomain::new(id, String::from("owner")))
            .unwrap();
        let call = manager.reserve_call(id, LifecycleOperation::Start).unwrap();
        manager
            .with_cell_mut(id, |cell| cell.transition_to(DriverDomainState::Faulted))
            .unwrap();
        assert!(matches!(
            manager.reserve_call(id, LifecycleOperation::Restart),
            Err(DriverDomainError::LifecycleInProgress {
                operation: LifecycleOperation::Start,
                ..
            })
        ));
        assert!(matches!(
            manager.remove(id),
            Err(DriverDomainError::LifecycleInProgress { .. })
        ));
        drop(call);
        let call = manager
            .reserve_call(id, LifecycleOperation::Restart)
            .unwrap();
        drop(call);
        drop(manager.remove(id).unwrap());
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn loaded_resources_cannot_be_removed_by_a_registry_observer() {
        let manager = DriverDomainManager::new();
        let id = DriverDomainId::new(2);
        let mut owner = DriverDomain::new(id, String::from("retained"));
        owner.cell_id = Some(CellId::from_u64(20));
        manager.register(owner).unwrap();
        assert!(matches!(
            manager.remove(id),
            Err(DriverDomainError::OwnerRetained { .. })
        ));
        assert_eq!(manager.count(), 1);
    }
}
