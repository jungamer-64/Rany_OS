// ============================================================================
// kernel/src/driver_domain/lifecycle.rs - DriverDomain ライフサイクル管理
// ============================================================================
//! Lifecycle calls reserve their DriverDomain before invoking foreign code.
//! A suspended call keeps that reservation. Stop, restart, update and unload
//! retain code, handles and partial progress until their owners acknowledge
//! completion; typed incomplete results can be retried without duplicate admission.
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::domain::DomainId;
use crate::domain::quota::DomainPriority;
use crate::driver_registry::{DriverError, DriverHandle, DriverOperation};
use crate::loader::CellId;
use crate::security::CapabilitySet;
use kernel_api::abi::driver::DriverContext as AbiDriverContext;
use kernel_api::driver::DriverState;

use super::fault::RestartPolicy;
use super::{
    DriverDomain, DriverDomainError, DriverDomainId, DriverDomainState, driver_domain_manager,
};

// ============================================================================
// Configuration
// ============================================================================

/// DriverCell作成時の設定
#[derive(Debug, Clone)]
pub struct DriverDomainConfig {
    /// ドライバドメイン名
    pub name: String,
    /// 再起動ポリシー
    pub restart_policy: RestartPolicy,
    /// 優先度
    pub priority: DomainPriority,
    /// ケイパビリティ
    pub capabilities: CapabilitySet,
    /// unsafeを許可するか
    pub allow_unsafe: bool,
    /// CPU使用率上限（%）
    pub cpu_limit_percent: u64,
    /// メモリ使用量上限（バイト）
    pub memory_limit_bytes: u64,
    /// I/O帯域上限（バイト/秒、0=無制限）
    pub io_bandwidth_limit: u64,
    /// NUMAノード（任意）
    pub numa_node: Option<usize>,
    /// ABIドライバに渡すデバイスコンテキスト
    pub abi_driver_context: AbiDriverContext,
}

impl DriverDomainConfig {
    /// デフォルト設定で作成
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            restart_policy: RestartPolicy::default(),
            priority: DomainPriority::Normal,
            capabilities: CapabilitySet::empty(),
            allow_unsafe: false,
            cpu_limit_percent: 100,
            memory_limit_bytes: 64 * 1024 * 1024,
            io_bandwidth_limit: 0,
            numa_node: None,
            abi_driver_context: AbiDriverContext::new(),
        }
    }

    /// 再起動ポリシーを設定
    pub fn with_restart_policy(mut self, policy: RestartPolicy) -> Self {
        self.restart_policy = policy;
        self
    }

    /// 優先度を設定
    pub fn with_priority(mut self, priority: DomainPriority) -> Self {
        self.priority = priority;
        self
    }

    /// ケイパビリティを設定
    pub fn with_capabilities(mut self, caps: CapabilitySet) -> Self {
        self.capabilities = caps;
        self
    }

    /// unsafeを許可
    pub fn with_unsafe_allowed(mut self) -> Self {
        self.allow_unsafe = true;
        self
    }

    /// CPUクォータを設定
    pub fn with_cpu_limit(mut self, percent: u64) -> Self {
        self.cpu_limit_percent = percent;
        self
    }

    /// メモリ上限を設定
    pub fn with_memory_limit(mut self, bytes: u64) -> Self {
        self.memory_limit_bytes = bytes;
        self
    }

    /// NUMAノードを設定
    pub fn with_numa_node(mut self, node: usize) -> Self {
        self.numa_node = Some(node);
        self
    }

    /// ABIドライバに渡すコンテキストを設定
    pub fn with_abi_driver_context(mut self, ctx: AbiDriverContext) -> Self {
        self.abi_driver_context = ctx;
        self
    }
}

// ============================================================================
// Lifecycle Operations
// ============================================================================

/// DriverCellを作成（設定から）
///
/// まだコードはロードされない。load()を呼ぶ必要がある。
pub fn create(config: &DriverDomainConfig) -> Result<DriverDomainId, DriverDomainError> {
    let manager = driver_domain_manager();
    let id = manager.allocate_id();

    // The issued ID is not reused if the name copy fails before registration.
    let cell = DriverDomain::try_from_config(id, config)?;
    manager.register(cell)?;
    super::stats::global_stats().on_created();

    log::info!(
        "[DriverDomain] Created: {} (id={}, priority={:?}, restart={:?})\n",
        config.name,
        id,
        config.priority,
        config.restart_policy
    );

    Ok(id)
}

/// Prepare both owned names before changing the cell state or mapping the image.
fn prepare_load_names(raw: &str) -> Result<(String, String), DriverDomainError> {
    const PREFIX: &str = "drv:";
    let domain_len = PREFIX
        .len()
        .checked_add(raw.len())
        .ok_or(DriverDomainError::OutOfMemory)?;
    let mut name = String::new();
    let mut domain_name = String::new();
    name.try_reserve_exact(raw.len())
        .map_err(|_| DriverDomainError::OutOfMemory)?;
    domain_name
        .try_reserve_exact(domain_len)
        .map_err(|_| DriverDomainError::OutOfMemory)?;
    name.push_str(raw);
    domain_name.push_str(PREFIX);
    domain_name.push_str(raw);
    Ok((name, domain_name))
}

/// DriverCellにドライバartifact（raw ELF / driver pack）をロード
///
/// 1. ドライバartifactをCellとしてロード（署名検証 + Type ID Check）
/// 2. 対応するDomainを作成
/// 3. リソースクォータを設定
/// 4. NUMAアフィニティを設定
///
/// # Errors
/// Rejects an unavailable owner or a domain that still has a registered
/// image. Failure after mapping can leave the image and domain owned by the
/// DriverCell for explicit unload.
pub fn load<'a>(
    id: DriverDomainId,
    artifact_data: impl Into<crate::loader::ArtifactBytes<'a>>,
) -> Result<(CellId, DomainId), DriverDomainError> {
    let manager = driver_domain_manager();
    let _invocation = manager.reserve_call(id, super::LifecycleOperation::Load)?;
    let (name, domain_name, allow_unsafe) = manager.with_cell_mut(id, |cell| {
        if cell.state != DriverDomainState::Created && cell.state != DriverDomainState::Stopped {
            return Err(DriverDomainError::InvalidStateTransition {
                from: cell.state,
                to: DriverDomainState::Loading,
            });
        }
        if cell.cell_id.is_some() || cell.domain_id.is_some() || !cell.driver_handles.is_empty() {
            return Err(DriverDomainError::OwnerRetained { id });
        }
        let (name, domain_name) = prepare_load_names(&cell.name)?;
        cell.transition_to(DriverDomainState::Loading);
        Ok((name, domain_name, cell.allow_unsafe))
    })??;

    // 1. ドライバartifactをCellとしてロード
    let cell_id = match crate::loader::load_driver_artifact_cell(&name, artifact_data, allow_unsafe)
    {
        Ok(cid) => cid,
        Err(e) => {
            let msg = format!("{}", e);
            manager
                .with_cell_mut(id, |cell| {
                    cell.transition_to(DriverDomainState::Faulted);
                })
                .ok();
            return Err(DriverDomainError::LoadFailed(msg));
        }
    };

    manager.with_cell_mut(id, |cell| cell.set_cell_id(cell_id))?;

    // 2. 対応するDomainを作成
    let domain_id = match crate::domain::create_domain(domain_name) {
        Ok(did) => did,
        Err(e) => {
            // The failed admission retains its mapped cell for explicit unload.
            let msg = format!("{}", e);
            manager
                .with_cell_mut(id, |cell| {
                    cell.transition_to(DriverDomainState::Faulted);
                })
                .ok();
            return Err(DriverDomainError::DomainCreationFailed(msg));
        }
    };

    manager.with_cell_mut(id, |cell| cell.set_domain_id(domain_id))?;
    if let Err(cause) = crate::domain::registry::bind_code_generation(domain_id, cell_id) {
        manager.with_cell_mut(id, |cell| cell.transition_to(DriverDomainState::Faulted))?;
        return Err(DriverDomainError::CodeAdmissionFailed {
            cause,
            cell: cell_id,
            domain: domain_id,
        });
    }

    // 3. DriverCell設定をDomainへ反映（メタデータ + セキュリティ）
    let (numa_node, caps, priority, cpu_limit, mem_limit, io_limit) =
        manager.with_cell(id, |cell| {
            (
                cell.numa_node,
                cell.capabilities,
                cell.priority,
                cell.cpu_limit_percent,
                cell.memory_limit_bytes,
                cell.io_bandwidth_limit,
            )
        })?;

    // Publish the resource owners before fallible policy admission. Failure
    // leaves a tracked faulted cell instead of an apparently loaded domain.
    manager
        .with_cell_mut(id, |cell| {
            cell.set_cell_id(cell_id);
            cell.set_domain_id(domain_id);
        })
        .map_err(|_| DriverDomainError::PolicyAdmissionFailed {
            cause: crate::domain::DomainPolicyError::RegistryUnavailable,
            cell: cell_id,
            domain: domain_id,
        })?;
    let policy = crate::domain::set_domain_capabilities(domain_id, caps)
        .and_then(|()| crate::domain::set_domain_priority(domain_id, priority))
        .and_then(|()| {
            crate::domain::set_domain_resource_limits(domain_id, cpu_limit, mem_limit, io_limit)
        });
    if let Err(cause) = policy {
        if let Err(error) = manager.with_cell_mut(id, |cell| {
            cell.transition_to(DriverDomainState::Faulted);
        }) {
            log::error!("Driver cell {} fault publication failed: {}", id, error);
        }
        return Err(DriverDomainError::PolicyAdmissionFailed {
            cause,
            cell: cell_id,
            domain: domain_id,
        });
    }

    // 4. NUMAアフィニティを設定
    if let Some(node) = numa_node {
        crate::domain::set_domain_numa(domain_id, node);
    }

    // 5. DriverCellに紐付け
    manager.with_cell_mut(id, |cell| {
        cell.set_cell_id(cell_id);
        cell.set_domain_id(domain_id);
        cell.transition_to(DriverDomainState::Loaded);
        cell.stats.record_load();
    })?;

    log::info!(
        "[DriverDomain] Loaded: {} (cell={:?}, domain={})\n",
        name,
        cell_id.as_u64(),
        domain_id
    );

    Ok((cell_id, domain_id))
}

/// DriverCellのドライバを登録・開始
///
/// 1. CellからドライバエントリをDriverRegistryに登録
/// 2. ドライバをprobe
/// 3. ドライバをstart
/// 4. DomainをRunning状態に遷移
///
/// A pending startup retains its handle; each retry reserves a new invocation.
pub fn start(id: DriverDomainId) -> Result<Vec<DriverHandle>, DriverDomainError> {
    start_inner(id, StartOrigin::Explicit)
}

enum StartOrigin {
    Explicit,
    Maintenance,
}

impl StartOrigin {
    fn admits(self, state: DriverDomainState) -> Result<bool, DriverDomainError> {
        use DriverDomainState::{Loaded, Starting, Stopped};

        match (self, state) {
            (Self::Maintenance, live) => Ok(live == Starting),
            (Self::Explicit, Loaded | Stopped | Starting) => Ok(true),
            (Self::Explicit, from) => {
                Err(DriverDomainError::InvalidStateTransition { from, to: Starting })
            }
        }
    }
}

fn start_inner(
    id: DriverDomainId,
    origin: StartOrigin,
) -> Result<Vec<DriverHandle>, DriverDomainError> {
    let manager = driver_domain_manager();
    let _invocation = manager.reserve_call(id, super::LifecycleOperation::Start)?;
    let mut result = Vec::new();
    result
        .try_reserve_exact(1)
        .map_err(|_| DriverDomainError::OutOfMemory)?;
    let Some((cell_id, context, owner, retained)) = manager.with_cell_mut(id, |cell| {
        // A maintenance snapshot grants no authority to begin a fresh startup.
        if !origin.admits(cell.state)? {
            return Ok(None);
        }
        let cell_id = cell
            .cell_id
            .ok_or_else(|| DriverDomainError::LoadFailed("Cell not loaded".into()))?;
        let owner = cell.domain_id.ok_or_else(|| {
            DriverDomainError::DomainCreationFailed(
                "Driver domain authority not established".into(),
            )
        })?;
        let retained = cell.driver_handles.first().copied();
        if retained.is_none() {
            cell.driver_handles
                .try_reserve(1)
                .map_err(|_| DriverDomainError::OutOfMemory)?;
        }
        crate::domain::resume_domain(owner).map_err(DriverDomainError::DomainLifecycle)?;
        cell.transition_to(DriverDomainState::Starting);
        Ok(Some((cell_id, cell.abi_driver_context, owner, retained)))
    })??
    else {
        return Ok(result);
    };
    let handle = match retained {
        Some(handle) => handle,
        None => {
            let handle =
                crate::loader::register_driver_from_cell_with_context(cell_id, context, owner)
                    .map_err(DriverDomainError::CodeReclamation)?;
            // The reserved capacity and invocation keep publication infallible.
            // Even a concurrent fault must retain the newly registered owner.
            manager.with_cell_mut(id, |cell| cell.driver_handles.push(handle))?;
            handle
        }
    };
    manager.with_cell(id, |cell| {
        if cell.state == DriverDomainState::Starting {
            Ok(())
        } else {
            Err(DriverDomainError::InvalidStateTransition {
                from: cell.state,
                to: DriverDomainState::Running,
            })
        }
    })??;
    match crate::driver_registry::driver_registry().probe_and_start(handle) {
        Ok(()) => {}
        Err(crate::driver_registry::DriverError::Busy { .. }) => {
            return Err(DriverDomainError::StartupPending { id, handle });
        }
        Err(cause) => {
            manager.with_cell_mut(id, |cell| {
                if cell.state == DriverDomainState::Starting {
                    cell.transition_to(DriverDomainState::Faulted);
                }
            })?;
            return Err(DriverDomainError::DriverOperation(cause));
        }
    }
    manager.with_cell_mut(id, |cell| {
        if cell.state != DriverDomainState::Starting {
            return Err(DriverDomainError::InvalidStateTransition {
                from: cell.state,
                to: DriverDomainState::Running,
            });
        }
        // Lock order is driver-domain registry, then runtime-domain registry.
        // This transition has no foreign callbacks or task selection.
        match crate::domain::get_domain_state(owner) {
            Some(crate::domain::DomainState::Initializing) => {
                crate::domain::start_domain(owner).map_err(DriverDomainError::DomainLifecycle)?;
            }
            Some(crate::domain::DomainState::Running) => {}
            Some(state) => {
                return Err(DriverDomainError::DomainLifecycle(
                    crate::domain::DomainLifecycleError::InvalidState(state),
                ));
            }
            None => {
                return Err(DriverDomainError::DomainLifecycle(
                    crate::domain::DomainLifecycleError::NotFound,
                ));
            }
        }
        cell.transition_to(DriverDomainState::Running);
        cell.reset_fault_count();
        cell.stats.record_start();
        Ok(())
    })??;
    result.push(handle);
    Ok(result)
}

// Startup resumes the first handle; restart removal erases each acknowledged
// handle, leaving the first outstanding removal at the head.
fn stop_owner(
    phase: DriverDomainState,
    handles: &[DriverHandle],
) -> Option<(DriverDomainState, DriverHandle)> {
    use super::RestartPhase;
    match phase {
        DriverDomainState::Starting
        | DriverDomainState::Restarting(RestartPhase::Starting | RestartPhase::Removing) => {
            Some((phase, *handles.first()?))
        }
        _ => None,
    }
}

fn stop_preflight(
    phase: DriverDomainState,
    handles: &[DriverHandle],
    observed: Option<(DriverDomainState, DriverHandle, DriverState)>,
) -> Result<(), DriverDomainError> {
    let Some((owner_phase, handle, state)) = observed else {
        return Ok(());
    };
    let pending = match owner_phase {
        DriverDomainState::Restarting(super::RestartPhase::Removing) => {
            state == DriverState::Removing
        }
        _ => matches!(state, DriverState::Probing | DriverState::Starting),
    };
    if pending && stop_owner(phase, handles) == Some((owner_phase, handle)) {
        return Err(DriverDomainError::DriverOperation(DriverError::Busy {
            operation: DriverOperation::Stop,
        }));
    }
    Ok(())
}

/// DriverCellを停止
///
/// 1. 全ドライバをstop
/// 2. DomainをStopped状態に
/// 3. DriverCellをStopped状態に
///
/// Busy(Stop) leaves a pending startup or restart removal with its current
/// owner to collect the result. The caller must retry stop.
pub fn stop(id: DriverDomainId) -> Result<(), DriverDomainError> {
    let manager = driver_domain_manager();
    let _invocation = manager.reserve_call(id, super::LifecycleOperation::Stop)?;
    let registry = crate::driver_registry::driver_registry();

    // Release the cell lock before consulting the driver registry. A fault can
    // still change the cell phase while the stop invocation is reserved.
    let observed = manager
        .with_cell(id, |cell| stop_owner(cell.state, &cell.driver_handles))?
        .and_then(|(phase, handle)| registry.state(handle).map(|state| (phase, handle, state)));

    // 状態チェック
    let (driver_handles, domain_id) = manager.with_cell_mut(id, |cell| {
        if !cell.state.can_stop() {
            return Err(DriverDomainError::InvalidStateTransition {
                from: cell.state,
                to: DriverDomainState::Stopping,
            });
        }
        stop_preflight(cell.state, &cell.driver_handles, observed)?;
        let handles = handle_snapshot(&cell.driver_handles)?;
        cell.transition_to(DriverDomainState::Stopping);
        Ok((handles, cell.domain_id))
    })??;

    if let Some(domain) = domain_id {
        match crate::domain::stop_domain(domain).map_err(DriverDomainError::DomainLifecycle)? {
            crate::domain::DomainStopOutcome::Complete => {}
            pending => {
                return Err(DriverDomainError::DomainLifecycle(
                    crate::domain::DomainLifecycleError::Busy(pending),
                ));
            }
        }
    }
    for handle in &driver_handles {
        if !matches!(
            registry.state(*handle),
            Some(
                kernel_api::driver::DriverState::Stopped | kernel_api::driver::DriverState::Removed
            )
        ) {
            registry
                .stop(*handle)
                .map_err(DriverDomainError::DriverOperation)?;
        }
    }

    // Stopped状態に遷移
    manager.with_cell_mut(id, |cell| {
        cell.transition_to(DriverDomainState::Stopped);
        cell.stats.record_stop();
    })?;

    let name = manager.with_cell(id, |cell| cell.name.clone())?;
    log::info!("[DriverDomain] Stopped: {}\n", name);

    Ok(())
}

pub(super) fn handle_snapshot(
    source: &[DriverHandle],
) -> Result<Vec<DriverHandle>, DriverDomainError> {
    let mut handles = Vec::new();
    handles
        .try_reserve_exact(source.len())
        .map_err(|_| DriverDomainError::OutOfMemory)?;
    handles.extend_from_slice(source);
    Ok(handles)
}

// Keep the live owner intact until each individual unload is acknowledged.
fn unload_snapshot(
    cell: &DriverDomain,
) -> Result<(Vec<DriverHandle>, Option<CellId>, Option<DomainId>), DriverDomainError> {
    let handles = handle_snapshot(&cell.driver_handles)?;
    Ok((handles, cell.cell_id, cell.domain_id))
}

/// DriverCellを完全にアンロード
///
/// 1. ドライバをstop（必要なら）
/// 2. ドライバをunregister
/// 3. Cellをアンロード（Epoch-based Reclamation）
/// 4. Domainを終了
/// 5. DriverDomainManagerから削除
pub fn unload(id: DriverDomainId) -> Result<(), DriverDomainError> {
    let manager = driver_domain_manager();

    // まず停止（Running/Starting/Faultedなら）
    let state = manager.with_cell(id, |cell| cell.state)?;
    if state.can_stop() {
        stop(id)?;
    }
    let invocation = manager.reserve_call(id, super::LifecycleOperation::Unload)?;
    manager.with_cell(id, |cell| {
        if !matches!(
            cell.state,
            DriverDomainState::Created
                | DriverDomainState::Loaded
                | DriverDomainState::Stopped
                | DriverDomainState::Unloaded
        ) {
            return Err(DriverDomainError::InvalidStateTransition {
                from: cell.state,
                to: DriverDomainState::Unloaded,
            });
        }
        Ok(())
    })??;

    let (driver_handles, cell_id, domain_id) = manager.with_cell(id, unload_snapshot)??;

    // Remove each successfully retired handle from the owner before retry.
    for handle in &driver_handles {
        crate::loader::unload_driver(*handle).map_err(DriverDomainError::CodeReclamation)?;
        manager.with_cell_mut(id, |cell| {
            cell.driver_handles.retain(|current| current != handle)
        })?;
    }
    // Future destruction runs while the old code remains mapped.
    if let Some(domain) = domain_id {
        crate::domain::terminate_domain(domain).map_err(DriverDomainError::DomainLifecycle)?;
    }
    if let Some(cell) = cell_id {
        crate::loader::unload_cell(cell).map_err(DriverDomainError::CodeReclamation)?;
    }

    // ManagerからDriverCellを削除
    manager.with_cell_mut(id, |cell| {
        cell.cell_id = None;
        cell.domain_id = None;
        cell.transition_to(DriverDomainState::Unloaded);
    })?;
    let name = invocation.remove_owner()?.name;
    super::stats::global_stats().on_unloaded();

    log::info!("[DriverDomain] Unloaded: {} (id={})\n", name, id);

    Ok(())
}

/// ELFデータからDriverCellを作成し、ロード→開始まで一括で行う
///
/// 最も一般的な使用パターン。設定に基づいてドライバドメインを
/// 完全にセットアップする。
///
/// # Errors
/// A load error can retain the DriverCell if the image cannot be removed.
/// StartupPending and start errors may retain registered hardware and the
/// DriverCell's shutdown authority.
pub fn create_and_start<'a>(
    config: &DriverDomainConfig,
    artifact_data: impl Into<crate::loader::ArtifactBytes<'a>>,
) -> Result<(DriverDomainId, Vec<DriverHandle>), DriverDomainError> {
    // 1. 作成
    let id = create(config)?;

    // 2. ロード
    if let Err(e) = load(id, artifact_data) {
        // ロールバック
        if let Err(cause) = driver_domain_manager().remove(id) {
            log::warn!("failed load {id} retains its lifecycle owner: {cause}");
        }
        return Err(e);
    }

    // 3. 開始
    match start(id) {
        Ok(handles) => Ok((id, handles)),
        Err(error @ DriverDomainError::StartupPending { .. }) => Err(error),
        Err(error) => {
            // Startup may already have published hardware state. Its owner and
            // claim remain registered until explicit shutdown acknowledges it.
            Err(error)
        }
    }
}

/// よく使うデフォルト設定で DriverDomain を作成して開始する簡易API
///
/// # Errors
/// Propagates creation, loader and startup failures from the default policy.
/// A pending startup may already own hardware and requires reconciliation
/// through the returned startup identity.
pub fn create_and_start_default<'a>(
    name: &str,
    artifact_data: impl Into<crate::loader::ArtifactBytes<'a>>,
    allow_unsafe: bool,
) -> Result<(DriverDomainId, Vec<DriverHandle>), DriverDomainError> {
    let mut config = DriverDomainConfig::new(name)
        .with_restart_policy(RestartPolicy::on_panic(3, 100))
        .with_capabilities(CapabilitySet::empty());
    if allow_unsafe {
        config = config.with_unsafe_allowed();
    }
    create_and_start(&config, artifact_data)
}

/// 全DriverCellを停止
pub fn stop_all() {
    let manager = driver_domain_manager();
    let running = manager.cells_by_state(DriverDomainState::Running);

    for id in running {
        if let Err(e) = stop(id) {
            log::warn!("[DriverDomain] Failed to stop {}: {}\n", id, e);
        }
    }
}

/// 全DriverCellをアンロード
pub fn unload_all() {
    let manager = driver_domain_manager();
    let snapshots = manager.list_snapshots();

    for snap in snapshots {
        if snap.state != DriverDomainState::Unloaded
            && let Err(e) = unload(snap.id)
        {
            log::warn!("[DriverDomain] Failed to unload {}: {}\n", snap.id, e);
        }
    }
}

/// Collect lifecycle completions in ordinary service-host execution. Callback
/// work runs outside the DriverDomain registry; Busy preserves its owner.
pub(crate) fn progress_startups() {
    let manager = driver_domain_manager();
    let ids = match manager.maintenance_ids(super::MaintenancePass::Startup) {
        Ok(ids) => ids,
        Err(cause) => {
            log::error!("driver startup snapshot deferred: {cause}");
            return;
        }
    };
    for id in ids {
        match start_inner(id, StartOrigin::Maintenance) {
            Ok(_)
            | Err(
                DriverDomainError::StartupPending { .. }
                | DriverDomainError::LifecycleInProgress { .. },
            ) => {}
            Err(cause) => {
                log::error!("driver startup {id} failed with its owner retained: {cause}")
            }
        }
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn startup_maintenance_only_resumes_a_live_starting_owner() {
    use DriverDomainState as State;

    for state in [State::Loaded, State::Stopped, State::Starting] {
        assert!(StartOrigin::Explicit.admits(state).unwrap());
        assert_eq!(
            StartOrigin::Maintenance.admits(state).unwrap(),
            state == State::Starting
        );
    }
    for state in [
        State::Created,
        State::Loading,
        State::Running,
        State::Stopping,
        State::Faulted,
        State::Restarting(super::RestartPhase::Starting),
        State::Updating,
        State::Unloaded,
    ] {
        assert!(!StartOrigin::Maintenance.admits(state).unwrap());
        assert!(matches!(
            StartOrigin::Explicit.admits(state),
            Err(DriverDomainError::InvalidStateTransition {
                from,
                to: State::Starting,
            }) if from == state
        ));
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn load_names_preserve_utf8_and_prepend_domain_prefix() {
    for (raw, expected, bytes) in [
        ("", "drv:", 0),
        ("nvme0", "drv:nvme0", 5),
        ("仮想ネットワーク", "drv:仮想ネットワーク", 24),
        ("drv:仮想", "drv:drv:仮想", 10),
    ] {
        let (name, domain_name) = prepare_load_names(raw).unwrap();
        assert_eq!(name, raw);
        assert_eq!(domain_name, expected);
        assert_eq!((name.len(), domain_name.len()), (bytes, bytes + 4));
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn unload_snapshot_preserves_owner_ids_name_and_handle_order() {
    let mut owner = DriverDomain::new(DriverDomainId::new(17), String::from("仮想NIC"));
    let (empty, cell, domain) = unload_snapshot(&owner).unwrap();
    assert!(empty.is_empty());
    assert_eq!((cell, domain), (None, None));

    let expected = [8, 2, 5].map(DriverHandle::from_index);
    owner.cell_id = Some(CellId::from_u64(41));
    owner.domain_id = Some(DomainId::new(53));
    owner.driver_handles.extend_from_slice(&expected);
    let (handles, cell, domain) = unload_snapshot(&owner).unwrap();
    assert_eq!((cell, domain), (owner.cell_id, owner.domain_id));
    assert_eq!(owner.name, "仮想NIC");
    assert_eq!(owner.driver_handles, expected);
    owner.driver_handles.remove(0);
    assert_eq!(handles, expected);
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn stop_preflight_preserves_uncollected_startup_owners() {
    let handle = DriverHandle::from_index(3);
    let other = DriverHandle::from_index(4);
    let starting = DriverDomainState::Starting;
    let restarting = DriverDomainState::Restarting(super::RestartPhase::Starting);
    assert_eq!(stop_owner(DriverDomainState::Faulted, &[handle]), None);
    for (phase, changed) in [(starting, restarting), (restarting, starting)] {
        assert_eq!(stop_owner(phase, &[handle, other]), Some((phase, handle)));
        assert_eq!(stop_owner(phase, &[]), None);
        for state in [DriverState::Probing, DriverState::Starting] {
            let observed = Some((phase, handle, state));
            assert!(matches!(
                stop_preflight(phase, &[handle], observed),
                Err(DriverDomainError::DriverOperation(DriverError::Busy {
                    operation: DriverOperation::Stop
                }))
            ));
            assert!(stop_preflight(phase, &[other, handle], observed).is_ok());
            assert!(stop_preflight(changed, &[handle], observed).is_ok());
            assert!(stop_preflight(DriverDomainState::Faulted, &[handle], observed).is_ok());
        }
        for state in [
            DriverState::Running,
            DriverState::Error,
            DriverState::Removing,
        ] {
            assert!(stop_preflight(phase, &[handle], Some((phase, handle, state))).is_ok());
        }
        assert!(stop_preflight(phase, &[handle], None).is_ok());
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn stop_preflight_preserves_pending_restart_removal() {
    let handle = DriverHandle::from_index(3);
    let other = DriverHandle::from_index(4);
    let phase = DriverDomainState::Restarting(super::RestartPhase::Removing);
    let observed = Some((phase, handle, DriverState::Removing));
    assert_eq!(stop_owner(phase, &[handle, other]), Some((phase, handle)));
    assert!(matches!(
        stop_preflight(phase, &[handle, other], observed),
        Err(DriverDomainError::DriverOperation(DriverError::Busy {
            operation: DriverOperation::Stop
        }))
    ));
    assert!(stop_preflight(phase, &[other, handle], observed).is_ok());
    assert!(stop_preflight(DriverDomainState::Faulted, &[handle], observed).is_ok());
    for state in [
        DriverState::Probing,
        DriverState::Starting,
        DriverState::Stopped,
    ] {
        assert!(stop_preflight(phase, &[handle], Some((phase, handle, state))).is_ok());
    }
}
