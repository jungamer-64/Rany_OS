// ============================================================================
// kernel/src/driver_domain/hot_swap.rs - DriverDomain ホットスワップ
// ============================================================================
//! # ドライバドメインのホットスワップ（ライブアップデート）
//!
//! 設計書 3.5: リアルタイムアップデート
//! 設計書 3.5.1: セルのホットスワップ
//! 設計書 3.5.3: Epoch-based Reclamation
//!
//! ## ホットスワップフロー
//!
//! ```text
//! 1. 新ELFをロード（旧セルは維持）
//! 2. LiveUpdateManager経由でアップデート実行
//!    a. グローバルエポックをインクリメント
//!    b. 新ドライバを旧ドライバのハンドルに差し替え
//!    c. 中断スタック・Future・ドライバが保持する旧コード lease の解消を確認
//! 3. 旧セルのメモリを安全に解放
//! 4. DriverCellのメタデータを更新
//! ```
use alloc::format;
use alloc::string::String;

use crate::loader::CellId;

use super::{
    DriverDomainError, DriverDomainId, DriverDomainSnapshot, DriverDomainState,
    driver_domain_manager,
};

// ============================================================================
// Hot Swap State
// ============================================================================

/// ホットスワップの状態
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotSwapState {
    /// アイドル（スワップ中ではない）
    Idle,
    /// 新バージョンのロード中
    Loading,
    /// 切り替え中
    Switching,
    /// 検証中（新バージョンの動作確認）
    Validating,
    /// 完了
    Complete,
    /// エラー（ロールバック済みまたは要ロールバック）
    Error,
}

impl core::fmt::Display for HotSwapState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Idle => write!(f, "Idle"),
            Self::Loading => write!(f, "Loading"),
            Self::Switching => write!(f, "Switching"),
            Self::Validating => write!(f, "Validating"),
            Self::Complete => write!(f, "Complete"),
            Self::Error => write!(f, "Error"),
        }
    }
}

// ============================================================================
// Hot Swap Result
// ============================================================================

/// ホットスワップの結果
#[derive(Debug, Clone)]
pub struct HotSwapResult {
    /// 旧CellID
    pub old_cell_id: CellId,
    /// 新CellID
    pub new_cell_id: CellId,
    /// スワップにかかった時間（ティック）
    pub duration_ticks: u64,
    /// ロールバックが必要かどうか
    pub needs_rollback: bool,
}

#[derive(Debug, Clone)]
pub struct CellHealthStatus {
    pub driver_domain_id: DriverDomainId,
    pub loader_cell_id: Option<CellId>,
    pub state: DriverDomainState,
    pub hot_swap_state: HotSwapState,
    pub validation_deadline_tick: Option<u64>,
    pub health_failed: bool,
    pub last_health_failure: Option<String>,
}

// ============================================================================
// Hot Swap Operations
// ============================================================================

/// DriverCellのホットスワップを実行
///
/// 新しいELFバイナリでドライバを置換する。
/// Epoch-based Reclamationにより、旧コードへの参照が安全に消えるまで
/// メモリは解放されない。
///
/// # Arguments
/// - `id`: DriverCellのID
/// - `new_elf_data`: 新しいELFバイナリ
///
/// # Returns
/// 成功時は `HotSwapResult` を返す
///
/// # Errors
/// Only a running domain with a loaded Cell can enter an update. Loader and
/// switch errors preserve the current generation or a pending switch owner
/// that must be reconciled before requesting another update.
pub fn hot_swap<'a>(
    id: DriverDomainId,
    new_elf_data: impl Into<crate::loader::ArtifactBytes<'a>>,
) -> Result<HotSwapResult, DriverDomainError> {
    let manager = driver_domain_manager();
    let _invocation = manager.reserve_call(id, super::LifecycleOperation::Update)?;
    let start_tick = crate::task::current_tick();

    // 状態チェック: Runningのみホットスワップ可能
    let old_cell_id = manager.with_cell(id, |cell| {
        if cell.state != DriverDomainState::Running {
            return Err(DriverDomainError::InvalidStateTransition {
                from: cell.state,
                to: DriverDomainState::Updating,
            });
        }
        cell.cell_id
            .ok_or(DriverDomainError::LoadFailed("No cell loaded".into()))
    })??;

    // Updating状態に遷移
    manager.with_cell_mut(id, |cell| {
        cell.transition_to(DriverDomainState::Updating);
        cell.hot_swap_state = HotSwapState::Loading;
    })?;

    let name = manager.with_cell(id, |cell| cell.name.clone())?;
    log::info!(
        "[DriverDomain] Hot-swap starting for '{}' (old cell={:?})\n",
        name,
        old_cell_id.as_u64()
    );

    // LiveUpdateManagerを使用してアップデート実行
    let live_update = crate::loader::live_update_manager();

    manager.with_cell_mut(id, |cell| {
        cell.hot_swap_state = HotSwapState::Switching;
    })?;

    match live_update.perform_update(old_cell_id.as_u64(), new_elf_data) {
        Ok(new_cell_id_u64) => {
            let new_cell_id = CellId::from_u64(new_cell_id_u64);
            let duration = crate::task::current_tick().saturating_sub(start_tick);

            // DriverCellのメタデータを更新
            manager.with_cell_mut(id, |cell| {
                cell.cell_id = Some(new_cell_id);
                cell.hot_swap_state = HotSwapState::Validating;
                cell.validation_deadline_tick = crate::loader::live_update::live_update_manager()
                    .pending_status(new_cell_id.as_u64())
                    .and_then(|s| s.deadline_tick);
                cell.last_health_failure = None;
            })?;

            // Running状態に復帰
            manager.with_cell_mut(id, |cell| {
                cell.transition_to(DriverDomainState::Running);
                cell.hot_swap_state = HotSwapState::Validating;
                cell.stats.record_hot_swap();
            })?;
            super::stats::global_stats().on_hot_swap();

            log::info!(
                "[DriverDomain] Hot-swap activated for '{}': cell {:?} -> {:?} ({}ms); entered validation\n",
                name,
                old_cell_id.as_u64(),
                new_cell_id_u64,
                duration
            );

            Ok(HotSwapResult {
                old_cell_id,
                new_cell_id,
                duration_ticks: duration,
                needs_rollback: true,
            })
        }
        Err(e) => {
            if let Some(pending) = live_update.pending_status(old_cell_id.as_u64()) {
                manager.with_cell_mut(id, |cell| {
                    cell.hot_swap_state = if pending.health_failed {
                        HotSwapState::Error
                    } else {
                        HotSwapState::Switching
                    };
                    cell.validation_deadline_tick = pending.deadline_tick;
                    if pending.health_failed {
                        cell.last_health_failure = Some(format!("{e}"));
                    }
                })?;
                return Err(DriverDomainError::LiveUpdate(e));
            }
            let msg = format!("LiveUpdate failed: {}", e);
            log::error!("[DriverDomain] Hot-swap failed for '{}': {}\n", name, msg);

            // ロールバック: 元のRunning状態に復帰
            manager.with_cell_mut(id, |cell| {
                cell.hot_swap_state = HotSwapState::Error;
                cell.validation_deadline_tick = None;
                cell.transition_to(DriverDomainState::Running);
            })?;

            Err(DriverDomainError::LiveUpdate(e))
        }
    }
}

/// ホットスワップをロールバック
///
/// 検証フェーズで問題が発見された場合に呼び出す。
/// LiveUpdateManagerのrollback()を使用して旧バージョンに復帰する。
pub fn rollback(id: DriverDomainId) -> Result<(), DriverDomainError> {
    let manager = driver_domain_manager();
    let invocation = manager.reserve_call(id, super::LifecycleOperation::ResolveUpdate)?;
    rollback_owned(&invocation)
}

fn rollback_owned(invocation: &super::LifecycleCall<'_>) -> Result<(), DriverDomainError> {
    let manager = invocation.manager;
    let id = invocation.id;

    let (hot_swap_state, current_cell_id) =
        manager.with_cell(id, |cell| (cell.hot_swap_state, cell.cell_id))?;

    if !matches!(
        hot_swap_state,
        HotSwapState::Validating | HotSwapState::Switching | HotSwapState::Error
    ) {
        return Err(DriverDomainError::HotSwapFailed(
            "No active hot-swap to rollback".into(),
        ));
    }

    let current_cell_id = current_cell_id.ok_or(DriverDomainError::HotSwapFailed(
        "No current cell for rollback".into(),
    ))?;

    manager.with_cell_mut(id, |cell| {
        cell.hot_swap_state = HotSwapState::Switching;
    })?;

    let live_update = crate::loader::live_update_manager();
    let transition = match live_update.rollback_for_cell(current_cell_id.as_u64()) {
        Ok(t) => t,
        Err(e) => {
            manager
                .with_cell_mut(id, |cell| {
                    cell.hot_swap_state = HotSwapState::Error;
                })
                .ok();
            return Err(DriverDomainError::LiveUpdate(e));
        }
    };

    manager.with_cell_mut(id, |cell| {
        cell.cell_id = Some(CellId::from_u64(transition.old_cell_id));
        cell.hot_swap_state = HotSwapState::Idle;
        cell.validation_deadline_tick = None;
        // Successful rollback restores the previously known-good cell, so the
        // DriverDomain should return to Running even when the trigger fault
        // temporarily moved state to Faulted.
        cell.transition_to(DriverDomainState::Running);
    })?;

    if let Some(crate::loader::live_update::CompletedUpdateOutcome::RolledBack { reason, .. }) =
        live_update.take_recent_outcome_for_cell(current_cell_id.as_u64())
    {
        manager
            .with_cell_mut(id, |cell| {
                cell.last_health_failure = reason;
            })
            .ok();
    }

    let name = manager.with_cell(id, |cell| cell.name.clone())?;
    log::info!("[DriverDomain] Hot-swap rolled back for '{}'\n", name);

    Ok(())
}

/// ホットスワップをコミット（猶予期間前の明示コミット）
pub fn commit(id: DriverDomainId) -> Result<(), DriverDomainError> {
    let manager = driver_domain_manager();
    let invocation = manager.reserve_call(id, super::LifecycleOperation::ResolveUpdate)?;
    commit_owned(&invocation)
}

fn commit_owned(invocation: &super::LifecycleCall<'_>) -> Result<(), DriverDomainError> {
    let manager = invocation.manager;
    let id = invocation.id;
    let (hot_swap_state, current_cell_id) =
        manager.with_cell(id, |cell| (cell.hot_swap_state, cell.cell_id))?;

    if hot_swap_state != HotSwapState::Validating {
        return Err(DriverDomainError::HotSwapFailed(format!(
            "No validating hot-swap to commit (state={})",
            hot_swap_state
        )));
    }
    let current_cell_id = current_cell_id.ok_or(DriverDomainError::HotSwapFailed(
        "No current cell for commit".into(),
    ))?;

    let live_update = crate::loader::live_update_manager();
    let transition = live_update
        .commit_for_cell(current_cell_id.as_u64())
        .map_err(DriverDomainError::LiveUpdate)?;

    manager.with_cell_mut(id, |cell| {
        cell.hot_swap_state = HotSwapState::Complete;
        cell.validation_deadline_tick = None;
        cell.hot_swap_state = HotSwapState::Idle;
        cell.last_health_failure = None;
    })?;
    live_update.acknowledge_committed_transition(transition);

    let name = manager.with_cell(id, |cell| cell.name.clone())?;
    log::info!("[DriverDomain] Hot-swap committed for '{}'\n", name);

    Ok(())
}

/// ホットスワップの状態を確認
pub fn hot_swap_status(id: DriverDomainId) -> Result<HotSwapState, DriverDomainError> {
    driver_domain_manager().with_cell(id, |cell| cell.hot_swap_state)
}

pub fn health_status(id: DriverDomainId) -> Result<CellHealthStatus, DriverDomainError> {
    let manager = driver_domain_manager();
    let snap = manager.with_cell(id, |cell| CellHealthStatus {
        driver_domain_id: cell.id,
        loader_cell_id: cell.cell_id,
        state: cell.state,
        hot_swap_state: cell.hot_swap_state,
        validation_deadline_tick: cell.validation_deadline_tick,
        health_failed: false,
        last_health_failure: cell.last_health_failure.clone(),
    })?;

    let health_failed = snap
        .loader_cell_id
        .and_then(|cid| {
            crate::loader::live_update::live_update_manager().pending_status(cid.as_u64())
        })
        .map(|p| p.health_failed)
        .unwrap_or(false);

    Ok(CellHealthStatus {
        health_failed,
        ..snap
    })
}

/// The service host reconciles switching, validation and retained reclamation.
pub fn poll_validation_windows() {
    let manager = driver_domain_manager();
    let ids = match manager.maintenance_ids(super::MaintenancePass::Validation) {
        Ok(ids) => ids,
        Err(cause) => {
            log::error!("driver validation snapshot deferred: {cause}");
            return;
        }
    };
    for id in ids {
        // A suspended lifecycle invocation retains this admission. Health
        // observation must not publish a verdict about its intermediate state.
        let invocation = match manager.reserve_call(id, super::LifecycleOperation::ResolveUpdate) {
            Ok(invocation) => invocation,
            Err(DriverDomainError::LifecycleInProgress { .. } | DriverDomainError::NotFound(_)) => {
                continue;
            }
            Err(cause) => {
                log::error!("[DriverDomain] Update observer admission failed: {cause}");
                continue;
            }
        };
        match manager.with_cell(id, |cell| cell.snapshot()) {
            Ok(current) => poll_one_validation(&current, &invocation),
            Err(cause) => log::error!("[DriverDomain] Update observer snapshot failed: {cause}"),
        }
    }
}

fn poll_one_validation(snap: &DriverDomainSnapshot, invocation: &super::LifecycleCall<'_>) {
    let Some(current_cell_id) = snap.cell_id else {
        return;
    };
    let live_update = crate::loader::live_update::live_update_manager();

    if let Some(pending) = live_update.pending_status(current_cell_id.as_u64()) {
        if pending.phase == crate::loader::live_update::UpdatePhase::Validating
            && snap.hot_swap_state == HotSwapState::Switching
        {
            if let Err(cause) = driver_domain_manager().with_cell_mut(snap.id, |cell| {
                cell.cell_id = Some(CellId::from_u64(pending.new_cell_id));
                cell.hot_swap_state = HotSwapState::Validating;
                cell.validation_deadline_tick = pending.deadline_tick;
                cell.transition_to(DriverDomainState::Running);
                cell.stats.record_hot_swap();
            }) {
                log::error!("[DriverDomain] Retained update observer failed: {cause}");
            } else {
                super::stats::global_stats().on_hot_swap();
            }
            return;
        }
        if pending.phase != crate::loader::live_update::UpdatePhase::Validating {
            return;
        }
        // カーネル観測型ヘルスチェック
        if snap.state != DriverDomainState::Running {
            let _ = live_update.mark_health_failure(
                current_cell_id.as_u64(),
                format!("DriverDomain state is {}", snap.state),
            );
        }
        if snap.driver_count == 0 {
            let _ = live_update.mark_health_failure(
                current_cell_id.as_u64(),
                "DriverDomain lost all registered drivers",
            );
        }
        if crate::loader::with_registry(|r| r.get(current_cell_id).is_none()) {
            let _ = live_update.mark_health_failure(
                current_cell_id.as_u64(),
                "Loader cell entry missing during validation",
            );
        }

        // Fault reports can seal the window while the lifecycle call remains
        // owned. Read their publication before choosing commit or rollback.
        let Some(pending) = live_update.pending_status(current_cell_id.as_u64()) else {
            return;
        };
        if pending.phase != crate::loader::live_update::UpdatePhase::Validating {
            return;
        }
        invocation
            .manager
            .with_cell_mut(invocation.id, |cell| {
                cell.validation_deadline_tick = pending.deadline_tick;
                if pending.health_failed && cell.last_health_failure.is_none() {
                    cell.last_health_failure = Some("Marked unhealthy during validation".into());
                }
            })
            .ok();

        let now = crate::task::current_tick();
        if pending.health_failed {
            let _ = rollback_owned(invocation);
        } else if pending
            .deadline_tick
            .is_some_and(|deadline| now >= deadline)
        {
            let _ = commit_owned(invocation);
        }
        return;
    }

    // live_update 側で自動処理済みの場合、結果を同期する
    if let Some(outcome) = live_update.take_recent_outcome_for_cell(current_cell_id.as_u64()) {
        match outcome {
            crate::loader::live_update::CompletedUpdateOutcome::Committed { .. } => {
                driver_domain_manager()
                    .with_cell_mut(snap.id, |cell| {
                        cell.hot_swap_state = HotSwapState::Idle;
                        cell.validation_deadline_tick = None;
                        cell.last_health_failure = None;
                    })
                    .ok();
            }
            crate::loader::live_update::CompletedUpdateOutcome::RolledBack {
                old_cell_id,
                reason,
                ..
            } => {
                driver_domain_manager()
                    .with_cell_mut(snap.id, |cell| {
                        cell.cell_id = Some(CellId::from_u64(old_cell_id));
                        cell.hot_swap_state = HotSwapState::Idle;
                        cell.validation_deadline_tick = None;
                        cell.last_health_failure = reason;
                        cell.transition_to(DriverDomainState::Running);
                    })
                    .ok();
            }
        }
    }
}
