// ============================================================================
// kernel/src/net/runtime/stack/core_impl/global_instance.rs - ランタイム / スタック / コア実装 / グローバルインスタンス
// ============================================================================

use super::*;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::command::{
    ControlCommand, RuntimeCommand, new_command_channel_in, send_command_in,
};

/// Initialize a runtime-local network stack.
pub(crate) fn init_in(
    runtime: NetRuntimeHandle,
) -> Result<(), crate::net::runtime::context::NetCpuResourceError> {
    for resources in runtime.context().cpu_resources_snapshot()? {
        let mut stack = resources.stack.lock_for_init("[NET] Global Stack init");
        if stack.is_none() {
            *stack = Some(NetworkStack::new_in(runtime));
        }
    }
    Ok(())
}

/// Get the runtime-local network stack
pub(crate) fn stack_in(
    runtime: NetRuntimeHandle,
) -> Result<
    alloc::sync::Arc<PoisonLock<Option<NetworkStack>>>,
    crate::net::runtime::context::NetCpuResourceError,
> {
    Ok(runtime.context().current_cpu_resources()?.stack.clone())
}

pub(crate) fn stack_for_cpu_in(
    runtime: NetRuntimeHandle,
    cpu_id: crate::cpu::CpuId,
) -> Result<
    alloc::sync::Arc<PoisonLock<Option<NetworkStack>>>,
    crate::net::runtime::context::NetCpuResourceError,
> {
    Ok(runtime.context().cpu_resources(cpu_id)?.stack.clone())
}

/// 非同期タイムアウト処理タスク
///
/// 定期的に `RuntimeCommand::Control(crate::net::runtime::command::ControlCommand::ProcessTimeouts)` を投入する常駐タスク。
/// TCPリトランスミッション、Keep-Alive、TIME_WAIT、ARP期限切れ等の
/// タイマー処理をイベントキュー経由で非同期コンテキストで実行する。
///
/// 以前の実装ではasyncループ内で直接`NETWORK_STACK.lock()`を取得していたが、
/// イベントキュー経由にすることで、イベントハンドラ側でスタックロックを
/// 取得して処理するため、ロック競合を回避できる。
pub(crate) async fn timeout_task_in(runtime: NetRuntimeHandle) {
    let cpu_id = crate::cpu::CurrentCpu::acquire().map(|current| current.id());
    log::info!(
        "[NET] timeout_task started on CPU {:?} (event-queue mode)",
        cpu_id
    );
    log::info!("[NET][boot] timeout_task stage: registering first 100ms sleep");
    let mut service_maintenance_ticks = 0;
    // LOOP_PROOF: mode=event; reason=Timeout task intentionally runs for system lifetime and sleeps between finite timeout-processing passes.;
    loop {
        // 100msごとにタイムアウトを処理
        if let Err(cause) = crate::task::sleep_ms(100).await {
            log::error!("network timeout timer failed: {cause}");
            return;
        }

        service_maintenance_ticks += 1;
        if service_maintenance_ticks == 10 {
            crate::net::services::maintain_background_services(runtime);
            service_maintenance_ticks = 0;
        }

        // 全 CPU コアのキューへローカルタイムアウト処理（100ms）をブロードキャスト
        let report = crate::net::runtime::command::broadcast_command_in(runtime, || {
            crate::net::runtime::command::RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::ProcessLocalTimeouts,
            )
        });
        if report.unavailable != 0 || report.saturated != 0 {
            log::warn!(
                "[NET] local timeout broadcast incomplete: targets={} enqueued={} unavailable={} saturated={}",
                report.targets,
                report.enqueued,
                report.unavailable,
                report.saturated
            );
        }

        // CPU 0 にのみグローバルタイムアウト処理を要求
        match crate::net::runtime::command::command_resources_for_cpu_in(
            runtime,
            crate::cpu::CpuId::BOOTSTRAP,
        ) {
            Ok(resources)
                if resources.command_queue.send(
                    crate::net::runtime::command::RuntimeCommand::Control(
                        crate::net::runtime::command::ControlCommand::ProcessGlobalTimeouts,
                    ),
                ) => {}
            Ok(_) => log::warn!("[NET] bootstrap timeout command queue is saturated"),
            Err(error) => log::error!(
                "[NET] bootstrap timeout command queue unavailable: {:?}",
                error
            ),
        }
    }
}

// ============================================================================
// 非同期 Multicast API（イベントキュー経由・ロック競合回避）
// ============================================================================

pub(crate) async fn join_multicast_in(
    runtime: NetRuntimeHandle,
    owner: crate::net::l4::types::SocketId,
    if_id: super::NetIfId,
    group: Ipv4Address,
) -> bool {
    let (reply, response) = new_command_channel_in(runtime);
    let command = RuntimeCommand::Control(ControlCommand::MulticastJoin {
        owner,
        if_id,
        group: *group.as_bytes(),
        reply,
    });
    if send_command_in(runtime, command).await.is_err() {
        return false;
    }
    response.await
}

pub(crate) async fn leave_multicast_in(
    runtime: NetRuntimeHandle,
    owner: crate::net::l4::types::SocketId,
    group: Ipv4Address,
) -> bool {
    let (reply, response) = new_command_channel_in(runtime);
    let command = RuntimeCommand::Control(ControlCommand::MulticastLeave {
        owner,
        group: *group.as_bytes(),
        reply,
    });
    if send_command_in(runtime, command).await.is_err() {
        return false;
    }
    response.await
}
