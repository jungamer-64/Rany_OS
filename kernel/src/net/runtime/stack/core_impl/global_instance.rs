// ============================================================================
// kernel/src/net/runtime/stack/core_impl/global_instance.rs - ランタイム / スタック / コア実装 / グローバルインスタンス
// ============================================================================

use super::*;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::command::{
    CommandReplyTicket, new_detached_command_channel_in, poll_command_result,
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

/// 非同期マルチキャスト参加 Future
struct MulticastJoinFuture {
    runtime: NetRuntimeHandle,
    if_id: super::NetIfId,
    reply: CommandReplyTicket<bool>,
    sent: bool,
    group: Ipv4Address,
}

impl core::future::Future for MulticastJoinFuture {
    type Output = bool;

    fn poll(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Self::Output> {
        if !self.sent {
            let mut enqueue = crate::net::runtime::command::send_command_in(
                self.runtime,
                crate::net::runtime::command::RuntimeCommand::Control(
                    crate::net::runtime::command::ControlCommand::MulticastJoin {
                        if_id: self.if_id,
                        group: *self.group.as_bytes(),
                        reply: self.reply,
                    },
                ),
            );
            match core::future::Future::poll(core::pin::Pin::new(&mut enqueue), cx) {
                core::task::Poll::Ready(Ok(())) => {
                    self.sent = true;
                }
                core::task::Poll::Ready(Err(_)) => return core::task::Poll::Ready(false),
                core::task::Poll::Pending => return core::task::Poll::Pending,
            }
        }

        poll_command_result(self.reply, cx)
    }
}

/// 非同期マルチキャスト離脱 Future
struct MulticastLeaveFuture {
    runtime: NetRuntimeHandle,
    if_id: super::NetIfId,
    reply: CommandReplyTicket<bool>,
    sent: bool,
    group: Ipv4Address,
}

impl core::future::Future for MulticastLeaveFuture {
    type Output = bool;

    fn poll(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Self::Output> {
        if !self.sent {
            let mut enqueue = crate::net::runtime::command::send_command_in(
                self.runtime,
                crate::net::runtime::command::RuntimeCommand::Control(
                    crate::net::runtime::command::ControlCommand::MulticastLeave {
                        if_id: self.if_id,
                        group: *self.group.as_bytes(),
                        reply: self.reply,
                    },
                ),
            );
            match core::future::Future::poll(core::pin::Pin::new(&mut enqueue), cx) {
                core::task::Poll::Ready(Ok(())) => {
                    self.sent = true;
                }
                core::task::Poll::Ready(Err(_)) => return core::task::Poll::Ready(false),
                core::task::Poll::Pending => return core::task::Poll::Pending,
            }
        }

        poll_command_result(self.reply, cx)
    }
}

pub(crate) fn join_multicast_in(
    runtime: NetRuntimeHandle,
    if_id: super::NetIfId,
    group: Ipv4Address,
) -> impl core::future::Future<Output = bool> {
    MulticastJoinFuture {
        runtime,
        if_id,
        reply: new_detached_command_channel_in(runtime),
        sent: false,
        group,
    }
}

pub(crate) fn leave_multicast_in(
    runtime: NetRuntimeHandle,
    if_id: super::NetIfId,
    group: Ipv4Address,
) -> impl core::future::Future<Output = bool> {
    MulticastLeaveFuture {
        runtime,
        if_id,
        reply: new_detached_command_channel_in(runtime),
        sent: false,
        group,
    }
}
