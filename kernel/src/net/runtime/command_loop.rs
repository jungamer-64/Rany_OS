// ============================================================================
// kernel/src/net/runtime/command_loop.rs - Socket Event Loop
// ============================================================================
//! # Socket Event Loop
//!
//! endpoint 共通のイベント待機・バッチ処理タスクを提供する。

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::command_handler::{EventHandleResult, RuntimeCommandHandler};
use crate::net::runtime::transport::tcp_table_in;

/// Each CPU drains its own command queue. The stack guard ends at the
/// batch boundary, before a full batch yields or the worker awaits more work.
pub(crate) async fn runtime_command_task_in(
    runtime: NetRuntimeHandle,
    resources: alloc::sync::Arc<super::context::NetCpuResources>,
) {
    log::info!(
        "[NET] network command worker started on CPU {}",
        resources.cpu_id
    );
    super::command::mark_command_task_running(&resources);

    const MAX_BATCH_SIZE: usize = 128;
    let handler = RuntimeCommandHandler::new();

    // LOOP_PROOF: mode=event; reason=Each iteration awaits a command and consumes one bounded batch, releasing the stack guard before yielding.;
    loop {
        let Some(first) = resources.command_queue.wait_for_events().await else {
            super::command::mark_command_task_stopped(&resources);
            return;
        };
        let count = {
            let mut guard = resources.stack.lock().ok();
            let mut stack = guard.as_deref_mut().and_then(Option::as_mut);
            let mut next = Some(first);
            let mut count = 0;
            for _ in 0..MAX_BATCH_SIZE {
                let Some(event) = next.take().or_else(|| resources.command_queue.recv()) else {
                    break;
                };
                process_handle_result(
                    runtime,
                    handler.dispatch(runtime, event, stack.as_deref_mut()),
                );
                count += 1;
            }
            count
        };
        if count == MAX_BATCH_SIZE {
            crate::task::yield_now().await;
        }
    }
}

/// イベント処理結果の共通対応
fn process_handle_result(runtime: NetRuntimeHandle, result: EventHandleResult) {
    match result {
        EventHandleResult::Success => {}
        EventHandleResult::SocketNotFound(fd) => {
            log::debug!("Network: Socket {} not found (already closed)", fd.raw());
        }
        EventHandleResult::ProtocolError(e) => {
            static PROTO_ERR_COUNT: AtomicU32 = AtomicU32::new(0);
            static PROTO_ERR_LAST_LOG: AtomicU64 = AtomicU64::new(0);
            let now = tcp_table_in(runtime).get_current_tick();
            let last = PROTO_ERR_LAST_LOG.load(Ordering::Relaxed);
            if now.saturating_sub(last) >= 5000 {
                let suppressed = PROTO_ERR_COUNT.swap(0, Ordering::Relaxed);
                PROTO_ERR_LAST_LOG.store(now, Ordering::Relaxed);
                if suppressed > 0 {
                    log::info!(
                        "Network: Protocol error: {:?} (suppressed {} similar in last 5s)",
                        e,
                        suppressed
                    );
                } else {
                    log::info!("Network: Protocol error: {:?}", e);
                }
            } else {
                PROTO_ERR_COUNT.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}
