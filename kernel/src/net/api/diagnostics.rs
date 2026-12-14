// ============================================================================
// kernel/src/net/api/diagnostics.rs - ネットワーク診断・DNS・スナップショット
// ============================================================================
//! ネットワーク診断スナップショット、最新イベント取得、簡易DNS解決。

use alloc::vec::Vec;

use crate::net::obs::{NetSnapshot, NetTraceEvent};
use crate::net::runtime::NetRuntimeHandle;

extern crate alloc;

// Removed: `dns_resolve()` — deprecated stub. Use `crate::net::services::dns` instead.

/// Use the same runtime's counters, interfaces and trace if submission
/// fails. An admitted query still waits for the worker's snapshot.
pub async fn network_snapshot_in(runtime: NetRuntimeHandle) -> NetSnapshot {
    let (reply, command_future) =
        crate::net::runtime::command::new_command_channel_in::<NetSnapshot>(runtime);
    let event = crate::net::runtime::command::RuntimeCommand::Control(
        crate::net::runtime::command::ControlCommand::GetNetworkSnapshot { reply },
    );
    match crate::net::runtime::command::send_command_in(runtime, event).await {
        Ok(()) => command_future.await,
        Err(_) => crate::net::obs::snapshot_in(runtime),
    }
}

/// A rejected query reads the same runtime's trace, with the worker's limit
/// and newest-first ordering. Queue backpressure is not a rejection.
pub async fn network_recent_events_in(
    runtime: NetRuntimeHandle,
    limit: usize,
) -> Vec<NetTraceEvent> {
    let (reply, command_future) =
        crate::net::runtime::command::new_command_channel_in::<Vec<NetTraceEvent>>(runtime);
    let event = crate::net::runtime::command::RuntimeCommand::Control(
        crate::net::runtime::command::ControlCommand::GetNetworkRecentEvents { limit, reply },
    );
    match crate::net::runtime::command::send_command_in(runtime, event).await {
        Ok(()) => command_future.await,
        Err(_) => crate::net::obs::observability_in(runtime)
            .trace()
            .recent(limit),
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn rejected_diagnostics_read_only_the_requested_runtime_and_preserve_event_limits() {
    use crate::net::obs::trace::{NetEventKind, NetLayer};
    use crate::net::runtime::context::tests::runtime_fixture;
    use crate::net::runtime::manager::{self, PrimaryPreference};
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    fn ready<T>(query: impl Future<Output = T>) -> T {
        let Poll::Ready(result) = pin!(query)
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("a rejected query cannot receive a worker reply");
        };
        result
    }

    assert!(crate::cpu::try_runtime().is_none());
    let first = runtime_fixture();
    let second = runtime_fixture();
    for (runtime, name) in [(first, "diag-a"), (second, "diag-b")] {
        manager::init_network_manager_in(runtime);
        manager::register_interface_in(runtime, name, PrimaryPreference::Auto).unwrap();
        crate::net::obs::observability_in(runtime).trace().push(
            NetLayer::Service,
            NetEventKind::Rx,
            name,
        );
    }
    crate::net::obs::observability_in(first).trace().push(
        NetLayer::Service,
        NetEventKind::Rx,
        "latest",
    );

    let snapshot = ready(network_snapshot_in(first));
    assert_eq!(snapshot.interfaces.len(), 1);
    assert_eq!(snapshot.interfaces[0].name, "diag-a");
    assert_eq!(snapshot.recent_events.len(), 2);
    assert_eq!(snapshot.recent_events[0].message, "latest");
    assert_eq!(snapshot.recent_events[1].message, "diag-a");
    assert!(ready(network_recent_events_in(first, 0)).is_empty());
    let newest = ready(network_recent_events_in(first, 1));
    assert_eq!(newest.len(), 1);
    assert_eq!(newest[0].message, "latest");
    let other = ready(network_recent_events_in(second, 2));
    assert_eq!(other.len(), 1);
    assert_eq!(other[0].message, "diag-b");
    for runtime in [first, second] {
        let cpu = runtime
            .context()
            .cpu_resources(crate::cpu::CpuId::BOOTSTRAP)
            .unwrap();
        assert!(cpu.command_queue.is_quiescent());
    }
}
