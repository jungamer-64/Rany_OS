// ============================================================================
// kernel/src/net/runtime/command_loop.rs - Socket Event Loop
// ============================================================================
//! # Socket Event Loop
//!
//! endpoint 共通のイベント待機・バッチ処理タスクを提供する。

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::command::RuntimeCommand;
use crate::net::runtime::command_handler::{EventHandleResult, RuntimeCommandHandler};
use crate::net::runtime::context::NetCpuResources;
use crate::net::runtime::stack::NetworkStack;

const MAX_BATCH_SIZE: usize = 128;

/// Each CPU drains its own command queue. No stack guard crosses a yield
/// or a wait for more work.
pub(crate) async fn runtime_command_task_in(
    runtime: NetRuntimeHandle,
    resources: alloc::sync::Arc<NetCpuResources>,
) {
    log::info!(
        "[NET] network command worker started on CPU {}",
        resources.cpu_id
    );
    super::command::mark_command_task_running(&resources);

    let handler = RuntimeCommandHandler::new();

    // LOOP_PROOF: mode=event; reason=Each iteration awaits a command and consumes one bounded batch, releasing the stack guard before yielding.;
    loop {
        let Some(first) = resources.command_queue.wait_for_events().await else {
            super::command::mark_command_task_stopped(&resources);
            return;
        };
        let count = dispatch_batch(&resources, first, |event, stack| {
            handler.dispatch_deferred(runtime, event, stack)
        });
        if count == MAX_BATCH_SIZE {
            crate::task::yield_now().await;
        }
    }
}

fn dispatch_batch(
    resources: &NetCpuResources,
    first: RuntimeCommand,
    mut dispatch: impl FnMut(RuntimeCommand, Option<&mut NetworkStack>) -> EventHandleResult,
) -> usize {
    // Dequeuing can wake a producer, and publishing a reply can synchronously
    // poll another command. Do neither while holding the CPU stack guard.
    let mut next = Some(first);
    let mut count = 0;
    for _ in 0..MAX_BATCH_SIZE {
        let Some(event) = next.take().or_else(|| resources.command_queue.recv()) else {
            break;
        };
        let mut guard = resources.stack.lock().ok();
        let stack = guard.as_deref_mut().and_then(Option::as_mut);
        let result = if event.dispatch_without_stack_guard() {
            // Retain the pre-dispatch refresh, then release the guard before
            // a peer-stack lookup or a transport callback can re-enter.
            if let Some(stack) = stack {
                stack.refresh_interface_topology();
            }
            drop(guard);
            dispatch(event, None)
        } else {
            let result = dispatch(event, stack);
            drop(guard);
            result
        };
        process_handle_result(result);
        count += 1;
    }
    count
}

/// イベント処理結果の共通対応
fn process_handle_result(result: EventHandleResult) {
    match result {
        EventHandleResult::Success => {}
        EventHandleResult::Reply(reply) => reply.publish(),
        EventHandleResult::SocketNotFound(fd) => {
            log::debug!("Network: Socket {} not found (already closed)", fd.raw());
        }
        EventHandleResult::ProtocolError(e) => {
            static PROTO_ERR_COUNT: AtomicU32 = AtomicU32::new(0);
            static PROTO_ERR_LAST_LOG: AtomicU64 = AtomicU64::new(0);
            let now = crate::time::get_uptime_ms();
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

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn send_and_close_dispatch_without_the_local_stack_guard() {
    use crate::net::l4::raw::RawEndpoint;
    use crate::net::runtime::command::TransportCommand;
    use crate::net::types::InterfaceScope;
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::task::Waker;

    struct Probe(Arc<NetCpuResources>, AtomicU32);
    impl Wake for Probe {
        fn wake(self: Arc<Self>) {
            assert!(self.0.stack.try_lock().is_ok());
            self.1.fetch_add(1, Ordering::Relaxed);
        }
    }

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    let cpu = runtime
        .context()
        .cpu_resources(crate::cpu::CpuId::BOOTSTRAP)
        .unwrap();
    *cpu.stack.lock().ok().expect("isolated stack") = Some(NetworkStack::new_in(runtime));
    let raw = RawEndpoint::open_in(runtime, InterfaceScope::Any).unwrap();
    let socket_id = runtime
        .context()
        .sockets
        .find_raw_by_scope(crate::net::runtime::manager::NetIfId(0))
        .unwrap()
        .socket_id();
    let probe = Arc::new(Probe(Arc::clone(&cpu), AtomicU32::new(0)));
    let waker = Waker::from(Arc::clone(&probe));
    let mut receive = core::pin::pin!(raw.recv_payload());
    assert!(
        core::future::Future::poll(
            receive.as_mut(),
            &mut core::task::Context::from_waker(&waker)
        )
        .is_pending()
    );
    let close = RuntimeCommand::Transport(TransportCommand::CloseSocket { socket_id });
    let send = RuntimeCommand::Transport(TransportCommand::TcpDataReady { socket_id });
    assert!(cpu.command_queue.send(send));
    let handler = RuntimeCommandHandler::new();
    let count = dispatch_batch(&cpu, close, |event, stack| {
        assert!(stack.is_none());
        assert!(cpu.stack.try_lock().is_ok());
        handler.dispatch_deferred(runtime, event, stack)
    });
    assert_eq!(count, 2);
    assert_eq!(probe.1.load(Ordering::Relaxed), 1);
    assert!(runtime.context().sockets.get(socket_id).is_none());
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn interface_stats_batch_releases_and_restores_the_local_stack_in_order() {
    use crate::net::runtime::command::{ControlCommand, new_command_channel_in};
    use crate::net::runtime::manager::{self, LinkState, PrimaryPreference};
    use crate::net::runtime::stack::NetworkConfig;
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::future::Future;
    use core::pin::{Pin, pin};
    use core::task::{Context, Poll, Waker};

    fn ready<T>(reply: impl Future<Output = T>) -> T {
        let Poll::Ready(value) = pin!(reply).poll(&mut Context::from_waker(Waker::noop())) else {
            panic!("the batch must complete each reply");
        };
        value
    }

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    let cpu = runtime
        .context()
        .cpu_resources(crate::cpu::CpuId::BOOTSTRAP)
        .unwrap();
    manager::init_network_manager_in(runtime);
    let if_id = manager::register_interface_in(runtime, "stats", PrimaryPreference::Auto).unwrap();
    manager::set_interface_config_in(runtime, if_id, NetworkConfig::default()).unwrap();
    manager::set_interface_link_state_in(runtime, if_id, LinkState::Up).unwrap();
    let mut stack = NetworkStack::new_in(runtime);
    stack.refresh_interface_topology();
    stack.interface_stats(if_id).unwrap().record_rx(72);
    *cpu.stack.lock().ok().expect("isolated stack") = Some(stack);
    let queue = &cpu.command_queue;
    assert!(queue.is_quiescent());

    // Read the empty neighbour cache on either side of two aggregate reads.
    let check = |reply| ControlCommand::CheckArpConflict {
        if_id,
        target_ip: [192, 0, 2, 1],
        reply,
    };
    // A non-aggregate reply can synchronously request the same CPU stack.
    struct StackProbe(Arc<NetCpuResources>, AtomicU32);
    impl Wake for StackProbe {
        fn wake(self: Arc<Self>) {
            assert!(self.0.stack.try_lock().is_ok());
            self.1.fetch_add(1, Ordering::Relaxed);
        }
    }
    let probe = Arc::new(StackProbe(Arc::clone(&cpu), AtomicU32::new(0)));
    let waker = Waker::from(Arc::clone(&probe));
    let (before, mut first_reply) = new_command_channel_in(runtime);
    assert!(
        Pin::new(&mut first_reply)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    let (get, one_reply) = new_command_channel_in(runtime);
    let (list, all_reply) = new_command_channel_in(runtime);
    let (after, last_reply) = new_command_channel_in(runtime);
    for command in [
        check(before),
        ControlCommand::GetInterfaceStats {
            if_id: if_id.0,
            reply: get,
        },
        ControlCommand::ListInterfaceStats { reply: list },
        check(after),
    ] {
        assert!(queue.send(RuntimeCommand::Control(command)));
    }
    queue.begin_drain();

    let handler = RuntimeCommandHandler::new();
    let mut index = 0;
    let count = dispatch_batch(&cpu, queue.recv().unwrap(), |event, stack| {
        match (index, &event) {
            (0 | 3, RuntimeCommand::Control(ControlCommand::CheckArpConflict { .. })) => {
                assert!(stack.is_some())
            }
            (1, RuntimeCommand::Control(ControlCommand::GetInterfaceStats { .. }))
            | (2, RuntimeCommand::Control(ControlCommand::ListInterfaceStats { .. })) => {
                assert!(stack.is_none());
                let guard = cpu.stack.try_lock().ok().expect("local guard was released");
                assert!(guard.is_some());
                drop(guard);
            }
            _ => panic!("commands must be dispatched in queue order"),
        }
        index += 1;
        handler.dispatch_deferred(runtime, event, stack)
    });
    assert_eq!(count, 4);
    assert_eq!(probe.1.load(Ordering::Relaxed), 1);
    assert!(queue.is_quiescent());
    assert_eq!(ready(first_reply), Some(false));
    let one = ready(one_reply).unwrap();
    let all = ready(all_reply);
    assert_eq!(all.len(), 1);
    for stats in [&one, &all[0]] {
        assert_eq!(stats.if_id, if_id.0);
        assert_eq!((stats.rx_packets, stats.rx_bytes), (1, 72));
    }
    assert_eq!(ready(last_reply), Some(false));
}
