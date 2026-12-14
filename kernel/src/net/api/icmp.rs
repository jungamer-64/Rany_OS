// ============================================================================
// kernel/src/net/api/icmp.rs - ICMP Echo (ping) 操作
// ============================================================================
//! ICMP Echoリクエストの送信（同期・非同期）。

extern crate alloc;

use crate::net::l4::types::EndpointError;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::command::{self, CommandDispatch};
pub use crate::net::runtime::icmp::IcmpEchoResult;
use crate::net::runtime::icmp::{EchoOwner, EchoWaiter, icmp_runtime_in};
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use kernel_api::service::time::SleepFuture;

// Removed: `send_icmp_echo()` — deprecated, use `enqueue_icmp_echo_in()` or `ping_in()` instead.

/// 非同期ICMP Echo送信（fire-and-forget）
///
/// ICMP Echoリクエストをイベントキュー経由で送信する。
/// エグゼキュータが起動しているasyncコンテキストから呼び出す。
/// 戻り値はキューが要求を受理したかどうかのみを示し、送信や応答の成功は保証しない。
/// 応答を待機するには `ping_in(runtime, ...)` または `IcmpEchoFuture` を使用すること。
pub fn enqueue_icmp_echo_in(runtime: NetRuntimeHandle, target: [u8; 4], seq: u16) -> bool {
    enqueue_untracked_echo(target, seq, |request| {
        command::try_enqueue_command_in(runtime, request).is_ok()
    })
}

fn enqueue_untracked_echo(
    target: [u8; 4],
    sequence: u16,
    enqueue: impl FnOnce(command::RuntimeCommand) -> bool,
) -> bool {
    enqueue(command::RuntimeCommand::Control(
        command::ControlCommand::IcmpEchoRequest {
            target,
            sequence,
            owner: None,
        },
    ))
}

pub(crate) fn notify_icmp_echo_reply_in(
    runtime: NetRuntimeHandle,
    source: [u8; 4],
    sequence: u16,
    received_ns: u64,
) {
    icmp_runtime_in(runtime).notify_echo_reply(source, sequence, received_ns);
}

pub struct IcmpEchoFuture {
    runtime: NetRuntimeHandle,
    target: [u8; 4],
    sequence: u16,
    timeout_ms: Option<u64>,
    active: Option<ActiveEcho>,
}

struct ActiveEcho {
    timer: SleepFuture,
    waiter: EchoWaiter,
    dispatch: Option<CommandDispatch>,
}

impl ActiveEcho {
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        enqueue: impl FnOnce(
            &mut CommandDispatch,
            EchoOwner,
            &mut Context<'_>,
        ) -> Poll<Result<(), EndpointError>>,
    ) -> Poll<Result<IcmpEchoResult, EndpointError>> {
        // As with task::with_timeout, an already delivered reply wins a tie.
        if self.dispatch.is_none()
            && let Poll::Ready(result) = self.waiter.poll_result(cx.waker())
        {
            return Poll::Ready(result);
        }

        // Arm the same deadline before the first enqueue, even when the
        // command worker or queue has no capacity. Never send after expiry.
        match Pin::new(&mut self.timer).poll(cx) {
            Poll::Ready(Ok(())) => return Poll::Ready(Err(EndpointError::Timeout)),
            Poll::Ready(Err(error)) => return Poll::Ready(Err(EndpointError::Timer(error))),
            Poll::Pending => {}
        }
        if let Some(dispatch) = &mut self.dispatch {
            ready!(enqueue(dispatch, self.waiter.owner(), cx))?;
            self.dispatch = None;
            return self.waiter.poll_result(cx.waker());
        }
        Poll::Pending
    }
}

impl IcmpEchoFuture {
    pub fn new_in(runtime: NetRuntimeHandle, target: [u8; 4], sequence: u16) -> Self {
        Self::with_timeout_in(runtime, target, sequence, 5_000_000)
    }

    pub fn with_timeout_in(
        runtime: NetRuntimeHandle,
        target: [u8; 4],
        sequence: u16,
        timeout_us: u64,
    ) -> Self {
        Self {
            runtime,
            target,
            sequence,
            timeout_ms: Some(timeout_us.div_ceil(1_000)),
            active: None,
        }
    }

    fn poll_with(
        &mut self,
        cx: &mut Context<'_>,
        start_timer: impl FnOnce(u64) -> SleepFuture,
        enqueue: impl FnOnce(
            &mut CommandDispatch,
            EchoOwner,
            &mut Context<'_>,
        ) -> Poll<Result<(), EndpointError>>,
    ) -> Poll<Result<IcmpEchoResult, EndpointError>> {
        if let Some(timeout_ms) = self.timeout_ms.take() {
            let waiter =
                icmp_runtime_in(self.runtime).register_echo_waiter(self.target, self.sequence)?;
            self.active = Some(ActiveEcho {
                timer: start_timer(timeout_ms),
                waiter,
                dispatch: Some(CommandDispatch::new_in(self.runtime)),
            });
        }
        let Some(active) = &mut self.active else {
            return Poll::Ready(Err(EndpointError::InvalidStateTransition));
        };
        let result = active.poll(cx, enqueue);
        if result.is_ready() {
            // Release both registrations now, even if the caller retains the
            // completed future. Dropping a pending future does the same.
            self.active = None;
        }
        result
    }
}

impl Future for IcmpEchoFuture {
    type Output = Result<IcmpEchoResult, EndpointError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let (target, sequence) = (this.target, this.sequence);
        this.poll_with(cx, crate::task::sleep_ms, |dispatch, owner, cx| {
            dispatch.poll(cx, || {
                crate::net::runtime::command::RuntimeCommand::Control(
                    crate::net::runtime::command::ControlCommand::IcmpEchoRequest {
                        target,
                        sequence,
                        owner: Some(owner),
                    },
                )
            })
        })
    }
}

/// 非同期ICMP Echo（推奨API）
///
/// ICMP Echo Requestを送信し、応答をFutureで待機する。
/// 初回ポーリングから送信キューの待ち時間を含めて5秒でタイムアウトする。
///
/// # 使用例
/// ```ignore
/// let result = ping_in(runtime, [8, 8, 8, 8], 1).await;
/// match result {
///     Ok(echo) => log::info!("RTT: {} us", echo.rtt_us),
///     Err(e) => log::warn!("ping failed: {:?}", e),
/// }
/// ```
pub fn ping_in(runtime: NetRuntimeHandle, target: [u8; 4], seq: u16) -> IcmpEchoFuture {
    IcmpEchoFuture::new_in(runtime, target, seq)
}

/// カスタムタイムアウト付き非同期ICMP Echo。マイクロ秒指定をミリ秒単位に切り上げる。
pub fn ping_with_timeout_in(
    runtime: NetRuntimeHandle,
    target: [u8; 4],
    seq: u16,
    timeout_us: u64,
) -> IcmpEchoFuture {
    IcmpEchoFuture::with_timeout_in(runtime, target, seq, timeout_us)
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
mod tests {
    use super::*;
    use crate::drivers::time::TestClock;
    use crate::net::runtime::context::tests::runtime_fixture;
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::Waker;
    use kernel_api::service::time::TimerError;

    const PEER: [u8; 4] = [192, 0, 2, 8];

    struct CountWake(AtomicUsize);
    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn untracked_echo_reports_admission_without_a_command_worker() {
        let runtime = runtime_fixture();
        let cpu = runtime
            .context()
            .cpu_resources(crate::cpu::CpuId::BOOTSTRAP)
            .unwrap();
        let queue = &cpu.command_queue;
        // The host has no global CurrentCpu. Select the fixture's only
        // queue directly; the real admission and drain operations still run.
        let enqueue = || enqueue_untracked_echo(PEER, 12, |command| queue.send(command));
        assert!(enqueue());
        queue.begin_drain();
        assert!(!enqueue());
        // The public path can also fail before queue selection if no CPU
        // is available. Neither failure admits another request.
        assert!(!enqueue_icmp_echo_in(runtime, PEER, 12));
        assert!(matches!(
            queue.recv(),
            Some(command::RuntimeCommand::Control(
                command::ControlCommand::IcmpEchoRequest {
                    target: PEER,
                    sequence: 12,
                    owner: None,
                }
            ))
        ));
        assert!(queue.is_quiescent());
    }

    #[test]
    fn echo_deadline_wakes_during_queue_and_reply_waits() {
        static CLOCK: TestClock = TestClock::new();
        let runtime = runtime_fixture();
        for accept_on_retry in [false, true] {
            let wakes = Arc::new(CountWake(AtomicUsize::new(0)));
            let waker = Waker::from(Arc::clone(&wakes));
            let mut cx = Context::from_waker(&waker);
            let mut ping = ping_with_timeout_in(runtime, PEER, 7, 1_001);
            let start = |delay| {
                assert_eq!(delay, 2);
                CLOCK.sleep_ms(delay)
            };
            assert!(
                ping.poll_with(&mut cx, start, |_, _, _| Poll::Pending)
                    .is_pending()
            );
            CLOCK.tick();
            assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
            assert!(
                ping.poll_with(&mut cx, start, |_, _, _| {
                    if accept_on_retry {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    }
                })
                .is_pending()
            );
            CLOCK.tick();
            assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
            assert!(matches!(
                ping.poll_with(&mut cx, start, |_, _, _| panic!("late enqueue")),
                Poll::Ready(Err(EndpointError::Timeout))
            ));
            assert_eq!(CLOCK.active_timers(), 0);
            assert!(
                icmp_runtime_in(runtime)
                    .register_echo_waiter(PEER, 7)
                    .is_ok()
            );
        }
    }

    #[test]
    fn echo_registration_has_one_owner_until_completion_or_cancellation() {
        static CLOCK: TestClock = TestClock::new();
        let runtime = runtime_fixture();
        let start = |delay| {
            assert_eq!(delay, 5_000);
            CLOCK.sleep_ms(delay)
        };
        let mut cx = Context::from_waker(Waker::noop());
        let mut first = ping_in(runtime, PEER, 8);
        assert!(
            first
                .poll_with(&mut cx, start, |_, owner, _| {
                    assert!(
                        icmp_runtime_in(runtime).submit_echo(PEER, 8, Some(owner), || Some(1_000))
                    );
                    Poll::Ready(Ok(()))
                })
                .is_pending()
        );
        let mut duplicate = ping_in(runtime, PEER, 8);
        assert!(matches!(
            duplicate.poll_with(&mut cx, start, |_, _, _| panic!("duplicate enqueue")),
            Poll::Ready(Err(EndpointError::AddressInUse))
        ));
        drop(duplicate);
        notify_icmp_echo_reply_in(runtime, PEER, 8, 124_999);
        notify_icmp_echo_reply_in(runtime, PEER, 8, 200_000);
        assert!(matches!(
            first.poll_with(&mut cx, start, |_, _, _| panic!("already sent")),
            Poll::Ready(Ok(IcmpEchoResult { rtt_us: 123, .. }))
        ));
        assert_eq!(CLOCK.active_timers(), 0);

        let mut next = ping_in(runtime, PEER, 8);
        assert!(
            next.poll_with(&mut cx, start, |_, _, _| Poll::Pending)
                .is_pending()
        );
        drop(first);
        assert!(matches!(
            icmp_runtime_in(runtime).register_echo_waiter(PEER, 8),
            Err(EndpointError::AddressInUse)
        ));
        drop(next);
        assert_eq!(CLOCK.active_timers(), 0);
        assert!(
            icmp_runtime_in(runtime)
                .register_echo_waiter(PEER, 8)
                .is_ok()
        );
    }

    #[test]
    fn echo_failed_dispatch_or_timer_releases_the_slot() {
        static CLOCK: TestClock = TestClock::new();
        let runtime = runtime_fixture();
        let mut cx = Context::from_waker(Waker::noop());
        let mut zero = ping_with_timeout_in(runtime, PEER, 9, 0);
        assert!(matches!(
            zero.poll_with(
                &mut cx,
                |delay| CLOCK.sleep_ms(delay),
                |_, _, _| panic!("zero deadline")
            ),
            Poll::Ready(Err(EndpointError::Timeout))
        ));
        let mut refused = ping_in(runtime, PEER, 9);
        assert!(matches!(
            refused.poll_with(
                &mut cx,
                |delay| CLOCK.sleep_ms(delay),
                |_, _, _| Poll::Ready(Err(EndpointError::NetworkUnreachable))
            ),
            Poll::Ready(Err(EndpointError::NetworkUnreachable))
        ));
        CLOCK.tick();
        let mut failed = ping_in(runtime, PEER, 9);
        assert!(matches!(
            failed.poll_with(
                &mut cx,
                |_| CLOCK.sleep_ms(u64::MAX),
                |_, _, _| panic!("failed timer")
            ),
            Poll::Ready(Err(EndpointError::Timer(TimerError::ClockExhausted)))
        ));
        assert!(
            icmp_runtime_in(runtime)
                .register_echo_waiter(PEER, 9)
                .is_ok()
        );
        assert_eq!(CLOCK.active_timers(), 0);
    }

    #[test]
    fn echo_rtt_waits_for_tx_admission_and_uses_the_first_reply() {
        let runtime = runtime_fixture();
        let registry = icmp_runtime_in(runtime);
        for admitted in [false, true] {
            let wakes = Arc::new(CountWake(AtomicUsize::new(0)));
            let waker = Waker::from(Arc::clone(&wakes));
            let waiter = registry.register_echo_waiter(PEER, 10).unwrap();
            assert!(waiter.poll_result(&waker).is_pending());
            notify_icmp_echo_reply_in(runtime, PEER, 10, 1_000);
            assert!(waiter.poll_result(&waker).is_pending());
            let sent = registry.submit_echo(PEER, 10, Some(waiter.owner()), || {
                notify_icmp_echo_reply_in(runtime, PEER, 10, 55_999);
                notify_icmp_echo_reply_in(runtime, PEER, 10, 60_000);
                assert!(waiter.poll_result(&waker).is_pending());
                assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
                admitted.then_some(50_000)
            });
            assert_eq!(sent, admitted);
            notify_icmp_echo_reply_in(runtime, PEER, 10, 100_000);
            assert_eq!(wakes.0.load(Ordering::Relaxed), usize::from(admitted));
            if admitted {
                assert!(matches!(
                    waiter.poll_result(&waker),
                    Poll::Ready(Ok(IcmpEchoResult { rtt_us: 5, .. }))
                ));
            } else {
                assert!(waiter.poll_result(&waker).is_pending());
            }
        }
    }

    #[test]
    fn echo_tx_completion_cannot_arm_a_reused_registration() {
        let runtime = runtime_fixture();
        let registry = icmp_runtime_in(runtime);
        let old = registry.register_echo_waiter(PEER, 11).unwrap();
        let old_owner = old.owner();
        let mut replacement = None;
        assert!(registry.submit_echo(PEER, 11, Some(old_owner), || {
            notify_icmp_echo_reply_in(runtime, PEER, 11, 12_000);
            drop(old);
            replacement = Some(registry.register_echo_waiter(PEER, 11).unwrap());
            Some(10_000)
        }));
        let current = replacement.unwrap();
        assert!(!registry.submit_echo(PEER, 11, Some(old_owner), || panic!("retired owner")));
        assert!(registry.submit_echo(PEER, 11, None, || Some(15_000)));
        notify_icmp_echo_reply_in(runtime, PEER, 11, 16_000);
        assert!(current.poll_result(Waker::noop()).is_pending());
        assert!(registry.submit_echo(PEER, 11, Some(current.owner()), || Some(20_000)));
        notify_icmp_echo_reply_in(runtime, PEER, 11, 20_000);
        assert!(matches!(
            current.poll_result(Waker::noop()),
            Poll::Ready(Ok(IcmpEchoResult { rtt_us: 0, .. }))
        ));
    }
}
