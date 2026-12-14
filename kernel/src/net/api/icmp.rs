// ============================================================================
// kernel/src/net/api/icmp.rs - ICMP Echo (ping) 操作
// ============================================================================
//! ICMP Echoリクエストの送信（同期・非同期）。

extern crate alloc;

use crate::net::l4::types::EndpointError;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::command::CommandDispatch;
pub use crate::net::runtime::icmp::IcmpEchoResult;
use crate::net::runtime::icmp::{EchoWaiter, icmp_runtime_in};
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use kernel_api::service::time::SleepFuture;

// Removed: `send_icmp_echo()` — deprecated, use `enqueue_icmp_echo_in()` or `ping_in()` instead.

/// 非同期ICMP Echo送信（fire-and-forget）
///
/// ICMP Echoリクエストをイベントキュー経由で送信する。
/// エグゼキュータが起動しているasyncコンテキストから呼び出す。
/// 応答を待機するには `ping_in(runtime, ...)` または `IcmpEchoFuture` を使用すること。
pub fn enqueue_icmp_echo_in(runtime: NetRuntimeHandle, target: [u8; 4], seq: u16) -> bool {
    let _ = crate::net::runtime::command::try_enqueue_command_in(
        runtime,
        crate::net::runtime::command::RuntimeCommand::Control(
            crate::net::runtime::command::ControlCommand::IcmpEchoRequest {
                target,
                sequence: seq,
            },
        ),
    );
    true
}

pub(crate) fn notify_icmp_echo_reply_in(
    runtime: NetRuntimeHandle,
    source: [u8; 4],
    sequence: u16,
    rtt_us: u64,
) {
    crate::net::runtime::icmp::icmp_runtime_in(runtime).notify_echo_reply(source, sequence, rtt_us);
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
        enqueue: impl FnOnce(&mut CommandDispatch, &mut Context<'_>) -> Poll<Result<(), EndpointError>>,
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
            ready!(enqueue(dispatch, cx))?;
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
        enqueue: impl FnOnce(&mut CommandDispatch, &mut Context<'_>) -> Poll<Result<(), EndpointError>>,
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
        this.poll_with(cx, crate::task::sleep_ms, |dispatch, cx| {
            dispatch.poll(cx, || {
                crate::net::runtime::command::RuntimeCommand::Control(
                    crate::net::runtime::command::ControlCommand::IcmpEchoRequest {
                        target,
                        sequence,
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
                ping.poll_with(&mut cx, start, |_, _| Poll::Pending)
                    .is_pending()
            );
            CLOCK.tick();
            assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
            assert!(
                ping.poll_with(&mut cx, start, |_, _| {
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
                ping.poll_with(&mut cx, start, |_, _| panic!("late enqueue")),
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
                .poll_with(&mut cx, start, |_, _| Poll::Ready(Ok(())))
                .is_pending()
        );
        let mut duplicate = ping_in(runtime, PEER, 8);
        assert!(matches!(
            duplicate.poll_with(&mut cx, start, |_, _| panic!("duplicate enqueue")),
            Poll::Ready(Err(EndpointError::AddressInUse))
        ));
        drop(duplicate);
        notify_icmp_echo_reply_in(runtime, PEER, 8, 123);
        assert!(matches!(
            first.poll_with(&mut cx, start, |_, _| panic!("already sent")),
            Poll::Ready(Ok(IcmpEchoResult { rtt_us: 123, .. }))
        ));
        assert_eq!(CLOCK.active_timers(), 0);

        let mut next = ping_in(runtime, PEER, 8);
        assert!(
            next.poll_with(&mut cx, start, |_, _| Poll::Pending)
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
                |_, _| panic!("zero deadline")
            ),
            Poll::Ready(Err(EndpointError::Timeout))
        ));
        let mut refused = ping_in(runtime, PEER, 9);
        assert!(matches!(
            refused.poll_with(
                &mut cx,
                |delay| CLOCK.sleep_ms(delay),
                |_, _| Poll::Ready(Err(EndpointError::NetworkUnreachable))
            ),
            Poll::Ready(Err(EndpointError::NetworkUnreachable))
        ));
        CLOCK.tick();
        let mut failed = ping_in(runtime, PEER, 9);
        assert!(matches!(
            failed.poll_with(
                &mut cx,
                |_| CLOCK.sleep_ms(u64::MAX),
                |_, _| panic!("failed timer")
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
}
