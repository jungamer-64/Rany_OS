// ============================================================================
// libs/app_sdk/src/sdk.rs - SDK Helper Functions
// ============================================================================
//!
//! Utility functions for application developers.

extern crate alloc;

use alloc::format;
use kernel_api::service::kernel::instance as kernel;

/// Async sleep for specified milliseconds
///
/// Polls the kernel clock and yields between checks instead of registering a timer.
///
/// # Example
/// ```rust,ignore
/// app_sdk::sleep(500).await;  // Wait 500ms
/// ```
pub async fn sleep(ms: u64) {
    let start = kernel().current_tick();
    let target = start + ms;

    // LOOP_PROOF: mode=event; reason=Loop progress is controlled by explicit break or return on state transitions/events.;
    loop {
        if kernel().current_tick() >= target {
            break;
        }
        yield_now().await;
    }
}

/// Cooperatively yield once to the executor.
pub async fn yield_now() {
    let mut yielded = false;
    core::future::poll_fn(|cx| {
        if yielded {
            core::task::Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            core::task::Poll::Pending
        }
    })
    .await;
}

/// Print formatted output
///
/// # Example
/// ```rust,ignore
/// app_sdk::print(format_args!("Value: {}", 42));
/// ```
pub fn print(args: core::fmt::Arguments) {
    let s = format!("{}", args);
    kernel().log(&s);
}

/// Get current time in milliseconds since boot
pub fn now() -> u64 {
    kernel().current_tick()
}

/// Get current time in nanoseconds since boot
pub fn now_nanos() -> u64 {
    kernel().current_tick() * 1_000_000
}

/// println! macro for apps
#[macro_export]
macro_rules! app_println {
    () => ($crate::print(format_args!("\n")));
    ($($arg:tt)*) => ({
        $crate::print(format_args!("{}\n", format_args!($($arg)*)));
    })
}

#[cfg(test)]
mod tests {
    use alloc::{sync::Arc, task::Wake};
    use core::{
        future::Future,
        pin::pin,
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll, Waker},
    };

    use super::yield_now;

    struct WakeCounter(AtomicUsize);

    impl Wake for WakeCounter {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn yield_now_suspends_once_and_wakes_once_per_future() {
        let counter = Arc::new(WakeCounter(AtomicUsize::new(0)));
        let waker = Waker::from(counter.clone());
        let mut cx = Context::from_waker(&waker);
        let mut first = pin!(yield_now());
        let mut second = pin!(yield_now());

        assert_eq!(first.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(counter.0.load(Ordering::Relaxed), 1);
        assert_eq!(second.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(counter.0.load(Ordering::Relaxed), 2);
        assert_eq!(first.as_mut().poll(&mut cx), Poll::Ready(()));
        assert_eq!(second.as_mut().poll(&mut cx), Poll::Ready(()));
        assert_eq!(counter.0.load(Ordering::Relaxed), 2);
    }
}
