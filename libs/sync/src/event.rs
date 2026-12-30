//! Broadcast receipt with registration owned by each waiting Future.
//!
//! Notifications complete listeners registered at the delivery boundary. An
//! event without listeners is discarded. Polling again, or receiving another
//! task notification, does not constitute receipt. Cancellation removes only
//! that listener; it cannot clear another listener's registration.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll};

use crate::{Mutex, WakerSlot};

/// A single IRQ forwarder can rearm without growing a list. The detached
/// batch and its waiting futures retain their own references until both
/// delivery and cancellation are finished.
#[derive(Debug)]
struct Listeners {
    first: First,
    others: Vec<Arc<Receipt>>,
}

#[derive(Debug)]
enum First {
    Empty,
    Waiting(Arc<Receipt>),
    Retired(Arc<Receipt>),
}

impl Listeners {
    const fn new() -> Self {
        Self {
            first: First::Empty,
            others: Vec::new(),
        }
    }

    fn len(&self) -> usize {
        self.others.len() + usize::from(matches!(self.first, First::Waiting(_)))
    }

    fn register(&mut self) -> Arc<Receipt> {
        let receipt = match &mut self.first {
            First::Waiting(_) => {
                let receipt = Arc::new(Receipt::new());
                self.others.push(Arc::clone(&receipt));
                return receipt;
            }
            First::Retired(retired) => {
                // A dequeued callback may still arrive. Only exclusive storage
                // can lose its old notification and become a new receipt.
                if let Some(idle) = Arc::get_mut(retired) {
                    *idle = Receipt::new();
                    Arc::clone(retired)
                } else {
                    Arc::new(Receipt::new())
                }
            }
            First::Empty => Arc::new(Receipt::new()),
        };
        self.first = First::Waiting(Arc::clone(&receipt));
        receipt
    }

    fn detach(&mut self) -> (Option<Arc<Receipt>>, Vec<Arc<Receipt>>) {
        let first = if let First::Waiting(receipt) = &self.first {
            let delivery = Arc::clone(receipt);
            self.first = First::Retired(Arc::clone(receipt));
            Some(delivery)
        } else {
            None
        };
        (first, core::mem::take(&mut self.others))
    }

    fn remove(&mut self, receipt: &Arc<Receipt>) {
        // The caller still holds the receipt and clears its waker after unlock.
        if matches!(&self.first, First::Waiting(active) if Arc::ptr_eq(active, receipt)) {
            self.first = First::Retired(Arc::clone(receipt));
        } else if let Some(index) = self
            .others
            .iter()
            .position(|entry| Arc::ptr_eq(entry, receipt))
        {
            self.others.swap_remove(index);
        }
    }
}

/// Ordinary-context broadcast event. Neither registration nor notification is
/// ISR safe: callers must defer interrupt delivery before accessing the set.
#[derive(Debug)]
pub struct BroadcastEvent {
    listeners: Mutex<Listeners>,
}

impl BroadcastEvent {
    pub const fn new() -> Self {
        Self {
            listeners: Mutex::new(Listeners::new()),
        }
    }

    /// Registration begins on the first poll. Dropping the returned listener
    /// cancels its registration without affecting other listeners.
    pub fn listen(&self) -> EventListener<'_> {
        EventListener {
            event: self,
            state: ListenerState::Unregistered,
        }
    }

    /// Detaches the current set under the lock, then records receipt and calls
    /// wakers after releasing it. Listeners registered by callbacks belong to
    /// the next delivery. Hardware event data must be published before this call.
    pub fn notify(&self) {
        let (first, others) = self.listeners.lock().detach();
        for receipt in first.into_iter().chain(others) {
            receipt.received.store(true, Ordering::Release);
            receipt.waker.wake();
        }
    }

    /// Counts current registrations, excluding receipts already detached for
    /// delivery. This is an observation, not a cancellation capability.
    pub fn listener_count(&self) -> usize {
        self.listeners.lock().len()
    }

    fn cancel(&self, receipt: &Arc<Receipt>) {
        self.listeners.lock().remove(receipt);
        receipt.waker.clear();
    }
}

impl Default for BroadcastEvent {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
struct Receipt {
    received: AtomicBool,
    waker: WakerSlot,
}

impl Receipt {
    fn new() -> Self {
        Self {
            received: AtomicBool::new(false),
            waker: WakerSlot::new(),
        }
    }
}

enum ListenerState {
    Unregistered,
    Waiting(Arc<Receipt>),
    Complete,
}

/// Borrowing the event retains the registration owner until completion or
/// cancellation. The receipt owns the task waker and survives a racing delivery.
pub struct EventListener<'event> {
    event: &'event BroadcastEvent,
    state: ListenerState,
}

impl Future for EventListener<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        if matches!(self.state, ListenerState::Unregistered) {
            let receipt = self.event.listeners.lock().register();
            self.state = ListenerState::Waiting(receipt);
        }
        if let ListenerState::Waiting(receipt) = &self.state {
            // A notification between publication and registration is retained
            // by the receipt. Waker cloning can reenter the event after unlock.
            receipt.waker.register(context.waker());
        }

        match &self.state {
            ListenerState::Waiting(receipt) if !receipt.received.load(Ordering::Acquire) => {
                Poll::Pending
            }
            ListenerState::Waiting(receipt) => {
                self.event.cancel(receipt);
                self.state = ListenerState::Complete;
                Poll::Ready(())
            }
            ListenerState::Complete => Poll::Ready(()),
            ListenerState::Unregistered => unreachable!("first poll registers its receipt"),
        }
    }
}

impl Drop for EventListener<'_> {
    fn drop(&mut self) {
        if let ListenerState::Waiting(receipt) = &self.state {
            self.event.cancel(receipt);
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::task::Wake;
    use core::sync::atomic::AtomicUsize;
    use core::task::Waker;

    struct Counter(AtomicUsize);
    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn repoll_and_unrelated_wake_do_not_complete_a_listener() {
        let event = BroadcastEvent::new();
        let counter = Arc::new(Counter(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        let mut context = Context::from_waker(&waker);
        let mut listener = event.listen();
        assert!(Pin::new(&mut listener).poll(&mut context).is_pending());
        waker.wake_by_ref();
        assert!(Pin::new(&mut listener).poll(&mut context).is_pending());
        assert_eq!(event.listener_count(), 1);
        event.notify();
        assert!(Pin::new(&mut listener).poll(&mut context).is_ready());
        assert_eq!(event.listener_count(), 0);
    }

    #[test]
    fn cancellation_does_not_remove_other_listeners() {
        let event = BroadcastEvent::new();
        let mut context = Context::from_waker(Waker::noop());
        let mut first = event.listen();
        let mut second = event.listen();
        assert!(Pin::new(&mut first).poll(&mut context).is_pending());
        assert!(Pin::new(&mut second).poll(&mut context).is_pending());
        assert_eq!(event.listener_count(), 2);
        drop(first);
        assert_eq!(event.listener_count(), 1);
        event.notify();
        assert!(Pin::new(&mut second).poll(&mut context).is_ready());
        let mut later = event.listen();
        assert!(Pin::new(&mut later).poll(&mut context).is_pending());
        drop(later);
        assert_eq!(event.listener_count(), 0);
    }

    #[test]
    fn repeated_delivery_keeps_unconsumed_receipts_and_broadcasts_independent() {
        let event = BroadcastEvent::new();
        let mut cx = Context::from_waker(Waker::noop());
        let mut late = event.listen();
        assert!(Pin::new(&mut late).poll(&mut cx).is_pending());
        event.notify();
        assert_eq!(event.listener_count(), 0);
        for _ in 0..32 {
            let mut first = event.listen();
            let mut other = event.listen();
            assert!(Pin::new(&mut first).poll(&mut cx).is_pending());
            assert!(Pin::new(&mut other).poll(&mut cx).is_pending());
            assert_eq!(event.listener_count(), 2);
            event.notify();
            assert!(Pin::new(&mut other).poll(&mut cx).is_ready());
            assert!(Pin::new(&mut first).poll(&mut cx).is_ready());
        }
        let mut next = event.listen();
        assert!(Pin::new(&mut next).poll(&mut cx).is_pending());
        assert!(Pin::new(&mut late).poll(&mut cx).is_ready());
        assert!(Pin::new(&mut next).poll(&mut cx).is_pending());
    }

    #[test]
    fn delivery_racing_repoll_retains_receipt() {
        let event = BroadcastEvent::new();
        let counter = Arc::new(Counter(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        let mut context = Context::from_waker(&waker);
        let mut listener = event.listen();
        assert!(Pin::new(&mut listener).poll(&mut context).is_pending());
        let observed = std::thread::scope(|scope| {
            let notify = scope.spawn(|| event.notify());
            let observed = Pin::new(&mut listener).poll(&mut context);
            notify.join().expect("notification thread completes");
            observed
        });
        assert!(Pin::new(&mut listener).poll(&mut context).is_ready());
        let callbacks = counter.0.load(Ordering::Relaxed);
        assert!(callbacks <= 1);
        if observed.is_pending() {
            assert_eq!(callbacks, 1);
        }
    }
}
