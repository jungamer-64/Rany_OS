// ============================================================================
// kernel/src/net/l4/test_support.rs - L4 / test support
// ============================================================================

use alloc::sync::Arc;
use alloc::task::Wake;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::Waker;
use kernel_api::resource::net::PacketRef;

pub(crate) fn noop_waker() -> Waker {
    Waker::noop().clone()
}

pub(crate) fn counting_waker(counter: &'static AtomicUsize) -> Waker {
    struct Counter(&'static AtomicUsize);
    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    Waker::from(Arc::new(Counter(counter)))
}

pub(crate) fn packet_fixture(cap: usize) -> PacketRef {
    crate::resource_registry::packet_pool::allocate_packet_backing(cap, 0)
        .expect("fixture allocation")
}

pub(crate) fn packet_fixture_with_data(data: &[u8]) -> PacketRef {
    let cap = data.len().max(1);
    let mut packet = packet_fixture(cap);
    packet
        .try_resize(data.len())
        .expect("test packet fits its backing");
    packet.data_mut()[..data.len()].copy_from_slice(data);
    packet
}
