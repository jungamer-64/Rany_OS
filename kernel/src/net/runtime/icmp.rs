// ============================================================================
// kernel/src/net/runtime/icmp.rs - runtime-owned ICMP state
// ============================================================================

use crate::net::l4::types::EndpointError;
use crate::net::runtime::NetRuntimeHandle;
use crate::sync::PoisonLock;
use alloc::collections::{BTreeMap, btree_map::Entry};
use core::task::{Poll, Waker};

extern crate alloc;

#[derive(Debug, Clone, Copy)]
pub struct IcmpEchoResult {
    pub source: [u8; 4],
    pub sequence: u16,
    pub rtt_us: u64,
}

type EchoKey = (u32, u16);

struct PingWaiter {
    owner: u64,
    waker: Option<Waker>,
    result: Option<IcmpEchoResult>,
}

struct IcmpEchoRegistry {
    next_owner: u64,
    waiters: BTreeMap<EchoKey, PingWaiter>,
}

pub(crate) struct IcmpRuntimeState {
    echo_registry: PoisonLock<IcmpEchoRegistry>,
}

/// Only this registration may observe or retire its slot. The future owns
/// the deadline; a periodic sweep must not remove a sleeping task's waker.
pub(crate) struct EchoWaiter {
    runtime: &'static IcmpRuntimeState,
    key: EchoKey,
    owner: u64,
}

impl EchoWaiter {
    pub(crate) fn poll_result(&self, waker: &Waker) -> Poll<Result<IcmpEchoResult, EndpointError>> {
        // Do not call a RawWaker's clone or drop hooks under the registry lock.
        let replacement = waker.clone();
        let previous = {
            let mut registry = self
                .runtime
                .echo_registry
                .lock()
                .map_err(|_| EndpointError::Internal)?;
            let Some(entry) = registry
                .waiters
                .get_mut(&self.key)
                .filter(|entry| entry.owner == self.owner)
            else {
                return Poll::Ready(Err(EndpointError::NotFound));
            };
            if let Some(result) = entry.result {
                return Poll::Ready(Ok(result));
            }
            entry.waker.replace(replacement)
        };
        drop(previous);
        Poll::Pending
    }
}

impl Drop for EchoWaiter {
    fn drop(&mut self) {
        let retired = {
            let mut registry = self
                .runtime
                .echo_registry
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match registry.waiters.entry(self.key) {
                Entry::Occupied(slot) if slot.get().owner == self.owner => slot.remove(),
                _ => return,
            }
        };
        drop(retired);
    }
}

impl IcmpRuntimeState {
    pub(crate) const fn new() -> Self {
        Self {
            echo_registry: PoisonLock::new(IcmpEchoRegistry {
                next_owner: 0,
                waiters: BTreeMap::new(),
            }),
        }
    }

    pub(crate) fn register_echo_waiter(
        &'static self,
        target: [u8; 4],
        sequence: u16,
    ) -> Result<EchoWaiter, EndpointError> {
        let key = (u32::from_be_bytes(target), sequence);
        let mut registry = self
            .echo_registry
            .lock()
            .map_err(|_| EndpointError::Internal)?;
        let IcmpEchoRegistry {
            next_owner,
            waiters,
        } = &mut *registry;
        let Entry::Vacant(slot) = waiters.entry(key) else {
            return Err(EndpointError::AddressInUse);
        };
        let owner = next_owner
            .checked_add(1)
            .ok_or(EndpointError::ResourceExhausted)?;
        *next_owner = owner;
        slot.insert(PingWaiter {
            owner,
            waker: None,
            result: None,
        });
        Ok(EchoWaiter {
            runtime: self,
            key,
            owner,
        })
    }

    pub(crate) fn notify_echo_reply(&self, source: [u8; 4], sequence: u16, rtt_us: u64) {
        let key = (u32::from_be_bytes(source), sequence);
        let wake = {
            let Ok(mut registry) = self.echo_registry.lock() else {
                return;
            };
            let Some(entry) = registry.waiters.get_mut(&key) else {
                return;
            };
            entry.result = Some(IcmpEchoResult {
                source,
                sequence,
                rtt_us,
            });
            entry.waker.take()
        };
        if let Some(waker) = wake {
            waker.wake();
        }
    }
}

pub(crate) fn icmp_runtime_in(runtime: NetRuntimeHandle) -> &'static IcmpRuntimeState {
    &runtime.context().icmp
}
