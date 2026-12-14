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
    /// Elapsed microseconds from software TX submission to RX processing.
    /// Excludes the command queue wait; this is not a NIC wire timestamp.
    pub rtt_us: u64,
}

type EchoKey = (u32, u16);

/// The IPv4 ping service's wire identifier, shared by TX and RX. It does
/// not distinguish successive requests that reuse the same sequence.
pub(crate) const PING_IDENTIFIER: u16 = 0x1234;

/// Local command identity, not the ICMP identifier on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EchoOwner(u64);

#[derive(Clone, Copy)]
enum EchoPhase {
    Queued,
    Submitting { first_rx_ns: Option<u64> },
    Sent { started_ns: u64 },
    Complete { rtt_us: u64 },
    Rejected,
}

struct PingWaiter {
    owner: EchoOwner,
    waker: Option<Waker>,
    phase: EchoPhase,
}

impl PingWaiter {
    fn complete(&mut self, started_ns: u64, received_ns: u64) -> Option<Waker> {
        self.phase = EchoPhase::Complete {
            rtt_us: received_ns.saturating_sub(started_ns) / 1_000,
        };
        self.waker.take()
    }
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
    owner: EchoOwner,
}

impl EchoWaiter {
    pub(crate) fn owner(&self) -> EchoOwner {
        self.owner
    }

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
            if let EchoPhase::Complete { rtt_us } = entry.phase {
                return Poll::Ready(Ok(IcmpEchoResult {
                    source: self.key.0.to_be_bytes(),
                    sequence: self.key.1,
                    rtt_us,
                }));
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
        let owner = EchoOwner(owner);
        slot.insert(PingWaiter {
            owner,
            waker: None,
            phase: EchoPhase::Queued,
        });
        Ok(EchoWaiter {
            runtime: self,
            key,
            owner,
        })
    }

    /// The TX callback returns its start timestamp only if the frame was
    /// admitted. RX can run during submission, so defer publication until
    /// admission succeeds and the same registration still owns this key.
    pub(crate) fn submit_echo(
        &self,
        target: [u8; 4],
        sequence: u16,
        owner: Option<EchoOwner>,
        transmit: impl FnOnce() -> Option<u64>,
    ) -> bool {
        let Some(owner) = owner else {
            return transmit().is_some();
        };
        let key = (u32::from_be_bytes(target), sequence);
        {
            let Ok(mut registry) = self.echo_registry.lock() else {
                return false;
            };
            let Some(entry) = registry.waiters.get_mut(&key) else {
                return false;
            };
            if entry.owner != owner || !matches!(entry.phase, EchoPhase::Queued) {
                return false;
            }
            entry.phase = EchoPhase::Submitting { first_rx_ns: None };
        }

        // Neither device admission nor wake callbacks may run under this lock.
        let started = transmit();
        let wake = {
            let Ok(mut registry) = self.echo_registry.lock() else {
                return started.is_some();
            };
            let Some(entry) = registry.waiters.get_mut(&key).filter(|e| e.owner == owner) else {
                return started.is_some();
            };
            let Some(started_ns) = started else {
                // Preserve the existing deadline for a failed transmission.
                entry.phase = EchoPhase::Rejected;
                return false;
            };
            if let EchoPhase::Submitting {
                first_rx_ns: Some(received_ns),
            } = entry.phase
            {
                entry.complete(started_ns, received_ns)
            } else {
                entry.phase = EchoPhase::Sent { started_ns };
                None
            }
        };
        if let Some(waker) = wake {
            waker.wake();
        }
        true
    }

    pub(crate) fn notify_echo_reply(&self, source: [u8; 4], sequence: u16, received_ns: u64) {
        let key = (u32::from_be_bytes(source), sequence);
        let wake = {
            let Ok(mut registry) = self.echo_registry.lock() else {
                return;
            };
            let Some(entry) = registry.waiters.get_mut(&key) else {
                return;
            };
            let EchoPhase::Sent { started_ns } = entry.phase else {
                if let EchoPhase::Submitting { first_rx_ns } = &mut entry.phase {
                    first_rx_ns.get_or_insert(received_ns);
                }
                return;
            };
            entry.complete(started_ns, received_ns)
        };
        if let Some(waker) = wake {
            waker.wake();
        }
    }
}

pub(crate) fn icmp_runtime_in(runtime: NetRuntimeHandle) -> &'static IcmpRuntimeState {
    &runtime.context().icmp
}
