//! Host-owned storage for revocable IPC tickets. Drivers have no free or
//! access authority derived from an Exchange Heap address.

use alloc::collections::BTreeMap;
use core::alloc::Layout;
use core::num::NonZeroU64;
use core::ptr::NonNull;

use crate::domain::{DomainCodeLease, DomainId};
use crate::mm::cache::exchange_heap;
use crate::sync::PoisonLock;
use kernel_api::KapiError;
use kernel_api::ipc::{ExchangeInit, ExchangeVisit};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Owner {
    Domain(DomainId),
    Queue,
    Retiring(DomainId),
}

struct Memory {
    pointer: NonNull<u8>,
    layout: Layout,
}

// SAFETY: the only live access is a synchronous visit to uniquely owned storage.
unsafe impl Send for Memory {}

impl Drop for Memory {
    fn drop(&mut self) {
        // SAFETY: terminal ownership holds the allocation's original layout,
        // after any initialized payload and CPU visit have finished.
        unsafe { exchange_heap::deallocate_raw(self.pointer, self.layout) };
    }
}

struct CellDestructor {
    domain: DomainId,
    code: DomainCodeLease,
}

struct Backing {
    memory: Memory,
    len: usize,
    destroy: unsafe fn(NonNull<u8>, usize),
    cell: Option<CellDestructor>,
}

impl Backing {
    fn destroy(&self) -> Result<(), KapiError> {
        if let Some(cell) = &self.cell {
            let _guard = crate::task::execution::enter_resource_callback(
                cell.domain,
                &cell.code,
                crate::domain::registry::ResourceInvocation::Finalize,
            )
            .map_err(|_| KapiError::Busy)?;
            // SAFETY: the originating image remains mapped throughout its
            // destructor callback, which contains cell unwinding locally.
            unsafe { (self.destroy)(self.memory.pointer, self.len) };
        } else {
            // SAFETY: the initialized storage retains a resident kernel destructor.
            unsafe { (self.destroy)(self.memory.pointer, self.len) };
        }
        Ok(())
    }
}

struct Entry {
    owner: Owner,
    // A synchronous visitor or finalizer takes the backing outside the lock.
    backing: Option<Backing>,
}

struct Registry {
    next_id: u64,
    allocations: BTreeMap<NonZeroU64, Entry>,
}

static REGISTRY: PoisonLock<Registry> = PoisonLock::new(Registry {
    next_id: 1,
    allocations: BTreeMap::new(),
});

/// # Safety
/// The caller pairs its initializer with the allocation layout and destructor.
pub(crate) unsafe fn create(
    owner: DomainId,
    init: &mut ExchangeInit<'_>,
) -> Result<NonZeroU64, KapiError> {
    let code = crate::domain::registry::acquire_resource_code_lease(owner)
        .ok_or(KapiError::PermissionDenied)?;
    let cell = code.cell().map(|_| CellDestructor {
        domain: owner,
        code,
    });
    let layout = Layout::from_size_align(init.layout.size().max(1), init.layout.align())
        .map_err(|_| KapiError::InvalidAddress)?;
    let pointer = exchange_heap::allocate_raw(layout).ok_or(KapiError::OutOfMemory)?;
    let memory = Memory { pointer, layout };
    // Reserve an identity before consuming the typed input.
    let id = {
        let mut registry = REGISTRY.lock().unwrap_or_else(|error| error.into_inner());
        let id = NonZeroU64::new(registry.next_id).ok_or(KapiError::ResourceExhausted)?;
        registry.next_id = registry.next_id.checked_add(1).unwrap_or(0);
        id
    };
    (init.initialize)(pointer);
    let backing = Backing {
        memory,
        len: init.len,
        destroy: init.destroy,
        cell,
    };
    // The invoking domain still has an execution lease during construction.
    let mut registry = REGISTRY.lock().unwrap_or_else(|error| error.into_inner());
    registry.allocations.insert(
        id,
        Entry {
            owner: Owner::Domain(owner),
            backing: Some(backing),
        },
    );
    Ok(id)
}

fn change_owner(id: NonZeroU64, from: Owner, to: Owner) -> Result<(), KapiError> {
    let mut registry = REGISTRY.lock().unwrap_or_else(|error| error.into_inner());
    let entry = registry
        .allocations
        .get_mut(&id)
        .ok_or(KapiError::InvalidHandle)?;
    if entry.owner != from {
        return Err(KapiError::PermissionDenied);
    }
    if entry.backing.is_none() {
        return Err(KapiError::Busy);
    }
    entry.owner = to;
    Ok(())
}

pub(super) fn enqueue(id: NonZeroU64, caller: DomainId) -> Result<(), KapiError> {
    change_owner(id, Owner::Domain(caller), Owner::Queue)
}

pub(super) fn dequeue(id: NonZeroU64, receiver: DomainId) -> Result<(), KapiError> {
    change_owner(id, Owner::Queue, Owner::Domain(receiver))
}

struct CheckedOut {
    id: NonZeroU64,
    backing: Option<Backing>,
}

impl CheckedOut {
    fn new(id: NonZeroU64, entry: &mut Entry) -> Result<Self, KapiError> {
        let backing = entry.backing.take().ok_or(KapiError::Busy)?;
        Ok(Self {
            id,
            backing: Some(backing),
        })
    }

    fn backing(&self) -> &Backing {
        self.backing
            .as_ref()
            .expect("checked-out Exchange Heap allocation")
    }

    fn finish(&mut self) {
        let mut registry = REGISTRY.lock().unwrap_or_else(|error| error.into_inner());
        registry.allocations.remove(&self.id);
        drop(registry);
        drop(self.backing.take());
    }
}

impl Drop for CheckedOut {
    fn drop(&mut self) {
        if let Some(backing) = self.backing.take() {
            let mut registry = REGISTRY.lock().unwrap_or_else(|error| error.into_inner());
            let entry = registry
                .allocations
                .get_mut(&self.id)
                .expect("a checked-out allocation retains its entry");
            entry.backing = Some(backing);
        }
    }
}

pub(crate) fn visit(
    id: NonZeroU64,
    caller: DomainId,
    visit: &mut ExchangeVisit<'_>,
) -> Result<(), KapiError> {
    let allocation = {
        let mut registry = REGISTRY.lock().unwrap_or_else(|error| error.into_inner());
        let entry = registry
            .allocations
            .get_mut(&id)
            .ok_or(KapiError::InvalidHandle)?;
        if entry.owner != Owner::Domain(caller) {
            return Err(KapiError::PermissionDenied);
        }
        CheckedOut::new(id, entry)?
    };
    let backing = allocation.backing();
    (visit.visitor)(backing.memory.pointer, backing.len);
    Ok(())
}

fn retire(id: NonZeroU64, caller: Option<DomainId>) -> Result<(), KapiError> {
    let mut allocation = {
        let mut registry = REGISTRY.lock().unwrap_or_else(|error| error.into_inner());
        let Some(entry) = registry.allocations.get_mut(&id) else {
            return Ok(());
        };
        if let Some(owner) = caller
            && !matches!(entry.owner, Owner::Domain(domain) | Owner::Retiring(domain) if domain == owner)
        {
            return Ok(());
        }
        let allocation = CheckedOut::new(id, entry)?;
        let finalizer = allocation.backing().cell.as_ref().map(|cell| cell.domain);
        entry.owner = Owner::Retiring(match entry.owner {
            Owner::Domain(domain) | Owner::Retiring(domain) => domain,
            Owner::Queue => finalizer.unwrap_or(DomainId::KERNEL),
        });
        allocation
    };
    // Cell panics are contained by the registered invocation. If a resident
    // destructor unwinds, its partially destroyed value cannot be retried.
    struct Finalizing<'a>(&'a mut CheckedOut);
    impl Drop for Finalizing<'_> {
        fn drop(&mut self) {
            self.0.finish();
        }
    }
    let finalizing = Finalizing(&mut allocation);
    if let Err(cause) = finalizing.0.backing().destroy() {
        core::mem::forget(finalizing);
        return Err(cause);
    }
    drop(finalizing);
    Ok(())
}

pub(crate) fn release(id: NonZeroU64) {
    if let Err(cause) = retire(id, None) {
        log::warn!("Exchange Heap release retained: {cause:?}");
    }
}

/// Revocation occurs after the owner has stopped running. Record IDs survive
/// successful transmission and are never recycled, so a late ticket cannot
/// access or release a subsequent allocation.
pub(in crate::resource_registry) fn cleanup(owner: DomainId) -> Result<(), KapiError> {
    // LOOP_PROOF: mode=condition; reason=Each successful iteration removes one allocation from the quiesced domain; failure returns without retrying.;
    loop {
        let next = REGISTRY
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .allocations
            .iter()
            .find_map(|(&id, entry)| {
                matches!(entry.owner,
                Owner::Domain(domain) | Owner::Retiring(domain) if domain == owner)
                .then_some(id)
            });
        let Some(id) = next else {
            return Ok(());
        };
        retire(id, Some(owner))?;
    }
}
