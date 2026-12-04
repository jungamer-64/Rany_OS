//! Host-owned storage for revocable IPC tickets. Drivers have no free or
//! access authority derived from an Exchange Heap address.

use alloc::vec::Vec;
use core::alloc::Layout;
use core::num::NonZeroU64;
use core::ptr::NonNull;
use hashbrown::HashMap;

use crate::domain::{DomainCodeLease, DomainId};
use crate::mm::cache::exchange_heap;
use crate::sync::{InitOnce, PoisonLock};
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
    destroy: unsafe extern "C-unwind" fn(NonNull<u8>, usize),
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
    allocations: HashMap<NonZeroU64, Entry>,
}

static REGISTRY: InitOnce<PoisonLock<Registry>> = InitOnce::new();

fn registry() -> &'static PoisonLock<Registry> {
    REGISTRY.get().unwrap_or_else(|| {
        REGISTRY.call_once(|| {
            PoisonLock::new(Registry {
                next_id: 1,
                allocations: HashMap::new(),
            })
        })
    })
}

struct Initializing(Option<NonZeroU64>);

impl Drop for Initializing {
    fn drop(&mut self) {
        if let Some(id) = self.0 {
            registry()
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .allocations
                .remove(&id);
        }
    }
}

/// # Safety
/// The caller pairs its initializer with the allocation layout and destructor.
pub(crate) unsafe fn create(
    owner: DomainId,
    init: &mut ExchangeInit,
) -> Result<NonZeroU64, KapiError> {
    let code = crate::domain::registry::acquire_resource_code_lease(owner)
        .ok_or(KapiError::PermissionDenied)?;
    let cell = code.cell().map(|_| CellDestructor {
        domain: owner,
        code,
    });
    let layout = Layout::from_size_align(init.size.max(1), init.align)
        .map_err(|_| KapiError::InvalidAddress)?;
    let pointer = exchange_heap::allocate_raw(layout).ok_or(KapiError::OutOfMemory)?;
    let memory = Memory { pointer, layout };
    // Reserve metadata and identity before consuming the typed input.
    let id = {
        let mut registry = registry().lock().unwrap_or_else(|error| error.into_inner());
        let id = NonZeroU64::new(registry.next_id).ok_or(KapiError::ResourceExhausted)?;
        registry
            .allocations
            .try_reserve(1)
            .map_err(|_| KapiError::OutOfMemory)?;
        registry.next_id = registry.next_id.checked_add(1).unwrap_or(0);
        registry.allocations.insert(
            id,
            Entry {
                owner: Owner::Domain(owner),
                backing: None,
            },
        );
        id
    };
    let mut initializing = Initializing(Some(id));
    // SAFETY: the caller pairs the prepared layout with the initializer,
    // and its exclusive context survives this synchronous invocation.
    unsafe { (init.initialize)(init.context, pointer) };
    let backing = Backing {
        memory,
        len: init.len,
        destroy: init.destroy,
        cell,
    };
    // The invoking domain still has an execution lease during construction.
    let mut registry = registry().lock().unwrap_or_else(|error| error.into_inner());
    registry
        .allocations
        .get_mut(&id)
        .expect("reserved Exchange Heap identity")
        .backing = Some(backing);
    initializing.0 = None;
    Ok(id)
}

fn change_owner(id: NonZeroU64, from: Owner, to: Owner) -> Result<(), KapiError> {
    let mut registry = registry().lock().unwrap_or_else(|error| error.into_inner());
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
        let mut registry = registry().lock().unwrap_or_else(|error| error.into_inner());
        registry.allocations.remove(&self.id);
        drop(registry);
        drop(self.backing.take());
    }
}

impl Drop for CheckedOut {
    fn drop(&mut self) {
        if let Some(backing) = self.backing.take() {
            let mut registry = registry().lock().unwrap_or_else(|error| error.into_inner());
            let entry = registry
                .allocations
                .get_mut(&self.id)
                .expect("a checked-out allocation retains its entry");
            entry.backing = Some(backing);
        }
    }
}

pub(crate) unsafe fn visit(
    id: NonZeroU64,
    caller: DomainId,
    visit: &mut ExchangeVisit,
) -> Result<(), KapiError> {
    let allocation = {
        let mut registry = registry().lock().unwrap_or_else(|error| error.into_inner());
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
    // SAFETY: the caller retains the visitor context and the exclusive
    // backing remains checked out through the synchronous callback.
    unsafe { (visit.visitor)(visit.context, backing.memory.pointer, backing.len) };
    Ok(())
}

fn retire(id: NonZeroU64, caller: Option<DomainId>) -> Result<(), KapiError> {
    let mut allocation = {
        let mut registry = registry().lock().unwrap_or_else(|error| error.into_inner());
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
    let ids = {
        let registry = registry().lock().unwrap_or_else(|error| error.into_inner());
        let owned = registry.allocations.iter().filter_map(|(&id, entry)| {
            matches!(entry.owner, Owner::Domain(domain) | Owner::Retiring(domain) if domain == owner)
                .then_some(id)
        });
        let mut ids = Vec::new();
        ids.try_reserve_exact(owned.clone().count())
            .map_err(|_| KapiError::OutOfMemory)?;
        ids.extend(owned);
        ids
    };
    for id in ids {
        retire(id, Some(owner))?;
    }
    Ok(())
}
