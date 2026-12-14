use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::sync::PoisonLock;

#[derive(Debug)]
pub(crate) struct FileHandleEntry {
    pub(crate) token: Option<crate::security::capability::TokenUse<'static>>,
    pub(crate) owner: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileHandleError {
    InvalidHandle,
    PermissionDenied,
}

struct FileHandleRegistry {
    handles: PoisonLock<BTreeMap<u64, FileHandleEntry>>,
    next_id: AtomicU64,
}

impl FileHandleRegistry {
    const fn new() -> Self {
        Self {
            handles: PoisonLock::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
        }
    }

    fn register(&self, entry: FileHandleEntry) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, entry);
        id
    }

    fn unregister_owned(&self, id: u64, caller: u64) -> Result<FileHandleEntry, FileHandleError> {
        let mut handles = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = handles.get(&id) else {
            return Err(FileHandleError::InvalidHandle);
        };
        if entry.owner != caller {
            return Err(FileHandleError::PermissionDenied);
        }
        handles.remove(&id).ok_or(FileHandleError::InvalidHandle)
    }

    fn cleanup_owner(&self, owner: u64) -> kernel_api::KapiResult<usize> {
        let entries = {
            let mut handles = self.handles.lock().unwrap_or_else(|e| e.into_inner());
            // Keep the count stable and reserve before detaching any grants.
            let count = handles
                .values()
                .filter(|entry| entry.owner == owner)
                .count();
            let mut removed = alloc::vec::Vec::new();
            removed
                .try_reserve_exact(count)
                .map_err(|_| kernel_api::KapiError::OutOfMemory)?;
            for (_, entry) in handles.extract_if(.., |_, entry| entry.owner == owner) {
                removed.push(entry);
            }
            removed
        };

        let count = entries.len();
        // Grant owners are dropped after releasing the registry lock.
        drop(entries);
        Ok(count)
    }
}

static FILE_HANDLE_REGISTRY: FileHandleRegistry = FileHandleRegistry::new();

pub(crate) fn register_handle(entry: FileHandleEntry) -> u64 {
    FILE_HANDLE_REGISTRY.register(entry)
}

pub(crate) fn unregister_handle_owned(
    id: u64,
    caller: u64,
) -> Result<FileHandleEntry, FileHandleError> {
    FILE_HANDLE_REGISTRY.unregister_owned(id, caller)
}

pub(crate) fn cleanup_owner(owner: u64) -> kernel_api::KapiResult<usize> {
    FILE_HANDLE_REGISTRY.cleanup_owner(owner)
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn file_cleanup_preserves_other_owners_and_repeated_cleanup() {
    let registry = FileHandleRegistry::new();
    let register = |owner| registry.register(FileHandleEntry { token: None, owner });
    let first = register(101);
    let other = register(102);
    let last = register(101);

    assert_eq!(registry.cleanup_owner(101), Ok(2));
    assert_eq!(registry.cleanup_owner(101), Ok(0));
    for id in [first, last] {
        assert!(matches!(
            registry.unregister_owned(id, 101),
            Err(FileHandleError::InvalidHandle)
        ));
    }
    assert!(matches!(
        registry.unregister_owned(other, 101),
        Err(FileHandleError::PermissionDenied)
    ));
    assert_eq!(registry.cleanup_owner(102), Ok(1));
}
