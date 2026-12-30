//! Packet RAM and headers have separate lifetimes. Mapping caches retain RAM
//! after a dynamic header returns; fixed-pool headers retain it for recycling.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::ptr::NonNull;
use kernel_api::dma::DmaByteCount;
use kernel_api::resource::memory::PhysicalAddress;
use kernel_api::resource::net::{PacketBackingLease, PacketBufferMemory, PacketRef};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PacketAllocationError {
    InvalidSize,
    PhysicalMemory,
    Metadata,
    DirectMap,
    Acquisition,
}

#[cfg(not(all(test, any(feature = "std", target_os = "linux"))))]
mod storage {
    use super::*;
    use crate::mm::phys::frame_allocator::{PhysicalAllocation, alloc_contiguous_frames};
    use crate::mm::types::PAGE_SIZE_4K;
    pub(in crate::resource_registry::packet_pool) struct PacketStorage {
        allocation: Option<PhysicalAllocation>,
    }
    impl PacketStorage {
        pub(in crate::resource_registry::packet_pool) fn allocate(
            size: usize,
        ) -> Result<Arc<Self>, PacketAllocationError> {
            if size == 0 || size > isize::MAX as usize {
                return Err(PacketAllocationError::InvalidSize);
            }
            let pages = size
                .checked_add(PAGE_SIZE_4K - 1)
                .ok_or(PacketAllocationError::InvalidSize)?
                / PAGE_SIZE_4K;
            let allocation = alloc_contiguous_frames(pages)
                .map_err(|_| PacketAllocationError::PhysicalMemory)?;
            let storage = Self {
                allocation: Some(allocation),
            };
            let pointer = storage.pointer()?;
            let bytes = storage.capacity().get();
            // SAFETY: this fresh contiguous allocation is exclusively owned here.
            // Its permanent RAM direct map is initialized before any header, CPU
            // window, or device mapping can observe it.
            unsafe { pointer.as_ptr().write_bytes(0, bytes) };
            Arc::try_new(storage).map_err(|_| PacketAllocationError::Metadata)
        }
        pub(in crate::resource_registry::packet_pool) fn physical(&self) -> PhysicalAddress {
            PhysicalAddress::new(self.allocation.as_ref().expect("retained RAM").as_u64())
        }
        pub(in crate::resource_registry::packet_pool) fn capacity(&self) -> DmaByteCount {
            let bytes = self.allocation.as_ref().expect("retained RAM").size_bytes();
            DmaByteCount::new(usize::try_from(bytes).expect("allocation fits the address space"))
                .expect("physical allocation contains at least one page")
        }

        pub(in crate::resource_registry::packet_pool) fn pointer(
            &self,
        ) -> Result<NonNull<u8>, PacketAllocationError> {
            let allocation = self.allocation.as_ref().expect("retained RAM");
            let base = allocation
                .as_u64()
                .checked_add(crate::mm::virt::mapping::physical_memory_offset())
                .ok_or(PacketAllocationError::DirectMap)?;
            let last = base
                .checked_add(allocation.size_bytes() - 1)
                .ok_or(PacketAllocationError::DirectMap)?;
            x86_64::VirtAddr::try_new(base).map_err(|_| PacketAllocationError::DirectMap)?;
            x86_64::VirtAddr::try_new(last).map_err(|_| PacketAllocationError::DirectMap)?;
            let base = usize::try_from(base).map_err(|_| PacketAllocationError::DirectMap)?;
            NonNull::new(core::ptr::with_exposed_provenance_mut(base))
                .ok_or(PacketAllocationError::DirectMap)
        }
    }
    impl Drop for PacketStorage {
        fn drop(&mut self) {
            // Every device translation retains an Arc to this storage until its
            // IOTLB retirement completes. CPU windows retain it through their header.
            self.allocation.take().expect("retained RAM").release();
        }
    }
}
#[cfg(all(test, any(feature = "std", target_os = "linux")))]
mod storage {
    use super::*;
    use core::cell::UnsafeCell;

    // The host has no physical allocator or device. Its simulated physical
    // coordinates are addresses in the test process, never guest DMA targets.
    pub(in crate::resource_registry::packet_pool) struct PacketStorage {
        bytes: Box<[UnsafeCell<u8>]>,
    }

    // SAFETY: disjoint packet windows provide the only access to cell contents.
    // The slice length and address stay fixed for every retained lease.
    unsafe impl Sync for PacketStorage {}

    impl PacketStorage {
        pub(in crate::resource_registry::packet_pool) fn allocate(
            size: usize,
        ) -> Result<Arc<Self>, PacketAllocationError> {
            let mut bytes = alloc::vec::Vec::new();
            bytes
                .try_reserve_exact(size)
                .map_err(|_| PacketAllocationError::PhysicalMemory)?;
            bytes.resize_with(size, || UnsafeCell::new(0));
            Arc::try_new(Self {
                bytes: bytes.into_boxed_slice(),
            })
            .map_err(|_| PacketAllocationError::Metadata)
        }
        pub(in crate::resource_registry::packet_pool) fn pointer(
            &self,
        ) -> Result<NonNull<u8>, PacketAllocationError> {
            NonNull::new(self.bytes.as_ptr().cast_mut().cast())
                .ok_or(PacketAllocationError::DirectMap)
        }
        pub(in crate::resource_registry::packet_pool) fn physical(&self) -> PhysicalAddress {
            PhysicalAddress::new(self.bytes.as_ptr().addr() as u64)
        }
        pub(in crate::resource_registry::packet_pool) fn capacity(&self) -> DmaByteCount {
            DmaByteCount::new(self.bytes.len()).expect("nonempty packet allocation")
        }
    }
}

pub(super) use storage::PacketStorage;
impl PacketStorage {
    pub(super) fn backing(self: &Arc<Self>) -> PacketBackingLease {
        // SAFETY: this Arc owns the full contiguous physical allocation,
        // including its padding. The coordinates live as long as the Arc.
        unsafe {
            PacketBackingLease::new(
                self.physical(),
                self.capacity(),
                Arc::clone(self) as Arc<dyn Send + Sync>,
            )
        }
    }
}

unsafe fn retire_dynamic(memory: NonNull<PacketBufferMemory>) {
    // SAFETY: the unique Box was transferred on successful acquisition.
    // Only the final window reaches this callback. Mapping leases retain RAM.
    drop(unsafe { Box::from_raw(memory.as_ptr()) });
}

pub(crate) fn allocate_packet(
    capacity: usize,
    headroom: usize,
) -> Result<PacketRef, PacketAllocationError> {
    let capacity = DmaByteCount::new(capacity).ok_or(PacketAllocationError::InvalidSize)?;
    if headroom > capacity.get() {
        return Err(PacketAllocationError::InvalidSize);
    }
    let storage = PacketStorage::allocate(capacity.get())?;
    let data = storage.pointer()?;
    let physical = storage.physical();
    // SAFETY: fresh, initialized storage is retained by the header. Its
    // physical extent covers capacity and no other window accesses these bytes.
    let header = unsafe {
        PacketBufferMemory::new(data, capacity, physical, storage.backing(), retire_dynamic)
    };
    let header = Box::try_new(header).map_err(|_| PacketAllocationError::Metadata)?;
    let memory = NonNull::from(Box::leak(header));
    // SAFETY: first acquisition of this stable header. Success transfers its
    // Box to retirement. Failure publishes nothing and leaves the Box here.
    unsafe { PacketRef::acquire(memory, headroom) }.map_err(|_| {
        // SAFETY: the failed first acquisition left no competing users.
        unsafe { retire_dynamic(memory) };
        PacketAllocationError::Acquisition
    })
}
