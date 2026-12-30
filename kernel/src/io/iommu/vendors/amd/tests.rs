// ============================================================================
// kernel/src/io/iommu/vendors/amd/tests.rs
// ============================================================================

#![cfg(feature = "qemu-test-export")]

//! Unit tests for the AMD-Vi IOMMU subsystem.

use alloc::vec::Vec;

use crate::io::iommu::common::dma::iova_allocator::IovaAllocator;
use crate::io::iommu::common::dma::page_table_pool::PageTablePool;
use crate::io::iommu::common::domain::IommuDomain as DomainState;
use crate::io::iommu::runtime::command::queue::{CommandQueue, IommuCommandKind};
use crate::io::iommu::types::{DeviceId, IommuDomainType, IommuError, PteFormat};
use crate::mm::types::PAGE_SIZE_4K;
use acpi_driver::ivrs::IvhdDeviceEntry;

use super::AmdIvmdRange;
use super::domain::{flags_for_entries, reject_excluded_ranges};
use super::map_ivmd_ranges;
use super::registers::AMD_DEFAULT_MAX_ADDR_BITS;

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_ivhd_flags_for_device_combined() {
    let device = DeviceId::new(0, 2, 0, 0);
    let devid = device.requester_id();
    let entries = alloc::vec![
        IvhdDeviceEntry::All { flags: 0x01 },
        IvhdDeviceEntry::Select { devid, flags: 0x02 },
        IvhdDeviceEntry::Range {
            start: devid,
            end: devid + 0x0f,
            flags: 0x04,
        },
        IvhdDeviceEntry::Alias {
            devid: 0x0100,
            alias: devid,
            flags: 0x08,
        },
        IvhdDeviceEntry::AliasRange {
            start: 0x0300,
            end: 0x030f,
            alias: devid,
            flags: 0x10,
        },
        IvhdDeviceEntry::ExtSelect {
            devid,
            flags: 0x20,
            ext_flags: 0,
        },
        IvhdDeviceEntry::ExtRange {
            start: devid,
            end: devid,
            flags: 0x40,
            ext_flags: 0,
        },
        IvhdDeviceEntry::Special {
            devid,
            flags: 0x80,
            handle: 0,
            variety: 0,
        },
    ];

    let flags = flags_for_entries(&entries, devid);
    assert_eq!(flags, 0xff);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_ivhd_flags_for_device_acpi_hid() {
    let device = DeviceId::new(0, 2, 0, 0);
    let devid = device.requester_id();
    let entries = alloc::vec![IvhdDeviceEntry::AcpiHid { devid, flags: 0x03 }];

    let flags = flags_for_entries(&entries, devid);
    assert_eq!(flags, 0x03);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_map_ivmd_ranges_exclusion_splits() {
    let domain = make_domain(0);

    let ranges = alloc::vec![
        AmdIvmdRange {
            segment: 0,
            devid_start: 0,
            devid_end: u16::MAX,
            range_start: 0x1000,
            range_end: 0x5000,
            unity_map: true,
            read: true,
            write: true,
            exclusion: false,
        },
        AmdIvmdRange {
            segment: 0,
            devid_start: 0,
            devid_end: u16::MAX,
            range_start: 0x2000,
            range_end: 0x3000,
            unity_map: false,
            read: true,
            write: true,
            exclusion: true,
        },
    ];

    map_ivmd_ranges(&domain, &ranges).expect("map ivmd ranges");

    let mappings = domain.mappings_snapshot();
    assert!(mappings.iter().any(|m| m.iova == 0x1000));
    assert!(mappings.iter().any(|m| m.iova == 0x3000));
    assert!(!mappings.iter().any(|m| m.iova == 0x2000));
    assert_eq!(mappings.len(), 2);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_map_for_device_rejects_exclusion_range() {
    let device = DeviceId::new(0, 0, 1, 0);
    let devid = device.requester_id();
    let ranges = [AmdIvmdRange {
        segment: device.segment,
        devid_start: devid,
        devid_end: devid,
        range_start: 0x2000,
        range_end: 0x3000,
        unity_map: false,
        read: true,
        write: true,
        exclusion: true,
    }];
    assert_eq!(
        reject_excluded_ranges(&ranges, 0x2000, 0x1000),
        Err(IommuError::InvalidAddress)
    );
    assert_eq!(reject_excluded_ranges(&ranges, 0x1000, 0x1000), Ok(()));
    assert_eq!(
        reject_excluded_ranges(&ranges, u64::MAX - 0xfff, 0x1000),
        Err(IommuError::InvalidAddress)
    );
}

// ---------------------------------------------------------------------------
// Wave1 test support
// ---------------------------------------------------------------------------

fn make_domain(id: u16) -> DomainState {
    #[cfg(any(feature = "std", target_os = "linux"))]
    {
        // The host suite isolates kernel globals by running each case in a
        // separate process. Give the real page-table allocator a direct map.
        static RAM: crate::sync::InitOnce<()> = crate::sync::InitOnce::new();
        RAM.call_once(|| {
            let len = 64 * PAGE_SIZE_4K;
            let layout = alloc::alloc::Layout::from_size_align(len, PAGE_SIZE_4K).unwrap();
            // SAFETY: nonzero page-aligned allocation. Its lifetime is the
            // host process's because the PMM permanently owns these pages.
            let base = unsafe { alloc::alloc::alloc_zeroed(layout) };
            assert!(!base.is_null());
            // Host page-table walks use identity coordinates. The pool's
            // direct map must address the same pages as those walks.
            let start = x86_64::PhysAddr::new(base.expose_provenance() as u64);
            crate::heap::set_physical_memory_offset(0);
            // SAFETY: this range maps exactly the disjoint pages transferred
            // above. No other owner can access or deallocate them.
            unsafe {
                crate::mm::phys::frame_allocator::init_frame_allocator(&[(start, len as u64)])
            }
            .unwrap();
        });
    }
    DomainState::new(
        id,
        None,
        false,
        false,
        AMD_DEFAULT_MAX_ADDR_BITS,
        4,
        IommuDomainType::Translated,
        PageTablePool::new(1, 1),
        PteFormat::Amd,
    )
}

// ---------------------------------------------------------------------------
// Wave1 #[test_case] tests
// ---------------------------------------------------------------------------

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn domain_changes_are_visible_when_queued_invalidation_completes() {
    let domain = make_domain(1);
    let queue = CommandQueue::new(None).expect("command queue");
    let iova = PAGE_SIZE_4K as u64;
    let invalidate = |mapped| {
        let completion = queue
            .submit(IommuCommandKind::InvalidateIotlbDomain {
                domain: domain.id(),
            })
            .expect("submit domain invalidation");
        let processed = queue.process_once(|command| match command {
            IommuCommandKind::InvalidateIotlbDomain { domain: id } if *id == domain.id() => {
                assert_eq!(domain.mapping(iova).is_some(), mapped);
                Ok(0)
            }
            _ => Err(()),
        });
        assert_eq!(processed, 1);
        assert_eq!(completion.wait_blocking(), 0);
    };
    domain
        .map(iova, 0x10000, PAGE_SIZE_4K as u64, true, true)
        .unwrap();
    invalidate(true);
    domain.unmap(iova).unwrap();
    invalidate(false);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_map_device_nonblocking() {
    let domain = make_domain(1);

    let size = PAGE_SIZE_4K as u64;
    let allocator =
        IovaAllocator::new(PAGE_SIZE_4K as u64, (1u64 << 20) - PAGE_SIZE_4K as u64).unwrap();
    let iova = allocator.allocate_contiguous(size, size).unwrap();

    domain.map(iova, 0x10000, size, true, true).unwrap();
    assert!(domain.mapping(iova).is_some());

    domain.unmap(iova).unwrap();
    allocator.free_immediate(iova, size).unwrap();
    assert!(domain.mapping(iova).is_none());
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_dma_mask_respects_32bit_limit() {
    let allocator =
        IovaAllocator::new(PAGE_SIZE_4K as u64, (1u64 << 20) - PAGE_SIZE_4K as u64).unwrap();

    let size = PAGE_SIZE_4K as u64;
    let mask = 0xFFFF_FFFFu64;

    let iova = allocator
        .allocate_with_limit(
            size,
            crate::io::iommu::common::dma::iova_allocator::PageGranularity::Page4K,
            mask,
        )
        .unwrap();
    assert!(iova < 0x1_0000_0000, "IOVA {:#x} exceeds 32-bit mask", iova);
    allocator.free_immediate(iova, size).unwrap();
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_cmdqueue_pressure() {
    let cq = CommandQueue::new(None).expect("command queue");
    let count = 32usize;
    let mut completions = Vec::new();
    for i in 0..count {
        let cmd = IommuCommandKind::InvalidateIotlbDomain { domain: i as u16 };
        completions.push(cq.submit(cmd).expect("submit"));
    }

    let mut total_processed = 0;
    // LOOP_PROOF: mode=event; reason=Loop progress is controlled by explicit break or return on state transitions/events.;
    loop {
        let n = cq.process_once(|_| Ok(0));
        total_processed += n;
        if n == 0 {
            break;
        }
    }

    assert_eq!(total_processed, count);
    drop(completions);
    assert_eq!(cq.processed_total(), count);
}

// ---------------------------------------------------------------------------
// Wave5 (Interrupt Remapping) #[test_case] tests
// ---------------------------------------------------------------------------

use super::cmd::AmdCommand;

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_wave5_irt_invalidation_cmd_format() {
    let devid: u16 = 0x0108;
    let cmd = AmdCommand::invalidate_interrupt_table(devid);
    assert_eq!(cmd.data[0] & 0xFFFF, devid as u32);
    assert_eq!((cmd.data[1] >> 28) & 0x0F, 0x05);
}
