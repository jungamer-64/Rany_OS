// ============================================================================
// kernel/src/io/iommu/vendors/amd/domain.rs
// ============================================================================

//! AMD-Vi domain management, device attach/detach, and DTE construction.

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::io::iommu::common::domain::IommuDomain as DomainState;
use crate::io::iommu::common::tables::virt_ptr_to_phys;
use crate::io::iommu::types::{DeviceId, IommuDomainType, IommuError, PteFormat};
use crate::mm::types::PAGE_SIZE_4K;
use acpi_driver::ivrs::IvhdDeviceEntry;

use super::device_table::{AmdDeviceTable, AmdDeviceTableEntry};
use super::registers::*;
use super::{AmdDomainInfo, AmdIommuDriver, AmdIvmdRange};

// ---------------------------------------------------------------------------
// Alignment helpers
// ---------------------------------------------------------------------------

mod driver_ops;

#[derive(Debug)]
pub(super) struct AmdDeviceBinding {
    unit: usize,
    requesters: Vec<u16>,
    state: BindingState,
}

#[derive(Debug)]
enum BindingState {
    Publishing(Attachment),
    Attached(Attachment),
    Blocking {
        attachment: Option<Attachment>,
        isolate: bool,
    },
    Isolated,
}

#[derive(Debug)]
struct Attachment {
    domain: Arc<DomainState>,
    interrupts: Option<super::irt::InterruptTable>,
}

impl AmdDeviceBinding {
    pub(super) fn requesters(&self) -> (usize, &[u16]) {
        (self.unit, &self.requesters)
    }
}

pub(super) fn align_down(value: u64, align: usize) -> u64 {
    crate::util::align_down_u64(value, align as u64)
}

pub(super) fn align_up(value: u64, align: usize) -> u64 {
    crate::util::align_up_u64(value, align as u64)
}

// ---------------------------------------------------------------------------
// IVMD range mapping
// ---------------------------------------------------------------------------

/// Collect aligned exclusion ranges from IVMD entries.
fn collect_exclusion_ranges<'a>(
    ranges: impl IntoIterator<Item = &'a AmdIvmdRange>,
    page_size: usize,
) -> Result<Vec<(u64, u64)>, IommuError> {
    let mut exclusions = Vec::new();
    for range in ranges {
        if !range.exclusion {
            continue;
        }
        let start = align_down(range.range_start, page_size);
        let end = align_up(range.range_end, page_size);
        if end <= start {
            continue;
        }
        exclusions
            .try_reserve(1)
            .map_err(|_| IommuError::MetadataAllocation)?;
        exclusions.push((start, end));
    }
    Ok(exclusions)
}

/// Yield the gaps in [start, end) without allocating between mappings.
/// The nonempty exclusions must be sorted by start, so each gap is final.
fn subtract_exclusions(
    start: u64,
    end: u64,
    sorted_exclusions: &[(u64, u64)],
) -> impl Iterator<Item = (u64, u64)> + '_ {
    let mut cursor = start;
    let mut exclusions = sorted_exclusions.iter();
    core::iter::from_fn(move || {
        // LOOP_PROOF: mode=condition; reason=Each step consumes one entry of the finite exclusion slice or advances the cursor to end, returning any positive gap.;
        while cursor < end {
            let gap_start = cursor;
            let (gap_end, next) = match exclusions.next() {
                Some(&(lo, hi)) if lo < end => (lo, hi),
                _ => (end, end), // Emit the remaining suffix once.
            };
            cursor = cursor.max(next);
            if gap_start < gap_end {
                return Some((gap_start, gap_end));
            }
        }
        None
    })
}

/// Map a set of (start, end) segments into the domain with the given permissions.
fn map_unity_segments(
    domain: &DomainState,
    segments: impl Iterator<Item = (u64, u64)>,
    read: bool,
    write: bool,
) -> Result<(), IommuError> {
    for (seg_start, seg_end) in segments {
        if seg_end <= seg_start {
            continue;
        }
        let size = seg_end - seg_start;
        // SAFETY: the caller supplied the firmware reservations for this requester.
        unsafe { domain.map_firmware_identity(seg_start, size, read, write)? };
    }
    Ok(())
}

#[cfg(all(test, feature = "qemu-test-export"))]
pub(crate) fn map_ivmd_ranges(
    domain: &DomainState,
    ranges: &[AmdIvmdRange],
) -> Result<(), IommuError> {
    map_ivmd_selection(domain, ranges.iter())
}

fn map_ivmd_selection<'a>(
    domain: &DomainState,
    ranges: impl Iterator<Item = &'a AmdIvmdRange> + Clone,
) -> Result<(), IommuError> {
    let page_size = PAGE_SIZE_4K;
    // Both passes borrow the same immutable firmware records. Only the
    // iterator cursor and its requester filter are copied.
    // Sort only the private exclusion list, not the firmware mapping order.
    let mut exclusions = collect_exclusion_ranges(ranges.clone(), page_size)?;
    exclusions.sort_unstable();

    for range in ranges {
        if !range.unity_map || range.exclusion {
            continue;
        }

        let start = align_down(range.range_start, page_size);
        let end = align_up(range.range_end, page_size);
        if end <= start {
            continue;
        }

        let segments = subtract_exclusions(start, end, &exclusions);
        map_unity_segments(domain, segments, range.read, range.write)?;
    }

    Ok(())
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn ivmd_unity_segments_emit_ordered_gaps_and_suffix() {
    let exclusions = [(0, 2), (4, 6), (5, 8), (6, 7), (8, 9), (11, 12), (16, 18)];
    assert!(subtract_exclusions(1, 16, &exclusions).eq([(2, 4), (9, 11), (12, 16)]));
    assert!(subtract_exclusions(2, 4, &exclusions).eq([(2, 4)]));
    assert!(subtract_exclusions(4, 9, &exclusions).next().is_none());
    assert!(subtract_exclusions(1, 5, &[]).eq([(1, 5)]));
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn ivmd_exclusions_preserve_firmware_order_and_empty_input() {
    let first = AmdIvmdRange {
        segment: 0,
        devid_start: 0,
        devid_end: u16::MAX,
        range_start: 0x5000,
        range_end: 0x7000,
        unity_map: false,
        read: true,
        write: true,
        exclusion: true,
    };
    let second = AmdIvmdRange {
        range_start: 0x2000,
        range_end: 0x3000,
        ..first
    };
    assert_eq!(
        collect_exclusion_ranges(&[first, second], PAGE_SIZE_4K).unwrap(),
        [(0x5000, 0x7000), (0x2000, 0x3000)]
    );
    assert!(
        collect_exclusion_ranges(&[], PAGE_SIZE_4K)
            .unwrap()
            .is_empty()
    );
}

// ---------------------------------------------------------------------------
// Domain management methods on AmdIommuDriver
// ---------------------------------------------------------------------------

/// デバイスIDが範囲内にあるかチェックする
pub(super) fn devid_in_range(devid: u16, start: u16, end: u16) -> bool {
    devid >= start && devid <= end
}

/// Check if an IVHD device entry matches a given device ID and return its flags.
pub(super) fn ivhd_entry_flags_for_devid(entry: &IvhdDeviceEntry, devid: u16) -> u8 {
    match entry {
        IvhdDeviceEntry::All { flags } => *flags,
        IvhdDeviceEntry::Select { devid: e, flags }
        | IvhdDeviceEntry::ExtSelect {
            devid: e, flags, ..
        }
        | IvhdDeviceEntry::Special {
            devid: e, flags, ..
        }
        | IvhdDeviceEntry::AcpiHid { devid: e, flags } => {
            if *e == devid {
                *flags
            } else {
                0
            }
        }
        IvhdDeviceEntry::Range { start, end, flags }
        | IvhdDeviceEntry::ExtRange {
            start, end, flags, ..
        } => {
            if devid_in_range(devid, *start, *end) {
                *flags
            } else {
                0
            }
        }
        IvhdDeviceEntry::Alias {
            devid: e,
            alias,
            flags,
        } => {
            if *e == devid || *alias == devid {
                *flags
            } else {
                0
            }
        }
        IvhdDeviceEntry::AliasRange {
            start,
            end,
            alias,
            flags,
        } => {
            if devid_in_range(devid, *start, *end) || *alias == devid {
                *flags
            } else {
                0
            }
        }
    }
}

pub(super) fn flags_for_entries(entries: &[IvhdDeviceEntry], devid: u16) -> u8 {
    entries.iter().fold(0, |flags, entry| {
        flags | ivhd_entry_flags_for_devid(entry, devid)
    })
}

/// Derive the lookup from the immutable IVRS inventory once, before admitting DMA.
pub(super) fn requester_aliases(
    units: &[super::AmdIommuUnit],
) -> Result<hashbrown::HashMap<DeviceId, DeviceId>, IommuError> {
    let mut aliases = hashbrown::HashMap::new();
    for unit in units {
        add_requester_aliases(&mut aliases, unit.segment, &unit.device_entries)?;
    }
    Ok(aliases)
}

fn add_requester_aliases(
    aliases: &mut hashbrown::HashMap<DeviceId, DeviceId>,
    segment: u16,
    entries: &[IvhdDeviceEntry],
) -> Result<(), IommuError> {
    for entry in entries {
        let (start, end, alias) = match *entry {
            IvhdDeviceEntry::Alias { devid, alias, .. } => (devid, devid, alias),
            IvhdDeviceEntry::AliasRange {
                start, end, alias, ..
            } => (start, end, alias),
            _ => continue,
        };
        if start > end {
            return Err(IommuError::FirmwareScope);
        }
        aliases
            .try_reserve(usize::from(end - start) + 1)
            .map_err(|_| IommuError::MetadataAllocation)?;
        let canonical = DeviceId::from_bus_devfn(segment, (alias >> 8) as u8, alias as u8);
        for source in start..=end {
            if source == alias {
                continue;
            }
            let source = DeviceId::from_bus_devfn(segment, (source >> 8) as u8, source as u8);
            if aliases
                .insert(source, canonical)
                .is_some_and(|old| old != canonical)
            {
                return Err(IommuError::FirmwareScope);
            }
        }
    }
    Ok(())
}

pub(super) fn reject_excluded_ranges<'a>(
    ranges: impl IntoIterator<Item = &'a AmdIvmdRange>,
    physical: u64,
    size: u64,
) -> Result<(), IommuError> {
    if size == 0 {
        return Ok(());
    }
    let end = physical
        .checked_add(size)
        .ok_or(IommuError::InvalidAddress)?;
    if ranges.into_iter().any(|range| {
        range.exclusion
            && range.range_start < range.range_end
            && physical < range.range_end
            && end > range.range_start
    }) {
        return Err(IommuError::InvalidAddress);
    }
    Ok(())
}

#[cfg(test)]
mod alias_tests {
    use super::*;

    #[cfg_attr(any(feature = "std", target_os = "linux"), test)]
    #[cfg_attr(not(any(feature = "std", target_os = "linux")), test_case)]
    fn alias_cohorts_are_segment_local_and_reject_ambiguous_requesters() {
        let mut aliases = hashbrown::HashMap::new();
        let range = IvhdDeviceEntry::AliasRange {
            start: 0x108,
            end: 0x10f,
            alias: 0x204,
            flags: 0,
        };
        add_requester_aliases(&mut aliases, 1, &[range]).unwrap();
        assert_eq!(aliases.len(), 8);
        let source = DeviceId::from_bus_devfn(1, 1, 8);
        assert_eq!(aliases[&source], DeviceId::from_bus_devfn(1, 2, 4));
        assert!(!aliases.contains_key(&DeviceId::from_bus_devfn(0, 1, 8)));

        let conflicting = IvhdDeviceEntry::Alias {
            devid: 0x108,
            alias: 0x208,
            flags: 0,
        };
        assert_eq!(
            add_requester_aliases(&mut aliases, 1, &[conflicting]),
            Err(IommuError::FirmwareScope)
        );
    }
}
