// ============================================================================
// kernel/src/io/iommu/vendors/amd/init.rs
// ============================================================================

//! AMD-Vi hardware initialization and IVRS table parsing.

use alloc::vec::Vec;
use core::ptr::NonNull;
use core::sync::atomic::AtomicU64;

use x86_64::PhysAddr;

use hashbrown::HashMap;

use crate::io::iommu::runtime::config::IommuConfig;
use crate::io::iommu::types::IommuError;
use crate::mm::phys::frame_allocator::alloc_contiguous_frames;
use crate::mm::types::PAGE_SIZE_4K;
use crate::mm::virt::mapping::phys_to_virt;
use crate::sync::PoisonLock;
use acpi_driver::ivrs::{IvhdDeviceEntry, IvhdInfo};

use super::cmd;
use super::device_table::{AmdDeviceTable, AmdDeviceTableEntry};
use super::event_log::AmdEventLog;
use super::invalidation::AmdCommandState;
use super::{AmdIommuDriver, AmdIommuUnit, AmdIvmdRange};

use crate::io::iommu::runtime::backend::IommuBackend;
use crate::io::iommu::runtime::registry::get_iommu_driver;

// ---------------------------------------------------------------------------
// Command queue worker
// ---------------------------------------------------------------------------

const AMD_COMMAND_QUEUE_BATCH: usize = 64;

pub(crate) async fn command_queue_worker() -> Result<(), IommuError> {
    // LOOP_PROOF: mode=event; reason=The service host owns termination, missing backend or poisoned queue returns an error, and an empty finite batch awaits work.;
    loop {
        let driver = get_iommu_driver().and_then(|backend| match backend.as_ref() {
            IommuBackend::Amd(driver) => Some(driver),
            _ => None,
        });

        let Some(driver) = driver else {
            return Err(IommuError::RuntimeUnavailable);
        };

        let Some(cq) = driver.command_queue.as_ref() else {
            return Err(IommuError::RuntimeUnavailable);
        };

        let processed = cq.process_up_to(
            |kind| driver.handle_command_queue_entry(kind).map_err(|_| ()),
            AMD_COMMAND_QUEUE_BATCH,
        );

        if processed == 0 {
            cq.wait_for_work().await;
            if cq.is_poisoned() {
                return Err(IommuError::Poisoned);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Initialization helpers
// ---------------------------------------------------------------------------

fn prepare_command_state(unit: &AmdIommuUnit) -> Result<AmdCommandState, IommuError> {
    let frame_count = cmd::CMD_BUFFER_BYTES / PAGE_SIZE_4K;
    let phys_base = alloc_contiguous_frames(frame_count).map_err(|_| IommuError::OutOfMemory)?;
    let virt_base = phys_to_virt(PhysAddr::new(phys_base.as_u64()));
    let buffer_ptr = NonNull::new(virt_base.as_u64() as *mut cmd::AmdCommand)
        .ok_or(IommuError::HardwareError)?;

    // Zero the command buffer to satisfy hardware expectations.
    unsafe {
        core::ptr::write_bytes(virt_base.as_u64() as *mut u8, 0, cmd::CMD_BUFFER_BYTES);
    }

    let sync_phys = match alloc_contiguous_frames(1) {
        Ok(sync_phys) => sync_phys,
        Err(_) => {
            // Only this unit's private command RAM exists here. It has not
            // been registered for protection or published to the controller.
            crate::mm::phys::frame_allocator::dealloc_contiguous_frames(phys_base);
            return Err(IommuError::OutOfMemory);
        }
    };
    let sync_virt = phys_to_virt(PhysAddr::new(sync_phys.as_u64()));
    let sync_ptr = NonNull::new(sync_virt.as_u64() as *mut u64).ok_or(IommuError::HardwareError)?;
    unsafe {
        sync_ptr.as_ptr().write_volatile(0);
    }

    // SAFETY: phys_base exclusively owns the zeroed command RAM at buffer_ptr.
    // It moves into AmdCommandState and is retained through hardware shutdown;
    // this buffer is the only software producer of commands in that RAM.
    let buffer = unsafe {
        cmd::AmdCommandBuffer::new(
            alloc::sync::Arc::clone(&unit.registers),
            phys_base.as_u64(),
            buffer_ptr,
            cmd::CMD_BUFFER_ENTRIES,
        )?
    };

    // Security: Register command buffer and sync page as protected from DMA.
    // This prevents malicious devices from tampering with invalidation commands
    // or spoofing completion status.
    crate::io::iommu::runtime::security::register_protected_region(
        phys_base.as_u64(),
        (frame_count * PAGE_SIZE_4K) as u64,
        "AMD-Vi Command Buffer",
    );
    crate::io::iommu::runtime::security::register_protected_region(
        sync_phys.as_u64(),
        PAGE_SIZE_4K as u64,
        "AMD-Vi Sync Page",
    );

    let sync_address = sync_phys.as_u64();
    Ok(AmdCommandState {
        _backing: phys_base,
        _sync_backing: sync_phys,
        buffer,
        sync_ptr,
        sync_phys: sync_address,
        seq: AtomicU64::new(0),
    })
}

type UnitSlots = (Vec<PoisonLock<AmdCommandState>>, Vec<Option<AmdEventLog>>);

fn reserve_unit_slots(unit_count: usize) -> Result<UnitSlots, IommuError> {
    let mut cmd_states = Vec::new();
    let mut event_logs = Vec::new();
    cmd_states
        .try_reserve_exact(unit_count)
        .map_err(|_| IommuError::MetadataAllocation)?;
    event_logs
        .try_reserve_exact(unit_count)
        .map_err(|_| IommuError::MetadataAllocation)?;
    Ok((cmd_states, event_logs))
}

fn prepare_event_log(unit: &AmdIommuUnit) -> Option<AmdEventLog> {
    match AmdEventLog::new() {
        Ok(log) => Some(log),
        Err(error) => {
            log::warn!(
                "AMD-Vi event log unavailable for {:#x}: {error:?}",
                unit.base_addr
            );
            None
        }
    }
}

pub(super) fn max_devid_for_entries(entries: &[IvhdDeviceEntry]) -> u16 {
    let mut max = 0;
    for entry in entries {
        let entry_max = match entry {
            IvhdDeviceEntry::All { .. } => return u16::MAX,
            IvhdDeviceEntry::Select { devid, .. } => *devid,
            IvhdDeviceEntry::Range { start, end, .. } => (*start).max(*end),
            IvhdDeviceEntry::Alias { devid, alias, .. } => (*devid).max(*alias),
            IvhdDeviceEntry::AliasRange {
                start, end, alias, ..
            } => (*start).max(*end).max(*alias),
            IvhdDeviceEntry::ExtSelect { devid, .. } => *devid,
            IvhdDeviceEntry::ExtRange { start, end, .. } => (*start).max(*end),
            IvhdDeviceEntry::Special { devid, .. } => *devid,
            IvhdDeviceEntry::AcpiHid { devid, .. } => *devid,
        };

        if entry_max > max {
            max = entry_max;
        }
    }
    max
}

pub(super) fn init_device_tables(
    units: &[AmdIommuUnit],
) -> Result<HashMap<u16, AmdDeviceTable>, IommuError> {
    const IVHD_SPECIAL_IOAPIC: u8 = 1;
    const IVHD_SPECIAL_HPET: u8 = 2;

    let mut max_by_segment = HashMap::<u16, u16>::new();
    for unit in units {
        let max_devid = max_devid_for_entries(&unit.device_entries);
        max_by_segment
            .entry(unit.segment)
            .and_modify(|current| {
                if max_devid > *current {
                    *current = max_devid;
                }
            })
            .or_insert(max_devid);
    }

    let mut tables = HashMap::new();
    for (segment, max_devid) in max_by_segment {
        let entry_count = (max_devid as usize).saturating_add(1);
        let table = AmdDeviceTable::new(segment, entry_count)?;
        tables.insert(segment, table);
    }
    // The kernel routes these platform interrupts directly. Only requester
    // IDs explicitly identified by IVHD retain that path when DMA is blocked.
    for unit in units {
        let table = &tables[&unit.segment];
        for entry in &unit.device_entries {
            if let IvhdDeviceEntry::Special {
                devid,
                variety: IVHD_SPECIAL_IOAPIC | IVHD_SPECIAL_HPET,
                ..
            } = entry
            {
                table.write_requesters(&[*devid], AmdDeviceTableEntry::PLATFORM_INTERRUPT)?;
            }
        }
    }
    Ok(tables)
}

/// One firmware-described PCI function owns each register aperture. Some
/// firmware publishes a more expressive IVHD alongside its fallback block.
fn select_ivhd_units(ivhds: &[IvhdInfo]) -> Result<Vec<&IvhdInfo>, IommuError> {
    let mut selected: Vec<&IvhdInfo> = Vec::new();
    selected
        .try_reserve_exact(ivhds.len())
        .map_err(|_| IommuError::OutOfMemory)?;
    for candidate in ivhds {
        let existing = selected.iter_mut().find(|unit| {
            unit.pci_segment == candidate.pci_segment && unit.device_id == candidate.device_id
        });
        if let Some(unit) = existing {
            if unit.iommu_base != candidate.iommu_base
                || unit.capability_offset != candidate.capability_offset
                || (unit.block_type == candidate.block_type && *unit != candidate)
            {
                return Err(IommuError::FirmwareScope);
            }
            if candidate.block_type > unit.block_type {
                *unit = candidate;
            }
        } else {
            selected.push(candidate);
        }
    }
    Ok(selected)
}

fn copy_ivhd_device_entries(
    entries: &[IvhdDeviceEntry],
) -> Result<Vec<IvhdDeviceEntry>, IommuError> {
    let mut owned = Vec::new();
    owned
        .try_reserve_exact(entries.len())
        .map_err(|_| IommuError::OutOfMemory)?;
    for entry in entries {
        owned.push(entry.clone());
    }
    Ok(owned)
}

/// Collect AmdIommuUnit entries from parsed IVRS IVHD structures.
fn collect_ivhd_units(
    ivrs_info: &acpi_driver::ivrs::IvrsInfo,
) -> Result<Vec<AmdIommuUnit>, IommuError> {
    let descriptions = select_ivhd_units(&ivrs_info.ivhds)?;
    let mut units = Vec::new();
    units
        .try_reserve_exact(descriptions.len())
        .map_err(|_| IommuError::OutOfMemory)?;
    for ivhd in descriptions {
        let (mapping, pci) = crate::resource_registry::mmio::acquire_amd_iommu(ivhd)
            .map_err(IommuError::RegisterMapping)?;
        let registers = super::registers::AmdRegisters::new(mapping)?;
        let max_addr_bits = super::registers::max_addr_bits(registers.extended_features());
        let registers =
            alloc::sync::Arc::try_new(registers).map_err(|_| IommuError::OutOfMemory)?;
        let device_entries = copy_ivhd_device_entries(&ivhd.device_entries)?;
        units.push(AmdIommuUnit {
            segment: ivhd.pci_segment,
            base_addr: ivhd.iommu_base,
            registers,
            pci,
            flags: ivhd.flags,
            device_id: ivhd.device_id,
            iommu_info: ivhd.iommu_info,
            iommu_feature: ivhd.iommu_feature,
            device_entries,
            max_addr_bits,
        });
    }
    Ok(units)
}

/// Preserve firmware order and reserve only for accepted IVMD records.
fn collect_ivmd_ranges(
    ivrs_info: &acpi_driver::ivrs::IvrsInfo,
) -> Result<Vec<AmdIvmdRange>, IommuError> {
    let mut ranges = Vec::new();
    // LOOP_PROOF: mode=bounded; reason=Each accepted range comes from one record in the finite immutable IVMD list.;
    for range in ivrs_info
        .ivmds
        .iter()
        .cloned()
        .filter_map(AmdIvmdRange::from_ivmd)
    {
        ranges
            .try_reserve(1)
            .map_err(|_| IommuError::MetadataAllocation)?;
        ranges.push(range);
    }
    Ok(ranges)
}

/// Initialize AMD-Vi from an ACPI IVRS table.
pub fn init_iommu_from_ivrs(ivrs: &[u8], _config: IommuConfig) -> Result<(), IommuError> {
    // Initialize security subsystem (protected regions like APIC)
    crate::io::iommu::runtime::security::init();

    let ivrs_info = match acpi_driver::ivrs::parse(ivrs) {
        Ok(info) => info,
        Err(e) => {
            log::error!("Failed to parse IVRS: {:?}", e);
            return Err(IommuError::HardwareError);
        }
    };

    let units = collect_ivhd_units(&ivrs_info)?;
    if units.is_empty() {
        return Err(IommuError::NotPresent);
    }

    // Prepare caches, unit slots and IVMD metadata before acquiring command,
    // event or device-table RAM: those allocations require explicit retirement.
    let page_table_pool = AmdIommuDriver::prepare_page_table_pool()?;
    let (mut cmd_states, mut event_logs) = reserve_unit_slots(units.len())?;
    let ivmd_ranges = collect_ivmd_ranges(&ivrs_info)?;

    // Security: Register IOMMU register ranges as protected
    for unit in &units {
        crate::io::iommu::runtime::security::register_protected_region(
            unit.base_addr,
            0x4000, // The admitted control register prefix excludes counter extensions.
            "AMD-Vi IOMMU",
        );
    }

    for unit in &units {
        cmd_states.push(PoisonLock::new(prepare_command_state(unit)?));
    }
    let cmd_ready = cmd_states.len();
    for unit in &units {
        // Keep the unit's index even if its optional event log is unavailable.
        event_logs.push(prepare_event_log(unit));
    }
    let evt_ready = event_logs.iter().filter(|log| log.is_some()).count();
    let device_tables = init_device_tables(&units)?;

    let unit_count = units.len();
    let ivmd_count = ivmd_ranges.len();
    let table_count = device_tables.len();
    AmdIommuDriver::register_driver(
        units,
        ivmd_ranges,
        cmd_states,
        event_logs,
        device_tables,
        page_table_pool,
    )?;
    log::info!(
        "AMD-Vi IVRS parsed ({} unit(s), {} IVMD range(s), {} cmd buffer(s) ready, {} event log(s) ready, {} device table(s))",
        unit_count,
        ivmd_count,
        cmd_ready,
        evt_ready,
        table_count
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(feature = "std", target_os = "linux"))]
    #[test]
    fn ivmd_metadata_preserves_order_and_requester_scope() {
        let single = acpi_driver::ivrs::IvmdInfo {
            block_type: 0x21,
            flags: 0x03,
            length: 32,
            device_id: 0x108,
            aux: 0,
            pci_segment: 0,
            range_start: 0x5000,
            range_length: 0x1000,
        };
        let group = acpi_driver::ivrs::IvmdInfo {
            block_type: 0x22,
            flags: 0x08,
            device_id: 0x110,
            aux: 0x117,
            range_start: 0x2000,
            ..single.clone()
        };
        let mut info = acpi_driver::ivrs::IvrsInfo {
            info: 0,
            ivhds: Vec::new(),
            ivmds: alloc::vec![single, group],
        };
        let ranges = collect_ivmd_ranges(&info).unwrap();
        assert_eq!(ranges.len(), 2);
        assert_eq!(
            (ranges[0].range_start, ranges[0].range_end),
            (0x5000, 0x6000)
        );
        assert!(ranges[0].unity_map && ranges[0].read && !ranges[0].write);
        assert!(ranges[0].applies_to_devid(0x108));
        assert!(!ranges[0].applies_to_devid(0x110));
        assert!(ranges[1].exclusion && ranges[1].applies_to_devid(0x117));
        assert_eq!((ranges[1].devid_start, ranges[1].devid_end), (0x110, 0x117));
        info.ivmds.clear();
        assert!(collect_ivmd_ranges(&info).unwrap().is_empty());
    }

    #[cfg(any(feature = "std", target_os = "linux"))]
    #[test]
    fn unit_slots_reserve_both_vectors_before_buffer_setup() {
        let (cmd_states, mut event_logs) = reserve_unit_slots(2).unwrap();
        assert!(cmd_states.is_empty());
        assert!(event_logs.is_empty());
        assert!(cmd_states.capacity() >= 2);
        let capacity = event_logs.capacity();
        assert!(capacity >= 2);
        event_logs.push(None);
        event_logs.push(None);
        assert_eq!(event_logs.len(), 2);
        assert_eq!(event_logs.capacity(), capacity);
    }

    #[cfg(any(feature = "std", target_os = "linux"))]
    #[test]
    fn ivhd_device_copy_preserves_requester_order_and_aliases() {
        let entries = [
            IvhdDeviceEntry::Select {
                devid: 0x0100,
                flags: 1,
            },
            IvhdDeviceEntry::AliasRange {
                start: 0x0110,
                end: 0x0117,
                alias: 0x0100,
                flags: 2,
            },
            IvhdDeviceEntry::Range {
                start: 0x0120,
                end: 0x0127,
                flags: 4,
            },
        ];
        let owned = copy_ivhd_device_entries(&entries).unwrap();
        assert_eq!(owned.as_slice(), &entries);
        assert_ne!(owned.as_ptr(), entries.as_ptr());
        assert!(copy_ivhd_device_entries(&[]).unwrap().is_empty());
    }

    fn ivhd(block_type: u8, device_id: u16, iommu_base: u64) -> IvhdInfo {
        IvhdInfo {
            block_type,
            flags: 0,
            length: if block_type == 0x10 { 28 } else { 44 },
            device_id,
            capability_offset: 0x40,
            iommu_base,
            pci_segment: 0,
            iommu_info: 0,
            iommu_feature: 0,
            device_entries: alloc::vec![IvhdDeviceEntry::All { flags: 0 }],
        }
    }

    #[cfg_attr(any(feature = "std", target_os = "linux"), test)]
    #[cfg_attr(not(any(feature = "std", target_os = "linux")), test_case)]
    fn ivhd_alternatives_share_one_hardware_owner() {
        let fallback = ivhd(0x10, 2, 0xfed8_0000);
        let extended = ivhd(0x11, 2, 0xfed8_0000);
        let other_unit = ivhd(0x10, 3, 0xfed9_0000);
        for entries in [
            [fallback.clone(), extended.clone(), other_unit.clone()],
            [extended.clone(), fallback.clone(), other_unit.clone()],
        ] {
            assert_eq!(
                select_ivhd_units(&entries),
                Ok(alloc::vec![&extended, &other_unit])
            );
        }
        let conflicting = ivhd(0x40, 2, 0xfeda_0000);
        assert_eq!(
            select_ivhd_units(&[fallback, conflicting]),
            Err(IommuError::FirmwareScope)
        );
    }
}
