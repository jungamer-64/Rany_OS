use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_api::abi::driver::DriverContext as AbiDriverContext;
use kernel_api::abi::driver::PackedPciLocation;
use kernel_api::service::platform::PciDeviceInfo;

use crate::driver_domain::DriverDomainId;
use crate::driver_domain::RestartPolicy;
use crate::driver_domain::lifecycle::{self, DriverDomainConfig};
use crate::driver_registry::DriverHandle;
use crate::sync::PoisonLock;

use super::driver_pack::{self, DriverPackPciSelector};

#[derive(Clone)]
struct StagedPciDriverPack {
    manifest_name: String,
    artifact_name: String,
    artifact: Arc<[u8]>,
    allow_unsafe: bool,
    selector: DriverPackPciSelector,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageArtifactResult {
    NotStaged,
    Staged,
    Rejected(String),
}

pub enum StagedPciClaimOutcome {
    NoMatch,
    AlreadyClaimed,
    Started {
        domain_id: DriverDomainId,
        handles: Vec<DriverHandle>,
    },
    Failed(StagedPciClaimFailure),
}

#[derive(Debug)]
pub enum StagedPciClaimFailure {
    PlatformServicesUnavailable {
        driver: String,
        device: PackedPciLocation,
    },
    MemoryDecode {
        driver: String,
        device: PackedPciLocation,
        cause: kernel_api::KapiError,
    },
    BusMaster {
        driver: String,
        device: PackedPciLocation,
        cause: kernel_api::KapiError,
        memory_rollback: Result<(), kernel_api::KapiError>,
    },
    StartOutcomeUnknown {
        driver: String,
        device: PackedPciLocation,
        cause: crate::driver_domain::DriverDomainError,
    },
}

impl core::fmt::Display for StagedPciClaimFailure {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (driver, device) = match self {
            Self::PlatformServicesUnavailable { driver, device }
            | Self::MemoryDecode { driver, device, .. }
            | Self::BusMaster { driver, device, .. }
            | Self::StartOutcomeUnknown { driver, device, .. } => (driver, device),
        };
        write!(
            formatter,
            "staged PCI driver '{}' claimed {:04x}:{:02x}:{:02x}.{}",
            driver,
            device.segment(),
            device.bus(),
            device.device(),
            device.function()
        )?;
        match self {
            Self::PlatformServicesUnavailable { .. } => {
                formatter.write_str(" but PCI services are unavailable")
            }
            Self::MemoryDecode { cause, .. } => {
                write!(
                    formatter,
                    " but memory decoding could not be enabled: {cause}"
                )
            }
            Self::BusMaster {
                cause,
                memory_rollback,
                ..
            } => write!(
                formatter,
                " but bus mastering could not be enabled: {cause}; memory rollback: {memory_rollback:?}"
            ),
            Self::StartOutcomeUnknown { cause, .. } => {
                write!(formatter, " and startup outcome is unknown: {cause}")
            }
        }
    }
}

static STAGED_PCI_PACKS: PoisonLock<Vec<StagedPciDriverPack>> = PoisonLock::new(Vec::new());
static CLAIMED_PCI_LOCATORS: PoisonLock<Vec<PackedPciLocation>> = PoisonLock::new(Vec::new());

fn class_code_u32(dev: &PciDeviceInfo) -> u32 {
    ((dev.class_code.class as u32) << 16)
        | ((dev.class_code.subclass as u32) << 8)
        | dev.class_code.prog_if as u32
}

fn selector_rank(selector: DriverPackPciSelector) -> u8 {
    match selector {
        DriverPackPciSelector::ExactDevice { .. } => 3,
        DriverPackPciSelector::ClassCode {
            vendor_id: Some(_), ..
        } => 2,
        DriverPackPciSelector::ClassCode {
            vendor_id: None, ..
        } => 1,
    }
}

fn selector_matches(selector: DriverPackPciSelector, dev: &PciDeviceInfo) -> bool {
    match selector {
        DriverPackPciSelector::ExactDevice {
            vendor_id,
            device_id,
        } => dev.vendor_id.0 == vendor_id && dev.device_id.0 == device_id,
        DriverPackPciSelector::ClassCode {
            vendor_id,
            class,
            subclass,
            prog_if,
        } => {
            vendor_id.is_none_or(|expected| dev.vendor_id.0 == expected)
                && dev.class_code.class == class
                && dev.class_code.subclass == subclass
                && dev.class_code.prog_if == prog_if
        }
    }
}

fn duplicate_selector(entries: &[StagedPciDriverPack], selector: DriverPackPciSelector) -> bool {
    entries.iter().any(|entry| entry.selector == selector)
}

fn binding_name(entry: &StagedPciDriverPack, dev: &PciDeviceInfo) -> String {
    let mut name = entry.manifest_name.clone();
    name.push('@');
    name.push_str(&alloc::format!(
        "{:04x}:{:02x}:{:02x}.{}",
        dev.segment,
        dev.bdf.bus(),
        dev.bdf.device(),
        dev.bdf.function()
    ));
    name
}

fn best_match_for(dev: &PciDeviceInfo) -> Option<StagedPciDriverPack> {
    let entries = STAGED_PCI_PACKS.lock().unwrap_or_else(|e| e.into_inner());
    let mut best: Option<(u8, usize)> = None;
    for (index, entry) in entries.iter().enumerate() {
        if !selector_matches(entry.selector, dev) {
            continue;
        }

        let rank = selector_rank(entry.selector);
        if best.is_none_or(|(best_rank, _)| rank > best_rank) {
            best = Some((rank, index));
        }
    }

    best.map(|(_, index)| entries[index].clone())
}

fn claim_device(locator: PackedPciLocation) -> bool {
    let mut claimed = CLAIMED_PCI_LOCATORS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if claimed.contains(&locator) {
        return false;
    }
    claimed.push(locator);
    true
}

pub fn is_device_claimed(locator: PackedPciLocation) -> bool {
    CLAIMED_PCI_LOCATORS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&locator)
}

fn stage_driver_artifact_inner(
    artifact_name: &str,
    artifact: Arc<[u8]>,
    allow_unsafe: bool,
) -> StageArtifactResult {
    if !driver_pack::is_driver_pack(artifact.as_ref()) {
        return StageArtifactResult::NotStaged;
    }

    let parsed = match driver_pack::parse_driver_pack(artifact.as_ref()) {
        Ok(parsed) => parsed,
        Err(err) => {
            return StageArtifactResult::Rejected(alloc::format!(
                "failed to parse driver pack {}: {}",
                artifact_name,
                err
            ));
        }
    };

    let selector = match parsed.manifest.pci_selector() {
        Ok(Some(selector)) => selector,
        Ok(None) => return StageArtifactResult::NotStaged,
        Err(reason) => {
            return StageArtifactResult::Rejected(alloc::format!(
                "invalid PCI selector in {}: {}",
                artifact_name,
                reason
            ));
        }
    };

    match driver_pack::verify_driver_pack(&parsed) {
        Ok(true) => {}
        Ok(false) => {
            return StageArtifactResult::Rejected(alloc::format!(
                "unsigned driver pack {}",
                artifact_name
            ));
        }
        Err(err) => {
            return StageArtifactResult::Rejected(alloc::format!(
                "failed to verify driver pack {}: {}",
                artifact_name,
                err
            ));
        }
    }

    let mut entries = STAGED_PCI_PACKS.lock().unwrap_or_else(|e| e.into_inner());
    if duplicate_selector(&entries, selector) {
        return StageArtifactResult::Rejected(alloc::format!(
            "duplicate staged PCI selector in {}",
            artifact_name
        ));
    }

    let manifest_name = parsed.manifest.name_str();
    entries.push(StagedPciDriverPack {
        manifest_name: if manifest_name.is_empty() {
            artifact_name.to_string()
        } else {
            manifest_name.to_string()
        },
        artifact_name: artifact_name.to_string(),
        artifact,
        allow_unsafe,
        selector,
    });
    StageArtifactResult::Staged
}

pub fn stage_boot_artifact(
    artifact_name: &str,
    artifact: &[u8],
    allow_unsafe: bool,
) -> StageArtifactResult {
    stage_driver_artifact_inner(artifact_name, Arc::<[u8]>::from(artifact), allow_unsafe)
}

pub fn claim_and_start_for_device(
    dev: &PciDeviceInfo,
    mut ctx: AbiDriverContext,
) -> StagedPciClaimOutcome {
    let locator = dev.packed_locator();
    if is_device_claimed(locator) {
        return StagedPciClaimOutcome::AlreadyClaimed;
    }

    let Some(entry) = best_match_for(dev) else {
        return StagedPciClaimOutcome::NoMatch;
    };

    // Claim the physical function before enabling decoding or starting code.
    // A failed domain start may have programmed device state before its error
    // becomes observable, so the built-in path must never acquire the same BAR
    // or DMA function merely because startup did not return success.
    if !claim_device(locator) {
        return StagedPciClaimOutcome::AlreadyClaimed;
    }

    let Some(pci) = kernel_api::service::platform::try_pci() else {
        return StagedPciClaimOutcome::Failed(StagedPciClaimFailure::PlatformServicesUnavailable {
            driver: entry.manifest_name,
            device: locator,
        });
    };
    if let Err(cause) = pci.set_memory_space(dev.bdf, true) {
        return StagedPciClaimOutcome::Failed(StagedPciClaimFailure::MemoryDecode {
            driver: entry.manifest_name,
            device: locator,
            cause,
        });
    }
    if let Err(cause) = pci.set_bus_master(dev.bdf, true) {
        let memory_rollback = pci.set_memory_space(dev.bdf, false);
        return StagedPciClaimOutcome::Failed(StagedPciClaimFailure::BusMaster {
            driver: entry.manifest_name,
            device: locator,
            cause,
            memory_rollback,
        });
    }

    ctx.irq = dev.interrupt_line as u32;
    ctx.vendor_id = dev.vendor_id.0;
    ctx.device_id = dev.device_id.0;
    ctx.class_code = class_code_u32(dev);
    ctx.pci_locator = locator.raw();

    let mut config = DriverDomainConfig::new(binding_name(&entry, dev))
        .with_restart_policy(RestartPolicy::on_panic(3, 100))
        .with_capabilities(crate::security::CapabilitySet::empty())
        .with_abi_driver_context(ctx);
    if entry.allow_unsafe {
        config = config.with_unsafe_allowed();
    }

    match lifecycle::create_and_start(&config, entry.artifact.as_ref()) {
        Ok((domain_id, handles)) => {
            log::info!(
                target: "staged_pci",
                "Started staged PCI driver '{}' from '{}' for {:04x}:{:02x}:{:02x}.{}",
                entry.manifest_name,
                entry.artifact_name,
                dev.segment,
                dev.bdf.bus(),
                dev.bdf.device(),
                dev.bdf.function()
            );
            StagedPciClaimOutcome::Started { domain_id, handles }
        }
        Err(cause) => StagedPciClaimOutcome::Failed(StagedPciClaimFailure::StartOutcomeUnknown {
            driver: entry.manifest_name,
            device: locator,
            cause,
        }),
    }
}

#[cfg(test)]
pub(crate) fn reset_for_tests() {
    STAGED_PCI_PACKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    CLAIMED_PCI_LOCATORS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::driver_pack::{
        DriverPackPciSelector, build_unsigned_driver_pack_with_manifest,
    };
    use crate::loader::signature;
    use kernel_api::service::platform::{Bar, BdfAddress, ClassCode, DeviceId, VendorId};

    fn unsigned_packs_admitted() -> bool {
        signature::unsigned_artifacts_admitted_by_policy()
    }

    fn assert_unsigned_pci_pack_stage_result(result: StageArtifactResult) -> bool {
        if unsigned_packs_admitted() {
            assert_eq!(result, StageArtifactResult::Staged);
            true
        } else {
            assert!(matches!(result, StageArtifactResult::Rejected(_)));
            false
        }
    }

    fn fake_device(
        vendor_id: u16,
        device_id: u16,
        class: u8,
        subclass: u8,
        prog_if: u8,
    ) -> PciDeviceInfo {
        PciDeviceInfo {
            segment: 0,
            bdf: BdfAddress::new(0, 1, 0),
            vendor_id: VendorId(vendor_id),
            device_id: DeviceId(device_id),
            revision_id: 0,
            class_code: ClassCode::new(class, subclass, prog_if),
            header_type: 0,
            subsystem_vendor_id: 0,
            subsystem_id: 0,
            interrupt_line: 11,
            interrupt_pin: 1,
            bars: [
                Some(Bar::Memory32 {
                    base: 0x1000,
                    size: 0x1000,
                    prefetchable: false,
                }),
                None,
                None,
                None,
                None,
                None,
            ],
            capabilities: Vec::new(),
            msi_cap_offset: None,
            msix_cap_offset: None,
            pcie_cap_offset: None,
            iommu_domain_id: None,
        }
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn stage_skips_non_pci_driver_packs() {
        reset_for_tests();

        let pack = build_unsigned_driver_pack_with_manifest(
            "plain",
            &[1, 2, 3, 4],
            kernel_api::abi::driver::DRIVER_ABI_VERSION as u32,
            kernel_api::abi::driver::KERNEL_API_ABI_VERSION,
            None,
        );

        assert_eq!(
            stage_boot_artifact("plain.cell", &pack, true),
            StageArtifactResult::NotStaged
        );
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn stage_rejects_unsigned_pci_pack_under_production_policy() {
        reset_for_tests();

        let pack = build_unsigned_driver_pack_with_manifest(
            "unsigned-pci",
            &[1, 2, 3, 4],
            kernel_api::abi::driver::DRIVER_ABI_VERSION as u32,
            kernel_api::abi::driver::KERNEL_API_ABI_VERSION,
            Some(DriverPackPciSelector::ExactDevice {
                vendor_id: 0x8086,
                device_id: 0x1234,
            }),
        );

        let result = stage_boot_artifact("unsigned-pci.cell", &pack, true);
        if unsigned_packs_admitted() {
            assert_eq!(result, StageArtifactResult::Staged);
        } else {
            assert!(matches!(result, StageArtifactResult::Rejected(_)));
        }
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn stage_rejects_duplicate_selectors() {
        reset_for_tests();

        let pack = build_unsigned_driver_pack_with_manifest(
            "dup",
            &[1, 2, 3, 4],
            kernel_api::abi::driver::DRIVER_ABI_VERSION as u32,
            kernel_api::abi::driver::KERNEL_API_ABI_VERSION,
            Some(DriverPackPciSelector::ExactDevice {
                vendor_id: 0x8086,
                device_id: 0x1234,
            }),
        );

        if !assert_unsigned_pci_pack_stage_result(stage_boot_artifact("dup-a.cell", &pack, true)) {
            return;
        }
        assert!(matches!(
            stage_boot_artifact("dup-b.cell", &pack, true),
            StageArtifactResult::Rejected(_)
        ));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn best_match_prefers_exact_over_class() {
        reset_for_tests();

        let class_pack = build_unsigned_driver_pack_with_manifest(
            "class-match",
            &[1, 2, 3, 4],
            kernel_api::abi::driver::DRIVER_ABI_VERSION as u32,
            kernel_api::abi::driver::KERNEL_API_ABI_VERSION,
            Some(DriverPackPciSelector::ClassCode {
                vendor_id: None,
                class: 0x04,
                subclass: 0x03,
                prog_if: 0x00,
            }),
        );
        let exact_pack = build_unsigned_driver_pack_with_manifest(
            "exact-match",
            &[5, 6, 7, 8],
            kernel_api::abi::driver::DRIVER_ABI_VERSION as u32,
            kernel_api::abi::driver::KERNEL_API_ABI_VERSION,
            Some(DriverPackPciSelector::ExactDevice {
                vendor_id: 0x8086,
                device_id: 0x2668,
            }),
        );

        if !assert_unsigned_pci_pack_stage_result(stage_boot_artifact(
            "class.cell",
            &class_pack,
            true,
        )) {
            return;
        }
        assert!(assert_unsigned_pci_pack_stage_result(stage_boot_artifact(
            "exact.cell",
            &exact_pack,
            true,
        )));

        let device = fake_device(0x8086, 0x2668, 0x04, 0x03, 0x00);
        let matched = best_match_for(&device).expect("match");
        assert_eq!(matched.manifest_name, "exact-match");
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn best_match_prefers_vendor_qualified_class_over_plain_class() {
        reset_for_tests();

        let plain_class_pack = build_unsigned_driver_pack_with_manifest(
            "plain-class",
            &[1, 2, 3, 4],
            kernel_api::abi::driver::DRIVER_ABI_VERSION as u32,
            kernel_api::abi::driver::KERNEL_API_ABI_VERSION,
            Some(DriverPackPciSelector::ClassCode {
                vendor_id: None,
                class: 0x04,
                subclass: 0x03,
                prog_if: 0x00,
            }),
        );
        let vendor_class_pack = build_unsigned_driver_pack_with_manifest(
            "vendor-class",
            &[5, 6, 7, 8],
            kernel_api::abi::driver::DRIVER_ABI_VERSION as u32,
            kernel_api::abi::driver::KERNEL_API_ABI_VERSION,
            Some(DriverPackPciSelector::ClassCode {
                vendor_id: Some(0x8086),
                class: 0x04,
                subclass: 0x03,
                prog_if: 0x00,
            }),
        );

        if !assert_unsigned_pci_pack_stage_result(stage_boot_artifact(
            "plain-class.cell",
            &plain_class_pack,
            true,
        )) {
            return;
        }
        assert!(assert_unsigned_pci_pack_stage_result(stage_boot_artifact(
            "vendor-class.cell",
            &vendor_class_pack,
            true,
        )));

        let device = fake_device(0x8086, 0x2668, 0x04, 0x03, 0x00);
        let matched = best_match_for(&device).expect("match");
        assert_eq!(matched.manifest_name, "vendor-class");
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn staged_class_pack_is_reusable_for_multiple_devices() {
        reset_for_tests();

        let pack = build_unsigned_driver_pack_with_manifest(
            "shared-class",
            &[1, 2, 3, 4],
            kernel_api::abi::driver::DRIVER_ABI_VERSION as u32,
            kernel_api::abi::driver::KERNEL_API_ABI_VERSION,
            Some(DriverPackPciSelector::ClassCode {
                vendor_id: None,
                class: 0x01,
                subclass: 0x06,
                prog_if: 0x01,
            }),
        );

        if !assert_unsigned_pci_pack_stage_result(stage_boot_artifact(
            "shared-class.cell",
            &pack,
            true,
        )) {
            return;
        }

        let expected = pack.clone();
        drop(pack);

        let ahci_a = fake_device(0x8086, 0x2922, 0x01, 0x06, 0x01);
        let mut ahci_b = fake_device(0x8086, 0x2829, 0x01, 0x06, 0x01);
        ahci_b.bdf = BdfAddress::new(0, 2, 0);
        assert_ne!(ahci_a.packed_locator(), ahci_b.packed_locator());

        let first = best_match_for(&ahci_a).expect("first match");
        let second = best_match_for(&ahci_b).expect("second match");
        assert_eq!(first.manifest_name, "shared-class");
        assert_eq!(second.manifest_name, "shared-class");
        assert_eq!(first.artifact.as_ref(), expected.as_slice());
        assert!(Arc::ptr_eq(&first.artifact, &second.artifact));
        drop(first);
        assert_eq!(second.artifact.as_ref(), expected.as_slice());
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn claimed_locators_are_tracked_once() {
        reset_for_tests();

        let locator = PackedPciLocation::new(0, 0, 1, 0);
        assert!(!is_device_claimed(locator));
        assert!(claim_device(locator));
        assert!(!claim_device(locator));
        assert!(is_device_claimed(locator));
        assert_eq!(
            CLAIMED_PCI_LOCATORS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len(),
            1
        );
    }
}
