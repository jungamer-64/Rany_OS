// ============================================================================
// kernel/src/loader/boot_artifacts.rs - Boot Artifact Loader
// ============================================================================
//!
//! Loads boot-partition artifacts handed off via `ExoBootInfo`.
//! Driver artifacts under `/drivers` are autostart/staging inputs, while
//! fixture cells under `/cells` remain data-only runtime assets.

use crate::driver_domain;
use crate::driver_domain::RestartPolicy;
use crate::driver_domain::lifecycle::DriverDomainConfig;
use crate::loader::staged_pci::StageArtifactResult;
use boot_proto::{BootArtifactKind, BootArtifactTableView};
use log::{debug, info, warn};

/// Load driver Cells from boot artifact handoff.
///
/// # Returns
/// Number of successfully loaded driver cells
pub fn load_cells_from_boot_artifacts(boot_artifacts: &BootArtifactTableView<'_>) -> usize {
    if boot_artifacts.is_empty() {
        debug!(target: "boot_artifacts", "No boot artifacts provided");
        return 0;
    }

    info!(
        target: "boot_artifacts",
        "Loading {} boot artifact(s)",
        boot_artifacts.len()
    );

    let mut loaded = 0;
    let mut staged = 0;

    for entry in boot_artifacts.iter() {
        let Some(path) = entry.path() else {
            warn!(target: "boot_artifacts", "Skipping artifact with invalid UTF-8 path");
            continue;
        };
        let data = entry.data();

        #[cfg(feature = "qemu-test-export")]
        if entry.kind() == Some(BootArtifactKind::FixtureCell)
            && path.starts_with("cells/")
            && path.ends_with(".cell")
        {
            crate::io::log::early_print("[BOOT_ARTIFACT] fixture cache begin ");
            crate::io::log::early_print(path);
            crate::io::log::early_print("\n");
            crate::driver_domain::qemu_tests::cache_runtime_fixture_cell(path, data);
            crate::io::log::early_print("[BOOT_ARTIFACT] fixture cache done ");
            crate::io::log::early_print(path);
            crate::io::log::early_print("\n");
        }

        if entry.kind() != Some(BootArtifactKind::DriverArtifact)
            || !path.starts_with("drivers/")
            || !path.ends_with(".cell")
        {
            continue;
        }

        info!(
            target: "boot_artifacts",
            "Found driver artifact: {} ({} bytes)",
            path,
            data.len()
        );

        let driver_name = extract_driver_name(path);

        match crate::loader::staged_pci::stage_boot_artifact(driver_name, data, true) {
            StageArtifactResult::Staged => {
                info!(
                    target: "boot_artifacts",
                    "Staged PCI driver pack '{}' for later PCI binding",
                    driver_name
                );
                staged += 1;
                continue;
            }
            StageArtifactResult::Rejected(reason) => {
                warn!(target: "boot_artifacts", "Rejected '{}': {}", driver_name, reason);
                continue;
            }
            StageArtifactResult::NotStaged => {}
        }

        let config = DriverDomainConfig::new(driver_name)
            .with_restart_policy(RestartPolicy::on_panic(3, 100))
            .with_capabilities(crate::security::CapabilitySet::empty())
            .with_unsafe_allowed();

        match driver_domain::lifecycle::create_and_start(&config, data) {
            Ok((driver_domain_id, handles)) => {
                let loader_cell_id = driver_domain::driver_domain_manager()
                    .with_cell(driver_domain_id, |c| c.cell_id)
                    .ok()
                    .flatten()
                    .map(|c| c.as_u64());
                info!(
                    target: "boot_artifacts",
                    "Loaded driver cell '{}' as dcell={} loader_cell={:?} handles={}",
                    driver_name,
                    driver_domain_id.as_u64(),
                    loader_cell_id,
                    handles.len()
                );
                loaded += 1;
            }
            Err(e) => {
                warn!(
                    target: "boot_artifacts",
                    "Failed to load driver '{}': {:?}",
                    driver_name,
                    e
                );
            }
        }
    }

    info!(
        target: "boot_artifacts",
        "Loaded {} driver(s) and staged {} PCI driver pack(s) from boot artifacts",
        loaded,
        staged
    );
    loaded
}

/// Extract driver name from path (e.g., "drivers/nvme.cell" -> "nvme")
fn extract_driver_name(path: &str) -> &str {
    let filename = path.rsplit('/').next().unwrap_or(path);
    filename.strip_suffix(".cell").unwrap_or(filename)
}

#[cfg(test)]
mod tests {
    use super::{extract_driver_name, load_cells_from_boot_artifacts};
    use boot_proto::{BootArtifactEntry, BootArtifactKind, BootArtifactTable};

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn empty_boot_artifact_table_is_noop() {
        let artifacts = BootArtifactTable::default();
        let table = unsafe { artifacts.view() }.unwrap();
        assert_eq!(load_cells_from_boot_artifacts(&table), 0);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn fixture_artifacts_are_not_started_as_driver_cells() {
        static PATH: &[u8] = b"cells/driver_cell_probe_v1.cell";
        static DATA: &[u8] = b"fixture";
        let entries = [BootArtifactEntry::new_hhdm(
            BootArtifactKind::FixtureCell,
            boot_proto::BootHhdmSpan::new(PATH.as_ptr() as u64, PATH.len() as u64).unwrap(),
            Some(boot_proto::BootHhdmSpan::new(DATA.as_ptr() as u64, DATA.len() as u64).unwrap()),
        )];
        let table =
            BootArtifactTable::from_hhdm_addr(entries.as_ptr() as u64, entries.len()).unwrap();
        let view = unsafe { table.view() }.unwrap();

        assert_eq!(load_cells_from_boot_artifacts(&view), 0);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn extract_driver_name_drops_directory_and_extension() {
        assert_eq!(
            extract_driver_name("drivers/nvme_driver.cell"),
            "nvme_driver"
        );
        assert_eq!(extract_driver_name("plain.cell"), "plain");
        assert_eq!(extract_driver_name(""), "");
        assert_eq!(extract_driver_name("drivers//"), "");
        assert_eq!(extract_driver_name("drivers/.cell"), "");
        assert_eq!(extract_driver_name("nested.cell.cell"), "nested.cell");
        assert_eq!(extract_driver_name("plain.CELL"), "plain.CELL");

        let path = alloc::string::String::from("drivers//診断.cell");
        let filename = path.strip_prefix("drivers//").expect("driver path");
        let name = extract_driver_name(&path);
        assert_eq!(name, "診断");
        assert_eq!(name.as_ptr(), filename.as_ptr());
    }
}
