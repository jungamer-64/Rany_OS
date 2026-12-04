#[cfg(test)]
use qemu_runner::{RunConfig, run_fullboot};
#[cfg(test)]
use std::sync::{Mutex, OnceLock};

#[cfg(test)]
fn qemu_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

#[cfg(test)]
fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default)
}

#[cfg(test)]
fn env_u16(key: &str, default: u16) -> u16 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(default)
}

#[cfg(test)]
fn base_config(profile: &str) -> RunConfig {
    let mut cfg = RunConfig::for_profile(profile);
    let default_timeout = if profile == "step9-heavy" {
        480
    } else if profile == "network" {
        600
    } else if matches!(profile, "nightly-required" | "cpu-hotplug-sparse") {
        300
    } else if profile == "driver_domain" {
        // Auto-commit observes the full guest validation window under TCG.
        720
    } else {
        240
    };
    cfg.timeout_secs = env_u64("QEMU_TEST_TIMEOUT_SECS", default_timeout);
    cfg.memory_mb = env_u64("QEMU_TEST_MEMORY_MB", 2048);
    // These profiles require a particular firmware topology to exercise their
    // contract. Generic tier settings apply to the remaining profiles.
    if !matches!(profile, "mm" | "cpu-hotplug" | "cpu-hotplug-sparse") {
        cfg.smp = env_u16("QEMU_TEST_SMP", 4);
        cfg.max_cpus = env_u16("QEMU_TEST_MAX_CPUS", 4);
    }
    if profile != "cpu-hotplug-sparse" {
        cfg.cpu = std::env::var("QEMU_TEST_CPU").unwrap_or(cfg.cpu);
    }
    cfg.case_filter = std::env::var("QEMU_TEST_CASE_FILTER").ok();
    cfg
}

#[cfg(test)]
fn run_required_profile(profile: &str) {
    let guard = qemu_lock().lock().expect("qemu lock poisoned");
    let mut cfg = base_config(profile);
    if profile == "fatal" {
        // A destructive case owns its guest for the entire run. Exercise the
        // NMI acknowledgements even when the general PR tier uses one CPU.
        let cases = match cfg.case_filter.take() {
            Some(case) => vec![case],
            None => [
                "fatal.page_fault",
                "fatal.page_tables_busy",
                "fatal.general_protection",
                "fatal.ap_startup",
                "fatal.ap_before_binding",
                "fatal.bsp_before_memory",
                "fatal.oom",
            ]
            .map(String::from)
            .into(),
        };
        for case in cases {
            cfg.smp = match case.as_str() {
                "fatal.ap_startup" | "fatal.ap_before_binding" => 2,
                "fatal.bsp_before_memory" => 1,
                _ => 4,
            };
            cfg.max_cpus = cfg.smp;
            cfg.case_filter = Some(case);
            let report = run_fullboot(&cfg).expect("terminal kernel diagnostics must complete");
            eprintln!(
                "fatal test passed in {:?} (log: {})",
                report.duration,
                report.log_path.display()
            );
        }
        return;
    }
    let cpu_counts: &[u16] = if profile == "scheduler" {
        &[1, 4]
    } else {
        core::slice::from_ref(&cfg.smp)
    };
    let cpu_counts = cpu_counts.to_vec();
    for count in cpu_counts {
        cfg.smp = count;
        if profile == "scheduler" {
            cfg.max_cpus = count;
        }
        match run_fullboot(&cfg) {
            Ok(report) => {
                let required_markers: &[&str] = match profile {
                    "boot-smoke" => &[
                        "COM1 interrupt-driven output ready",
                        "[boot] BOOT COMPLETE!",
                    ],
                    "iommu-scalable" => &["Scalable mode context tables enabled"],
                    _ => &[],
                };
                if !required_markers.is_empty() {
                    let serial = std::fs::read(&report.log_path)
                        .expect("full-boot serial capture must be readable");
                    for marker in required_markers {
                        assert!(
                            serial
                                .windows(marker.len())
                                .any(|bytes| bytes == marker.as_bytes()),
                            "{profile} serial capture is missing {marker:?}: {}",
                            report.log_path.display()
                        );
                    }
                }
                eprintln!(
                    "required full-boot profile '{}' SMP={} passed in {:?} (log: {})",
                    report.profile,
                    count,
                    report.duration,
                    report.log_path.display()
                );
            }
            Err(err) => panic!("required full-boot profile '{profile}' SMP={count} failed: {err}"),
        }
    }
    drop(guard);
}

#[test]
fn fullboot_pr_required() {
    let only_profile = std::env::var("QEMU_TEST_PROFILE_ONLY").ok();
    let mut ran_any = false;
    // Each profile owns its interrupt and topology requirements.
    for profile in [
        "boot-smoke",
        "serial-shell",
        "fatal",
        "scheduler",
        "storage",
        "driver_domain",
        "iommu",
        "network",
        "mm",
        "cpu-hotplug",
    ] {
        if let Some(only) = only_profile.as_deref() {
            if only != profile {
                continue;
            }
        }
        ran_any = true;
        run_required_profile(profile);
    }
    if !ran_any {
        panic!(
            "QEMU_TEST_PROFILE_ONLY={} did not match any profile in fullboot_pr_required",
            only_profile.unwrap_or_default()
        );
    }
}

#[test]
#[ignore = "nightly-only full-boot expansion profile"]
fn fullboot_nightly_required() {
    run_required_profile("nightly-required");
}

#[test]
#[ignore = "requires QEMU Intel IOMMU scalable-mode support"]
fn fullboot_iommu_scalable() {
    run_required_profile("iommu-scalable");
}

#[test]
#[ignore = "nightly-only sparse CPU add, blocked eject, and stable re-add profile"]
fn fullboot_nightly_cpu_hotplug() {
    run_required_profile("cpu-hotplug-sparse");
}

#[test]
#[ignore = "manual/nightly heavy profile for Step9 power-cut and serial KGDB checks"]
fn fullboot_step9_heavy() {
    run_required_profile("step9-heavy");
}

#[test]
fn runner_normalize_exit_code() {
    assert_eq!(qemu_runner::normalize_qemu_exit_code(33), Some(0x10));
    assert_eq!(qemu_runner::normalize_qemu_exit_code(35), Some(0x11));
    assert_eq!(qemu_runner::normalize_qemu_exit_code(0), None);
}

#[test]
fn runner_workspace_root_exists() {
    let root = qemu_runner::workspace_root();
    assert!(root.exists());
    assert!(root.join("Cargo.toml").exists());
}
