mod qmp;
mod serial_probe;

pub use qmp::QmpError;

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use qmp::{DeviceDeleteOutcome, HotpluggedCpu, QmpClient};
use serial_probe::{SerialExchange, SerialProbe};

const DEFAULT_SMP: u16 = 2;

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub profile: String,
    pub case_filter: Option<String>,
    pub timeout_secs: u64,
    pub memory_mb: u64,
    pub smp: u16,
    pub max_cpus: u16,
    pub cpu: String,
    pub extra_args: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpuHotplugMode {
    Lifecycle,
    Sparse,
}

fn cpu_hotplug_mode(profile: &str) -> Option<CpuHotplugMode> {
    match profile {
        "cpu-hotplug" => Some(CpuHotplugMode::Lifecycle),
        "cpu-hotplug-sparse" => Some(CpuHotplugMode::Sparse),
        _ => None,
    }
}

fn iommu_device_arg(profile: &str) -> &'static str {
    if profile == "iommu-scalable" {
        "intel-iommu,intremap=on,caching-mode=on,device-iotlb=on,scalable-mode=on"
    } else if matches!(cpu_hotplug_mode(profile), Some(CpuHotplugMode::Sparse)) {
        "intel-iommu,intremap=on,eim=on,caching-mode=on,device-iotlb=on"
    } else {
        "intel-iommu,intremap=on,caching-mode=on,device-iotlb=on"
    }
}

fn guest_profile(profile: &str) -> &str {
    match profile {
        "iommu-scalable" => "iommu",
        _ => profile,
    }
}

impl RunConfig {
    #[must_use]
    pub fn for_profile(profile: impl Into<String>) -> Self {
        let profile = profile.into();
        let (smp, max_cpus) = match cpu_hotplug_mode(&profile) {
            Some(CpuHotplugMode::Lifecycle) => (1, 2),
            Some(CpuHotplugMode::Sparse) => (1, 256),
            None if matches!(profile.as_str(), "mm" | "pr-required") => (4, 4),
            None => (DEFAULT_SMP, DEFAULT_SMP),
        };
        let cpu = if matches!(cpu_hotplug_mode(&profile), Some(CpuHotplugMode::Sparse)) {
            String::from("qemu64,+x2apic,+rdtscp,+rdrand")
        } else {
            String::from("qemu64,+rdtscp,+rdrand")
        };
        Self {
            profile,
            case_filter: None,
            timeout_secs: 120,
            memory_mb: 1024,
            smp,
            max_cpus,
            cpu,
            extra_args: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RunReport {
    pub profile: String,
    pub artifact_path: PathBuf,
    pub log_path: PathBuf,
    pub qemu_stderr_path: PathBuf,
    pub host_exit_code: i32,
    pub isa_debug_value: Option<u32>,
    pub duration: Duration,
}

#[derive(Debug, Clone)]
pub struct PackagedImage {
    pub boot_root: PathBuf,
    pub kernel_payload_path: PathBuf,
}

const STORAGE_TEST_DISK_SECTOR_SIZE: usize = 512;
const STORAGE_TEST_DISK_TOTAL_SECTORS: u32 = 4096;

#[derive(Debug)]
pub enum BuildError {
    CargoLaunch {
        step: &'static str,
        source: std::io::Error,
    },
    CargoFailed {
        step: &'static str,
        exit_code: i32,
    },
    CargoMessages {
        step: &'static str,
        source: serde_json::Error,
    },
    CargoExecutableMissing {
        step: &'static str,
        target: &'static str,
    },
    CargoExecutableAmbiguous {
        step: &'static str,
        target: &'static str,
    },
    CommandLaunch {
        step: &'static str,
        program: String,
        source: std::io::Error,
    },
    CommandFailed {
        step: &'static str,
        program: String,
        exit_code: i32,
    },
    ArtifactMissing {
        step: &'static str,
        path: PathBuf,
    },
    Io {
        step: &'static str,
        source: std::io::Error,
    },
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CargoLaunch { step, source } => {
                write!(f, "failed to launch cargo for {step}: {source}")
            }
            Self::CargoFailed { step, exit_code } => {
                write!(f, "cargo step '{step}' failed with exit code {exit_code}")
            }
            Self::CargoMessages { step, source } => {
                write!(f, "invalid Cargo messages during {step}: {source}")
            }
            Self::CargoExecutableMissing { step, target } => {
                write!(
                    f,
                    "Cargo did not report executable '{target}' during {step}"
                )
            }
            Self::CargoExecutableAmbiguous { step, target } => {
                write!(
                    f,
                    "Cargo reported different executables for '{target}' during {step}"
                )
            }
            Self::CommandLaunch {
                step,
                program,
                source,
            } => {
                write!(f, "failed to launch {program} for {step}: {source}")
            }
            Self::CommandFailed {
                step,
                program,
                exit_code,
            } => {
                write!(
                    f,
                    "{program} step '{step}' failed with exit code {exit_code}"
                )
            }
            Self::ArtifactMissing { step, path } => {
                write!(f, "artifact missing after {step}: {}", path.display())
            }
            Self::Io { step, source } => {
                write!(f, "I/O error during {step}: {source}")
            }
        }
    }
}

impl std::error::Error for BuildError {}

#[derive(Debug)]
pub enum RunError {
    Build(Box<BuildError>),
    QemuNotFound(Box<str>),
    FirmwareMissing(Box<str>),
    InvalidAccel(Box<str>),
    AccelUnavailable(Box<str>),
    InvalidCpuTopology {
        initial_cpus: u16,
        max_cpus: u16,
    },
    InvalidNumaTopology {
        initial_cpus: u16,
        max_cpus: u16,
        memory_mb: u64,
    },
    QemuLaunch(std::io::Error),
    SerialProbe(std::io::Error, Box<PathBuf>),
    Qmp {
        source: Box<QmpError>,
        log_path: Box<PathBuf>,
        qemu_stderr_path: Box<PathBuf>,
    },
    Timeout {
        timeout_secs: u64,
        log_path: Box<PathBuf>,
        qemu_stderr_path: Box<PathBuf>,
    },
    UnexpectedPanic(Box<RunReport>),
    ProfileFailed(Box<RunReport>),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Build(err) => write!(f, "build failed: {err}"),
            Self::QemuNotFound(msg) => write!(f, "{msg}"),
            Self::FirmwareMissing(msg) => write!(f, "{msg}"),
            Self::InvalidAccel(msg) => write!(f, "{msg}"),
            Self::AccelUnavailable(msg) => write!(f, "{msg}"),
            Self::InvalidCpuTopology {
                initial_cpus,
                max_cpus,
            } => write!(
                f,
                "invalid CPU topology: initial CPUs must be in 1..={max_cpus}, max CPUs must be at most 256 (got initial={initial_cpus}, max={max_cpus})"
            ),
            Self::InvalidNumaTopology {
                initial_cpus,
                max_cpus,
                memory_mb,
            } => write!(
                f,
                "The 'mm' and 'pr-required' profiles require an even number of at least 4 initial CPUs, max CPUs equal to initial CPUs, and at least 2 MiB RAM (got initial={initial_cpus}, max={max_cpus}, RAM={memory_mb} MiB)"
            ),
            Self::QemuLaunch(err) => write!(f, "QEMU runner I/O error: {err}"),
            Self::SerialProbe(err, log) => write!(
                f,
                "COM1 exchange failed: {err} (serial log: {})",
                log.display()
            ),
            Self::Qmp {
                source,
                log_path,
                qemu_stderr_path,
            } => write!(
                f,
                "CPU hotplug QMP protocol failed: {source} (serial log: {}, qemu stderr log: {})",
                log_path.display(),
                qemu_stderr_path.display()
            ),
            Self::Timeout {
                timeout_secs,
                log_path,
                qemu_stderr_path,
            } => write!(
                f,
                "full-boot profile timed out after {timeout_secs}s (serial log: {}, qemu stderr log: {})",
                log_path.display(),
                qemu_stderr_path.display()
            ),
            Self::UnexpectedPanic(report) => write!(
                f,
                "full-boot profile '{}' halted on kernel panic (serial log: {}, qemu stderr log: {})",
                report.profile,
                report.log_path.display(),
                report.qemu_stderr_path.display()
            ),
            Self::ProfileFailed(report) => write!(
                f,
                "full-boot profile '{}' failed (host exit: {}, serial log: {}, qemu stderr log: {})",
                report.profile,
                report.host_exit_code,
                report.log_path.display(),
                report.qemu_stderr_path.display()
            ),
        }
    }
}

impl std::error::Error for RunError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccelPreference {
    Auto,
    Kvm,
    Tcg,
}

impl AccelPreference {
    fn parse(raw: Option<&str>) -> Result<Self, RunError> {
        match raw.map(str::trim).filter(|value| !value.is_empty()) {
            None => Ok(Self::Auto),
            Some(value) if value.eq_ignore_ascii_case("auto") => Ok(Self::Auto),
            Some(value) if value.eq_ignore_ascii_case("kvm") => Ok(Self::Kvm),
            Some(value) if value.eq_ignore_ascii_case("tcg") => Ok(Self::Tcg),
            Some(value) => Err(RunError::InvalidAccel(
                format!("unsupported QEMU_TEST_ACCEL='{value}'. Expected one of: auto, kvm, tcg.")
                    .into_boxed_str(),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FullbootAccel {
    Kvm,
    Tcg,
}

impl FullbootAccel {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Kvm => "kvm",
            Self::Tcg => "tcg",
        }
    }
}

const fn machine_arg_for_accel(accel: FullbootAccel) -> &'static str {
    match accel {
        FullbootAccel::Kvm => "q35,kernel-irqchip=split",
        FullbootAccel::Tcg => "q35",
    }
}

#[must_use]
pub const fn normalize_qemu_exit_code(host_exit_code: i32) -> Option<u32> {
    match host_exit_code {
        33 => Some(0x10),
        35 => Some(0x11),
        _ => None,
    }
}

#[must_use]
pub fn workspace_root() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .join("..")
        .join("..")
        .canonicalize()
        .unwrap_or_else(|_| manifest_dir.join("..").join(".."))
}

// Cargo's artifact message binds the selected executable to this invocation's
// target, features and inputs, including artifacts Cargo certifies as fresh.
// Filenames inferred from an output directory cannot establish that relation.
fn select_cargo_executable(
    messages: &[u8],
    step: &'static str,
    target: &'static str,
) -> Result<PathBuf, BuildError> {
    let mut executable = None;
    for line in messages.split(|byte| *byte == b'\n') {
        let line = line.trim_ascii();
        // Procedural macros may also write unstructured stdout.
        if !line.starts_with(b"{") {
            continue;
        }
        let message: serde_json::Value = serde_json::from_slice(line)
            .map_err(|source| BuildError::CargoMessages { step, source })?;
        if message["reason"] != "compiler-artifact"
            || message["target"]["name"] != target
            || !message["target"]["kind"]
                .as_array()
                .is_some_and(|kinds| kinds.iter().any(|kind| kind == "bin"))
        {
            continue;
        }
        if let Some(path) = message["executable"]
            .as_str()
            .filter(|path| !path.is_empty())
        {
            let path = PathBuf::from(path);
            if executable
                .as_ref()
                .is_some_and(|previous| previous != &path)
            {
                return Err(BuildError::CargoExecutableAmbiguous { step, target });
            }
            executable = Some(path);
        }
    }
    executable.ok_or(BuildError::CargoExecutableMissing { step, target })
}

fn build_cargo_executable(
    root: &Path,
    target_dir: &Path,
    step: &'static str,
    target: &'static str,
    args: &[&str],
) -> Result<PathBuf, BuildError> {
    let output = Command::new("cargo")
        .current_dir(root)
        .env("CARGO_TARGET_DIR", target_dir)
        .args(args)
        .args(["--bin", target, "--message-format=json-render-diagnostics"])
        .stderr(Stdio::inherit())
        .output()
        .map_err(|source| BuildError::CargoLaunch { step, source })?;
    if !output.status.success() {
        return Err(BuildError::CargoFailed {
            step,
            exit_code: output.status.code().unwrap_or(-1),
        });
    }
    let path = select_cargo_executable(&output.stdout, step, target)?;
    if !path.is_file() {
        return Err(BuildError::ArtifactMissing { step, path });
    }
    Ok(path)
}

fn run_command(
    root: &Path,
    step: &'static str,
    program: &str,
    args: &[&str],
) -> Result<(), BuildError> {
    let status = Command::new(program)
        .current_dir(root)
        .args(args)
        .status()
        .map_err(|source| BuildError::CommandLaunch {
            step,
            program: program.to_string(),
            source,
        })?;

    if status.success() {
        return Ok(());
    }

    Err(BuildError::CommandFailed {
        step,
        program: program.to_string(),
        exit_code: status.code().unwrap_or(-1),
    })
}

fn slugify(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("default");
    }
    out
}

fn release_kernel_requested() -> bool {
    std::env::var("QEMU_TEST_KERNEL_RELEASE").as_deref() == Ok("1")
}

fn fullboot_label(config: &RunConfig) -> String {
    let mut label = slugify(&config.profile);
    if release_kernel_requested() {
        label.push_str("__release");
    }
    if config.profile == "scheduler" {
        label.push_str(&format!("__smp{}", config.smp));
    } else if config.profile == "network"
        && config.smp != DEFAULT_SMP
        && validate_cpu_topology(config).is_ok()
    {
        label.push_str(&format!("-smp{}", config.smp));
    }
    if let Some(case) = &config.case_filter {
        label.push_str("__");
        label.push_str(&slugify(case));
    }
    label
}

fn kernel_cmdline(config: &RunConfig) -> String {
    let profile = config.profile.as_str();
    if profile == "serial-shell" {
        return String::from("shell=serial");
    }
    let guest_profile = guest_profile(profile);
    let mut parts = vec![
        format!("run_integration={guest_profile}"),
        String::from("shell=off"),
    ];
    if profile == "iommu-scalable" {
        parts.push(String::from("iommu_scalable=on"));
    }
    if profile == "step9-heavy" {
        parts.push(String::from("kgdb=on"));
        parts.push(String::from("kgdb_transport=serial"));
    }
    if let Some(case) = &config.case_filter {
        parts.push(format!("run_case={case}"));
    }
    parts.join(" ")
}

fn profile_needs_storage_disk(profile: &str) -> bool {
    matches!(
        guest_profile(profile),
        "storage" | "iommu" | "pr-required" | "nightly-required" | "step9-heavy"
    )
}

fn profile_needs_boot_artifacts(profile: &str) -> bool {
    matches!(
        guest_profile(profile),
        "storage" | "driver_domain" | "iommu" | "network" | "pr-required" | "nightly-required"
    )
}

fn profile_needs_virtio_net(config: &RunConfig) -> bool {
    config.profile == "network"
        && config.case_filter.as_deref() != Some("network.zero_copy_benchmark")
}

fn profile_needs_driver_domain_cells(profile: &str) -> bool {
    matches!(
        profile,
        "driver_domain" | "pr-required" | "nightly-required"
    )
}

fn copy_cells_dir(src_dir: &Path, dst_dir: &Path) -> Result<usize, BuildError> {
    if !src_dir.exists() {
        return Ok(0);
    }
    std::fs::create_dir_all(dst_dir).map_err(|source| BuildError::Io {
        step: "create fullboot cells directory",
        source,
    })?;
    let mut copied = 0usize;
    for entry in std::fs::read_dir(src_dir).map_err(|source| BuildError::Io {
        step: "read source cells directory",
        source,
    })? {
        let entry = entry.map_err(|source| BuildError::Io {
            step: "read source cells directory entry",
            source,
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name() else {
            continue;
        };
        std::fs::copy(&path, dst_dir.join(file_name)).map_err(|source| BuildError::Io {
            step: "copy cell asset into fullboot image",
            source,
        })?;
        copied += 1;
    }
    Ok(copied)
}

fn ensure_runtime_boot_artifact_assets(root: &Path) -> Result<(), BuildError> {
    static BUILD_LOCK: Mutex<()> = Mutex::new(());
    static BUILT_FOR_PROCESS: OnceLock<()> = OnceLock::new();

    let _build_guard = BUILD_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let boot_artifacts_dir = root
        .join("target")
        .join("x86_64-exorust")
        .join("release")
        .join("boot_artifacts");
    let drivers_dir = boot_artifacts_dir.join("drivers");
    let cells_dir = boot_artifacts_dir.join("cells");
    let cell_v1 = cells_dir.join("driver_cell_probe_v1.cell");
    let cell_v2 = cells_dir.join("driver_cell_probe_v2.cell");
    let driver_probe = drivers_dir.join("driver_cell_probe.cell");
    let driver_probe_pci = drivers_dir.join("driver_cell_probe_pci.cell");
    let virtio_net = drivers_dir.join("virtio_driver_1000.cell");
    let mlx5 = drivers_dir.join("mlx5_driver_1011.cell");
    let required = [
        &driver_probe,
        &driver_probe_pci,
        &cell_v1,
        &cell_v2,
        &virtio_net,
        &mlx5,
    ];

    if BUILT_FOR_PROCESS.get().is_some() && required.iter().all(|path| path.is_file()) {
        return Ok(());
    }

    run_command(
        root,
        "build runtime boot artifact assets",
        "bash",
        &[
            "scripts/build_runtime_boot_artifacts.sh",
            "--profile",
            "release",
        ],
    )?;

    if let Some(missing) = required.into_iter().find(|path| !path.is_file()) {
        return Err(BuildError::ArtifactMissing {
            step: "build runtime boot artifact assets",
            path: missing.to_path_buf(),
        });
    }
    let _ = BUILT_FOR_PROCESS.set(());
    Ok(())
}

fn build_storage_test_disk(disk_path: &Path) -> Result<(), BuildError> {
    if let Some(parent) = disk_path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| BuildError::Io {
            step: "create storage test disk directory",
            source,
        })?;
    }

    let byte_len = (STORAGE_TEST_DISK_TOTAL_SECTORS as usize)
        .checked_mul(STORAGE_TEST_DISK_SECTOR_SIZE)
        .ok_or_else(|| BuildError::Io {
            step: "size storage test disk",
            source: std::io::Error::other("storage test disk size overflow"),
        })?;
    let mut image = vec![0u8; byte_len];
    let bs = &mut image[..STORAGE_TEST_DISK_SECTOR_SIZE];

    // Minimal FAT32 BPB enough for mount smoke used by kernel integration test.
    bs[11..13].copy_from_slice(&(STORAGE_TEST_DISK_SECTOR_SIZE as u16).to_le_bytes());
    bs[13] = 1; // sectors/cluster
    bs[14..16].copy_from_slice(&32u16.to_le_bytes()); // reserved sectors
    bs[16] = 2; // FAT count
    bs[32..36].copy_from_slice(&STORAGE_TEST_DISK_TOTAL_SECTORS.to_le_bytes());
    bs[36..40].copy_from_slice(&1u32.to_le_bytes()); // sectors/FAT
    bs[44..48].copy_from_slice(&2u32.to_le_bytes()); // root cluster
    bs[82..90].copy_from_slice(b"FAT32   ");
    bs[510] = 0x55;
    bs[511] = 0xAA;

    std::fs::write(disk_path, image).map_err(|source| BuildError::Io {
        step: "write storage test disk image",
        source,
    })?;
    Ok(())
}

/// # Errors
///
/// Returns an error if Cargo fails, its artifact messages are invalid or
/// ambiguous, or its reported firmware executable is missing.
pub fn build_exoloader_efi() -> Result<PathBuf, BuildError> {
    let root = workspace_root();
    let target_dir = root.join("target");
    build_cargo_executable(
        &root,
        &target_dir,
        "build exoloader",
        "exoloader",
        &[
            "build",
            "-p",
            "exoloader",
            "--target",
            "x86_64-unknown-uefi",
        ],
    )
}

/// # Errors
///
/// Returns an error if Cargo fails, its artifact messages are invalid or
/// ambiguous, or its reported kernel executable is missing.
pub fn build_kernel_elf() -> Result<PathBuf, BuildError> {
    let root = workspace_root();
    let target_dir = root.join("target");
    let mut args = vec![
        "build",
        "-p",
        "rany_kernel",
        "--target",
        "x86_64-exorust.json",
        "--features",
        "qemu-test-export",
        "-Z",
        "json-target-spec",
        "-Z",
        "build-std=core,compiler_builtins,alloc",
        "-Z",
        "build-std-features=compiler-builtins-mem",
    ];
    if release_kernel_requested() {
        args.push("--release");
    }
    build_cargo_executable(
        &root,
        &target_dir,
        "build kernel elf",
        "exorust_kernel",
        &args,
    )
}

/// # Errors
///
/// Returns an error if Cargo fails, its artifact messages are invalid or
/// ambiguous, or its reported signer executable is missing.
pub fn build_signer() -> Result<PathBuf, BuildError> {
    let root = workspace_root();
    let target_dir = root.join("tools/signer/target");
    build_cargo_executable(
        &root,
        &target_dir,
        "build kernel-signer",
        "kernel-signer",
        &[
            "build",
            "--manifest-path",
            "tools/signer/Cargo.toml",
            "--release",
        ],
    )
}

/// # Errors
///
/// Returns an error if the request is invalid, required resources are unavailable, or the operation fails.
///
/// # Panics
///
/// Panics if a generated artifact or signing-key path is not valid Unicode.
pub fn package_fullboot_image(config: &RunConfig) -> Result<PackagedImage, BuildError> {
    let root = workspace_root();
    let exoloader_path = build_exoloader_efi()?;
    let kernel_elf_path = build_kernel_elf()?;
    let signer_path = build_signer()?;

    let label = fullboot_label(config);
    let boot_root = root
        .join("target")
        .join("qemu-boot")
        .join(format!("fullboot-{label}"));
    if boot_root.exists() {
        std::fs::remove_dir_all(&boot_root).map_err(|source| BuildError::Io {
            step: "remove old fullboot image",
            source,
        })?;
    }

    let efi_boot = boot_root.join("EFI").join("BOOT");
    std::fs::create_dir_all(&efi_boot).map_err(|source| BuildError::Io {
        step: "create fullboot EFI directory",
        source,
    })?;
    std::fs::copy(&exoloader_path, efi_boot.join("BOOTX64.EFI")).map_err(|source| {
        BuildError::Io {
            step: "copy exoloader.efi",
            source,
        }
    })?;

    let kernel_payload_path = boot_root.join("rany_os");
    let secret_key_path = root.join("keys").join("kernel.key");

    if !secret_key_path.exists() {
        return Err(BuildError::ArtifactMissing {
            step: "locate kernel signing key",
            path: secret_key_path,
        });
    }

    run_command(
        &root,
        "sign kernel",
        signer_path.to_str().unwrap(),
        &[
            "sign",
            "--kernel",
            kernel_elf_path.to_str().unwrap(),
            "--secret-key",
            secret_key_path.to_str().unwrap(),
            "--output",
            kernel_payload_path.to_str().unwrap(),
        ],
    )?;

    let kernel_out_dir = kernel_elf_path
        .parent()
        .ok_or_else(|| BuildError::ArtifactMissing {
            step: "locate kernel output directory",
            path: kernel_elf_path.clone(),
        })?;
    let kernel_fat_root = kernel_out_dir.join("fat_root");
    let needs_boot_artifacts = profile_needs_boot_artifacts(&config.profile);
    let needs_driver_domain_cells = profile_needs_driver_domain_cells(&config.profile);
    if needs_boot_artifacts {
        ensure_runtime_boot_artifact_assets(&root)?;
    }
    let boot_artifacts_src = if needs_boot_artifacts {
        root.join("target")
            .join("x86_64-exorust")
            .join("release")
            .join("boot_artifacts")
    } else {
        let primary = kernel_fat_root.join("boot_artifacts");
        let debug_boot_artifacts = kernel_out_dir.join("boot_artifacts");
        if primary.exists() {
            primary
        } else {
            debug_boot_artifacts
        }
    };
    let drivers_src = boot_artifacts_src.join("drivers");
    let copied_drivers = if needs_boot_artifacts {
        copy_cells_dir(&drivers_src, &boot_root.join("drivers"))?
    } else {
        0
    };
    if needs_boot_artifacts && copied_drivers == 0 {
        return Err(BuildError::ArtifactMissing {
            step: "copy driver artifacts into fullboot image",
            path: drivers_src,
        });
    }

    let cells_src = boot_artifacts_src.join("cells");
    let copied_cells = if needs_driver_domain_cells {
        copy_cells_dir(&cells_src, &boot_root.join("cells"))?
    } else {
        0
    };
    if needs_driver_domain_cells && copied_cells == 0 {
        return Err(BuildError::ArtifactMissing {
            step: "copy driver_domain assets into fullboot image",
            path: cells_src,
        });
    }

    let config_text = String::from("timeout=0\ndefault=0\n\n[FullBoot]\nkernel=rany_os\n");
    std::fs::write(boot_root.join("exoloader.cfg"), config_text).map_err(|source| {
        BuildError::Io {
            step: "write exoloader.cfg",
            source,
        }
    })?;

    std::fs::write(
        boot_root.join("exoloader.cmdline"),
        format!("{}\n", kernel_cmdline(config)),
    )
    .map_err(|source| BuildError::Io {
        step: "write exoloader.cmdline",
        source,
    })?;

    Ok(PackagedImage {
        boot_root,
        kernel_payload_path,
    })
}

fn ensure_qemu_available() -> Result<(), RunError> {
    let probe = Command::new("qemu-system-x86_64")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    match probe {
        Ok(_) => Ok(()),
        Err(_) => Err(RunError::QemuNotFound(String::from(
            "qemu-system-x86_64 was not found in PATH. Install QEMU first (for Ubuntu: sudo apt-get install qemu-system-x86).",
        )
        .into_boxed_str())),
    }
}

fn qemu_supports_accel(accel: &str) -> bool {
    let output = match Command::new("qemu-system-x86_64")
        .arg("-accel")
        .arg("help")
        .output()
    {
        Ok(output) => output,
        Err(_) => return false,
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    stdout.lines().chain(stderr.lines()).any(|line| {
        line.split_whitespace()
            .any(|token| token.eq_ignore_ascii_case(accel))
    })
}

fn kvm_is_available() -> bool {
    qemu_supports_accel("kvm")
        && std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok()
}

fn select_fullboot_accel(
    preference: AccelPreference,
    kvm_available: bool,
) -> Result<FullbootAccel, RunError> {
    match preference {
        AccelPreference::Auto | AccelPreference::Kvm => {
            if kvm_available {
                Ok(FullbootAccel::Kvm)
            } else {
                let mode = match preference {
                    AccelPreference::Auto => "default",
                    AccelPreference::Kvm => "QEMU_TEST_ACCEL=kvm",
                    AccelPreference::Tcg => unreachable!(),
                };
                Err(RunError::AccelUnavailable(
                    format!(
                        "KVM acceleration is unavailable for full-boot tests ({mode}). \
Set QEMU_TEST_ACCEL=tcg to enable the slower software-emulated path explicitly."
                    )
                    .into_boxed_str(),
                ))
            }
        }
        AccelPreference::Tcg => Ok(FullbootAccel::Tcg),
    }
}

fn resolve_fullboot_accel() -> Result<FullbootAccel, RunError> {
    let preference = AccelPreference::parse(std::env::var("QEMU_TEST_ACCEL").ok().as_deref())?;
    select_fullboot_accel(preference, kvm_is_available())
}

fn ensure_ovmf_assets(root: &Path) -> Result<(PathBuf, PathBuf), RunError> {
    let ovmf_dir = root.join("assets").join("firmware").join("ovmf-x64");
    let code = ovmf_dir.join("OVMF_CODE.fd");
    let vars = ovmf_dir.join("OVMF_VARS.fd");
    if !code.exists() || !vars.exists() {
        return Err(RunError::FirmwareMissing(
            format!(
                "OVMF firmware is missing. Expected '{}' and '{}'.",
                code.display(),
                vars.display()
            )
            .into_boxed_str(),
        ));
    }
    Ok((code, vars))
}

fn serial_contains(log_path: &Path, marker: &str) -> bool {
    std::fs::read(log_path)
        .ok()
        .is_some_and(|bytes| String::from_utf8_lossy(&bytes).contains(marker))
}

const CPU_HOTPLUG_READY: &str = "[kernel-test] cpu-hotplug ready";
const CPU_HOTPLUG_EJECT_READY: &str = "[kernel-test] cpu-hotplug eject-ready";
const CPU_HOTPLUG_SPARSE_ADD_READY: &str = "[kernel-test] cpu-hotplug sparse-add-ready";
const CPU_HOTPLUG_BLOCKER_EJECT_READY: &str = "[kernel-test] cpu-hotplug blocker-eject-ready";
const CPU_HOTPLUG_RETRY_EJECT_READY: &str = "[kernel-test] cpu-hotplug retry-eject-ready";
const CPU_HOTPLUG_READD_READY: &str = "[kernel-test] cpu-hotplug readd-ready";
const CPU_HOTPLUG_FINAL_EJECT_READY: &str = "[kernel-test] cpu-hotplug final-eject-ready";
const QMP_OPERATION_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpuHotplugRunPhase {
    LifecycleAwaitingAdd,
    LifecycleAwaitingDelete,
    SparseAwaitingAdd,
    SparseAwaitingBlockedDelete,
    SparseAwaitingRetryDelete,
    SparseAwaitingReadd,
    SparseAwaitingFinalDelete,
    Complete,
}

struct CpuHotplugRun {
    client: QmpClient,
    phase: CpuHotplugRunPhase,
    added_cpu: Option<HotpluggedCpu>,
}

impl CpuHotplugRun {
    const fn new(client: QmpClient, mode: CpuHotplugMode) -> Self {
        Self {
            client,
            phase: match mode {
                CpuHotplugMode::Lifecycle => CpuHotplugRunPhase::LifecycleAwaitingAdd,
                CpuHotplugMode::Sparse => CpuHotplugRunPhase::SparseAwaitingAdd,
            },
            added_cpu: None,
        }
    }

    fn advance(&mut self, log_path: &Path, run_deadline: Instant) -> Result<(), QmpError> {
        match self.phase {
            CpuHotplugRunPhase::LifecycleAwaitingAdd
                if serial_contains(log_path, CPU_HOTPLUG_READY) =>
            {
                let deadline = qmp_operation_deadline(run_deadline);
                let cpu = self
                    .client
                    .add_available_cpu("rany-cpu-hotplug-1", 0, deadline)?;
                eprintln!("QMP added CPU device '{}'", cpu.device_id);
                self.added_cpu = Some(cpu);
                self.phase = CpuHotplugRunPhase::LifecycleAwaitingDelete;
            }
            CpuHotplugRunPhase::LifecycleAwaitingDelete
                if serial_contains(log_path, CPU_HOTPLUG_EJECT_READY) =>
            {
                let cpu = self.added_cpu()?.clone();
                let deadline = qmp_operation_deadline(run_deadline);
                self.client.request_cpu_delete(&cpu, deadline)?;
                if cpu_delete_progress(
                    self.client.wait_for_device_delete_outcome(&cpu, deadline)?,
                    "CPU hotplug lifecycle delete",
                )? == CpuDeleteProgress::Busy
                {
                    return Ok(());
                }
                eprintln!("QMP observed DEVICE_DELETED for '{}'", cpu.device_id);
                self.phase = CpuHotplugRunPhase::Complete;
            }
            CpuHotplugRunPhase::SparseAwaitingAdd
                if serial_contains(log_path, CPU_HOTPLUG_SPARSE_ADD_READY) =>
            {
                let deadline = qmp_operation_deadline(run_deadline);
                let cpu = self
                    .client
                    // The sparse profile boots slot 0 with 256 possible
                    // single-threaded slots; available ordinal 63 is slot 64.
                    .add_available_cpu("rany-cpu-hotplug-sparse-1", 63, deadline)?;
                eprintln!("QMP added sparse CPU device '{}'", cpu.device_id);
                self.added_cpu = Some(cpu);
                self.phase = CpuHotplugRunPhase::SparseAwaitingBlockedDelete;
            }
            CpuHotplugRunPhase::SparseAwaitingBlockedDelete
                if serial_contains(log_path, CPU_HOTPLUG_BLOCKER_EJECT_READY) =>
            {
                let cpu = self.added_cpu()?.clone();
                let deadline = qmp_operation_deadline(run_deadline);
                self.client.request_cpu_delete(&cpu, deadline)?;
                expect_cpu_delete_rejected(
                    self.client.wait_for_device_delete_outcome(&cpu, deadline)?,
                )?;
                eprintln!("QMP observed guest rejection for '{}'", cpu.device_id);
                self.phase = CpuHotplugRunPhase::SparseAwaitingRetryDelete;
            }
            CpuHotplugRunPhase::SparseAwaitingRetryDelete
                if serial_contains(log_path, CPU_HOTPLUG_RETRY_EJECT_READY) =>
            {
                let cpu = self.added_cpu()?.clone();
                let deadline = qmp_operation_deadline(run_deadline);
                self.client.request_cpu_delete(&cpu, deadline)?;
                if cpu_delete_progress(
                    self.client.wait_for_device_delete_outcome(&cpu, deadline)?,
                    "sparse CPU retry delete",
                )? == CpuDeleteProgress::Busy
                {
                    return Ok(());
                }
                eprintln!("QMP deleted sparse CPU device '{}'", cpu.device_id);
                self.phase = CpuHotplugRunPhase::SparseAwaitingReadd;
            }
            CpuHotplugRunPhase::SparseAwaitingReadd
                if serial_contains(log_path, CPU_HOTPLUG_READD_READY) =>
            {
                let prior = self.added_cpu()?.clone();
                let deadline = qmp_operation_deadline(run_deadline);
                let cpu = self
                    .client
                    .readd_cpu(&prior, "rany-cpu-hotplug-sparse-2", deadline)?;
                eprintln!("QMP re-added sparse CPU device '{}'", cpu.device_id);
                self.added_cpu = Some(cpu);
                self.phase = CpuHotplugRunPhase::SparseAwaitingFinalDelete;
            }
            CpuHotplugRunPhase::SparseAwaitingFinalDelete
                if serial_contains(log_path, CPU_HOTPLUG_FINAL_EJECT_READY) =>
            {
                let cpu = self.added_cpu()?.clone();
                let deadline = qmp_operation_deadline(run_deadline);
                self.client.request_cpu_delete(&cpu, deadline)?;
                if cpu_delete_progress(
                    self.client.wait_for_device_delete_outcome(&cpu, deadline)?,
                    "sparse CPU final delete",
                )? == CpuDeleteProgress::Busy
                {
                    return Ok(());
                }
                eprintln!("QMP deleted re-added CPU device '{}'", cpu.device_id);
                self.phase = CpuHotplugRunPhase::Complete;
            }
            _ => {}
        }
        Ok(())
    }

    fn added_cpu(&self) -> Result<&HotpluggedCpu, QmpError> {
        self.added_cpu.as_ref().ok_or_else(|| QmpError::Protocol {
            operation: "CPU hotplug run",
            detail: String::from("CPU hotplug phase has no device identity").into_boxed_str(),
        })
    }

    const fn is_complete(&self) -> bool {
        matches!(self.phase, CpuHotplugRunPhase::Complete)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpuDeleteProgress {
    Complete,
    Busy,
}

fn cpu_delete_progress(
    outcome: DeviceDeleteOutcome,
    operation: &'static str,
) -> Result<CpuDeleteProgress, QmpError> {
    match outcome {
        DeviceDeleteOutcome::Deleted => Ok(CpuDeleteProgress::Complete),
        // An explicit Device Busy rejection completes this attempt. The next
        // runner turn may request removal again under the same run deadline.
        // A missing outcome or timeout does not grant that retry authority.
        DeviceDeleteOutcome::GuestRejected {
            acpi_status: Some(0x82),
            ..
        } => {
            eprintln!("QMP {operation}: guest retained a busy CPU; awaiting a later attempt");
            Ok(CpuDeleteProgress::Busy)
        }
        DeviceDeleteOutcome::GuestRejected {
            device,
            path,
            acpi_status,
        } => Err(QmpError::Protocol {
            operation,
            detail: format!(
                "guest rejected removal for device {:?}, path {:?}, ACPI status {:?}",
                device.as_deref(),
                path.as_deref(),
                acpi_status
            )
            .into_boxed_str(),
        }),
    }
}

fn expect_cpu_delete_rejected(outcome: DeviceDeleteOutcome) -> Result<(), QmpError> {
    match outcome {
        DeviceDeleteOutcome::GuestRejected { .. } => Ok(()),
        DeviceDeleteOutcome::Deleted => Err(QmpError::Protocol {
            operation: "blocked CPU hotplug delete",
            detail: String::from("guest removed a CPU that still had a pinned task blocker")
                .into_boxed_str(),
        }),
    }
}

fn qmp_operation_deadline(run_deadline: Instant) -> Instant {
    let operation_deadline = Instant::now() + QMP_OPERATION_TIMEOUT;
    operation_deadline.min(run_deadline)
}

fn validate_cpu_topology(config: &RunConfig) -> Result<(), RunError> {
    if config.smp == 0 || config.smp > config.max_cpus || config.max_cpus > 256 {
        return Err(RunError::InvalidCpuTopology {
            initial_cpus: config.smp,
            max_cpus: config.max_cpus,
        });
    }
    Ok(())
}

/// Memory contract profiles exercise two real firmware NUMA domains, each with its own
/// RAM backend. Overrides must preserve a balanced, fully online CPU topology.
fn memory_topology_args(config: &RunConfig) -> Result<Vec<String>, RunError> {
    if !matches!(config.profile.as_str(), "mm" | "pr-required") {
        return Ok(Vec::new());
    }
    if config.smp < 4
        || !config.smp.is_multiple_of(2)
        || config.max_cpus != config.smp
        || config.memory_mb < 2
    {
        return Err(RunError::InvalidNumaTopology {
            initial_cpus: config.smp,
            max_cpus: config.max_cpus,
            memory_mb: config.memory_mb,
        });
    }
    let half = config.smp / 2;
    let first = config.memory_mb / 2;
    let second = config.memory_mb - first;
    Ok(vec![
        String::from("-object"),
        format!("memory-backend-ram,id=mm-node0,size={first}M"),
        String::from("-object"),
        format!("memory-backend-ram,id=mm-node1,size={second}M"),
        String::from("-numa"),
        format!("node,nodeid=0,memdev=mm-node0,cpus=0-{}", half - 1),
        String::from("-numa"),
        format!(
            "node,nodeid=1,memdev=mm-node1,cpus={half}-{}",
            config.smp - 1
        ),
    ])
}

fn make_report(
    profile: String,
    artifact_path: PathBuf,
    log_path: PathBuf,
    qemu_stderr_path: PathBuf,
    host_exit_code: i32,
    duration: Duration,
) -> RunReport {
    RunReport {
        profile,
        artifact_path,
        log_path,
        qemu_stderr_path,
        host_exit_code,
        isa_debug_value: normalize_qemu_exit_code(host_exit_code),
        duration,
    }
}

fn unexpected_panic(config: &RunConfig, log_path: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};

    // Expected fatal tests validate their own complete, case-specific reports.
    if config.profile == "fatal" {
        return false;
    }
    // Bound polling cost independently of the amount of earlier guest output.
    let read_tail = || -> std::io::Result<Vec<u8>> {
        let mut file = std::fs::File::open(log_path)?;
        let len = file.metadata()?.len();
        let start = len.saturating_sub(16 * 1024);
        file.seek(SeekFrom::Start(start))?;
        let mut tail = Vec::new();
        file.take(len - start).read_to_end(&mut tail)?;
        Ok(tail)
    };
    let Ok(tail) = read_tail() else {
        return false;
    };
    let output = String::from_utf8_lossy(&tail);
    let mut lines = output.lines();
    lines.any(|line| line == "!!! KERNEL PANIC DETECTED !!!")
        && lines.any(|line| line == "[PANIC] Halting reporting CPU")
}

fn observed_fatal_report(config: &RunConfig, log_path: &Path) -> bool {
    if config.profile != "fatal" {
        return false;
    }
    let case_id = config.case_filter.as_deref().unwrap_or("fatal.page_fault");
    let case = match case_id {
        "fatal.page_fault" => ["Unresolved page fault (#PF)", "result=NoVma"],
        "fatal.page_tables_busy" => ["Unresolved page fault (#PF)", "result=PageTablesBusy"],
        "fatal.ap_startup" => [
            "AP panic before completing startup cpu=1",
            "run_case=fatal.ap_startup",
        ],
        "fatal.ap_before_binding" => [
            "AP panic before CPU binding",
            "[PANIC] Local APIC unavailable for NMI stop requests",
        ],
        "fatal.bsp_before_memory" => [
            "BSP panic before memory initialization",
            "run_case=fatal.bsp_before_memory",
        ],
        "fatal.general_protection" => [
            "General protection fault (#GP)",
            "[PANIC] Error code=0xfff8",
        ],
        "fatal.oom" => ["Kernel allocation failed", "size=1099511627776 align=8"],
        _ => return false,
    };
    let Ok(bytes) = std::fs::read(log_path) else {
        return false;
    };
    let output = String::from_utf8_lossy(&bytes);
    let peers = config.smp - 1;
    let stop = format!("[PANIC] CPU stop acknowledged={peers}/{peers} delivery_errors=0");
    // Without a sender, the BSP can still reach a fatal stop check on its own.
    // Collecting the report must work whether or not it reaches that check in time.
    let stop_reported = if case_id == "fatal.ap_before_binding" {
        output.lines().any(|line| {
            line.starts_with("[PANIC] CPU stop acknowledged=")
                && line.ends_with(" delivery_errors=0")
        })
    } else {
        output.contains(&stop)
    };
    let record = if case_id == "fatal.bsp_before_memory" {
        "[PANIC] record saved at virtual address 0x"
    } else {
        "[PANIC] record saved at 0x"
    };
    let complete = stop_reported
        && case
            .into_iter()
            .chain([record, "[PANIC] Halting reporting CPU"])
            .all(|expected| output.contains(expected))
        && (matches!(
            case_id,
            "fatal.ap_before_binding" | "fatal.bsp_before_memory"
        ) || (output.contains("[PANIC] Stack Trace:") && output.contains("  #0 IP=")));
    if !complete {
        return false;
    }
    match case_id {
        "fatal.page_fault" => {
            output.contains("[kernel-test] NUMA hint fault resumed")
                && matches_interrupted_trace(&output)
        }
        "fatal.page_tables_busy" | "fatal.general_protection" => matches_interrupted_trace(&output),
        _ => true,
    }
}

fn matches_interrupted_trace(output: &str) -> bool {
    fn read_frame(line: &str, prefix: &str, stack_prefix: &str) -> Option<(u64, u64)> {
        let (ip, sp) = line.strip_prefix(prefix)?.split_once(stack_prefix)?;
        let ip = u64::from_str_radix(ip.strip_prefix("0x")?, 16).ok()?;
        let sp = u64::from_str_radix(sp.strip_prefix("0x")?, 16).ok()?;
        Some((ip, sp))
    }

    let lines = || output.lines();
    let Some(origin) = lines().find_map(|line| read_frame(line, "[PANIC] Fault RIP=", " RSP="))
    else {
        return false;
    };
    let first = lines().find_map(|line| read_frame(line, "  #0 IP=", " SP="));
    let caller = lines().find_map(|line| read_frame(line, "  #1 IP=", " SP="));
    // Check that the walk starts at the hardware-saved PC/SP and advances
    // into the interrupted call stack, within the kernel's 1 MiB stack bound.
    first == Some(origin)
        && caller.is_some_and(|(ip, sp)| {
            ip != origin.0
                && sp
                    .checked_sub(origin.1)
                    .is_some_and(|delta| (1..=1024 * 1024).contains(&delta))
        })
}

fn poll_qemu(
    config: &RunConfig,
    artifact_path: PathBuf,
    log_path: PathBuf,
    qemu_stderr_path: PathBuf,
    mut child: std::process::Child,
    mut serial_probe: Option<SerialProbe>,
    start: Instant,
) -> Result<RunReport, RunError> {
    let mut boot_started =
        (release_kernel_requested() && config.profile == "boot-smoke").then_some(start);
    let timeout = Duration::from_secs(config.timeout_secs);
    let run_deadline = start + timeout;
    let mut hotplug = if let Some(mode) = cpu_hotplug_mode(&config.profile) {
        match QmpClient::connect(&mut child, qmp_operation_deadline(run_deadline)) {
            Ok(client) => Some(CpuHotplugRun::new(client, mode)),
            Err(source) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(RunError::Qmp {
                    source: Box::new(source),
                    log_path: Box::new(log_path),
                    qemu_stderr_path: Box::new(qemu_stderr_path),
                });
            }
        }
    } else {
        None
    };

    // LOOP_PROOF: mode=event; reason=Each child observation exits on the run deadline, QMP failure, guest result, or process termination, retaining diagnostics on failure.;
    loop {
        if Instant::now() >= run_deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(RunError::Timeout {
                timeout_secs: config.timeout_secs,
                log_path: Box::new(log_path),
                qemu_stderr_path: Box::new(qemu_stderr_path),
            });
        }

        if let Some(hotplug) = hotplug.as_mut()
            && let Err(source) = hotplug.advance(&log_path, run_deadline)
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(RunError::Qmp {
                source: Box::new(source),
                log_path: Box::new(log_path),
                qemu_stderr_path: Box::new(qemu_stderr_path),
            });
        }

        if let Some(probe) = serial_probe.as_mut()
            && let Err(error) = probe.advance(&log_path, &mut child)
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(RunError::SerialProbe(error, Box::new(log_path)));
        }
        let serial_complete = serial_probe.as_ref().is_some_and(SerialProbe::is_complete);
        let fatal_complete = observed_fatal_report(config, &log_path);
        let status = child.try_wait();
        if let Ok(exit) = &status
            && unexpected_panic(config, &log_path)
        {
            let status = if let Some(status) = exit {
                *status
            } else {
                child.kill().map_err(RunError::QemuLaunch)?;
                child.wait().map_err(RunError::QemuLaunch)?
            };
            return Err(RunError::UnexpectedPanic(Box::new(make_report(
                config.profile.clone(),
                artifact_path,
                log_path,
                qemu_stderr_path,
                status.code().unwrap_or(-1),
                start.elapsed(),
            ))));
        }
        if let Some(started) = boot_started
            && std::fs::read(&log_path).is_ok_and(|serial| {
                let marker = b"[boot] BOOT COMPLETE!";
                serial.windows(marker.len()).any(|window| window == marker)
            })
        {
            eprintln!("[boot-perf] wall_us={}", started.elapsed().as_micros());
            boot_started = None;
        }

        match status {
            Ok(Some(status)) => {
                let host_exit_code = status.code().unwrap_or(-1);
                let report = make_report(
                    config.profile.clone(),
                    artifact_path,
                    log_path,
                    qemu_stderr_path,
                    host_exit_code,
                    start.elapsed(),
                );
                if config.profile == "fatal" || report.isa_debug_value != Some(0x10) {
                    return Err(RunError::ProfileFailed(Box::new(report)));
                }
                if hotplug.as_ref().is_some_and(|run| !run.is_complete()) {
                    return Err(RunError::Qmp {
                        source: Box::new(QmpError::Protocol {
                            operation: "CPU hotplug run",
                            detail: String::from(
                                "guest reported success before DEVICE_DELETED was acknowledged",
                            )
                            .into_boxed_str(),
                        }),
                        log_path: Box::new(report.log_path),
                        qemu_stderr_path: Box::new(report.qemu_stderr_path),
                    });
                }
                if serial_probe.is_some() && !serial_complete {
                    return Err(RunError::SerialProbe(
                        std::io::Error::other("guest exited before the expected COM1 reply"),
                        Box::new(report.log_path),
                    ));
                }
                return Ok(report);
            }
            Ok(None) if fatal_complete || config.profile == "serial-shell" && serial_complete => {
                // The host owns teardown after observing the terminal report
                // or the final response of an interactive shell session.
                child.kill().map_err(RunError::QemuLaunch)?;
                let status = child.wait().map_err(RunError::QemuLaunch)?;
                return Ok(make_report(
                    config.profile.clone(),
                    artifact_path,
                    log_path,
                    qemu_stderr_path,
                    status.code().unwrap_or(-1),
                    start.elapsed(),
                ));
            }
            Ok(None) => {
                let delay = Duration::from_millis(if boot_started.is_some() { 10 } else { 100 });
                thread::sleep(delay.min(run_deadline.saturating_duration_since(Instant::now())));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(RunError::QemuLaunch(err));
            }
        }
    }
}

/// # Errors
///
/// Returns an error if the request is invalid, required resources are unavailable, or the operation fails.
pub fn run_fullboot(config: &RunConfig) -> Result<RunReport, RunError> {
    validate_cpu_topology(config)?;
    let memory_args = memory_topology_args(config)?;
    ensure_qemu_available()?;
    let accel = resolve_fullboot_accel()?;
    let image = package_fullboot_image(config).map_err(|err| RunError::Build(Box::new(err)))?;

    let root = workspace_root();
    let (ovmf_code, ovmf_vars_template) = ensure_ovmf_assets(&root)?;

    let label = fullboot_label(config);
    let log_dir = root.join("target").join("qemu-logs");
    std::fs::create_dir_all(&log_dir).map_err(RunError::QemuLaunch)?;
    let log_path = log_dir.join(format!("fullboot-{label}.log"));
    let log_file = std::fs::File::create(&log_path).map_err(RunError::QemuLaunch)?;
    let qemu_stderr_path = log_dir.join(format!("fullboot-{label}-qemu-stderr.log"));
    let qemu_stderr_file =
        std::fs::File::create(&qemu_stderr_path).map_err(RunError::QemuLaunch)?;

    let vars_copy_path = root
        .join("target")
        .join("qemu-boot")
        .join(format!("fullboot-{label}-OVMF_VARS.fd"));
    std::fs::copy(&ovmf_vars_template, &vars_copy_path).map_err(RunError::QemuLaunch)?;

    let serial_exchange = match config.profile.as_str() {
        "serial-shell" => Some(SerialExchange::ShellHelp),
        "step9-heavy"
            if config
                .case_filter
                .as_deref()
                .is_none_or(|case| case == "nightly.step9.kgdb_serial_smoke") =>
        {
            Some(SerialExchange::Kgdb)
        }
        _ => None,
    };
    let serial_probe = serial_exchange.map(SerialProbe::new);
    let ovmf_code_arg = format!(
        "if=pflash,format=raw,readonly=on,file={}",
        ovmf_code.display()
    );
    let ovmf_vars_arg = format!("if=pflash,format=raw,file={}", vars_copy_path.display());
    let fat_arg = format!("format=raw,file=fat:rw:{}", image.boot_root.display());
    let storage_disk_path = if profile_needs_storage_disk(&config.profile) {
        let virtio_disk = image.boot_root.join("storage.img");
        let nvme_disk = image.boot_root.join("nvme-storage.img");
        // Each controller owns a separate image; completion and data visibility
        // are observed through its real driver and IOMMU path.
        for disk in [&virtio_disk, &nvme_disk] {
            build_storage_test_disk(disk).map_err(|err| RunError::Build(Box::new(err)))?;
        }
        Some((virtio_disk, nvme_disk))
    } else {
        None
    };
    let mut qemu_cmd = Command::new("qemu-system-x86_64");
    eprintln!(
        "full-boot profile '{}' using QEMU accel '{}'",
        config.profile,
        accel.as_str()
    );
    qemu_cmd
        .arg("-machine")
        .arg(machine_arg_for_accel(accel))
        .arg("-accel")
        .arg(accel.as_str())
        .arg("-cpu")
        .arg(&config.cpu)
        .arg("-m")
        .arg(format!("{}M", config.memory_mb))
        .arg("-smp")
        .arg(if matches!(config.profile.as_str(), "mm" | "pr-required") {
            format!(
                "cpus={},maxcpus={},sockets=2,cores={},threads=1",
                config.smp,
                config.max_cpus,
                config.smp / 2
            )
        } else {
            format!("cpus={},maxcpus={}", config.smp, config.max_cpus)
        })
        .arg("-nic")
        .arg("none")
        .arg("-display")
        .arg("none")
        .arg("-device")
        .arg("isa-debug-exit,iobase=0xf4,iosize=0x04")
        // The guest may reserve COM1 for KGDB. The debug-exit device must be
        // allowed to terminate QEMU so its exit status reaches the runner.
        .arg("-no-reboot")
        .arg("-drive")
        .arg(ovmf_code_arg)
        .arg("-drive")
        .arg(ovmf_vars_arg)
        .arg("-drive")
        .arg(fat_arg)
        .stdout(Stdio::null())
        .stderr(Stdio::from(qemu_stderr_file));

    // COM1 probes and hotplug are disjoint profiles. In either case use
    // private child handles, never a guessed TCP port or first local peer.
    if serial_probe.is_some() {
        // Redirection also keeps the path out of QEMU's key/value parser.
        qemu_cmd
            .args(["-monitor", "none", "-serial", "stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::from(log_file));
    } else {
        drop(log_file);
        qemu_cmd
            .arg("-serial")
            .arg(format!("file:{}", log_path.display()));
        if cpu_hotplug_mode(&config.profile).is_some() {
            qemu_cmd
                .args(["-qmp", "stdio"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped());
        }
    }
    qemu_cmd.args(&memory_args);

    if let Some((storage_disk, nvme_disk)) = &storage_disk_path {
        qemu_cmd
            .arg("-drive")
            .arg(format!(
                "file={},if=none,id=storage0,format=raw",
                storage_disk.display()
            ))
            .arg("-device")
            .arg("virtio-blk-pci,drive=storage0,iommu_platform=on,disable-legacy=on")
            .arg("-drive")
            .arg(format!(
                "file={},if=none,id=nvme-storage0,format=raw",
                nvme_disk.display()
            ))
            .arg("-device")
            .arg("nvme,drive=nvme-storage0,serial=RANY-STORAGE-0");
    }

    if config.profile == "driver_domain" {
        qemu_cmd
            .arg("-device")
            .arg("intel-hda")
            .arg("-device")
            .arg("hda-duplex");
    }

    if profile_needs_virtio_net(config) {
        qemu_cmd
            .arg("-netdev")
            .arg("user,id=net0")
            .arg("-device")
            .arg("virtio-net-pci,netdev=net0,iommu_platform=on,disable-legacy=on");
    }

    qemu_cmd
        .arg("-device")
        .arg(iommu_device_arg(&config.profile));

    for extra in &config.extra_args {
        qemu_cmd.arg(extra);
    }

    let start = Instant::now();
    let child = qemu_cmd.spawn().map_err(RunError::QemuLaunch)?;
    poll_qemu(
        config,
        image.kernel_payload_path,
        log_path,
        qemu_stderr_path,
        child,
        serial_probe,
        start,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completed_panic_fails_normal_profile_and_preserves_diagnostics() {
        let log = std::env::temp_dir().join(format!(
            "exorust-qemu-unexpected-panic-{}.log",
            std::process::id()
        ));
        let config = RunConfig::for_profile("network");
        let header = "!!! KERNEL PANIC DETECTED !!!\r\n";
        let halt = "[PANIC] Halting reporting CPU\r\n";
        for partial in [header, halt, &format!("{halt}{header}")] {
            std::fs::write(&log, partial).unwrap();
            assert!(!unexpected_panic(&config, &log));
        }
        let serial = format!(
            "{}{header}panic details\r\n{halt}",
            "x".repeat(20000) + "\n"
        );
        std::fs::write(&log, &serial).unwrap();
        assert!(!unexpected_panic(&RunConfig::for_profile("fatal"), &log));
        #[cfg(windows)]
        let child = Command::new("cmd").args(["/C", "exit", "33"]).spawn();
        #[cfg(not(windows))]
        let child = Command::new("sh").args(["-c", "exit 33"]).spawn();
        let result = poll_qemu(
            &config,
            "test-image".into(),
            log.clone(),
            "test-stderr".into(),
            child.unwrap(),
            None,
            Instant::now(),
        );
        assert_eq!(std::fs::read_to_string(&log).unwrap(), serial);
        std::fs::remove_file(&log).unwrap();
        assert!(matches!(
            result,
            Err(RunError::UnexpectedPanic(report))
                if report.log_path == log && report.artifact_path == Path::new("test-image")
                    && report.qemu_stderr_path == Path::new("test-stderr")
        ));
    }

    #[test]
    fn serial_diagnostics_cannot_override_the_guest_exit_status() {
        let log_path = std::env::temp_dir().join(format!(
            "exorust-qemu-exit-status-{}.log",
            std::process::id()
        ));
        std::fs::write(&log_path, "[kernel-test] result pass\n").unwrap();

        #[cfg(windows)]
        let child = Command::new("cmd").args(["/C", "exit", "35"]).spawn();
        #[cfg(not(windows))]
        let child = Command::new("sh").args(["-c", "exit 35"]).spawn();
        let result = poll_qemu(
            &RunConfig::for_profile("boot-smoke"),
            PathBuf::new(),
            log_path.clone(),
            PathBuf::new(),
            child.unwrap(),
            None,
            Instant::now(),
        );

        std::fs::remove_file(log_path).unwrap();
        assert!(matches!(
            result,
            Err(RunError::ProfileFailed(report))
                if report.host_exit_code == 35 && report.isa_debug_value == Some(0x11)
        ));
    }

    #[test]
    fn cargo_artifact_selects_reported_executable_for_the_named_binary() {
        let messages = br#"
macro output
{"reason":"compiler-artifact","target":{"name":"kernel-signer","kind":["lib"]},"executable":"wrong-library"}
{"reason":"compiler-artifact","target":{"name":"another-bin","kind":["bin"]},"executable":"wrong-binary"}
{"reason":"compiler-artifact","target":{"name":"kernel-signer","kind":["bin"]},"executable":"configured-output/host/release/kernel-signer","fresh":false}
{"reason":"build-finished","success":true}
"#;
        assert_eq!(
            select_cargo_executable(messages, "build signer", "kernel-signer").unwrap(),
            PathBuf::from("configured-output/host/release/kernel-signer")
        );
    }

    #[test]
    fn cargo_artifact_accepts_a_fresh_binary_with_a_platform_suffix() {
        let messages = br#"{"reason":"compiler-artifact","target":{"name":"exoloader","kind":["bin"]},"executable":"output/firmware/exoloader.efi","fresh":true}"#;
        assert_eq!(
            select_cargo_executable(messages, "build firmware", "exoloader").unwrap(),
            PathBuf::from("output/firmware/exoloader.efi")
        );
    }

    #[test]
    fn cargo_artifact_requires_an_executable_message() {
        for messages in [
            &b""[..],
            &br#"{"reason":"build-finished","success":true}"#[..],
            &br#"{"reason":"compiler-artifact","target":{"name":"kernel-signer","kind":["bin"]},"filenames":["output/kernel-signer"],"executable":null}"#[..],
        ] {
            assert!(matches!(
                select_cargo_executable(messages, "build signer", "kernel-signer"),
                Err(BuildError::CargoExecutableMissing { target: "kernel-signer", .. })
            ));
        }
    }

    #[test]
    fn cargo_artifact_distinguishes_malformed_and_ambiguous_output() {
        assert!(matches!(
            select_cargo_executable(b"{invalid", "build signer", "kernel-signer"),
            Err(BuildError::CargoMessages { .. })
        ));
        let messages = br#"
{"reason":"compiler-artifact","target":{"name":"kernel-signer","kind":["bin"]},"executable":"first/kernel-signer"}
{"reason":"compiler-artifact","target":{"name":"kernel-signer","kind":["bin"]},"executable":"second/kernel-signer"}
"#;
        assert!(matches!(
            select_cargo_executable(messages, "build signer", "kernel-signer"),
            Err(BuildError::CargoExecutableAmbiguous { .. })
        ));
    }

    #[test]
    fn mm_profile_has_balanced_firmware_numa_and_live_interrupts() {
        let config = RunConfig::for_profile("mm");
        assert_eq!((config.smp, config.max_cpus), (4, 4));
        assert!(!kernel_cmdline(&config).contains("qemu_no_if"));
        let args = memory_topology_args(&config).unwrap();
        assert!(
            args.iter()
                .any(|arg| arg == "node,nodeid=0,memdev=mm-node0,cpus=0-1")
        );
        assert!(
            args.iter()
                .any(|arg| arg == "node,nodeid=1,memdev=mm-node1,cpus=2-3")
        );
        assert_eq!(
            memory_topology_args(&RunConfig::for_profile("pr-required")).unwrap(),
            args
        );
        for (cpus, maximum, ram) in [
            (1, 1, 1024),
            (2, 2, 1024),
            (3, 3, 1024),
            (4, 8, 1024),
            (4, 4, 1),
        ] {
            let mut invalid = config.clone();
            invalid.smp = cpus;
            invalid.max_cpus = maximum;
            invalid.memory_mb = ram;
            assert!(matches!(
                memory_topology_args(&invalid),
                Err(RunError::InvalidNumaTopology { .. })
            ));
        }
        let mut odd_ram = config;
        odd_ram.memory_mb = 1025;
        let args = memory_topology_args(&odd_ram).unwrap();
        assert!(
            args.iter()
                .any(|arg| arg == "memory-backend-ram,id=mm-node0,size=512M")
        );
        assert!(
            args.iter()
                .any(|arg| arg == "memory-backend-ram,id=mm-node1,size=513M")
        );
    }

    #[test]
    fn scheduler_profile_requires_interrupts_and_distinguishes_topologies() {
        let mut cfg = RunConfig::for_profile("scheduler");
        assert!(!kernel_cmdline(&cfg).contains("qemu_no_if=1"));
        cfg.smp = 1;
        let single = fullboot_label(&cfg);
        cfg.smp = 4;
        assert_ne!(single, fullboot_label(&cfg));
    }

    #[test]
    fn network_label_distinguishes_valid_nondefault_smp() {
        let mut config = RunConfig::for_profile("network");
        let base = fullboot_label(&config);
        assert!(matches!(base.as_str(), "network" | "network__release"));
        for (smp, max_cpus, suffix) in [(1, 2, "-smp1"), (4, 4, "-smp4"), (0, 2, ""), (4, 2, "")] {
            config.smp = smp;
            config.max_cpus = max_cpus;
            assert_eq!(fullboot_label(&config), format!("{base}{suffix}"));
        }
        config.smp = 4;
        config.max_cpus = 4;
        config.case_filter = Some("network.zero_copy_benchmark".into());
        assert_eq!(
            fullboot_label(&config),
            format!("{base}-smp4__network_zero_copy_benchmark")
        );
    }

    #[test]
    fn boot_smoke_cmdline_keeps_interrupts_enabled() {
        let cfg = RunConfig::for_profile("boot-smoke");
        let cmdline = kernel_cmdline(&cfg);

        assert!(cmdline.contains("run_integration=boot-smoke"));
        assert!(cmdline.contains("shell=off"));
        assert!(!cmdline.contains("qemu_no_if=1"));
    }

    #[test]
    fn asynchronous_driver_profiles_allow_timer_delivery() {
        for profile in [
            "storage",
            "driver_domain",
            "iommu",
            "nightly-required",
            "step9-heavy",
        ] {
            let cfg = RunConfig::for_profile(profile);
            let cmdline = kernel_cmdline(&cfg);
            assert!(cmdline.contains(&format!("run_integration={profile}")));
            assert!(!cmdline.contains("qemu_no_if=1"));
        }
    }

    #[test]
    fn cpu_hotplug_cmdline_keeps_sci_delivery_enabled() {
        let cfg = RunConfig::for_profile("cpu-hotplug");
        let cmdline = kernel_cmdline(&cfg);

        assert!(cmdline.contains("run_integration=cpu-hotplug"));
        assert!(!cmdline.contains("qemu_no_if=1"));
        assert_eq!(cfg.smp, 1);
        assert_eq!(cfg.max_cpus, 2);
    }

    #[test]
    fn sparse_cpu_hotplug_profile_enumerates_all_possible_slots_with_eime() {
        let cfg = RunConfig::for_profile("cpu-hotplug-sparse");
        let cmdline = kernel_cmdline(&cfg);

        assert!(cmdline.contains("run_integration=cpu-hotplug-sparse"));
        assert!(!cmdline.contains("qemu_no_if=1"));
        assert_eq!(cfg.smp, 1);
        assert_eq!(cfg.max_cpus, 256);
        assert!(cfg.cpu.contains("+x2apic"));
        assert!(iommu_device_arg(&cfg.profile).contains("eim=on"));
    }

    #[test]
    fn lifecycle_cpu_hotplug_profile_keeps_xapic_compatible_remapping() {
        let cfg = RunConfig::for_profile("cpu-hotplug");

        assert!(!iommu_device_arg(&cfg.profile).contains("eim=on"));
    }

    #[test]
    fn network_profile_boots_standalone_virtio_net_with_interrupts() {
        let cfg = RunConfig::for_profile("network");

        assert!(profile_needs_boot_artifacts("network"));
        assert!(profile_needs_virtio_net(&cfg));
        let mut benchmark = cfg.clone();
        benchmark.case_filter = Some("network.zero_copy_benchmark".to_owned());
        assert!(!profile_needs_virtio_net(&benchmark));
        assert!(!kernel_cmdline(&benchmark).contains("qemu_no_if=1"));
        assert!(!kernel_cmdline(&cfg).contains("qemu_no_if=1"));
        assert!(profile_needs_boot_artifacts("driver_domain"));
        assert!(profile_needs_boot_artifacts("pr-required"));
    }

    #[test]
    fn scalable_iommu_profile_runs_the_iommu_suite_with_its_boot_devices() {
        let config = RunConfig::for_profile("iommu-scalable");
        let cmdline = kernel_cmdline(&config);
        assert!(cmdline.contains("run_integration=iommu "));
        assert!(cmdline.contains("iommu_scalable=on"));
        assert!(iommu_device_arg(&config.profile).contains("scalable-mode=on"));
        assert!(profile_needs_storage_disk(&config.profile));
        assert!(profile_needs_boot_artifacts(&config.profile));
    }

    #[test]
    fn cpu_delete_busy_requires_an_explicit_rejection_and_never_completes_removal() {
        assert_eq!(
            cpu_delete_progress(DeviceDeleteOutcome::Deleted, "delete").unwrap(),
            CpuDeleteProgress::Complete
        );
        let rejected = |status| DeviceDeleteOutcome::GuestRejected {
            device: Some(Box::from("cpu64")),
            path: None,
            acpi_status: status,
        };
        assert_eq!(
            cpu_delete_progress(rejected(Some(0x82)), "delete").unwrap(),
            CpuDeleteProgress::Busy
        );
        assert!(cpu_delete_progress(rejected(Some(0x80)), "delete").is_err());
        assert!(cpu_delete_progress(rejected(None), "delete").is_err());
    }

    #[test]
    fn accel_preference_defaults_to_auto() {
        assert_eq!(AccelPreference::parse(None).unwrap(), AccelPreference::Auto);
        assert_eq!(
            AccelPreference::parse(Some("auto")).unwrap(),
            AccelPreference::Auto
        );
    }

    #[test]
    fn accel_preference_accepts_kvm_and_tcg() {
        assert_eq!(
            AccelPreference::parse(Some("kvm")).unwrap(),
            AccelPreference::Kvm
        );
        assert_eq!(
            AccelPreference::parse(Some("TCG")).unwrap(),
            AccelPreference::Tcg
        );
    }

    #[test]
    fn accel_preference_rejects_unknown_value() {
        let err = AccelPreference::parse(Some("hvf")).unwrap_err();
        assert!(matches!(err, RunError::InvalidAccel(_)));
    }

    #[test]
    fn auto_prefers_kvm_when_available() {
        assert_eq!(
            select_fullboot_accel(AccelPreference::Auto, true).unwrap(),
            FullbootAccel::Kvm
        );
    }

    #[test]
    fn auto_requires_explicit_tcg_when_kvm_is_missing() {
        let err = select_fullboot_accel(AccelPreference::Auto, false).unwrap_err();
        assert!(matches!(err, RunError::AccelUnavailable(_)));
    }

    #[test]
    fn explicit_tcg_is_allowed_without_kvm() {
        assert_eq!(
            select_fullboot_accel(AccelPreference::Tcg, false).unwrap(),
            FullbootAccel::Tcg
        );
    }

    #[test]
    fn kvm_machine_uses_split_irqchip() {
        assert_eq!(
            machine_arg_for_accel(FullbootAccel::Kvm),
            "q35,kernel-irqchip=split"
        );
        assert_eq!(machine_arg_for_accel(FullbootAccel::Tcg), "q35");
    }
}
