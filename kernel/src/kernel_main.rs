// ============================================================================
// kernel_main.rs - カーネルメインエントリポイント (kmain) とシステム初期化
// ============================================================================
// 責務: kmain_inner()、デバイス検出、ドライバ初期化、Executorループ
// ============================================================================
use super::*;
use crate::drivers::serial;
use crate::{
    debug, domain, driver_registry, durability, fs, graphics, heap, integration, interrupts, io,
    loader, sas, security, services, task, util,
};
use log::{debug, error, info, warn};

#[path = "kernel_main/kernel_runtime.rs"]
mod kernel_runtime;
use self::kernel_runtime::{print_logo, register_kernel_symbols, start_async_boot_runtime};

/// Initializes HID drivers.
pub(crate) fn init_hid_drivers() {
    use crate::driver_registry::register_driver;
    use alloc::boxed::Box;

    crate::drivers::usb::class::hid::set_keyboard_event_sink(Some(
        crate::drivers::hid::keyboard::handle_key_event,
    ));

    // PS/2 Keyboard
    info!(target: "init", "Initializing HID drivers via DriverRegistry");
    {
        use crate::drivers::hid::Ps2KeyboardDriver;
        let kb_handle = register_driver(Box::new(Ps2KeyboardDriver::new()));
        if let Err(e) = driver_registry::driver_registry()
            .probe_and_start(kb_handle.expect("Failed to register PS/2 Keyboard driver"))
        {
            warn!(target: "init", "PS/2 Keyboard driver init failed: {:?}", e);
        } else {
            info!(target: "init", "PS/2 Keyboard driver initialized via DriverRegistry");
        }
    }
    info!(target: "init", "Early HID startup pass completed");
}

/// ネットワークインフラストラクチャの早期初期化（Executor不要）
///
/// NetworkStack、EndpointManager、OOOキュー、再送タイマーの初期化のみを行う。
/// ドライバ登録・DHCP・pingは `network_bootstrap_task()` で
/// Executor起動後に完全非同期で確認される。
pub(crate) fn init_network_infra() {
    info!(target: "init", "Initializing network infrastructure (pre-executor)");

    let net_runtime = crate::net::runtime::default_runtime();

    // Initialize firewall with secure default rules
    crate::net::security::firewall::setup_default_firewall_in(net_runtime);

    if let Err(error) =
        crate::net::runtime::transport::ensure_tcp_runtime_initialized_in(net_runtime)
    {
        panic!("[NET] boot-time TCP runtime entropy unavailable: {error:?}");
    }

    let stack_initialized = crate::net::runtime::device::is_initialized_in(net_runtime);
    let port_runtime_initialized =
        !crate::net::runtime::device::list_port_ids_in(net_runtime).is_empty();
    let endpoint_manager_initialized = true;
    debug!(
        target: "init",
        "Network bootstrap precheck: port_runtime_active={} stack_initialized={} socket_manager_initialized={}",
        port_runtime_initialized,
        stack_initialized,
        endpoint_manager_initialized
    );

    if stack_initialized {
        info!(
            target: "init",
            "Network stack already initialized by port runtime; skipping default init"
        );
    } else {
        match crate::net::runtime::device::ensure_stack_initialized_in(net_runtime) {
            Ok(()) => info!(target: "init", "Network stack initialized via port runtime"),
            Err(err) => warn!(
                target: "init",
                "Network stack init via port runtime failed: {}",
                err
            ),
        }
    }

    info!(target: "init", "Socket registry is owned by each network runtime");

    let stack_initialized = crate::net::runtime::device::is_initialized_in(net_runtime);
    let port_runtime_initialized =
        !crate::net::runtime::device::list_port_ids_in(net_runtime).is_empty();
    let endpoint_manager_initialized = true;
    info!(
        target: "init",
        "Network core ready: stack_initialized={} socket_manager_initialized={} port_runtime_active={} async_port_bootstrap_pending={}",
        stack_initialized,
        endpoint_manager_initialized,
        port_runtime_initialized,
        !port_runtime_initialized
    );

    info!(target: "init", "TCP runtime secrets, OOO queues, and retransmit timer wheel initialized");

    info!(target: "init", "Network driver class init deferred to async bootstrap");
}

// ============================================================================
// 同期DHCP / 同期ping / io_delay_vmexit は廃止。
// ネットワーク初期化は network_bootstrap_task() (kernel_runtime.rs) で
// Executor起動後に完全非同期で実行される。
// ============================================================================

fn kernel_cmdline(boot_info: &boot_proto::ExoBootInfoView<'static>) -> Option<&'static str> {
    boot_info.cmdline()
}

#[inline]
fn parse_cmdline_bool(v: &str) -> bool {
    matches!(v, "1" | "true" | "yes" | "on")
}

fn parse_cmdline_u64(v: &str) -> Option<u64> {
    if let Some(rest) = v.strip_prefix("0x") {
        u64::from_str_radix(rest, 16).ok()
    } else {
        v.parse::<u64>().ok()
    }
}

fn parse_wal_location(cmdline: &str) -> Option<(u8, u64)> {
    // Only omitted fields select zero. A malformed value must not redirect
    // acquisition to a different controller or the beginning of a namespace.
    let controller = util::get_cmdline_option(cmdline, "wal_controller").unwrap_or("0");
    let start = util::get_cmdline_option(cmdline, "wal_lba_start").unwrap_or("0");
    Some((
        u8::try_from(parse_cmdline_u64(controller)?).ok()?,
        parse_cmdline_u64(start)?,
    ))
}

#[derive(Clone, Copy)]
struct KernelBootContext {
    boot_info_addr: usize,
    boot_info_view: boot_proto::ExoBootInfoView<'static>,
    phys_mem_offset: u64,
    cmdline: Option<&'static str>,
}

impl KernelBootContext {
    fn new(boot_info: &'static ExoBootInfo) -> Self {
        let phys_mem_offset = boot_info.phys_mem_offset;
        let boot_info_view = unsafe { boot_info.view() }.unwrap_or_else(|error| {
            if !boot_info.is_version_compatible() {
                crate::panic_handler::panic_with_values(
                    "ExoBootInfo version mismatch",
                    &[
                        ("expected", EXO_BOOT_INFO_VERSION),
                        ("received", boot_info.version),
                    ],
                );
            }
            crate::panic_handler::panic_with_values(error, &[]);
        });
        let cmdline = kernel_cmdline(&boot_info_view);
        crate::util::set_boot_cmdline(cmdline);
        crate::resource_registry::mmio::initialize(boot_info_view.memory_map());
        Self {
            boot_info_addr: boot_info as *const ExoBootInfo as usize,
            boot_info_view,
            phys_mem_offset,
            cmdline,
        }
    }

    fn boot_info(&self) -> &'static ExoBootInfo {
        // SAFETY: the bootloader handoff is immutable and lives for the full
        // kernel lifetime; the context only stores its stable address.
        unsafe { &*(self.boot_info_addr as *const ExoBootInfo) }
    }

    fn boot_info_view(&self) -> &boot_proto::ExoBootInfoView<'static> {
        &self.boot_info_view
    }

    fn should_skip_text_console_init(&self) -> bool {
        #[cfg(feature = "qemu-test-export")]
        {
            self.cmdline
                .and_then(|cmdline| util::get_cmdline_option(cmdline, "run_integration"))
                .map(|profile| profile == "driver_domain")
                .unwrap_or(false)
        }
        #[cfg(not(feature = "qemu-test-export"))]
        {
            false
        }
    }
}

fn phase_bootloader_handoff(_context: &KernelBootContext) {
    io::log::early_print("[BOOT] Booted via ExoLoader!\n");
}

fn phase_entry_and_early_cpu(context: &KernelBootContext) {
    let serial_init = serial::init();
    io::log::early_print("RanyOS UEFI Boot OK!\n");
    if let Err(error) = serial_init {
        io::log::print(format_args!(
            "[BOOT] COM1 probe failed: {error:?}; using polled output\n"
        ));
    }
    phase_bootloader_handoff(context);
    crate::cpu::xstate::initialize_boot_cpu();
    crate::cpu::cache_policy::initialize_boot_cpu();
    #[cfg(all(target_os = "none", feature = "qemu-test-export"))]
    if context.cmdline.is_some_and(|cmdline| {
        util::get_cmdline_option(cmdline, "run_integration") == Some("fatal")
            && util::get_cmdline_option(cmdline, "run_case") == Some("fatal.bsp_before_memory")
    }) {
        panic!("BSP panic before memory initialization");
    }

    // Seed the monotonic clock before the logger comes up so structured logs
    // can carry timestamps even while IRQ delivery is still deferred.
    crate::time::init_early_clock();

    // Get physical memory offset from ExoBootInfo
    io::log::early_print("[BOOT] Getting HHDM offset...\n");
    io::log::early_print("[BOOT] HHDM offset obtained\n");

    // ロギングシステムの初期化（最優先、ヒープ不要）
    io::log::early_print("[BOOT] Initializing logger...\n");
    let (level, invalid_level) = io::log::boot_log_level(context.cmdline);
    if let Some(value) = invalid_level {
        io::log::print(format_args!(
            "[BOOT] Invalid loglevel {value:?}; using {level}\n"
        ));
    }
    if io::log::init(level).is_err() {
        io::log::early_print("[FATAL] Logger init failed\n");
        io::log::early_print("[BOOT] Logger init FAILED!\n");
    } else {
        info!(target: "init", "Logger initialized");
    }

    // 早期ブートログ（log crateを使用）
    info!(target: "boot", "kernel_main started");

    // 物理メモリオフセットを設定
    info!(target: "init", "Setting physical memory offset...");
    heap::set_physical_memory_offset(context.phys_mem_offset);
    info!(target: "init", "Physical memory offset set");
    debug!(
        target: "boot",
        "physical memory offset set: {:#x}",
        context.phys_mem_offset
    );

    print_logo();
}

fn install_bsp_stack_guard() {
    let stack_base = &raw const KERNEL_STACK as usize;
    const STACK_SIZE: usize = 4096 * KERNEL_STACK_PAGES; // 1 MiB
    crate::panic_handler::setup_stack_guard(stack_base, STACK_SIZE);
    let guard_end = stack_base + 4096;
    let stack_top = stack_base + STACK_SIZE;
    info!(
        target: "init",
        "BSP stack layout: guard-page target [{:#x}..{:#x}), planned usable stack: [{:#x}..{:#x}) ({} KiB)",
        stack_base,
        guard_end,
        guard_end,
        stack_top,
        (stack_top - guard_end) / 1024
    );
}

fn phase_early_kernel_substrate(context: &KernelBootContext, heaps: heap::BootstrapHeaps) {
    // 0. 割り込みシステムの早期初期化（例外ハンドラの設定）
    // これにより、メモリ初期化中の例外でデバッグ情報が得られる
    // 0.1. PIT (Programmable Interval Timer) を 1000 Hz に設定
    // 早期 clock 基盤 (RTC/TSC) は Phase 2 で初期化済み。ここでは IRQ 駆動の
    // 周期 tick だけを有効化して 1 tick = 1ms の前提を整える。
    // 1. メモリ管理の初期化
    info!(target: "init", "Initializing memory management");
    let ram_admission = heap::init(context.boot_info_view(), heaps).unwrap_or_else(|error| {
        // Partial RAM admission cannot safely restart runtime workers.
        io::log::early_print("[MEM] bootstrap initialization rejected\n");
        panic!("bootstrap heap initialization failed: {error}");
    });
    #[cfg(target_os = "none")]
    crate::panic_handler::register_physical_address();
    io::iommu::runtime::security::protect_bios_reserved_regions(
        context.boot_info_view(),
        ram_admission,
    )
    .unwrap_or_else(|error| panic!("firmware DMA protection admission failed: {error:?}"));
    info!(target: "init", "Memory management initialized");
    graphics::vga::init();

    // CPU bootstrap admits a transition worker. Its domain/security/account
    // owners must exist before that admission and before AP execution starts.
    domain::init().unwrap_or_else(|error| panic!("kernel domain admission failed: {error}"));

    if let Err(error) = crate::cpu::prepare_bootstrap(context.boot_info_view()) {
        panic!("bootstrap CPU initialization failed: {:?}", error);
    }

    if let Err(error) = crate::resource_registry::mmio::prepare_boot_scanout(context.boot_info()) {
        warn!(target: "init", "Boot framebuffer preparation failed: {:?}", error);
    }

    // 0.5. BSPブートスタック下端にガードページ（Present=0）を設置
    // ページテーブル操作と TLB invalidation に必要な BSP CPU-local state は
    // prepare_bootstrap で構築・bind 済みである。
    install_bsp_stack_guard();

    info!(target: "init", "Initializing interrupt system");
    interrupts::init();
    info!(target: "init", "Interrupt system initialized");

    crate::time::init(1000);
    info!(target: "init", "PIT initialized at 1000 Hz");

    match interrupts::prepare_runtime_local_timer_source() {
        Ok(()) => info!(target: "init", "Local APIC timer source calibrated on bootstrap CPU"),
        Err(error) => warn!(
            target: "init",
            "Local APIC timer calibration unavailable; application CPUs will remain offline: {error:?}"
        ),
    }

    // 1.1. Interrupt Waker Registryの早期初期化 (Lazy Allocation)
    // ISRが有効になる前にリソースを確保し、ISR内での初期化（デッドロックリスク）を防ぐ
    info!(
        target: "init",
        "Initializing Interrupt Waker Registry (Pre-allocation)"
    );
    let _ = task::interrupt_waker::interrupt_waker_registry().stats();

    let report = crate::cpu::start_boot_cpus();
    info!(
        target: "init",
        "CPU bootstrap report: discovered={} online={} failed={}",
        report.discovered,
        report.online,
        report.failed
    );
}

// Helper used during early boot to report how much of the BSP
// boot stack remains above the guard page.  This is purely diagnostic and
// helps catch unchecked growth of the initialization call stack.
fn log_stack_free_space(label: &str) {
    let rsp: usize;
    unsafe { core::arch::asm!("mov {}, rsp", out(reg) rsp) };
    // these constants must match those used in kernel_content.rs
    let stack_base = &raw const KERNEL_STACK as usize;
    let guard_end = stack_base + 4096;
    let free = rsp.saturating_sub(guard_end);
    info!(
        target: "init",
        "[stack] {}: rsp={:#x}, free above guard = {} bytes",
        label,
        rsp,
        free
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuntimeRegistrationStep {
    PlatformProviders,
    TimeProvider,
    KernelServices,
}

fn for_each_runtime_registration_step(mut visit: impl FnMut(RuntimeRegistrationStep)) {
    visit(RuntimeRegistrationStep::PlatformProviders);
    visit(RuntimeRegistrationStep::TimeProvider);
    visit(RuntimeRegistrationStep::KernelServices);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AsyncBootCompletionMilestone {
    ResolveShellMode,
    SpawnKernelTasks,
    BootComplete,
}

fn for_each_async_boot_completion_milestone(mut visit: impl FnMut(AsyncBootCompletionMilestone)) {
    visit(AsyncBootCompletionMilestone::ResolveShellMode);
    visit(AsyncBootCompletionMilestone::SpawnKernelTasks);
    visit(AsyncBootCompletionMilestone::BootComplete);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn runtime_registration_step_order_is_canonical() {
        let mut seen = [RuntimeRegistrationStep::PlatformProviders; 3];
        let mut idx = 0usize;

        for_each_runtime_registration_step(|step| {
            seen[idx] = step;
            idx += 1;
        });

        assert_eq!(idx, seen.len());
        assert_eq!(
            seen,
            [
                RuntimeRegistrationStep::PlatformProviders,
                RuntimeRegistrationStep::TimeProvider,
                RuntimeRegistrationStep::KernelServices,
            ]
        );
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn async_boot_completion_milestone_order_places_boot_complete_last() {
        let mut seen = [AsyncBootCompletionMilestone::ResolveShellMode; 3];
        let mut idx = 0usize;

        for_each_async_boot_completion_milestone(|step| {
            seen[idx] = step;
            idx += 1;
        });

        assert_eq!(idx, seen.len());
        assert_eq!(
            seen,
            [
                AsyncBootCompletionMilestone::ResolveShellMode,
                AsyncBootCompletionMilestone::SpawnKernelTasks,
                AsyncBootCompletionMilestone::BootComplete,
            ]
        );
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn boot_cmdline_interrupt_policy_defaults_to_enabled_without_override() {
        assert!(boot_cmdline_allows_interrupts(None));
        assert!(boot_cmdline_allows_interrupts(Some("run_integration=boot")));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn wal_location_defaults_only_omitted_fields_and_uses_first_values() {
        assert_eq!(parse_wal_location("wal=nvme_raw"), Some((0, 0)));
        assert_eq!(parse_wal_location("wal_controller=17"), Some((17, 0)));
        assert_eq!(parse_wal_location("wal_lba_start=0x800"), Some((0, 2048)));
        assert_eq!(
            parse_wal_location("wal_controller=0 wal_lba_start=0"),
            Some((0, 0))
        );
        assert_eq!(
            parse_wal_location(
                "wal_controller=0xff wal_controller=4 wal_lba_start=64 wal_lba_start=8"
            ),
            Some((u8::MAX, 64))
        );
        assert_eq!(
            parse_wal_location("wal_lba_start=18446744073709551615"),
            Some((0, u64::MAX))
        );
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn wal_location_rejects_invalid_explicit_fields() {
        for cmdline in [
            "wal_controller",
            "wal_controller=",
            "wal_controller=unknown",
            "wal_controller=256",
            "wal_controller=0x100 wal_controller=1",
            "wal_lba_start",
            "wal_lba_start=",
            "wal_lba_start=unknown wal_lba_start=16",
            "wal_lba_start=18446744073709551616",
        ] {
            assert_eq!(parse_wal_location(cmdline), None, "{cmdline}");
        }
    }

    #[cfg(feature = "qemu-test-export")]
    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn boot_cmdline_interrupt_policy_honors_qemu_no_if_override() {
        assert!(!boot_cmdline_allows_interrupts(Some("qemu_no_if=1")));
        assert!(!boot_cmdline_allows_interrupts(Some("qemu_no_if=true")));
        assert!(!boot_cmdline_allows_interrupts(Some("qemu_no_if=yes")));
        assert!(boot_cmdline_allows_interrupts(Some("qemu_no_if=0")));
    }
}

fn install_spl_kernel_services() {
    // We are hitting mysterious stack corruption after this function returns,
    // so emit fine-grained diagnostics around every step.
    log_stack_free_space("before services::install");
    info!(target: "init", "Registering kernel services...");
    log_stack_free_space("after log before call");

    // The act of registering kernel services should not require interrupts, and
    // a buggy ISR might be corrupting the stack pointer.  Disable them to
    // diagnose and (temporarily) avoid the issue.
    // SAFETY: The boot registration sequence has installed the built-in providers
    // and reaches service publication exactly once before starting service callers.
    interrupts::without_interrupts(|| unsafe {
        services::install();
    });
    log_stack_free_space("after services::install");

    info!(target: "init", "Kernel services registered");
    log_stack_free_space("after log after call");
}

fn register_runtime_service_boundary() {
    for_each_runtime_registration_step(|step| match step {
        RuntimeRegistrationStep::PlatformProviders => {
            log_stack_free_space("runtime registration: platform providers");
            info!(target: "init", "Registering builtin platform providers...");
            crate::platform::register_builtin_services();
            info!(target: "init", "Builtin platform providers registered");
        }
        RuntimeRegistrationStep::TimeProvider => {
            info!(target: "init", "Registering builtin time provider...");
            crate::drivers::time::register_builtin_service();
            info!(target: "init", "Builtin time provider registered");
        }
        RuntimeRegistrationStep::KernelServices => {
            log_stack_free_space("runtime registration: kernel services");
            info!(target: "init", "Registering builtin kernel service providers...");
            crate::services::install_builtin_providers();
            info!(target: "init", "Builtin kernel service providers registered");
            info!(target: "init", "Publishing kernel services...");
            install_spl_kernel_services();
            info!(target: "init", "Kernel services published");
        }
    });
}

fn boot_cmdline_allows_interrupts(cmdline: Option<&str>) -> bool {
    #[cfg(not(feature = "qemu-test-export"))]
    {
        let _ = cmdline;
        true
    }
    #[cfg(feature = "qemu-test-export")]
    {
        !cmdline
            .and_then(|cmdline| util::get_cmdline_option(cmdline, "qemu_no_if"))
            .map(|v| v == "1" || v == "true" || v == "yes")
            .unwrap_or(false)
    }
}

fn init_graphics_console(context: &KernelBootContext) -> bool {
    info!(target: "init", "Initializing graphics framebuffer...");

    #[cfg(not(any(test, feature = "bench")))]
    {
        match graphics::init_from_boot_info() {
            Ok(()) => {
                info!(target: "init", "Graphics framebuffer initialized");

                if context.should_skip_text_console_init() {
                    info!(
                        target: "init",
                        "Skipping text console init for qemu-test-export driver_domain profile"
                    );
                    false
                } else {
                    graphics::init_console();
                    info!(target: "init", "Text Console driver initialized");
                    true
                }
            }
            Err(error) => {
                warn!(target: "init", "Graphics framebuffer init failed: {error}");
                false
            }
        }
    }
    #[cfg(any(test, feature = "bench"))]
    {
        info!(
            target: "init",
            "Skipping graphics framebuffer init in test/bench build"
        );
        false
    }
}

fn phase_platform_and_security_base(context: &KernelBootContext) {
    // 1.5. ACPI & IOMMU Initialization
    // SMP bring-up is already complete at this point so APs can park while the
    // BSP handles the heavier platform discovery and security setup.
    info!(target: "init", "Initializing ACPI...");

    init_acpi_and_iommu(context.boot_info_view());

    register_runtime_service_boundary();
}

fn phase_graphics_console(context: &KernelBootContext) -> bool {
    if context.boot_info().boot_policy.shell_mode != boot_proto::BootShellMode::Console {
        info!(
            target: "init",
            "Skipping graphics console init; enable with shell=console"
        );
        return false;
    }

    init_graphics_console(context)
}

fn log_driver_registry_summary() {
    let registry = driver_registry::driver_registry();
    let drivers = registry.list();
    info!(target: "init", "=== Driver Registry Summary ===");
    info!(
        target: "init",
        "Registered: {} drivers, Running: {}",
        registry.count(),
        registry.running_count()
    );
    for (handle, name, dtype, state) in drivers {
        info!(
            target: "init",
            "  [{:?}] {} ({:?}): {:?}",
            handle,
            name,
            dtype,
            state
        );
    }
    info!(target: "init", "==============================");
}

fn start_serial_interrupts() {
    if !serial::console_available() || !crate::interrupts::are_interrupts_enabled() {
        return;
    }
    match serial::start_interrupts() {
        Ok(()) => info!(target: "init", "COM1 interrupt-driven output ready"),
        Err(error) => {
            warn!(target: "init", "COM1 IRQ routing unavailable: {error}; using polled output")
        }
    }
}

async fn initialize_system_integration() -> bool {
    info!(target: "init", "Initializing system integration");
    if let Err(e) = integration::init().await {
        warn!(target: "init", "System integration failed: {:?}", e);
        false
    } else {
        start_serial_interrupts();
        info!(target: "init", "System integration initialized");
        true
    }
}

async fn retry_system_integration_if_needed(integration_ready: bool) -> bool {
    if integration_ready {
        debug!(
            target: "init",
            "(late) Skipping system integration: already initialized"
        );
        return true;
    }

    info!(target: "init", "(late) Initializing system integration");
    if let Err(e) = integration::init().await {
        warn!(target: "init", "(late) System integration failed: {:?}", e);
        false
    } else {
        start_serial_interrupts();
        info!(target: "init", "(late) System integration initialized");
        true
    }
}

async fn init_durability_and_kgdb(context: &KernelBootContext) {
    info!(target: "init", "Initializing durability + kgdb subsystems");
    durability::init();

    if let Some(cmdline) = context.cmdline
        && let Some(wal_mode) = util::get_cmdline_option(cmdline, "wal")
        && wal_mode == "nvme_raw"
    {
        let nsid = util::get_cmdline_option(cmdline, "wal_nsid")
            .and_then(parse_cmdline_u64)
            .and_then(|value| u32::try_from(value).ok())
            .unwrap_or(0);
        let lba_len = util::get_cmdline_option(cmdline, "wal_lba_len")
            .and_then(parse_cmdline_u64)
            .unwrap_or(0);
        if nsid != 0 && lba_len != 0 {
            let (controller, lba_start) = parse_wal_location(cmdline).expect(
                "wal=nvme_raw requires valid wal_controller and wal_lba_start when supplied",
            );
            let device = io::io_scheduler::DeviceId::Nvme {
                controller,
                namespace: nsid,
            };
            let configured =
                match durability::wal::BlockWalStorage::open(device, lba_start, lba_len) {
                    Ok(storage) => {
                        durability::wal::wal_manager()
                            .configure(
                                alloc::boxed::Box::new(storage),
                                durability::wal::WalInitConfig::default(),
                            )
                            .await
                    }
                    Err(cause) => Err(cause),
                };
            if let Err(e) = configured {
                panic!("requested WAL backend acquisition failed: {e:?}");
            } else {
                info!(
                    target: "init",
                    "WAL backend enabled: nvme_raw controller={} nsid={} lba_start={} lba_len={}",
                    controller,
                    nsid,
                    lba_start,
                    lba_len
                );
            }
        } else {
            panic!("wal=nvme_raw requires a valid wal_nsid and wal_lba_len");
        }
    }

    if let Err(e) = durability::wal::wal_manager()
        .replay(|_tx_id, operation| fs::memfs::apply_journal_operation(operation))
    {
        panic!("WAL recovery application failed: {e:?}");
    }

    let kgdb_on = context
        .cmdline
        .and_then(|c| util::get_cmdline_option(c, "kgdb"))
        .map(parse_cmdline_bool)
        .unwrap_or(false);
    if kgdb_on {
        let transport_mode = context
            .cmdline
            .and_then(|c| util::get_cmdline_option(c, "kgdb_transport"))
            .unwrap_or("serial");
        if transport_mode != "serial" {
            warn!(target: "init", "Unsupported KGDB transport {transport_mode}; use serial");
        } else {
            match serial::reserve_for_debugger() {
                Ok(port) => {
                    let server = debug::gdb_stub::init_gdb_stub();
                    server.register_transport(alloc::sync::Arc::new(
                        debug::gdb_stub::SerialCom1Transport::new(port),
                    ));
                    server.set_enabled(true);
                }
                Err(error) => warn!(target: "init", "KGDB could not acquire COM1: {error:?}"),
            }
        }
    }
    info!(target: "init", "Durability + kgdb subsystems initialized");
}

fn phase_core_services_base(context: &KernelBootContext) {
    // 2.5. SAS（単一アドレス空間）の初期化
    info!(target: "init", "Initializing SAS");
    sas::init();
    info!(target: "init", "SAS initialized");

    // 2.6. Spectre/Meltdown緩和策の初期化
    info!(target: "init", "Initializing Spectre mitigations");
    security::spectre::init();
    info!(target: "init", "Spectre mitigations initialized");

    // 2.7. セキュリティフレームワークの初期化
    info!(target: "init", "Initializing security framework");
    security::init();
    info!(target: "init", "Security framework initialized");

    // 2.8. MPK/PKU セキュリティの初期化 (設計書 9.2.2)
    info!(target: "init", "Initializing MPK/PKU security");
    security::mpk::init();
    info!(target: "init", "MPK/PKU security initialized");

    // 2.8.5. セルローダー / ライブアップデート / DriverDomain の基盤初期化
    info!(target: "init", "Initializing cell loader (early)");
    loader::init_kernel_cell();
    register_kernel_symbols();
    loader::live_update::init();
    crate::driver_domain::init();
    info!(target: "init", "Cell loader/live update/DriverDomain initialized");

    // 2.9. Boot artifact handoff からドライバ Cells をロード
    info!(target: "init", "Loading driver Cells from boot artifacts...");
    let boot_artifacts = context.boot_info_view().boot_artifacts();
    let loaded_cells = loader::boot_artifacts::load_cells_from_boot_artifacts(&boot_artifacts);
    if loaded_cells > 0 {
        info!(
            target: "init",
            "Loaded {} driver Cell(s) from boot artifacts",
            loaded_cells
        );
    } else {
        debug!(target: "init", "No boot artifacts or no Cells found");
    }
}

async fn phase_driver_bringup() -> bool {
    init_hid_drivers();

    // 3.5.5 - 3.5.7. Storage and USB controller scanning
    init_usb_controllers();
    log_driver_registry_summary();

    // 3.6. システム統合 (PCI掃描/デバイス初期化) をネットワークより先に行う
    initialize_system_integration().await
}

async fn phase_post_driver_services(context: &KernelBootContext) {
    init_network_infra();

    // 3.7. ファイルシステム（memfs）の初期化
    info!(target: "init", "Initializing memory filesystem");
    fs::init_shell_fs();
    info!(target: "init", "Memory filesystem initialized");

    // 3.8. WAL / PMEM / KGDB initialization
    init_durability_and_kgdb(context).await;
}

fn runtime_interrupts_enabled(_context: &KernelBootContext) -> bool {
    boot_cmdline_allows_interrupts(_context.cmdline)
}

#[derive(Clone, Copy)]
struct RuntimeTestRequest {
    profile: &'static str,
    case_filter: Option<&'static str>,
}

fn exit_with_runtime_summary(summary: crate::test::runtime_dispatch::RuntimeRunSummary) -> ! {
    let code = if summary.is_success() {
        crate::QemuExitCode::Success
    } else {
        crate::QemuExitCode::Failed
    };
    crate::exit_qemu(code)
}

fn requested_runtime_test(context: &KernelBootContext) -> Option<RuntimeTestRequest> {
    #[cfg(feature = "run-integration-tests")]
    {
        return Some(RuntimeTestRequest {
            profile: "pr-required",
            case_filter: None,
        });
    }

    context.cmdline.and_then(|cmdline| {
        util::get_cmdline_option(cmdline, "run_integration").map(|profile| RuntimeTestRequest {
            profile,
            case_filter: util::get_cmdline_option(cmdline, "run_case"),
        })
    })
}

fn schedule_runtime_tests_if_requested(context: &KernelBootContext) {
    let Some(request) = requested_runtime_test(context) else {
        return;
    };

    match request.case_filter {
        Some(case_id) => info!(
            target: "init",
            "Scheduling runtime test profile '{}' case '{}' after executor handoff",
            request.profile,
            case_id
        ),
        None => info!(
            target: "init",
            "Scheduling runtime test profile '{}' after executor handoff",
            request.profile
        ),
    }

    let online = *crate::cpu::snapshot().online();
    let Some(target_cpu) = online.member_at(online.len().saturating_sub(1)) else {
        panic!("runtime tests requested without an online CPU");
    };

    if let Err(error) = crate::task::spawn(
        async move {
            info!(
                target: "init",
                "Runtime test task starting on cpu={} profile='{}'",
                target_cpu,
                request.profile
            );
            crate::task::yield_now().await;
            let summary =
                crate::test::runtime_dispatch::run(request.profile, request.case_filter).await;
            if !serial::drain_for_shutdown().await {
                io::log::early_print("[kernel-test] COM1 shutdown drain timed out\n");
            }
            exit_with_runtime_summary(summary);
        },
        crate::task::TaskOptions::pinned(target_cpu),
    ) {
        panic!(
            "failed to schedule runtime tests on CPU {}: {:?}",
            target_cpu, error
        );
    }
}

fn resolve_shell_mode(
    context: &KernelBootContext,
    graphics_console_ready: bool,
) -> crate::shell::session::ShellLaunchMode {
    let mode =
        crate::shell::session::shell_launch_mode_from_boot_policy(&context.boot_info().boot_policy);
    let adjusted_mode = crate::shell::session::adjust_shell_launch_mode_for_console_availability(
        mode,
        graphics_console_ready,
    );
    if adjusted_mode != mode {
        warn!(
            target: "init",
            "Framebuffer console unavailable; falling back shell mode {:?} -> {:?}",
            mode,
            adjusted_mode
        );
    }

    let adjusted_mode = if adjusted_mode == crate::shell::session::ShellLaunchMode::Serial
        && !serial::console_available()
    {
        warn!(target: "init", "Serial shell unavailable while the debugger owns COM1");
        crate::shell::session::ShellLaunchMode::Off
    } else {
        adjusted_mode
    };
    info!(target: "init", "Shell launch mode: {:?}", adjusted_mode);
    adjusted_mode
}

/// Scan PCI bus for USB xHCI controllers and initialize them.
pub(crate) fn init_usb_controllers() {
    info!(target: "init", "Scanning for USB xHCI controllers...");

    use crate::driver_registry::register_driver;
    use crate::drivers::usb::UsbDriverWrapper;
    use alloc::boxed::Box;

    let devices = crate::platform::pci::find_by_class(0x0C, 0x03);
    for device_info in devices.iter().filter(|d| d.class_code.is_xhci()) {
        info!(target: "init", "USB xHCI controller found at {}", device_info.bdf);

        let bar0 = match device_info.bars[0] {
            Some(b) => b,
            None => {
                warn!(target: "init", "xHCI controller found but BAR0 is invalid");
                continue;
            }
        };

        let base_virt = match ensure_phys_bar_mapped(bar0.base(), bar0.size()) {
            Some(v) => v,
            None => {
                warn!(target: "init", "xHCI BAR0 mapping failed - skipping init");
                continue;
            }
        };

        info!(target: "init", "xHCI BAR0: phys={:#x} virt={:#x}", bar0.base(), base_virt);

        let mut standalone_ctx = kernel_api::abi::driver::DriverContext::for_pci(
            base_virt,
            device_info.interrupt_line as u32,
            device_info.vendor_id.0,
            device_info.device_id.0,
            ((device_info.class_code.class as u32) << 16)
                | ((device_info.class_code.subclass as u32) << 8)
                | device_info.class_code.prog_if as u32,
            device_info.packed_locator(),
        );
        standalone_ctx.device_address_secondary = 0;
        match crate::loader::staged_pci::claim_and_start_for_device(device_info, standalone_ctx) {
            crate::loader::staged_pci::StagedPciClaimOutcome::Started { .. } => {
                info!(target: "init", "USB xHCI controller initialized via staged standalone driver");
                continue;
            }
            crate::loader::staged_pci::StagedPciClaimOutcome::AlreadyClaimed => {
                info!(target: "init", "USB xHCI controller authority was already claimed; built-in acquisition skipped");
                continue;
            }
            crate::loader::staged_pci::StagedPciClaimOutcome::Failed(reason) => {
                warn!(target: "init", "{}; built-in xHCI acquisition is prohibited", reason);
                continue;
            }
            crate::loader::staged_pci::StagedPciClaimOutcome::NoMatch => {}
        }

        let Some(pci) = kernel_api::service::platform::try_pci() else {
            warn!(target: "init", "xHCI PCI services unavailable; built-in acquisition skipped");
            continue;
        };
        if let Err(cause) = pci.set_memory_space(device_info.bdf, true) {
            warn!(target: "init", "xHCI memory decoding could not be enabled: {}", cause);
            continue;
        }
        if let Err(cause) = pci.set_bus_master(device_info.bdf, true) {
            let memory_rollback = pci.set_memory_space(device_info.bdf, false);
            warn!(
                target: "init",
                "xHCI bus mastering could not be enabled: {}; memory rollback: {:?}",
                cause,
                memory_rollback
            );
            continue;
        }

        let usb_handle = register_driver(Box::new(UsbDriverWrapper::new(
            device_info.packed_locator(),
        )));
        if let Err(e) = driver_registry::driver_registry()
            .probe_and_start(usb_handle.expect("Failed to register USB driver"))
        {
            error!(target: "init", "USB xHCI driver init failed: {:?}", e);
        } else {
            info!(target: "init", "USB xHCI driver initialized via DriverRegistry");
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn kmain_inner(boot_info: &'static ExoBootInfo) -> ! {
    crate::cpu::CurrentCpu::clear_boot_binding();
    let context = KernelBootContext::new(boot_info);

    phase_entry_and_early_cpu(&context);
    // SAFETY: this is the once-only loader entry. ExoLoader transfers one
    // retained LOADER_DATA slab disjoint from all other live allocations and
    // its page tables map the entire checked HHDM extent for kernel lifetime.
    let heaps = match unsafe {
        heap::BootstrapHeaps::from_handoff(
            boot_info.bootstrap_heaps,
            boot_info.phys_mem_offset,
            boot_info.phys_mem_limit,
        )
    } {
        Ok(heaps) => heaps,
        Err(error) => panic!("invalid bootstrap RAM handoff: {error:?}"),
    };
    phase_early_kernel_substrate(&context, heaps);
    start_async_boot_runtime(context);
}
