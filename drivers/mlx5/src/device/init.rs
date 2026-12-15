// ============================================================================
// drivers/mlx5/src/device/init.rs - MLX5 Device Initialization
// ============================================================================

use crate::cmd::hca::{
    MLX5_ACCESS_REGISTER_OP_MOD_WRITE, MLX5_REG_HOST_ENDIANNESS, build_access_register_input,
    build_enable_hca_input, build_init_hca_input, build_set_issi_input,
};
use crate::cmd::{CmdMailbox, CmdQueue};
use crate::defs::CmdOpcode;
use crate::device::{DeviceState, Mlx5Device};
use crate::error::{CommandFailure, Mlx5Error, Mlx5Result};
use alloc::vec; // bring `vec!` macro into scope for candidate lists
use alloc::vec::Vec;
// unused MkeyParams removed

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxTisAttemptKind {
    ReuseExisting,
    CreateTis,
    ImplicitTis0,
}

#[derive(Debug, Clone, Copy)]
struct TxTisSelection {
    tisn: u32,
    implicit_tis0_fallback: bool,
}

/// A local table has only exact MAC and broadcast rules before the wildcard.
/// The netdev ABI has no later multicast filter programming operation. Require
/// the existing wildcard when using local steering, even on a VF. This checks
/// firmware acceptance, not root attachment or delivery of a real packet.
fn finish_rx_steering(
    is_vf: bool,
    owns_table: bool,
    setup: Mlx5Result<()>,
    install_wildcard: impl FnOnce() -> Mlx5Result<()>,
) -> Mlx5Result<()> {
    const BAD_OP: u8 = 0x02;
    match setup {
        // Preserve the PF-managed VF compatibility path only when firmware
        // rejected CREATE_FLOW_TABLE itself as unsupported. No local table
        // may have been granted, and a timeout is never a rejection.
        Err(Mlx5Error::CommandFailed(BAD_OP)) if is_vf && !owns_table => {
            log::warn!(target: "mlx5", "VF CREATE_FLOW_TABLE unsupported; PF steering unverified");
            crate::boot_trace("[MLX5_STAGE] rx_flow_table_vf_failed\n");
            Ok(())
        }
        Err(cause) => Err(cause),
        Ok(()) => install_wildcard(),
    }
}

/// Port diagnostics are optional, a usable command transport is not. A nested
/// best-effort query can leave the slot terminal even on an outer Ok result.
fn finish_optional_boot_command(
    operation: &str,
    result: Mlx5Result<()>,
    command_idle: bool,
) -> Mlx5Result<()> {
    if !command_idle {
        return Err(result.err().unwrap_or(Mlx5Error::DeviceNotReady));
    }
    if let Err(cause) = result {
        log::warn!(target: "mlx5", "Optional {} failed: {:?}", operation, cause);
    }
    Ok(())
}

// Linux adc218676eef mlx5_ifc_enable_hca_{in,out}_bits. The self command
// has a reserved UID and returns status, syndrome and one reserved dword.
fn submit_self_hca_enable(
    input: &mut CmdMailbox,
    execute: impl FnOnce(CmdOpcode, &CmdMailbox, u32, u32) -> Result<(), CommandFailure>,
) -> Result<(), CommandFailure> {
    build_enable_hca_input(input, 0);
    execute(CmdOpcode::EnableHca, input, 0x10, 0x0c)
}

fn submit_query_adapter(
    execute: impl FnOnce(CmdOpcode, &CmdMailbox, u32, u32) -> Result<(), CommandFailure>,
) -> Result<(), CommandFailure> {
    let mut input = CmdMailbox::zeroed();
    crate::cmd::hca::build_query_adapter_input(&mut input);
    // Linux adc218676eef mlx5_ifc_query_adapter_{in,out}_bits:
    // the reply has an inline header followed by one 256-byte parameter block.
    execute(CmdOpcode::QueryAdapter, &input, 0x10, 0x110)
}

impl Mlx5Device {
    fn command_idle(&self) -> bool {
        self.cmd.as_ref().is_some_and(CmdQueue::is_idle)
    }

    // QUERY_TIS の走査はコマンド往復が重いため、通常ブートでは探索予算を抑える。
    // PF は互換性確保のため VF より広めに残し、VF は初期化遅延を優先して小さくする。
    const PF_TIS_REUSE_SCAN_LIMIT: u32 = 2048;
    const VF_TIS_REUSE_SCAN_LIMIT: u32 = 512;
    const PF_SQ_TIS_SCAN_LIMIT: u32 = 64;
    const PF_TIS_SQ_ORACLE_CANDIDATES: [u32; 13] = [
        0x0000_0001,
        0x0000_0002,
        0x0000_0008,
        0x0000_0010,
        0x0040_0000,
        0x0040_0001,
        0x0040_0008,
        0x0080_0000,
        0x0080_0001,
        0x0080_0008,
        0x00c0_0000,
        0x00c0_0001,
        0x00c0_0008,
    ];

    fn remember_external_tis(&mut self, tisn: u32, label: &str) {
        self.record_tis_info(tisn, 1, crate::resources::TisOwnership::External);
        crate::boot_trace_tis_choice(label, tisn);
    }

    fn pf_prefers_existing_tis_profile(&self) -> bool {
        if self.is_vf() {
            return false;
        }

        self.hca_caps()
            .map(|caps| {
                caps.log_max_tis == 0
                    && caps.log_max_tis_per_sq == 0
                    && caps.log_max_transport_domain == 0
                    && caps.max_sq <= 1
            })
            .unwrap_or(false)
    }

    const fn vf_tx_tis_attempt_order() -> [TxTisAttemptKind; 3] {
        [
            TxTisAttemptKind::ReuseExisting,
            TxTisAttemptKind::CreateTis,
            TxTisAttemptKind::ImplicitTis0,
        ]
    }

    unsafe fn log_port_state_before_tis_selection(&mut self, label: &str) {
        if self.is_vf() {
            crate::boot_trace("[MLX5_STAGE] pre_tis_port_admin_up_vf\n");
        } else {
            crate::boot_trace("[MLX5_STAGE] pre_tis_port_admin_up_pf\n");
        }

        match self.set_port_admin_up(0) {
            Ok(()) => match self.query_port_state(0) {
                Ok(state) => {
                    log::info!(
                        target: "mlx5",
                        "{} port link state before TX object selection: {:?}",
                        label,
                        state
                    );
                }
                Err(err) => {
                    log::warn!(
                        target: "mlx5",
                        "Failed to query {} port state before TX object selection: {:?}",
                        label,
                        err
                    );
                }
            },
            Err(err) => {
                log::warn!(
                    target: "mlx5",
                    "{} pre-TIS admin-up failed; continuing TX object selection: {:?}",
                    label,
                    err
                );
            }
        }
    }

    unsafe fn select_vf_tis_for_tx(&mut self) -> TxTisSelection {
        let tis_params = crate::resources::TisParams {
            pd: self.pd,
            td: self.td,
            port: 1,
            prio: 0,
        };

        self.log_port_state_before_tis_selection("VF");

        for attempt in Self::vf_tx_tis_attempt_order() {
            match attempt {
                TxTisAttemptKind::ReuseExisting => {
                    match self.find_existing_tis_strict_match(
                        Self::VF_TIS_REUSE_SCAN_LIMIT,
                        self.td,
                        0,
                    ) {
                        Ok(tisn) => {
                            log::warn!(
                                target: "mlx5",
                                "Reusing strict-match existing VF TIS {:#x} before CREATE_TIS",
                                tisn
                            );
                            return TxTisSelection {
                                tisn: self.adopt_external_tis(tisn, &tis_params),
                                implicit_tis0_fallback: false,
                            };
                        }
                        Err(err) => {
                            log::warn!(
                                target: "mlx5",
                                "No strict-match VF TIS found via QUERY_TIS before CREATE_TIS: {:?}",
                                err
                            );
                        }
                    }

                    match self.find_existing_tis_matching(Self::VF_TIS_REUSE_SCAN_LIMIT, self.td, 0)
                    {
                        Ok(tisn) => {
                            log::warn!(
                                target: "mlx5",
                                "Reusing relaxed-match existing VF TIS {:#x} after strict QUERY_TIS miss",
                                tisn
                            );
                            return TxTisSelection {
                                tisn: self.adopt_external_tis(tisn, &tis_params),
                                implicit_tis0_fallback: false,
                            };
                        }
                        Err(err) => {
                            log::warn!(
                                target: "mlx5",
                                "No relaxed-match VF TIS candidate found via QUERY_TIS before CREATE_TIS: {:?}",
                                err
                            );
                        }
                    }
                }
                TxTisAttemptKind::CreateTis => match self.create_tis(&tis_params) {
                    Ok(tisn) => {
                        return TxTisSelection {
                            tisn,
                            implicit_tis0_fallback: false,
                        };
                    }
                    Err(err) => {
                        log::warn!(
                            target: "mlx5",
                            "CREATE_TIS failed on VF; keeping implicit TIS=0 as last-resort fallback: {:?}",
                            err
                        );
                    }
                },
                TxTisAttemptKind::ImplicitTis0 => {
                    crate::boot_trace("[MLX5_STAGE] create_tis_use_implicit_tis0_vf\n");
                    log::warn!(
                        target: "mlx5",
                        "VF TX bring-up falling back to implicit TIS=0 after reusable/create TIS attempts"
                    );
                    return TxTisSelection {
                        tisn: 0,
                        implicit_tis0_fallback: true,
                    };
                }
            }
        }

        unreachable!("VF TX TIS attempt order always terminates with implicit TIS=0 fallback");
    }

    unsafe fn adopt_external_tis(
        &mut self,
        tisn: u32,
        _requested: &crate::resources::TisParams,
    ) -> u32 {
        self.remember_external_tis(tisn, "reuse_active");
        self.trace_tis_prefix_namespace(tisn, 8);
        tisn
    }

    /// # Errors
    ///
    /// Returns an error if the device is not ready, times out, or reports a failed completion.
    pub fn wait_firmware(&mut self) -> Mlx5Result<()> {
        log::info!(target: "mlx5", "Waiting for firmware to be ready...");
        match crate::fw::wait_fw_ready(&self.registers, 30000) {
            Ok(info) => {
                self.fw_info = Some(info.clone());
                self.state = DeviceState::FirmwareReady;
                log::info!(
                    target: "mlx5",
                    "Firmware is ready ({}.{}.{}, cmd_if_rev={})",
                    info.major,
                    info.minor,
                    info.subminor,
                    info.cmd_if_rev
                );
                Ok(())
            }
            Err(e) => {
                log::error!(target: "mlx5", "Firmware boot timeout or error: {:?}", e);
                Err(e)
            }
        }
    }

    /// VF 用に FW が準備できているとみなす
    pub fn assume_firmware_ready_for_vf(&mut self) {
        self.state = DeviceState::FirmwareReady;
        log::info!(target: "mlx5", "Assumed firmware ready for VF");
    }

    /// Transfer all command capabilities before their first publication. The
    /// stored transport retains partial preparation if initialization fails.
    fn init_command_interface(
        &mut self,
        inventory: &mut crate::bootstrap::BootstrapDmaInventory,
    ) -> Mlx5Result<()> {
        if self.cmd.is_some() || self.firmware_pages.is_some() {
            return Err(Mlx5Error::DeviceNotReady);
        }
        static NEXT_GENERATION: core::sync::atomic::AtomicU64 =
            core::sync::atomic::AtomicU64::new(1);
        let generation = NEXT_GENERATION
            .try_update(
                core::sync::atomic::Ordering::Relaxed,
                core::sync::atomic::Ordering::Relaxed,
                |next| next.checked_add(1),
            )
            .map_err(|_| Mlx5Error::NoResources)?;
        let identity =
            kernel_api::dma::DmaQueueIdentity::new(self.packed_device_id(), 0, generation)
                .ok_or(Mlx5Error::InvalidParameter)?;
        let (log_size, log_stride, _) =
            CmdQueue::parse_hw_cmdq_layout(self.registers.command_layout()?);
        let registers = self.registers.command()?;
        let leases = inventory
            .take_group([
                crate::bootstrap::BootstrapDmaPurpose::CommandQueue,
                crate::bootstrap::BootstrapDmaPurpose::CommandInput,
                crate::bootstrap::BootstrapDmaPurpose::CommandOutput,
            ])
            .ok_or(Mlx5Error::NoResources)?;
        self.cmd = Some(CmdQueue::new(registers, identity, leases));
        self.command_generation = generation;
        self.sw_owner_id = self.derive_sw_owner_id();
        self.cmd
            .as_mut()
            .ok_or(Mlx5Error::DeviceNotReady)?
            .initialize(log_size, log_stride)?;
        self.firmware_pages = Some(crate::pages::FirmwarePages::new(identity));
        self.state = DeviceState::CommandInitialized;
        Ok(())
    }

    fn wait_post_cmdif_ready(&mut self, timeout_ms: u64) -> Mlx5Result<()> {
        let start_ms = kernel_api::service::kernel::instance().current_tick();

        // A finite read budget also terminates when the early-boot clock stops.
        for _ in 0..100_000_000u32 {
            if kernel_api::service::kernel::instance()
                .current_tick()
                .saturating_sub(start_ms)
                >= timeout_ms
            {
                break;
            }
            let initializing = self.registers.initializing()?;

            if initializing != 0
                && initializing != u32::MAX
                && (initializing & crate::regs::fw_state::INITIALIZING_BIT) == 0
            {
                return Ok(());
            }

            core::hint::spin_loop();
        }

        Err(Mlx5Error::DeviceNotReady)
    }

    /// HCA の有効化と ISSI セットアップ
    /// # Errors
    ///
    /// Returns an error if the supplied configuration is invalid or the required resources cannot be acquired.
    pub unsafe fn enable_hca_and_setup(&mut self) -> Mlx5Result<()> {
        self.cmd.as_ref().ok_or(Mlx5Error::DeviceNotReady)?;

        crate::boot_trace("[MLX5_BOOT] enable_hca start\n");
        log::info!(target: "mlx5", "Enabling HCA...");
        let mut command_input = CmdMailbox::zeroed();
        let in_mbox = &mut command_input;
        submit_self_hca_enable(in_mbox, |opcode, input, in_len, out_len| {
            self.execute_command(opcode, input, in_len, out_len)
        })?;
        crate::boot_trace("[MLX5_BOOT] enable_hca done\n");

        if self.is_vf() {
            log::info!(target: "mlx5", "Skipping QUERY_ISSI on VF; continuing with ISSI 0");
            self.state = DeviceState::HcaEnabled;
            return Ok(());
        }

        crate::boot_trace("[MLX5_BOOT] query_issi start\n");
        log::info!(target: "mlx5", "Querying ISSI...");
        *in_mbox = CmdMailbox::zeroed();
        match self.execute_command(CmdOpcode::QueryIssi, in_mbox, 16, 64) {
            Ok(()) => {}
            Err(crate::error::CommandFailure::Rejected(status)) if status != 0 => {
                let out_mbox = &*self.cmd_output;
                let syndrome = out_mbox.read_be32(0x04);
                log::warn!(
                    target: "mlx5",
                    "QUERY_ISSI not supported or rejected by FW (status={:#x} syndrome={:#x}); continuing with ISSI 0",
                    status,
                    syndrome
                );
                self.state = DeviceState::HcaEnabled;
                return Ok(());
            }
            Err(err) => return Err(err.cause()),
        }
        crate::boot_trace("[MLX5_BOOT] query_issi done\n");
        let out_mbox = &*self.cmd_output;
        let current_issi = out_mbox.read_be16(0x0a);
        let supported_issi = out_mbox.read_be32(0x20);
        log::info!(target: "mlx5", "ISSI: current={}, supported={:#x}", current_issi, supported_issi);

        if current_issi == 0 && (supported_issi & (1 << 1)) != 0 {
            log::info!(target: "mlx5", "Setting ISSI to 1...");
            build_set_issi_input(in_mbox, 1);
            self.execute_command(CmdOpcode::SetIssi, in_mbox, 16, 16)?;
        }

        self.state = DeviceState::HcaEnabled;
        Ok(())
    }

    /// HCA の初期化 (INIT_HCA)
    /// # Errors
    ///
    /// Returns an error if the supplied configuration is invalid or the required resources cannot be acquired.
    pub unsafe fn init_hca(&mut self) -> Mlx5Result<()> {
        let mut command_input = CmdMailbox::zeroed();
        let in_mbox = &mut command_input;
        let caps = self.hca_caps.as_ref();
        let sw_vhca_id = caps
            .filter(|caps| caps.sw_vhca_id_valid_cap && self.sw_vhca_id != 0)
            .map(|_| self.sw_vhca_id);
        let sw_owner_id = caps
            .filter(|caps| caps.sw_owner_id_cap)
            .map(|_| self.sw_owner_id);
        let in_len = 0x20;

        match sw_vhca_id {
            Some(sw_vhca_id) => log::info!(
                target: "mlx5",
                "Executing INIT_HCA (sw_vhca_id={:#x}, sw_owner_id={})...",
                sw_vhca_id,
                if sw_owner_id.is_some() { "enabled" } else { "disabled" }
            ),
            None => log::info!(
                target: "mlx5",
                "Executing INIT_HCA (sw_vhca_id=disabled, sw_owner_id={})...",
                if sw_owner_id.is_some() { "enabled" } else { "disabled" }
            ),
        }
        build_init_hca_input(in_mbox, sw_vhca_id, sw_owner_id);

        self.execute_command(CmdOpcode::InitHca, in_mbox, in_len, 16)?;

        log::info!(target: "mlx5", "HCA initialized successfully");
        Ok(())
    }

    unsafe fn set_hca_ctrl_pf(&mut self) -> Mlx5Result<()> {
        if self.is_vf() {
            return Ok(());
        }

        let mut command_input = CmdMailbox::zeroed();

        let in_mbox = &mut command_input;
        let mut reg = [0u8; 16];
        reg[0] = if cfg!(target_endian = "big") {
            0x80
        } else {
            0x00
        };
        build_access_register_input(
            in_mbox,
            MLX5_REG_HOST_ENDIANNESS,
            0,
            MLX5_ACCESS_REGISTER_OP_MOD_WRITE,
            &reg,
        );
        log::info!(
            target: "mlx5",
            "Programming HOST_ENDIANNESS register for PF (value={:#x})...",
            reg[0]
        );
        self.execute_command(CmdOpcode::AccessRegister, in_mbox, 0x20, 0x20)
            .map_err(crate::error::CommandFailure::cause)
    }

    /// Acquires each complete DMA group from the inventory before publishing
    /// it. Failed startup retains every accepted/uncertain hardware resource
    /// in this device; the caller retains the unconsumed inventory separately.
    /// # Errors
    /// Admission, preparation, firmware rejection and uncertain command results
    /// stop startup. Re-entry with an existing command owner is rejected.
    pub fn bootstrap(
        &mut self,
        config: &crate::bootstrap::Mlx5BootstrapConfig,
        inventory: &mut crate::bootstrap::BootstrapDmaInventory,
    ) -> Mlx5Result<()> {
        if self.state != DeviceState::Uninitialized || self.cmd.is_some() {
            return Err(Mlx5Error::DeviceNotReady);
        }
        let profile = &config.queue_profile;
        let mkey_params = &config.mkey_params;
        crate::bootstrap::BootstrapDmaPlan::new(*profile)
            .map_err(|_| Mlx5Error::InvalidParameter)?;
        if config.is_vf != self.is_vf() {
            return Err(Mlx5Error::InvalidParameter);
        }
        let pci = config.pci_identity;
        self.set_pci_location(pci.segment, pci.bus, pci.device, pci.function)?;
        let log_eq_size = profile.log_eq_size;
        let log_cq_size = profile.log_cq_size;
        log::info!(target: "mlx5", "=== Starting multi-queue pipeline initialization ===");

        // SAFETY: hardware command calls below use this device's retained
        // register/command owner and CPU mailboxes. Queue creation transfers
        // retained DMA capabilities before publication. No raw RAM is borrowed.
        // Phase 1: Boot
        log::info!(target: "mlx5", "Phase 1: Waiting for firmware/BAR0 to become accessible...");

        // ECPU (Embedded CPU / ECPF) 判定
        let initializing = self.registers.initializing()?;
        if (initializing & crate::regs::fw_state::EMBEDDED_CPU_BIT) != 0 {
            self.is_ecpf = true;
            log::info!(target: "mlx5", "Device recognized as ECPF (Embedded CPU / SmartNIC mode)");
        }

        let mut boot_success = false;
        // VF では PF による PCI 有効化待ちが発生するため、多めにリトライする（合計約3秒）
        let max_boot_retries = if self.is_vf() { 15 } else { 5 };
        for retry in 0..max_boot_retries {
            match self.wait_firmware() {
                Ok(()) => {
                    boot_success = true;
                    break;
                }
                Err(Mlx5Error::DeviceNotReady) if self.is_vf() => {
                    log::warn!(target: "mlx5", "VF BAR0 not ready (floating), retry {}/{}...", retry + 1, max_boot_retries);
                }
                Err(e) => return Err(e),
            }
            // 200ms 待機
            let start_ms = kernel_api::service::kernel::instance().current_tick();
            // LOOP_PROOF: mode=condition; reason=Loop termination is governed by the while condition and exits when it becomes false.;
            while kernel_api::service::kernel::instance().current_tick() - start_ms < 200 {
                core::hint::spin_loop();
            }
        }

        if !boot_success && self.is_vf() {
            log::info!(target: "mlx5", "BAR0 still floating, assuming VF initialization can proceed to command interface...");
            self.assume_firmware_ready_for_vf();
        } else if !boot_success {
            return Err(Mlx5Error::DeviceNotReady);
        }

        self.init_command_interface(inventory)?;
        crate::boot_trace("[MLX5_BOOT] cmd interface ready\n");
        crate::boot_trace("[MLX5_BOOT] post-cmdif wait start\n");
        self.wait_post_cmdif_ready(30_000)?;
        crate::boot_trace("[MLX5_BOOT] post-cmdif wait done\n");

        // For VFs the majority of commands will only succeed when a proper UID
        // is present.  Set a sensible default before making any further calls so
        // that "simple" operations like enabling the HCA or querying caps work
        // without having to retry inside each helper.
        if self.is_vf() {
            if let Some(cmd) = self.cmd.as_mut() {
                let default_uid = 0;
                cmd.set_uid(default_uid);
                log::debug!(target: "mlx5", "VF detected, initial UID set to {:#x}", default_uid);
            }

            // Guest-visible VFs often expose a working command interface before the
            // firmware reports a stable software VHCA ID.  At this stage the only
            // UID candidates we have are `0xffff`/`0`, and QUERY_VHCA_STATE can
            // stall for multiple transport timeouts without adding signal.
            //
            // Instead of busy-waiting here, proceed directly to the UID-candidate
            // enable/query flow below.  If the PF truly has not enabled the VF,
            // ENABLE_HCA / QUERY_HCA_CAP will fail with a more actionable error.
            log::info!(
                target: "mlx5",
                "Skipping pre-enable VF VHCA wait (mailbox UID will stay on VF self UID 0x0 until PF exposes a dedicated UID)"
            );
        }

        crate::boot_trace("[MLX5_BOOT] enable/setup phase enter\n");
        unsafe { self.enable_hca_and_setup() }?;
        crate::boot_trace("[MLX5_BOOT] enable/setup phase done\n");

        // Phase 2: Pages & Caps
        // A zero count must be a successful firmware response, not a fallback
        // for a failed query. PF/VF requests use the same owned page protocol.
        let (func_id, requested_pages) =
            self.query_required_pages(crate::cmd::hca::QUERY_PAGES_OP_MOD_BOOT_PAGES)?;
        self.fw_function_id = func_id;
        self.satisfy_fw_page_request(func_id, requested_pages)?;
        crate::boot_trace("[MLX5_BOOT] query caps start\n");
        unsafe { self.query_all_caps() }?;
        crate::boot_trace("[MLX5_BOOT] query caps done\n");

        if self.is_vf()
            && self.sw_vhca_id == 0
            && self
                .hca_caps()
                .map(|caps| caps.sw_vhca_id_valid_cap)
                .unwrap_or(false)
        {
            self.sw_vhca_id = self.default_sw_vhca_id();
            log::info!(
                target: "mlx5",
                "Assigned software VHCA ID {:#x} for VF INIT_HCA",
                self.sw_vhca_id
            );
        }

        // Dynamic resource adjustment based on reported capabilities
        if let Some(caps) = self.hca_caps() {
            log::info!(target: "mlx5", "HCA Caps limits: max_mkey={}, max_cq={}, max_sq={}, max_rq={}", 
                caps.max_mkey, caps.max_cq, caps.max_sq, caps.max_rq);

            // VF では PF からのリソース割り当てが少ない場合があるため、警告を出力
            if caps.max_mkey < 16 {
                log::warn!(target: "mlx5", "Device reports very few mkeys ({}); MKEY operations might fail", caps.max_mkey);
            }
        }

        // Keep using the broadcast mailbox UID for VF command transport until a
        // mailbox-specific UID can be queried independently from INIT_HCA's
        // software VHCA ID. If firmware does not expose a VHCA ID at all, try a
        // stable guest-visible RID-derived hint before falling back to 0xffff/0.
        if self.is_vf() {
            let hw_vhca_id = self.hca_caps().map(|caps| caps.vhca_id).unwrap_or(0);
            let active_uid = if self.sw_vhca_id != 0 {
                self.sw_vhca_id
            } else if hw_vhca_id != 0 {
                hw_vhca_id
            } else {
                self.default_sw_vhca_id()
            };
            if let Some(cmd) = self.cmd.as_mut() {
                cmd.set_uid(active_uid);
                log::info!(
                    target: "mlx5",
                    "Updated VF command UID to {:#x} (sw_vhca_id={:#x}, hw_vhca_id={:#x})",
                    active_uid,
                    self.sw_vhca_id,
                    hw_vhca_id
                );
            }
        }

        // SET_HCA_CAP を呼び出して、ドライバ固有の要件に合わせてデバイスを最適化
        // INIT_HCA の前に実行する必要がある
        log::info!(target: "mlx5", "Configuring HCA capabilities...");
        if let Err(err) = unsafe { self.set_hca_ctrl_pf() } {
            log::warn!(
                target: "mlx5",
                "HOST_ENDIANNESS register setup failed on PF; continuing anyway: {:?}",
                err
            );
        }
        unsafe { self.set_hca_cap_general() }?;
        if let Err(err) = unsafe { self.set_hca_cap_atomic() } {
            log::warn!(
                target: "mlx5",
                "SET_HCA_CAP(ATOMIC) failed; continuing without atomic tuning: {:?}",
                err
            );
        }
        if let Err(err) = unsafe { self.set_hca_cap_odp() } {
            log::warn!(
                target: "mlx5",
                "SET_HCA_CAP(ODP) failed; continuing without ODP tuning: {:?}",
                err
            );
        }
        if let Err(err) = unsafe { self.set_hca_cap_roce() } {
            log::warn!(
                target: "mlx5",
                "SET_HCA_CAP(ROCE) failed; continuing without RoCE tuning: {:?}",
                err
            );
        }
        unsafe { self.set_hca_cap_general_2() }?;
        if let Err(err) = unsafe { self.set_hca_cap_port_selection() } {
            log::warn!(
                target: "mlx5",
                "SET_HCA_CAP(PORT_SELECTION) failed; continuing without port-selection tuning: {:?}",
                err
            );
        }

        // Query init working pages after SET_HCA_CAP and before INIT_HCA, even
        // for a zero successful request. A failed query stops startup.
        let (func_id, requested_pages) =
            self.query_required_pages(crate::cmd::hca::QUERY_PAGES_OP_MOD_INIT_PAGES)?;
        if func_id != 0 {
            self.fw_function_id = func_id;
        }
        self.satisfy_fw_page_request(func_id, requested_pages)?;

        crate::boot_trace("[MLX5_BOOT] init_hca start\n");
        unsafe { self.init_hca() }?;
        crate::boot_trace("[MLX5_BOOT] init_hca done\n");
        let _ = unsafe { self.set_driver_version() };

        log::info!(target: "mlx5", "Refreshing HCA capabilities after INIT_HCA...");
        if let Err(err) = unsafe { self.query_all_caps() } {
            log::warn!(
                target: "mlx5",
                "Post-INIT_HCA capability refresh failed: {:?}",
                err
            );
        }

        // Query adapter info (VSD)
        log::info!(target: "mlx5", "Querying Adapter info...");
        if let Ok(()) = submit_query_adapter(|opcode, input, in_len, out_len| {
            self.execute_command(opcode, input, in_len, out_len)
        }) {
            let out_mbox = &*self.cmd_output;
            let vsd = crate::cmd::hca::parse_query_adapter_vsd(out_mbox);
            if let Ok(vsd_str) = core::str::from_utf8(&vsd) {
                log::info!(target: "mlx5", "Adapter VSD: {}", vsd_str.trim_matches('\0'));
            }
        }

        if self.is_vf() && self.sw_vhca_id == 0 {
            let vhca_state_capable = self
                .hca_caps()
                .map(|caps| caps.vhca_state_cap)
                .unwrap_or(false);
            if vhca_state_capable {
                match unsafe { self.query_vhca_state(0) } {
                    Ok(vhca_ctx) => {
                        log::info!(
                            target: "mlx5",
                            "Local VF VHCA state: {:?}, sw_function_id={:#x}",
                            vhca_ctx.state,
                            vhca_ctx.sw_function_id
                        );
                        if vhca_ctx.sw_function_id != 0
                            && vhca_ctx.sw_function_id <= u16::MAX as u32
                        {
                            self.sw_vhca_id = vhca_ctx.sw_function_id as u16;
                        }
                        if !vhca_ctx.state.is_activation_ready() {
                            log::warn!(
                                target: "mlx5",
                                "VF VHCA state {:?} is not activation-ready; later resource commands may still fail",
                                vhca_ctx.state
                            );
                        }
                    }
                    Err(err) => {
                        log::warn!(
                            target: "mlx5",
                            "Failed to query local VF VHCA state after INIT_HCA: {:?}",
                            err
                        );
                    }
                }
            } else {
                log::info!(
                    target: "mlx5",
                    "Skipping QUERY_VHCA_STATE on VF: capability bit is not set"
                );
            }
        }

        if self.is_vf() {
            log::info!(target: "mlx5", "Querying VF port properties and ensuring vport is active...");
            let _ = self.set_port_admin_up(0);
            if let Err(e) = unsafe { self.query_port_mac(0) } {
                log::warn!(target: "mlx5", "Failed to query VF port MAC address: {:?}", e);
            }
            if let Err(e) = unsafe { self.query_port_mtu(0) } {
                log::warn!(target: "mlx5", "Failed to query VF port MTU: {:?}", e);
            }
        }

        // Phase 3: Resources
        unsafe { self.alloc_uar() }?;
        unsafe { self.alloc_pd() }?;
        unsafe { self.alloc_td() }?;

        // VF では FW 世代によって reserved lkey / CREATE_MKEY の通り方が揺れるため、
        // まずは明示的な MKEY 作成を self.pd 優先で試し、失敗時のみ reserved lkey に戻す。
        let mut mkey_ok = false;
        if !mkey_ok {
            let mut pd_candidates = vec![self.pd, 0, 1];
            if !pd_candidates.contains(&self.pd) {
                pd_candidates.push(self.pd);
            }

            let mut effective_mkey_params = mkey_params.clone();
            if self.is_vf() {
                log::info!(
                    target: "mlx5",
                    "Attempting CREATE_MKEY for VF before reserved lkey fallback..."
                );
            }
            for &pd_try in &pd_candidates {
                effective_mkey_params.pd = pd_try;
                match self.create_mkey_classified(&effective_mkey_params) {
                    Ok(_) => {
                        mkey_ok = true;
                        self.pd = pd_try;
                        log::info!(target: "mlx5", "[5/8] MKEY created with PD {}", pd_try);
                        break;
                    }
                    Err(e) => {
                        self.owned_mkey
                            .admit_fallback(e, self.cmd.as_ref().is_some_and(CmdQueue::is_idle))?;
                        log::warn!(
                            target: "mlx5",
                            "[5/8] MKEY creation failed with PD {}: {:?}",
                            pd_try,
                            e
                        );
                    }
                }
            }
        }

        if self.is_vf() && !mkey_ok {
            log::warn!(
                target: "mlx5",
                "[5/8] CREATE_MKEY attempts failed on VF; falling back to reserved lkey"
            );
            match unsafe { self.query_reserved_lkey() } {
                Ok(lkey) => {
                    self.mkey = lkey;
                    mkey_ok = true;
                    log::warn!(target: "mlx5", "[5/8] Using reserved lkey={:#x}", lkey);
                }
                Err(e) => {
                    log::warn!(
                        target: "mlx5",
                        "[5/8] Reserved lkey query failed after CREATE_MKEY attempts: {:?}",
                        e
                    );
                }
            }
        }

        if !mkey_ok {
            return Err(Mlx5Error::CommandFailed(0xff));
        }

        self.tx_mkey = self.mkey;
        log::info!(
            target: "mlx5",
            "[5/8] Using TX/RX data path key {:#x}",
            self.tx_mkey
        );

        let _ = unsafe { self.refresh_port_runtime_state(0) };

        let mut tx_using_fallback_tis0 = false;
        let mut tx_oracle_tisn = None;
        crate::boot_trace("[MLX5_STAGE] create_tis_enter\n");
        let tisn = if self.is_vf() {
            let selection = unsafe { self.select_vf_tis_for_tx() };
            tx_using_fallback_tis0 = selection.implicit_tis0_fallback;
            selection.tisn
        } else {
            unsafe { self.log_port_state_before_tis_selection("PF") };
            let tis_params = crate::resources::TisParams {
                pd: self.pd,
                td: self.td,
                port: 1,
                prio: 0,
            };
            let handle_create_tis_failure = |this: &mut Self,
                                             err: crate::error::Mlx5Error,
                                             tx_oracle_tisn: &mut Option<u32>,
                                             tx_using_fallback_tis0: &mut bool|
             -> Mlx5Result<u32> {
                this.underlay_qp
                    .admit_pf_fallback(err, this.command_idle())?;
                crate::boot_trace("[MLX5_STAGE] create_tis_scan_existing\n");
                log::warn!(
                    target: "mlx5",
                    "CREATE_TIS failed on PF ({:?}); scanning up to {} existing TIS objects before implicit TIS=0 fallback",
                    err,
                    Self::PF_TIS_REUSE_SCAN_LIMIT
                );
                Ok(
                    match unsafe {
                        this.find_existing_tis_matching(Self::PF_TIS_REUSE_SCAN_LIMIT, this.td, 0)
                    } {
                        Ok(tisn) => {
                            log::warn!(
                                target: "mlx5",
                                "Reusing existing PF TIS {:#x} after CREATE_TIS failure",
                                tisn
                            );
                            unsafe { this.adopt_external_tis(tisn, &tis_params) }
                        }
                        Err(scan_err) => {
                            match unsafe {
                                this.find_existing_sq_tis_candidate(Self::PF_SQ_TIS_SCAN_LIMIT)
                            } {
                                Ok(discovered_tisn) => {
                                    *tx_oracle_tisn = Some(discovered_tisn);
                                    log::warn!(
                                        target: "mlx5",
                                        "No reusable TIS via QUERY_TIS, but found PF SQ-derived TIS candidate {:#x}",
                                        discovered_tisn
                                    );
                                }
                                Err(sq_scan_err) => {
                                    log::warn!(
                                        target: "mlx5",
                                        "No PF SQ-derived TIS candidate found after CREATE_TIS failure: {:?}",
                                        sq_scan_err
                                    );
                                }
                            }
                            crate::boot_trace("[MLX5_STAGE] create_tis_use_implicit_tis0\n");
                            log::warn!(
                                target: "mlx5",
                                "CREATE_TIS failed on PF ({:?}) and no reusable TIS found ({:?}); trying TX fallback with implicit TIS=0",
                                err,
                                scan_err
                            );
                            *tx_using_fallback_tis0 = true;
                            0
                        }
                    },
                )
            };

            if self.pf_prefers_existing_tis_profile() {
                crate::boot_trace("[MLX5_STAGE] create_tis_prefers_reuse_profile\n");
                if let Some(caps) = self.hca_caps() {
                    log::info!(
                        target: "mlx5",
                        "PF caps indicate a default-only TIS profile; preferring external TIS reuse before CREATE_TIS (log_max_tis={} log_max_tis_per_sq={} log_max_td={} max_sq={})",
                        caps.log_max_tis,
                        caps.log_max_tis_per_sq,
                        caps.log_max_transport_domain,
                        caps.max_sq
                    );
                }
                match unsafe {
                    self.find_existing_tis_default_profile(Self::PF_TIS_REUSE_SCAN_LIMIT)
                } {
                    Ok(tisn) => unsafe { self.adopt_external_tis(tisn, &tis_params) },
                    Err(scan_err) => {
                        log::warn!(
                            target: "mlx5",
                            "No reusable PF TIS found in default-only profile pre-scan ({:?}); falling back to CREATE_TIS probes",
                            scan_err
                        );
                        match unsafe { self.create_tis(&tis_params) } {
                            Ok(tisn) => tisn,
                            Err(err) => handle_create_tis_failure(
                                self,
                                err,
                                &mut tx_oracle_tisn,
                                &mut tx_using_fallback_tis0,
                            )?,
                        }
                    }
                }
            } else {
                match unsafe { self.create_tis(&tis_params) } {
                    Ok(tisn) => tisn,
                    Err(err) => handle_create_tis_failure(
                        self,
                        err,
                        &mut tx_oracle_tisn,
                        &mut tx_using_fallback_tis0,
                    )?,
                }
            }
        };
        crate::boot_trace("[MLX5_STAGE] create_tis_done\n");

        // Transfer each complete RAM group directly from the owned inventory.
        let mut eqns = Vec::new();
        let mut tx_cqns = Vec::new();
        let mut rx_cqns = Vec::new();
        eqns.try_reserve_exact(profile.eq_count)
            .map_err(|_| Mlx5Error::OutOfMemory)?;
        tx_cqns
            .try_reserve_exact(profile.tx_queue_count)
            .map_err(|_| Mlx5Error::OutOfMemory)?;
        rx_cqns
            .try_reserve_exact(profile.rx_queue_count)
            .map_err(|_| Mlx5Error::OutOfMemory)?;
        use crate::bootstrap::BootstrapQueueKind as QueueKind;
        for index in 0..profile.eq_count {
            let index = u16::try_from(index).map_err(|_| Mlx5Error::InvalidParameter)?;
            eqns.push(self.create_event_queue(inventory, index, log_eq_size, 0, 0)?);
        }
        for index in 0..profile.tx_queue_count {
            let eqn = *eqns
                .get(index % eqns.len())
                .ok_or(Mlx5Error::InvalidParameter)?;
            tx_cqns.push(self.create_completion_queue(
                inventory,
                QueueKind::TransmitCompletion,
                u16::try_from(index).map_err(|_| Mlx5Error::InvalidParameter)?,
                log_cq_size,
                eqn,
            )?);
        }
        for index in 0..profile.rx_queue_count {
            let eqn = *eqns
                .get(index % eqns.len())
                .ok_or(Mlx5Error::InvalidParameter)?;
            rx_cqns.push(self.create_completion_queue(
                inventory,
                QueueKind::ReceiveCompletion,
                u16::try_from(index).map_err(|_| Mlx5Error::InvalidParameter)?,
                log_cq_size,
                eqn,
            )?);
        }

        let caps = self.hca_caps().ok_or(Mlx5Error::DeviceNotReady)?;
        if profile.tx_queue_count > caps.max_sq as usize
            || profile.rx_queue_count > caps.max_rq as usize
        {
            return Err(Mlx5Error::NotSupported);
        }
        let mut bindings = Vec::new();
        bindings
            .try_reserve_exact(Self::PF_TIS_SQ_ORACLE_CANDIDATES.len() + 4)
            .map_err(|_| Mlx5Error::OutOfMemory)?;
        bindings.push(crate::device::queues::SendTisBinding::Explicit(tisn));
        if let Some(candidate) = tx_oracle_tisn {
            bindings.push(crate::device::queues::SendTisBinding::Explicit(candidate));
        }
        if tx_using_fallback_tis0 {
            if !self.is_vf() {
                bindings.extend(
                    Self::PF_TIS_SQ_ORACLE_CANDIDATES
                        .iter()
                        .copied()
                        .map(crate::device::queues::SendTisBinding::Explicit),
                );
            }
            bindings.push(crate::device::queues::SendTisBinding::Implicit);
        }
        for (index, cqn) in tx_cqns.iter().copied().enumerate() {
            self.create_send_queue(inventory, index as u16, profile.log_sq_size, cqn, &bindings)?;
        }

        let scatter_fcs = self.hca_caps().map(|c| c.scatter_fcs).unwrap_or(false);
        let vlan_strip = self.hca_caps().map(|c| c.vlan_strip).unwrap_or(false);
        let mut rqns = Vec::new();
        rqns.try_reserve_exact(profile.rx_queue_count)
            .map_err(|_| Mlx5Error::OutOfMemory)?;
        for (index, cqn) in rx_cqns.iter().copied().enumerate() {
            rqns.push(self.create_receive_queue(
                inventory,
                index as u16,
                profile.log_rq_size,
                cqn,
                scatter_fcs,
                vlan_strip,
            )?);
        }
        crate::boot_trace("[MLX5_STAGE] rq_done\n");

        if self.is_vf() && rqns.is_empty() {
            log::error!(
                target: "mlx5",
                "VF bootstrap failed: no working RQ was created"
            );
            return Err(Mlx5Error::NotSupported);
        }

        let tirn = if rqns.len() > 1 {
            crate::boot_trace("[MLX5_STAGE] create_rqt_enter\n");
            let log_rqt_size = (32 - (rqns.len() as u32 - 1).leading_zeros()) as u8;
            let rqtn = unsafe { self.create_rqt(&rqns, log_rqt_size) }?;
            crate::boot_trace("[MLX5_STAGE] create_rqt_done\n");
            crate::boot_trace("[MLX5_STAGE] create_tir_rqt_enter\n");
            unsafe {
                self.create_tir(&crate::resources::TirParams {
                    receive_type: crate::resources::TirReceiveType::Rqt,
                    td: self.td,
                    inline_rqn: 0,
                    rqtn,
                    rss: Some(crate::flow::RssConfig::default()),
                    scatter_fcs,
                    vlan_strip,
                })
            }?
        } else {
            crate::boot_trace("[MLX5_STAGE] create_tir_direct_enter\n");
            let inline_rqn = rqns.first().copied().ok_or(Mlx5Error::InvalidResponse)?;
            unsafe {
                self.create_tir(&crate::resources::TirParams {
                    receive_type: crate::resources::TirReceiveType::DirectRq,
                    td: self.td,
                    inline_rqn,
                    rqtn: 0,
                    rss: None,
                    scatter_fcs,
                    vlan_strip,
                })
            }?
        };
        crate::boot_trace("[MLX5_STAGE] create_tir_done\n");

        if self.is_vf() && self.tir_list.is_empty() {
            log::error!(
                target: "mlx5",
                "VF bootstrap failed: no working TIR path was created"
            );
            return Err(Mlx5Error::NotSupported);
        }

        // Finalize
        crate::boot_trace("[MLX5_STAGE] flow_table_enter\n");
        // SAFETY: the new TIR, queues and command transport are retained by
        // this exclusive startup owner, including on partial setup failure.
        let setup = unsafe { self.setup_rx_flow_table_advanced(tirn) };
        finish_rx_steering(self.is_vf(), !self.flow_tables.is_empty(), setup, || {
            // SAFETY: only reached after the table and both groups succeeded.
            unsafe { self.set_promiscuous_mode(true) }
        })?;
        if self.is_vf() {
            finish_optional_boot_command(
                "VF vport promisc",
                self.set_nic_vport_promisc(true, true, true),
                self.command_idle(),
            )?;
        }
        crate::boot_trace("[MLX5_STAGE] flow_table_done\n");
        if self.is_vf() {
            crate::boot_trace("[MLX5_STAGE] try_port_admin_up_vf\n");
        } else {
            crate::boot_trace("[MLX5_STAGE] try_port_admin_up_pf\n");
        }
        finish_optional_boot_command(
            "port admin up",
            self.set_port_admin_up(0),
            self.command_idle(),
        )?;
        if !self.is_vf() {
            // SAFETY: exclusive boot owns the live command transport and port.
            let query = unsafe { self.query_port_state(0) };
            finish_optional_boot_command(
                "PF port state",
                query.map(|state| {
                    log::info!(target: "mlx5", "PF port link state after admin-up: {:?}", state);
                }),
                self.command_idle(),
            )?;
            crate::boot_trace("[MLX5_STAGE] port_admin_up_pf_done\n");
        }

        // Avoid tick-based busy waits here. During early PF bring-up this path
        // can run before the scheduler tick is reliably advancing, which turns
        // a 50ms delay into an indefinite stall.
        if !self.is_vf() {
            crate::boot_trace("[MLX5_STAGE] post_admin_delay_enter\n");
            for _ in 0..200_000 {
                core::hint::spin_loop();
            }
            crate::boot_trace("[MLX5_STAGE] post_admin_delay_done\n");
        }

        // SAFETY: refresh while startup still exclusively owns the device so
        // even a terminal failure in its final query precedes publication.
        let refresh = unsafe { self.refresh_port_runtime_state(0) };
        finish_optional_boot_command("port refresh", refresh, self.command_idle())?;
        self.set_tx_runtime_state(true, tx_using_fallback_tis0);
        self.resources_allocated = true;
        self.state = DeviceState::Active;
        crate::boot_trace("[MLX5_STAGE] bootstrap_done\n");
        Ok(())
    }

    /// ソフトウェアリセットのトリガー
    /// # Errors
    ///
    /// Returns an error if the request is invalid, required resources are unavailable, or the device operation fails.
    /// Observes only reset-start acknowledgement, never DMA quiescence. A
    /// published request that is not acknowledged remains machine-readable as
    /// unknown, with the previous mapping/queue/page owners still retained.
    pub fn trigger_sw_reset(&mut self) -> Mlx5Result<()> {
        self.registers.request_reset()?;
        self.state = DeviceState::ResetPending;
        let clock = kernel_api::service::kernel::instance();
        let start = clock.current_tick();
        for _ in 0..10_000_000u32 {
            if clock.current_tick().saturating_sub(start) >= 2000 {
                break;
            }
            let initializing = match self.registers.initializing() {
                Ok(value) => value,
                Err(_) => {
                    self.state = DeviceState::ResetOutcomeUnknown;
                    return Err(Mlx5Error::ResetOutcomeUnknown);
                }
            };
            if initializing != u32::MAX
                && initializing & crate::regs::fw_state::INITIALIZING_BIT != 0
            {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        self.state = DeviceState::ResetOutcomeUnknown;
        Err(Mlx5Error::ResetOutcomeUnknown)
    }

    /// デバイスのリカバリ試行
    /// # Errors
    ///
    /// Returns an error if the request is invalid, required resources are unavailable, or the device operation fails.
    pub unsafe fn recover(&mut self) -> Mlx5Result<()> {
        log::info!(target: "mlx5", "Attempting device recovery...");

        // 1. まずは正常なティアダウンを試みる
        // コマンドIFが生きている場合はこれが最も安全
        match self.teardown_full() {
            Ok(()) => {
                log::info!(target: "mlx5", "Graceful teardown successful");
            }
            Err(e) => {
                log::warn!(target: "mlx5", "Graceful teardown failed: {:?}. Forcing SW reset...", e);
                // 2. 失敗した場合は HW リセットを強行
                self.trigger_sw_reset()?;
            }
        }

        // 3. FW 再起動待ち
        self.wait_firmware()?;

        log::info!(target: "mlx5", "Device recovery successful: ready for re-initialization");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Mlx5Device, Mlx5Error, TxTisAttemptKind, finish_optional_boot_command, finish_rx_steering,
    };

    #[test]
    fn self_hca_enable_submits_inline_mailboxes_and_preserves_outcomes() {
        use super::{CmdMailbox, CmdQueue, CommandFailure, submit_self_hca_enable};

        let mut input = CmdMailbox::zeroed();
        for completion in [
            Ok(()),
            Err(CommandFailure::Rejected(3)),
            Err(CommandFailure::NotPublished(Mlx5Error::DeviceNotReady)),
            Err(CommandFailure::OutcomeUnknown(Mlx5Error::CommandTimeout)),
        ] {
            input.data[..16].fill(0xff);
            let mut submitted = false;
            let result = submit_self_hca_enable(&mut input, |op, mailbox, in_len, out_len| {
                submitted = true;
                assert_eq!((op as u16, in_len, out_len), (0x104, 16, 12));
                assert!(!CmdQueue::opcode_uses_uid(op));
                assert_eq!(&mailbox.data[..16], &[0; 16]);
                completion
            });
            assert!(submitted);
            assert_eq!(result, completion);
        }
    }

    #[test]
    fn query_adapter_submits_exact_mailboxes_and_preserves_outcomes() {
        use super::{CmdQueue, CommandFailure, submit_query_adapter};

        for completion in [
            Ok(()),
            Err(CommandFailure::Rejected(3)),
            Err(CommandFailure::NotPublished(Mlx5Error::DeviceNotReady)),
            Err(CommandFailure::OutcomeUnknown(Mlx5Error::CommandTimeout)),
        ] {
            let result = submit_query_adapter(|opcode, input, in_len, out_len| {
                assert_eq!((opcode as u16, in_len, out_len), (0x101, 16, 272));
                assert!(!CmdQueue::opcode_uses_uid(opcode));
                assert_eq!(&input.data[..16], &[0; 16]);
                completion
            });
            assert_eq!(result, completion);
        }
    }

    #[test]
    fn local_rx_requires_table_and_multicast_wildcard() {
        let unsupported = Mlx5Error::CommandFailed(0x02);
        assert_eq!(
            finish_rx_steering(false, false, Err(unsupported), || {
                panic!("no wildcard without a table")
            }),
            Err(unsupported)
        );
        for vf in [false, true] {
            let mut installed = false;
            finish_rx_steering(vf, true, Ok(()), || {
                installed = true;
                Ok(())
            })
            .expect("accepted local RX configuration");
            assert!(installed);
            assert_eq!(
                finish_rx_steering(vf, true, Ok(()), || Err(unsupported)),
                Err(unsupported)
            );
        }
    }

    #[test]
    fn vf_fallback_only_for_unsupported_table_creation() {
        let unsupported = Mlx5Error::CommandFailed(0x02);
        let no_wildcard =
            || -> super::Mlx5Result<()> { panic!("no wildcard after a rejected setup") };
        assert_eq!(
            finish_rx_steering(true, false, Err(unsupported), no_wildcard),
            Ok(())
        );
        for (owns_table, cause) in [
            (true, unsupported),
            (false, Mlx5Error::CommandFailed(0x0f)),
            (false, Mlx5Error::OutOfMemory),
            (false, Mlx5Error::CommandTimeout),
        ] {
            assert_eq!(
                finish_rx_steering(true, owns_table, Err(cause), no_wildcard),
                Err(cause)
            );
        }
    }

    #[test]
    fn optional_port_queries_cannot_publish_a_terminal_command_transport() {
        let check = |result, idle| finish_optional_boot_command("port refresh", result, idle);
        assert_eq!(check(Ok(()), true), Ok(()));
        assert_eq!(check(Err(Mlx5Error::CommandFailed(2)), true), Ok(()));
        assert_eq!(check(Err(Mlx5Error::InvalidParameter), true), Ok(()));
        let cause = Mlx5Error::CommandTimeout;
        assert_eq!(check(Err(cause), false), Err(cause));
        // A nested diagnostic may suppress an error from the last command.
        assert_eq!(check(Ok(()), false), Err(Mlx5Error::DeviceNotReady));
    }

    #[test]
    fn vf_tis_attempt_order_tries_reuse_then_create_before_implicit_fallback() {
        assert_eq!(
            Mlx5Device::vf_tx_tis_attempt_order(),
            [
                TxTisAttemptKind::ReuseExisting,
                TxTisAttemptKind::CreateTis,
                TxTisAttemptKind::ImplicitTis0,
            ]
        );
    }
}
