// ============================================================================
// drivers/mlx5/src/device/mod.rs - MLX5 Device Core
// ============================================================================

extern crate alloc;
use crate::cmd::{CmdMailbox, CmdQueue};
use crate::cq::CompletionQueue;
use crate::defs::{CmdOpcode, ConnectXVariant, HcaCaps};
use crate::eq::EventQueue;
use crate::error::{CommandFailure, Mlx5Error, Mlx5Result};
use crate::flow::{FlowGroup, FlowTable, FlowTableEntry, RqTable};
use crate::fw::FwInfo;
use crate::health::HealthMonitor;
use crate::pages::FirmwarePages;
use crate::polling::AdaptivePollingState;
use crate::port::Mlx5Port;
use crate::resources::{MkeyInfo, TirInfo, TisInfo, TisOwnership};
use crate::wq::{ReceiveQueue, SendQueue};
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use kernel_api::abi::driver::PackedPciLocation;

pub mod caps;
pub mod init;
pub mod ops;
pub mod pages;
pub mod queues;
pub mod res;
pub mod teardown;

/// デバイスの初期化状態
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceState {
    Uninitialized,
    FirmwareReady,
    CommandInitialized,
    HcaEnabled,
    CapsQueried,
    QueuesReady,
    Active,
    Error,
    /// Queue/HCA teardown is complete, but the command transport has not been
    /// revoked. The same device retains its register and command RAM owners.
    StoppedCommandRetained,
    /// Reset was requested; no DMA-revocation authority follows from this state.
    ResetPending,
    /// Reset acknowledgement was not observed; all prior resources stay retained.
    ResetOutcomeUnknown,
}

/// ConnectX デバイス抽象化
pub struct Mlx5Device {
    // Hardware info
    pub(crate) registers: crate::registers::InitializationRegisters,
    pub(crate) device_id: u16,
    pub(crate) variant: ConnectXVariant,

    // Core state
    pub(crate) state: DeviceState,
    pub(crate) fw_info: Option<FwInfo>,
    pub(crate) hca_caps: Option<HcaCaps>,

    // Command IF
    pub(crate) cmd: Option<CmdQueue>,
    pub(crate) cmd_output: Box<CmdMailbox>,

    // Memory/Pages
    pub(crate) fw_function_id: u16,
    pub(crate) firmware_pages: Option<FirmwarePages>,
    pub(crate) command_generation: u64,
    pub(crate) next_queue_identity: u16,
    pub(crate) pending_events: alloc::collections::VecDeque<FirmwareEvent>,

    // Resources
    pub(crate) uar: Option<crate::registers::UarRegisters>,
    // The PD selected for MKEY/queues may not be the one ALLOC_PD granted.
    pub(crate) pd: u32,
    pd_allocation: PdAllocation,
    pub(crate) td: u32,
    td_allocation: TdAllocation,
    pub(crate) mkey: u32,
    pub(crate) tx_mkey: u32,
    underlay_qp: UnderlayQp,
    owned_mkey: OwnedMkey,
    pub(crate) sw_vhca_id: u16,
    pub(crate) sw_owner_id: [u32; 4],
    pub(crate) vnic_env_query_logged: bool,
    pub(crate) resources_allocated: bool,
    pub(crate) is_vf: bool,
    pub(crate) is_ecpf: bool,

    pub(crate) pci_segment: u16,
    pub(crate) pci_bus: u8,
    pub(crate) pci_device: u8,
    pub(crate) pci_function: u8,

    // Queues
    pub(crate) eqs: Vec<EventQueue>,
    pub(crate) cqs: Vec<CompletionQueue>,
    pub(crate) sqs: Vec<SendQueue>,
    pub(crate) rqs: Vec<ReceiveQueue>,
    pub(crate) rq_tables: Vec<RqTable>,
    pub(crate) tx_cq_by_sq: Vec<usize>,
    pub(crate) rx_cq_by_rq: Vec<usize>,

    // Port & Steering
    pub(crate) ports: Vec<Mlx5Port>,
    pub(crate) tis_list: Vec<TisInfo>,
    pub(crate) tir_list: Vec<TirInfo>,
    pub(crate) flow_tables: Vec<FlowTable>,
    pub(crate) flow_groups: Vec<FlowGroup>,
    pub(crate) flow_entries: Vec<FlowTableEntry>,

    // Management
    pub(crate) polling_state: AdaptivePollingState,
    pub(crate) health_monitor: HealthMonitor,
    allocated_uars: Vec<UarAllocation>,
    pub(crate) tx_path_enabled: bool,
    pub(crate) tx_probe_pending: bool,
    pub(crate) tx_probe_verified: bool,
    pub(crate) tx_implicit_tis0_fallback: bool,
}

// Types moved to crate::flow

/// A firmware grant is retained even if its BAR geometry is unusable. UID is
/// part of the release identity and must not be rediscovered through retries.
struct UarAllocation {
    number: u32,
    uid: u16,
}

/// Keep UID selection and restoration on the same path for the real mailbox
/// and host checks. The command transport remains the sole publication owner.
trait GrantCommand {
    fn idle(&self) -> bool;
    fn uid(&self) -> u16;
    fn select(&mut self, uid: u16);
    fn submit(
        &mut self,
        opcode: CmdOpcode,
        input: &CmdMailbox,
        in_len: u32,
        output: &mut CmdMailbox,
        out_len: u32,
    ) -> Result<(), CommandFailure>;
}

impl GrantCommand for CmdQueue {
    fn idle(&self) -> bool {
        self.is_idle()
    }

    fn uid(&self) -> u16 {
        CmdQueue::uid(self)
    }

    fn select(&mut self, uid: u16) {
        self.set_uid(uid);
    }

    fn submit(
        &mut self,
        opcode: CmdOpcode,
        input: &CmdMailbox,
        in_len: u32,
        output: &mut CmdMailbox,
        out_len: u32,
    ) -> Result<(), CommandFailure> {
        self.execute(opcode, input, in_len, output, out_len)
    }
}

// Both domains use the same UID and status policy, but a grant must
// remain tied to its own ALLOC/DEALLOC opcode pair.
type PdAllocation = DomainAllocation<false>;
type TdAllocation = DomainAllocation<true>;

/// A compatibility selection of zero is not a grant. A successful ALLOC
/// can also return zero; only that case requires DEALLOC.
#[derive(Default)]
enum DomainAllocation<const TRANSPORT: bool> {
    #[default]
    Unassigned,
    Compatibility,
    Owned {
        number: u32,
        uid: u16,
    },
}

impl<const TRANSPORT: bool> DomainAllocation<TRANSPORT> {
    fn owned_number(&self) -> Option<u32> {
        match self {
            Self::Owned { number, .. } => Some(*number),
            Self::Unassigned | Self::Compatibility => None,
        }
    }

    fn acquire(
        &mut self,
        command: &mut impl GrantCommand,
        is_vf: bool,
        output: &mut CmdMailbox,
    ) -> Mlx5Result<u32> {
        if !matches!(self, Self::Unassigned) || !command.idle() {
            return Err(Mlx5Error::DeviceNotReady);
        }
        let previous = command.uid();
        let (uids, count) = Mlx5Device::uid_candidates(previous, is_vf);
        let mut input = CmdMailbox::zeroed();
        let opcode = if TRANSPORT {
            crate::cmd::res::build_alloc_td_input(&mut input);
            CmdOpcode::AllocTransportDomain
        } else {
            crate::cmd::res::build_alloc_pd_input(&mut input);
            CmdOpcode::AllocPd
        };
        let mut saw_bad_sys_state = false;
        let result = try_uid_candidates(&uids[..count], |uid| {
            command.select(uid);
            let completion = command.submit(opcode, &input, 0x10, output, 0x10);
            saw_bad_sys_state |= matches!(completion, Err(CommandFailure::Rejected(0x04)));
            completion.map(|()| uid)
        });
        command.select(previous);
        match result {
            Ok(uid) => {
                let number = if TRANSPORT {
                    crate::cmd::res::parse_alloc_td_output(output)
                } else {
                    crate::cmd::res::parse_alloc_pd_output(output)
                };
                *self = Self::Owned { number, uid };
                Ok(number)
            }
            // Preserve the existing status-4 compatibility path only after
            // every attempted UID was explicitly rejected.
            Err(CommandFailure::Rejected(_)) if saw_bad_sys_state && command.idle() => {
                *self = Self::Compatibility;
                Ok(0)
            }
            Err(failure) => Err(failure.cause()),
        }
    }

    fn release(
        &mut self,
        requested: u32,
        consumers_retired: bool,
        command: &mut impl GrantCommand,
        output: &mut CmdMailbox,
    ) -> Mlx5Result<()> {
        let Self::Owned { number, uid } = self else {
            return Err(Mlx5Error::InvalidParameter);
        };
        if *number != requested {
            return Err(Mlx5Error::InvalidParameter);
        }
        if !consumers_retired || !command.idle() {
            return Err(Mlx5Error::DeviceNotReady);
        }
        let mut input = CmdMailbox::zeroed();
        let opcode = if TRANSPORT {
            crate::cmd::res::build_dealloc_td_input(&mut input, *number);
            CmdOpcode::DeallocTransportDomain
        } else {
            crate::cmd::res::build_dealloc_pd_input(&mut input, *number);
            CmdOpcode::DeallocPd
        };
        let previous = command.uid();
        command.select(*uid);
        let result = command.submit(opcode, &input, 0x10, output, 0x10);
        command.select(previous);
        result?;
        *self = Self::Unassigned;
        Ok(())
    }
}

struct MkeyGrant {
    info: MkeyInfo,
    uid: u16,
}

/// Only a completed CREATE_MKEY grants retirement authority. A VF's reserved
/// lkey can be used for packet DMA but is never entered here.
#[derive(Default)]
struct OwnedMkey(Option<MkeyGrant>);

impl OwnedMkey {
    fn index(&self) -> Option<u32> {
        self.0.as_ref().map(|grant| grant.info.mkey_index)
    }

    fn acquire(
        &mut self,
        command: &mut impl GrantCommand,
        is_vf: bool,
        input: &CmdMailbox,
        output: &mut CmdMailbox,
        params: &crate::resources::MkeyParams,
    ) -> Result<(u32, u32), CommandFailure> {
        if self.0.is_some() || !command.idle() {
            return Err(CommandFailure::NotPublished(Mlx5Error::DeviceNotReady));
        }
        let previous = command.uid();
        let (uids, count) =
            Mlx5Device::uid_candidates_for_opcode(previous, is_vf, CmdOpcode::CreateMkey);
        let result = try_uid_candidates(&uids[..count], |uid| {
            command.select(uid);
            // Linux adc218676eef mlx5_ifc_create_mkey_in_bits: the current
            // direct PA key has no variable-length klm_pas_mtt entries.
            command.submit(CmdOpcode::CreateMkey, input, 0x110, output, 0x10)?;
            Ok(uid)
        });
        command.select(previous);
        let uid = result?;
        let mkey_index = crate::cmd::res::parse_create_mkey_output(output);
        let mkey = mkey_index << 8; // direct keys set mkey_7_0 to zero
        self.0 = Some(MkeyGrant {
            info: MkeyInfo {
                mkey_index,
                mkey,
                params: params.clone(),
            },
            uid,
        });
        Ok((mkey_index, mkey))
    }

    fn admit_fallback(&self, failure: CommandFailure, idle: bool) -> Mlx5Result<()> {
        if self.0.is_some() || !idle || !matches!(failure, CommandFailure::Rejected(_)) {
            return Err(failure.cause());
        }
        Ok(())
    }

    fn destroy(
        &mut self,
        index: u32,
        queues_retired: bool,
        command: &mut impl GrantCommand,
        output: &mut CmdMailbox,
    ) -> Mlx5Result<()> {
        let grant = self
            .0
            .as_ref()
            .filter(|grant| grant.info.mkey_index == index)
            .ok_or(Mlx5Error::InvalidParameter)?;
        if !queues_retired || !command.idle() {
            return Err(Mlx5Error::DeviceNotReady);
        }
        let mut input = CmdMailbox::zeroed();
        crate::cmd::res::build_destroy_mkey_input(&mut input, grant.info.mkey_index);
        let previous = command.uid();
        command.select(grant.uid);
        let result = command.submit(CmdOpcode::DestroyMkey, &input, 0x10, output, 0x10);
        command.select(previous);
        result?;
        self.0 = None;
        Ok(())
    }
}

struct UnderlayQpGrant {
    number: u32,
    uid: u16,
}

/// An accepted grant, including QPN zero, is distinct from a borrowed TIS
/// or a speculative input QPN. Capture it before trying to attach a TIS.
#[derive(Default)]
struct UnderlayQp(Option<UnderlayQpGrant>);

impl UnderlayQp {
    fn number(&self) -> Option<u32> {
        self.0.as_ref().map(|grant| grant.number)
    }

    fn acquire(
        &mut self,
        command: &mut impl GrantCommand,
        is_vf: bool,
        input: &CmdMailbox,
        output: &mut CmdMailbox,
    ) -> Result<u32, CommandFailure> {
        if self.0.is_some() || !command.idle() {
            return Err(CommandFailure::NotPublished(Mlx5Error::DeviceNotReady));
        }
        let previous = command.uid();
        let (uids, count) =
            Mlx5Device::uid_candidates_for_opcode(previous, is_vf, CmdOpcode::CreateQp);
        let result = try_uid_candidates(&uids[..count], |uid| {
            command.select(uid);
            command.submit(CmdOpcode::CreateQp, input, 0x110, output, 0x10)?;
            Ok(uid)
        });
        command.select(previous);
        let uid = result?;
        let number = crate::cmd::res::parse_create_qp_output(output);
        self.0 = Some(UnderlayQpGrant { number, uid });
        Ok(number)
    }

    /// A failed attempt leaves its exact grant here. An unknown completion
    /// also closes the transport, preventing any reissue or further fallback.
    fn destroy(
        &mut self,
        number: u32,
        command: &mut impl GrantCommand,
        output: &mut CmdMailbox,
    ) -> Mlx5Result<()> {
        let grant = self
            .0
            .as_ref()
            .filter(|grant| grant.number == number)
            .ok_or(Mlx5Error::InvalidParameter)?;
        if !command.idle() {
            return Err(Mlx5Error::DeviceNotReady);
        }
        let mut input = CmdMailbox::zeroed();
        crate::cmd::res::build_destroy_qp_input(&mut input, grant.number);
        let previous = command.uid();
        command.select(grant.uid);
        let result = command.submit(CmdOpcode::DestroyQp, &input, 0x10, output, 0x10);
        command.select(previous);
        result?;
        self.0 = None;
        Ok(())
    }

    /// Do not select an unrelated TIS over an unreconciled probe.
    fn admit_pf_fallback(&self, cause: Mlx5Error, idle: bool) -> Mlx5Result<()> {
        if self.0.is_some() || !idle || !matches!(cause, Mlx5Error::CommandFailed(_)) {
            return Err(cause);
        }
        Ok(())
    }
}

fn on_underlay_tis_rejection(
    failure: CommandFailure,
    cleanup: impl FnOnce() -> Mlx5Result<()>,
) -> Mlx5Result<()> {
    if !matches!(failure, CommandFailure::Rejected(_)) {
        return Err(failure.cause());
    }
    cleanup()
}

/// Consumed EQ entries remain owned until their ordinary-context action has
/// completed. A failed action leaves the exact event available for recovery.
#[derive(Clone, Copy)]
pub(crate) enum FirmwareEvent {
    RefreshPort(usize),
    RefreshPrimaryPortConfig,
    Pages { function: u16, count: i32 },
}

impl Mlx5Device {
    fn splitmix64_step(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(crate) fn derive_sw_owner_id(&self) -> [u32; 4] {
        let mut seed = self.command_generation
            ^ ((self.device_id as u64) << 32)
            ^ ((self.pci_segment as u64) << 40)
            ^ ((self.pci_bus as u64) << 24)
            ^ ((self.pci_device as u64) << 16)
            ^ ((self.pci_function as u64) << 8);
        if seed == 0 {
            seed = 0x6A09_E667_F3BC_C909;
        }

        let mut words = [0u32; 4];
        for word in &mut words {
            let mixed = Self::splitmix64_step(&mut seed);
            *word = (mixed as u32) ^ ((mixed >> 32) as u32);
        }
        if words == [0; 4] {
            words[0] = 1;
        }
        words
    }

    /// Acquires register authority by consuming the mapping, never an address.
    ///
    /// # Errors
    /// Returns the original mapping with a geometry or staging allocation error,
    /// before device I/O or DMA publication.
    pub fn new(
        mapping: hal::mmio::MappedMmio,
        device_id: u16,
    ) -> Result<Self, (hal::mmio::MappedMmio, Mlx5Error)> {
        if let Err(error) = crate::registers::InitializationRegisters::validate(&mapping) {
            return Err((mapping, error.into()));
        }
        let cmd_output = match CmdMailbox::allocate() {
            Ok(mailbox) => mailbox,
            Err(cause) => return Err((mapping, cause)),
        };
        let variant = ConnectXVariant::from_device_id(device_id);
        Ok(Self {
            registers: crate::registers::InitializationRegisters::new(mapping),
            device_id,
            variant,
            state: DeviceState::Uninitialized,
            fw_info: None,
            hca_caps: None,
            cmd: None,
            cmd_output,
            fw_function_id: 0,
            firmware_pages: None,
            command_generation: 0,
            next_queue_identity: 1,
            pending_events: alloc::collections::VecDeque::new(),
            uar: None,
            pd: 0,
            pd_allocation: PdAllocation::default(),
            td: 0,
            td_allocation: TdAllocation::default(),
            mkey: 0,
            tx_mkey: 0,
            underlay_qp: UnderlayQp::default(),
            owned_mkey: OwnedMkey::default(),
            sw_vhca_id: 0,
            sw_owner_id: [0; 4],
            vnic_env_query_logged: false,
            resources_allocated: false,
            is_vf: ConnectXVariant::is_vf_device_id(device_id),
            is_ecpf: false,
            pci_segment: 0,
            pci_bus: 0,
            pci_device: 0,
            pci_function: 0,
            eqs: Vec::new(),
            cqs: Vec::new(),
            sqs: Vec::new(),
            rqs: Vec::new(),
            rq_tables: Vec::new(),
            tx_cq_by_sq: Vec::new(),
            rx_cq_by_rq: Vec::new(),
            ports: vec![Mlx5Port::new(1)],
            tis_list: Vec::new(),
            tir_list: Vec::new(),
            flow_tables: Vec::new(),
            flow_groups: Vec::new(),
            flow_entries: Vec::new(),
            polling_state: AdaptivePollingState::with_defaults(),
            health_monitor: HealthMonitor::new(),
            allocated_uars: Vec::new(),
            tx_path_enabled: false,
            tx_probe_pending: false,
            tx_probe_verified: false,
            tx_implicit_tis0_fallback: false,
        })
    }

    pub fn state(&self) -> DeviceState {
        self.state
    }

    pub fn variant(&self) -> ConnectXVariant {
        self.variant
    }

    pub fn fw_info(&self) -> Option<&FwInfo> {
        self.fw_info.as_ref()
    }

    pub fn is_vf(&self) -> bool {
        self.is_vf
    }

    pub(crate) fn packed_device_id(&self) -> PackedPciLocation {
        PackedPciLocation::new(
            self.pci_segment,
            self.pci_bus,
            self.pci_device,
            self.pci_function,
        )
    }

    pub fn dma_device_id(&self) -> u64 {
        self.packed_device_id().raw()
    }

    /// Physical Function かどうか判定
    pub fn is_pf(&self) -> bool {
        !self.is_vf && !self.is_ecpf
    }

    /// SmartNIC / DPU 内蔵 CPU (ECPU) かどうか判定
    pub fn is_ecpf(&self) -> bool {
        self.is_ecpf
    }

    /// VF 判定 (device-id 優先)
    ///
    /// SR-IOV capability の可視性は仮想化経路で欠落することがあるため、
    /// PF を VF と誤判定しないよう device-id ベース判定を優先する。
    pub fn is_vf_robust(&self, _has_sriov_cap: bool) -> bool {
        self.is_vf()
    }

    pub fn hca_caps(&self) -> Option<&HcaCaps> {
        self.hca_caps.as_ref()
    }

    pub fn port(&self, index: usize) -> Option<&Mlx5Port> {
        self.ports.get(index)
    }

    pub fn port_mut(&mut self, index: usize) -> Option<&mut Mlx5Port> {
        self.ports.get_mut(index)
    }

    pub fn num_ports(&self) -> usize {
        self.ports.len()
    }

    pub fn is_active(&self) -> bool {
        self.state == DeviceState::Active
    }

    pub fn pd(&self) -> u32 {
        self.pd
    }

    pub fn td(&self) -> u32 {
        self.td
    }

    pub fn eqn_msix_vector(&self, eq_index: usize) -> Option<u32> {
        self.eqs.get(eq_index).map(|eq| eq.msix_vector)
    }

    /// # Errors
    /// A live command/page owner cannot be rebound to another PCI identity.
    pub fn set_pci_location(
        &mut self,
        segment: u16,
        bus: u8,
        device: u8,
        function: u8,
    ) -> Mlx5Result<()> {
        if self.cmd.is_some() || self.firmware_pages.is_some() {
            return Err(Mlx5Error::DeviceNotReady);
        }
        self.pci_segment = segment;
        self.pci_bus = bus;
        self.pci_device = device;
        self.pci_function = function;
        Ok(())
    }

    pub fn pci_location(&self) -> (u16, u8, u8, u8) {
        (
            self.pci_segment,
            self.pci_bus,
            self.pci_device,
            self.pci_function,
        )
    }

    pub fn num_rqs(&self) -> usize {
        self.rqs.len()
    }

    pub fn num_sqs(&self) -> usize {
        self.sqs.len()
    }

    pub fn tx_path_enabled(&self) -> bool {
        self.tx_path_enabled
    }

    pub fn tx_uses_implicit_tis0(&self) -> bool {
        self.tx_implicit_tis0_fallback
    }

    pub fn tx_is_runtime_healthy(&self) -> bool {
        self.tx_path_enabled && (!self.tx_probe_pending || self.tx_probe_verified)
    }

    pub(crate) fn set_tx_runtime_state(
        &mut self,
        tx_path_enabled: bool,
        implicit_tis0_fallback: bool,
    ) {
        self.tx_path_enabled = tx_path_enabled;
        self.tx_implicit_tis0_fallback = tx_path_enabled && implicit_tis0_fallback;
        self.tx_probe_pending = tx_path_enabled && self.is_vf();
        self.tx_probe_verified = tx_path_enabled && !self.tx_probe_pending;
    }

    pub fn mark_tx_runtime_probe_success(&mut self) -> bool {
        if !self.tx_path_enabled || !self.tx_probe_pending {
            return false;
        }

        self.tx_probe_pending = false;
        self.tx_probe_verified = true;
        true
    }

    pub fn mark_tx_runtime_broken(&mut self) -> bool {
        let changed = self.tx_path_enabled
            || self.tx_probe_pending
            || self.tx_probe_verified
            || self.tx_implicit_tis0_fallback;
        self.tx_path_enabled = false;
        self.tx_probe_pending = false;
        self.tx_probe_verified = false;
        self.tx_implicit_tis0_fallback = false;
        changed
    }

    pub fn tx_cq_index_for_sq(&self, sq_index: usize) -> Option<usize> {
        self.tx_cq_by_sq.get(sq_index).copied()
    }

    pub fn rx_cq_index_for_rq(&self, rq_index: usize) -> Option<usize> {
        self.rx_cq_by_rq.get(rq_index).copied()
    }

    pub(crate) fn cq_index_by_cqn(&self, cqn: u32) -> Option<usize> {
        self.cqs.iter().position(|cq| cq.number() == Some(cqn))
    }

    /// # Errors
    ///
    /// Returns an error if the resource is invalid, still in use, or cannot be released.
    pub unsafe fn teardown(&mut self) -> Mlx5Result<()> {
        self.teardown_full()
    }

    fn debug_dump_mailbox_words(tag: &str, mbox: &crate::cmd::CmdMailbox, dwords: usize) {
        Self::debug_dump_mailbox_range(tag, mbox, 0, dwords);
    }

    fn debug_dump_mailbox_range(
        tag: &str,
        mbox: &crate::cmd::CmdMailbox,
        start: usize,
        dwords: usize,
    ) {
        if !cfg!(feature = "debug_mlx5_cmd") {
            return;
        }
        let aligned_start = start & !0x3;
        let max_bytes = crate::defs::MLX5_CMD_MBOX_SIZE.saturating_sub(aligned_start);
        let count = dwords.min(max_bytes / 4).min(128);
        for i in 0..count {
            let off = aligned_start + i * 4;
            log::info!(
                target: "mlx5",
                "[mlx5-diag] {} out[{:#04x}]={:#010x}",
                tag,
                off,
                mbox.read_be32(off)
            );
        }
    }

    fn object_id_scan_windows(max_scan: u32) -> Vec<(u32, u32)> {
        const PREFIXES: [u32; 16] = [
            0x0000_0000,
            0x0040_0000,
            0x0080_0000,
            0x00c0_0000,
            0x0010_0000,
            0x0020_0000,
            0x0030_0000,
            0x0050_0000,
            0x0060_0000,
            0x0070_0000,
            0x0090_0000,
            0x00a0_0000,
            0x00b0_0000,
            0x00d0_0000,
            0x00e0_0000,
            0x00f0_0000,
        ];

        let window_count = core::cmp::min(max_scan.max(1) as usize, PREFIXES.len());
        let base_budget = max_scan / window_count as u32;
        let mut remainder = max_scan % window_count as u32;
        let mut windows = Vec::with_capacity(window_count);

        for &base in &PREFIXES[..window_count] {
            let extra = if remainder != 0 {
                remainder -= 1;
                1
            } else {
                0
            };
            windows.push((base, (base_budget + extra).max(1)));
        }

        windows
    }

    pub(crate) fn record_tis_info(&mut self, tisn: u32, port: u8, ownership: TisOwnership) {
        if let Some(existing) = self.tis_list.iter_mut().find(|info| info.tisn == tisn) {
            existing.port = port;
            if matches!(ownership, TisOwnership::DriverCreated) {
                existing.ownership = TisOwnership::DriverCreated;
            }
            return;
        }

        self.tis_list.push(TisInfo {
            tisn,
            port,
            ownership,
        });
    }

    /// Build the list of mailbox UID candidates that should be tried for
    /// transport-managed commands.  This is distinct from INIT_HCA's
    /// software VHCA ID and should only carry mailbox header UID values.
    pub(crate) fn uid_candidates(prev_uid: u16, is_vf: bool) -> ([u16; 3], usize) {
        let mut uids = [0u16; 3];
        let mut len = 0usize;

        let mut push_uid = |uid: u16| {
            if !uids[..len].contains(&uid) {
                uids[len] = uid;
                len += 1;
            }
        };

        push_uid(prev_uid);
        if is_vf {
            push_uid(0xFFFF);
            push_uid(0);
        } else {
            // PF mailbox commands should stay in the base namespace (UID 0).
            // If a stale non-zero UID leaked in, try UID 0 as the only fallback.
            push_uid(0);
        }

        (uids, len)
    }

    fn uid_candidates_for_opcode(
        prev_uid: u16,
        is_vf: bool,
        opcode: CmdOpcode,
    ) -> ([u16; 4], usize) {
        let (base, base_len) = Self::uid_candidates(prev_uid, is_vf);
        let mut uids = [0u16; 4];
        let mut len = 0usize;

        let mut push_uid = |uid: u16| {
            if !uids[..len].contains(&uid) {
                uids[len] = uid;
                len += 1;
            }
        };

        if is_vf {
            match opcode {
                // VF の CREATE_EQ は 0xffff が先に通る個体が多い。
                CmdOpcode::CreateEq => push_uid(0xFFFF),
                // VF の CREATE_RQ / CREATE_RMP / CREATE_TIR は UID 0 が先に通りやすい。
                CmdOpcode::CreateRq | CmdOpcode::CreateRmp | CmdOpcode::CreateTir => push_uid(0),
                _ => {}
            }
        }

        for &uid in &base[..base_len] {
            push_uid(uid);
        }

        (uids, len)
    }

    /// Only a completed firmware rejection admits another UID attempt. A
    /// timeout, malformed response, registry failure or delivery error stops
    /// immediately with the command owner retained.
    fn execute_command(
        &mut self,
        opcode: CmdOpcode,
        input: &CmdMailbox,
        in_len: u32,
        out_len: u32,
    ) -> Result<(), crate::error::CommandFailure> {
        let is_vf = self.is_vf();
        let command = self
            .cmd
            .as_mut()
            .ok_or(crate::error::CommandFailure::NotPublished(
                Mlx5Error::DeviceNotReady,
            ))?;
        let previous = command.uid();
        let result = if CmdQueue::opcode_uses_uid(opcode) {
            let (uids, count) = Self::uid_candidates_for_opcode(previous, is_vf, opcode);
            try_uid_candidates(&uids[..count], |uid| {
                command.set_uid(uid);
                command.execute(opcode, input, in_len, &mut self.cmd_output, out_len)
            })
        } else {
            command.execute(opcode, input, in_len, &mut self.cmd_output, out_len)
        };
        command.set_uid(previous);
        result
    }

    pub(crate) fn default_sw_vhca_id(&self) -> u16 {
        let raw = ((self.pci_bus as u16) << 8)
            | ((self.pci_device as u16) << 3)
            | (self.pci_function as u16);
        let masked = raw & 0x3fff;
        if masked == 0 { 1 } else { masked }
    }
}

/// The callback reports CommandFailed only after a known firmware response;
/// side-effecting page supply has its own one-shot publication protocol.
fn try_uid_candidates<T>(
    uids: &[u16],
    mut execute: impl FnMut(u16) -> Result<T, crate::error::CommandFailure>,
) -> Result<T, crate::error::CommandFailure> {
    let mut rejection = CommandFailure::NotPublished(Mlx5Error::NotSupported);
    for &uid in uids {
        match execute(uid) {
            Ok(value) => return Ok(value),
            Err(cause @ CommandFailure::Rejected(_)) => rejection = cause,
            Err(cause) => return Err(cause),
        }
    }
    Err(rejection)
}

#[cfg(test)]
mod underlay_tests {
    use super::*;
    use alloc::collections::VecDeque;

    type Step = (u16, u16, u32, Result<(), CommandFailure>);

    struct Script {
        uid: u16,
        terminal: bool,
        steps: VecDeque<Step>,
    }

    impl Script {
        fn new<const N: usize>(uid: u16, steps: [Step; N]) -> Self {
            Self {
                uid,
                terminal: false,
                steps: steps.into(),
            }
        }
    }

    impl GrantCommand for Script {
        fn idle(&self) -> bool {
            !self.terminal
        }

        fn uid(&self) -> u16 {
            self.uid
        }

        fn select(&mut self, uid: u16) {
            self.uid = uid;
        }

        fn submit(
            &mut self,
            opcode: CmdOpcode,
            input: &CmdMailbox,
            in_len: u32,
            output: &mut CmdMailbox,
            out_len: u32,
        ) -> Result<(), CommandFailure> {
            assert!(self.idle());
            let (op, uid, number, result) =
                self.steps.pop_front().expect("unexpected grant command");
            assert!(CmdQueue::opcode_uses_uid(opcode));
            assert_eq!((opcode as u16, self.uid, out_len), (op, uid, 16));
            // Linux adc218676eef mlx5_ifc_create_qp_out_bits,
            // mlx5_ifc_destroy_qp_in_bits, mlx5_ifc_create_mkey_out_bits and
            // mlx5_ifc_destroy_mkey_in_bits: raw number at bit 72, not op_mod.
            // The same field position holds for mlx5_ifc_alloc_pd_out_bits
            // and mlx5_ifc_dealloc_pd_in_bits, with a 16-byte ALLOC input.
            // Likewise mlx5_ifc_alloc_transport_domain_out_bits and
            // mlx5_ifc_dealloc_transport_domain_in_bits.
            if matches!(op, 0x500 | 0x200 | 0x800 | 0x816) {
                if matches!(op, 0x800 | 0x816) {
                    assert_eq!(in_len, 16);
                    assert_eq!(&input.data[..16], &[0; 16]);
                } else {
                    assert_eq!(in_len, 0x110);
                }
                // Even a rejected command may leave plausible stale output.
                output.data[8..12].copy_from_slice(&number.to_be_bytes());
                output.data[8] = 0xee;
            } else {
                assert!(matches!(op, 0x501 | 0x202 | 0x801 | 0x817));
                assert_eq!(in_len, 16);
                let mut expected = [0u8; 16];
                expected[9..12].copy_from_slice(&number.to_be_bytes()[1..]);
                assert_eq!(&input.data[..16], &expected);
            }
            self.terminal = matches!(result, Err(CommandFailure::OutcomeUnknown(_)));
            result
        }
    }

    #[test]
    fn pd_release_uses_the_owned_number_and_uid_not_the_mkey_selection() {
        for granted in [0, 0x123456, 0xffffff] {
            let mut pd = PdAllocation::default();
            let mut cmd = Script::new(
                7,
                [
                    (0x800, 7, 0xdead, Err(CommandFailure::Rejected(4))),
                    (0x800, 0xffff, granted, Ok(())),
                    (0x801, 0xffff, granted, Ok(())),
                ],
            );
            let mut output = CmdMailbox::zeroed();
            assert_eq!(pd.acquire(&mut cmd, true, &mut output), Ok(granted));
            output.data.fill(0);
            assert_eq!((cmd.uid(), pd.owned_number()), (7, Some(granted)));
            assert!(pd.acquire(&mut cmd, true, &mut output).is_err());
            // CREATE_MKEY may have selected candidate 1 rather than the grant.
            assert!(pd.release(1, true, &mut cmd, &mut output).is_err());
            assert!(pd.release(granted, false, &mut cmd, &mut output).is_err());
            cmd.select(9);
            pd.release(pd.owned_number().unwrap(), true, &mut cmd, &mut output)
                .unwrap();
            assert_eq!((cmd.uid(), pd.owned_number()), (9, None));
            assert!(pd.release(granted, true, &mut cmd, &mut output).is_err());
            assert!(cmd.steps.is_empty());
        }
    }

    #[test]
    fn pd_compatibility_zero_is_not_owned_and_never_overrides_uncertainty() {
        for (last, expected) in [
            (CommandFailure::Rejected(3), Ok(0)),
            (
                CommandFailure::NotPublished(Mlx5Error::InvalidResponse),
                Err(Mlx5Error::InvalidResponse),
            ),
            (
                CommandFailure::OutcomeUnknown(Mlx5Error::CommandTimeout),
                Err(Mlx5Error::CommandTimeout),
            ),
        ] {
            let mut pd = PdAllocation::default();
            let mut cmd = Script::new(
                7,
                [
                    (0x800, 7, 0xdead, Err(CommandFailure::Rejected(4))),
                    (0x800, 0, 0xbeef, Err(last)),
                ],
            );
            let mut output = CmdMailbox::zeroed();
            assert_eq!(pd.acquire(&mut cmd, false, &mut output), expected);
            assert_eq!(matches!(pd, PdAllocation::Compatibility), expected.is_ok());
            assert_eq!((cmd.uid(), pd.owned_number()), (7, None));
            for candidate in [0, 1, 0xbeef] {
                assert!(pd.release(candidate, true, &mut cmd, &mut output).is_err());
            }
            assert!(cmd.steps.is_empty());
        }
        let mut pd = PdAllocation::default();
        let mut cmd = Script::new(0, [(0x800, 0, 0, Err(CommandFailure::Rejected(3)))]);
        assert_eq!(
            pd.acquire(&mut cmd, false, &mut CmdMailbox::zeroed()),
            Err(Mlx5Error::CommandFailed(3))
        );
        assert_eq!(pd.owned_number(), None);
    }

    #[test]
    fn pd_release_only_consumes_the_grant_on_acknowledgement() {
        for failure in [
            CommandFailure::Rejected(3),
            CommandFailure::NotPublished(Mlx5Error::DeviceNotReady),
            CommandFailure::OutcomeUnknown(Mlx5Error::CommandTimeout),
        ] {
            let mut pd = PdAllocation::default();
            let mut cmd = Script::new(7, [(0x800, 7, 42, Ok(())), (0x801, 7, 42, Err(failure))]);
            let mut output = CmdMailbox::zeroed();
            pd.acquire(&mut cmd, false, &mut output).unwrap();
            cmd.select(9);
            assert_eq!(
                pd.release(42, true, &mut cmd, &mut output),
                Err(failure.cause())
            );
            assert_eq!((cmd.uid(), pd.owned_number()), (9, Some(42)));
            if cmd.idle() {
                cmd.steps.push_back((0x801, 7, 42, Ok(())));
                pd.release(42, true, &mut cmd, &mut output).unwrap();
                assert_eq!((cmd.uid(), pd.owned_number()), (9, None));
            } else {
                assert!(pd.release(42, true, &mut cmd, &mut output).is_err());
            }
            assert!(cmd.steps.is_empty());
        }
    }

    #[test]
    fn td_release_requires_the_granted_number_and_allocating_uid() {
        for granted in [0, 0x123456, 0xffffff] {
            let mut td = TdAllocation::default();
            let mut cmd = Script::new(
                7,
                [
                    (0x816, 7, 0xdead, Err(CommandFailure::Rejected(4))),
                    (0x816, 0xffff, granted, Ok(())),
                    (0x817, 0xffff, granted, Ok(())),
                ],
            );
            let mut output = CmdMailbox::zeroed();
            assert_eq!(td.acquire(&mut cmd, true, &mut output), Ok(granted));
            output.data.fill(0);
            assert_eq!((cmd.uid(), td.owned_number()), (7, Some(granted)));
            assert!(td.acquire(&mut cmd, true, &mut output).is_err());
            assert!(
                td.release(granted ^ 1, true, &mut cmd, &mut output)
                    .is_err()
            );
            assert!(td.release(granted, false, &mut cmd, &mut output).is_err());
            cmd.select(9);
            td.release(granted, true, &mut cmd, &mut output).unwrap();
            assert_eq!((cmd.uid(), td.owned_number()), (9, None));
            assert!(td.release(granted, true, &mut cmd, &mut output).is_err());
            assert!(cmd.steps.is_empty());
        }
    }

    #[test]
    fn td_compatibility_requires_only_definitive_rejections_and_grants_no_release() {
        for (last, expected) in [
            (CommandFailure::Rejected(3), Ok(0)),
            (
                CommandFailure::NotPublished(Mlx5Error::InvalidResponse),
                Err(Mlx5Error::InvalidResponse),
            ),
            (
                CommandFailure::OutcomeUnknown(Mlx5Error::CommandTimeout),
                Err(Mlx5Error::CommandTimeout),
            ),
        ] {
            let mut td = TdAllocation::default();
            let mut cmd = Script::new(
                7,
                [
                    (0x816, 7, 0xdead, Err(CommandFailure::Rejected(4))),
                    (0x816, 0, 0xbeef, Err(last)),
                ],
            );
            let mut output = CmdMailbox::zeroed();
            assert_eq!(td.acquire(&mut cmd, false, &mut output), expected);
            assert_eq!(matches!(td, TdAllocation::Compatibility), expected.is_ok());
            assert_eq!((cmd.uid(), td.owned_number()), (7, None));
            assert!(td.release(0, true, &mut cmd, &mut output).is_err());
            assert!(cmd.steps.is_empty());
        }
        let mut td = TdAllocation::default();
        let mut cmd = Script::new(0, [(0x816, 0, 0, Err(CommandFailure::Rejected(3)))]);
        assert_eq!(
            td.acquire(&mut cmd, false, &mut CmdMailbox::zeroed()),
            Err(Mlx5Error::CommandFailed(3))
        );
        assert_eq!(td.owned_number(), None);
    }

    #[test]
    fn td_release_retains_even_a_zero_grant_until_acknowledgement() {
        for failure in [
            CommandFailure::Rejected(3),
            CommandFailure::NotPublished(Mlx5Error::DeviceNotReady),
            CommandFailure::OutcomeUnknown(Mlx5Error::CommandTimeout),
        ] {
            let mut td = TdAllocation::default();
            let mut cmd = Script::new(7, [(0x816, 7, 0, Ok(())), (0x817, 7, 0, Err(failure))]);
            let mut output = CmdMailbox::zeroed();
            td.acquire(&mut cmd, false, &mut output).unwrap();
            cmd.select(9);
            assert_eq!(
                td.release(0, true, &mut cmd, &mut output),
                Err(failure.cause())
            );
            assert_eq!((cmd.uid(), td.owned_number()), (9, Some(0)));
            if cmd.idle() {
                cmd.steps.push_back((0x817, 7, 0, Ok(())));
                td.release(0, true, &mut cmd, &mut output).unwrap();
                assert_eq!((cmd.uid(), td.owned_number()), (9, None));
            } else {
                assert!(td.release(0, true, &mut cmd, &mut output).is_err());
            }
            assert!(cmd.steps.is_empty());
        }
    }

    #[test]
    fn mkey_grant_uses_the_accepted_vf_uid_and_raw_index_after_a_query() {
        for index in [0, 0x123456, 0xffffff] {
            let mut owner = OwnedMkey::default();
            let mut cmd = Script::new(
                7,
                [
                    (0x200, 7, 0xded, Err(CommandFailure::Rejected(3))),
                    (0x200, 0xffff, index, Ok(())),
                    (0x202, 0xffff, index, Ok(())),
                ],
            );
            let mut output = CmdMailbox::zeroed();
            let params = crate::resources::MkeyParams::default();
            let mut input = CmdMailbox::zeroed();
            crate::cmd::res::build_create_mkey_input(&mut input, &params);
            assert_eq!(
                owner.acquire(&mut cmd, true, &input, &mut output, &params),
                Ok((index, index << 8))
            );
            output.data.fill(0x55); // a later diagnostic reuses this storage
            assert_eq!((cmd.uid(), owner.index()), (7, Some(index)));
            assert!(
                owner
                    .acquire(&mut cmd, true, &input, &mut output, &params)
                    .is_err()
            );
            assert!(owner.destroy(index, false, &mut cmd, &mut output).is_err());
            assert!(
                owner
                    .destroy(index ^ 1, true, &mut cmd, &mut output)
                    .is_err()
            );
            assert!(
                owner
                    .admit_fallback(CommandFailure::Rejected(3), true)
                    .is_err()
            );
            cmd.select(9);
            owner.destroy(index, true, &mut cmd, &mut output).unwrap();
            assert_eq!((cmd.uid(), owner.index()), (9, None));
            assert!(owner.destroy(index, true, &mut cmd, &mut output).is_err());
            assert!(cmd.steps.is_empty());
        }
    }

    #[test]
    fn mkey_terminal_diagnostic_cannot_replace_or_retire_the_accepted_grant() {
        let mut owner = OwnedMkey::default();
        let mut cmd = Script::new(7, [(0x200, 7, 0x123456, Ok(()))]);
        let mut output = CmdMailbox::zeroed();
        let input = CmdMailbox::zeroed();
        let params = crate::resources::MkeyParams::default();
        let (index, _) = owner
            .acquire(&mut cmd, true, &input, &mut output, &params)
            .unwrap();
        output.data.fill(0);
        cmd.terminal = true;
        let failure = CommandFailure::OutcomeUnknown(Mlx5Error::CommandTimeout);
        assert!(owner.admit_fallback(failure, cmd.idle()).is_err());
        assert!(owner.destroy(index, true, &mut cmd, &mut output).is_err());
        assert!(
            owner
                .acquire(&mut cmd, true, &input, &mut output, &params)
                .is_err()
        );
        assert_eq!((owner.index(), cmd.uid()), (Some(0x123456), 7));
        assert!(cmd.steps.is_empty());
    }

    #[test]
    fn mkey_failed_create_does_not_own_a_stale_or_reserved_key() {
        for failure in [
            CommandFailure::Rejected(3),
            CommandFailure::NotPublished(Mlx5Error::DeviceNotReady),
            CommandFailure::OutcomeUnknown(Mlx5Error::CommandTimeout),
        ] {
            let mut owner = OwnedMkey::default();
            let mut cmd = Script::new(0, [(0x200, 0, 0x123456, Err(failure))]);
            let mut output = CmdMailbox::zeroed();
            assert_eq!(
                owner.acquire(
                    &mut cmd,
                    false,
                    &CmdMailbox::zeroed(),
                    &mut output,
                    &Default::default()
                ),
                Err(failure)
            );
            assert_eq!(owner.index(), None);
            assert_eq!(
                owner.admit_fallback(failure, cmd.idle()).is_ok(),
                matches!(failure, CommandFailure::Rejected(_))
            );
            assert!(
                owner
                    .admit_fallback(CommandFailure::Rejected(3), false)
                    .is_err()
            );
            assert!(
                owner
                    .destroy(0x123456, true, &mut cmd, &mut output)
                    .is_err()
            );
            assert!(cmd.steps.is_empty());
        }
    }

    #[test]
    fn mkey_failed_destroy_keeps_the_exact_owner_without_uid_fallback() {
        for failure in [
            CommandFailure::Rejected(3),
            CommandFailure::NotPublished(Mlx5Error::DeviceNotReady),
            CommandFailure::OutcomeUnknown(Mlx5Error::CommandTimeout),
        ] {
            let mut owner = OwnedMkey::default();
            let mut cmd = Script::new(
                7,
                [
                    (0x200, 7, 0x123456, Ok(())),
                    (0x202, 7, 0x123456, Err(failure)),
                ],
            );
            let mut output = CmdMailbox::zeroed();
            let (index, _) = owner
                .acquire(
                    &mut cmd,
                    false,
                    &CmdMailbox::zeroed(),
                    &mut output,
                    &Default::default(),
                )
                .unwrap();
            cmd.select(9);
            assert_eq!(
                owner.destroy(index, true, &mut cmd, &mut output),
                Err(failure.cause())
            );
            assert_eq!((cmd.uid(), owner.index()), (9, Some(0x123456)));
            if cmd.idle() {
                cmd.steps.push_back((0x202, 7, index, Ok(())));
                owner.destroy(index, true, &mut cmd, &mut output).unwrap();
                assert_eq!((cmd.uid(), owner.index()), (9, None));
            } else {
                assert!(owner.destroy(index, true, &mut cmd, &mut output).is_err());
            }
            assert!(cmd.steps.is_empty());
        }
    }

    #[test]
    fn underlay_qp_records_the_accepted_uid_and_includes_number_zero() {
        for number in [0, 0xabcdef] {
            let mut qp = UnderlayQp::default();
            let mut cmd = Script::new(
                7,
                [
                    (0x500, 7, 0xdead, Err(CommandFailure::Rejected(3))),
                    (0x500, 0, number, Ok(())),
                    (0x501, 0, number, Ok(())),
                ],
            );
            let input = CmdMailbox::zeroed();
            let mut output = CmdMailbox::zeroed();
            assert_eq!(qp.acquire(&mut cmd, false, &input, &mut output), Ok(number));
            assert_eq!((cmd.uid(), qp.number()), (7, Some(number)));
            assert!(qp.acquire(&mut cmd, false, &input, &mut output).is_err());
            assert!(qp.destroy(number ^ 1, &mut cmd, &mut output).is_err());
            assert_eq!(qp.destroy(number, &mut cmd, &mut output), Ok(()));
            assert_eq!((cmd.uid(), qp.number()), (7, None));
            assert!(qp.destroy(number, &mut cmd, &mut output).is_err());
            assert!(cmd.steps.is_empty());
        }
    }

    #[test]
    fn underlay_qp_failed_create_never_adopts_stale_output() {
        for (uid, failure) in [
            (0, CommandFailure::Rejected(3)),
            (7, CommandFailure::NotPublished(Mlx5Error::DeviceNotReady)),
            (7, CommandFailure::OutcomeUnknown(Mlx5Error::CommandTimeout)),
        ] {
            let mut cmd = Script::new(uid, [(0x500, uid, 0xabcdef, Err(failure))]);
            let mut qp = UnderlayQp::default();
            let mut output = CmdMailbox::zeroed();
            assert_eq!(
                qp.acquire(&mut cmd, false, &CmdMailbox::zeroed(), &mut output),
                Err(failure)
            );
            assert_eq!((qp.number(), cmd.uid()), (None, uid));
            assert!(qp.destroy(0xabcdef, &mut cmd, &mut output).is_err());
            assert_eq!(
                qp.admit_pf_fallback(failure.cause(), cmd.idle()).is_ok(),
                matches!(failure, CommandFailure::Rejected(_))
            );
            assert!(cmd.steps.is_empty());
        }
    }

    #[test]
    fn underlay_tis_uncertainty_never_releases_its_qp() {
        for failure in [
            CommandFailure::NotPublished(Mlx5Error::DeviceNotReady),
            CommandFailure::OutcomeUnknown(Mlx5Error::CommandTimeout),
        ] {
            let mut cmd = Script::new(7, [(0x500, 7, 9, Ok(()))]);
            let mut qp = UnderlayQp::default();
            let mut output = CmdMailbox::zeroed();
            qp.acquire(&mut cmd, false, &CmdMailbox::zeroed(), &mut output)
                .unwrap();
            let result =
                on_underlay_tis_rejection(failure, || qp.destroy(9, &mut cmd, &mut output));
            assert_eq!(result, Err(failure.cause()));
            assert_eq!(qp.number(), Some(9));
            assert!(qp.admit_pf_fallback(failure.cause(), cmd.idle()).is_err());
            assert!(cmd.steps.is_empty());
        }
    }

    #[test]
    fn underlay_qp_failed_release_retains_owner_and_blocks_fallback() {
        for failure in [
            CommandFailure::Rejected(3),
            CommandFailure::NotPublished(Mlx5Error::DeviceNotReady),
            CommandFailure::OutcomeUnknown(Mlx5Error::CommandTimeout),
        ] {
            let mut cmd = Script::new(
                7,
                [
                    (0x500, 7, 0xabcdef, Ok(())),
                    (0x501, 7, 0xabcdef, Err(failure)),
                ],
            );
            let mut qp = UnderlayQp::default();
            let mut output = CmdMailbox::zeroed();
            let number = qp
                .acquire(&mut cmd, false, &CmdMailbox::zeroed(), &mut output)
                .unwrap();
            cmd.select(9);
            let result = on_underlay_tis_rejection(CommandFailure::Rejected(3), || {
                qp.destroy(number, &mut cmd, &mut output)
            });
            assert_eq!(result, Err(failure.cause()));
            assert_eq!((cmd.uid(), qp.number()), (9, Some(0xabcdef)));
            assert!(
                qp.admit_pf_fallback(Mlx5Error::CommandFailed(3), cmd.idle())
                    .is_err()
            );
            if !cmd.idle() {
                assert!(qp.destroy(number, &mut cmd, &mut output).is_err());
            } else {
                cmd.steps.push_back((0x501, 7, number, Ok(())));
                qp.destroy(number, &mut cmd, &mut output).unwrap();
                assert_eq!((cmd.uid(), qp.number()), (9, None));
                assert!(
                    qp.admit_pf_fallback(Mlx5Error::CommandFailed(3), cmd.idle())
                        .is_ok()
                );
            }
            assert!(cmd.steps.is_empty());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uid_rejection_can_advance_but_uncertain_outcome_cannot() {
        let mut seen = Vec::new();
        let chosen = try_uid_candidates(&[0x1234, 0xffff, 0], |uid| {
            seen.push(uid);
            if uid == 0xffff {
                Ok(uid)
            } else {
                Err(crate::error::CommandFailure::Rejected(3))
            }
        })
        .unwrap();
        assert_eq!(chosen, 0xffff);
        assert_eq!(seen, [0x1234, 0xffff]);
        for failure in [
            Mlx5Error::CommandTimeout,
            Mlx5Error::InvalidResponse,
            Mlx5Error::CommandDelivery(3),
            Mlx5Error::DeviceNotReady,
        ] {
            let mut attempts = 0;
            let result: Result<(), crate::error::CommandFailure> =
                try_uid_candidates(&[0x1234, 0xffff, 0], |_| {
                    attempts += 1;
                    Err(crate::error::CommandFailure::OutcomeUnknown(failure))
                });
            assert_eq!(
                result,
                Err(crate::error::CommandFailure::OutcomeUnknown(failure))
            );
            assert_eq!(attempts, 1);
        }
    }

    #[test]
    fn uid_candidates_preserve_vf_command_selection_and_pf_scope() {
        let (uids, count) = Mlx5Device::uid_candidates(0x1234, false);
        assert_eq!(&uids[..count], [0x1234, 0]);
        let (uids, count) = Mlx5Device::uid_candidates(0, false);
        assert_eq!(&uids[..count], [0]);
        let (uids, count) =
            Mlx5Device::uid_candidates_for_opcode(0x1234, true, CmdOpcode::CreateEq);
        assert_eq!(&uids[..count], [0xffff, 0x1234, 0]);
    }
}
