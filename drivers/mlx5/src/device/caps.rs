// ============================================================================
// drivers/mlx5/src/device/caps.rs - MLX5 Device Capabilities
// ============================================================================

use crate::cmd::CmdMailbox;
use crate::cmd::hca::{self, HcaCapQuery};
use crate::defs::{CmdOpcode, ConnectXVariant, HcaCaps};
use crate::device::Mlx5Device;
use crate::error::{Mlx5Error, Mlx5Result};

const HCA_CAP_CMD_LEN: u32 = 16 + 4096;
const HCA_CAP_PAYLOAD_LEN: usize = 4096;
const HCA_CAP_PAGE_LEN: usize = 256;
const MLX5_ATOMIC_REQ_MODE_HOST_ENDIANNESS: u8 = 0x1;

fn should_refine_to_vf(device_id: u16, is_ecpf: bool, caps: &HcaCaps, current_is_vf: bool) -> bool {
    if is_ecpf || caps.vhca_id == 0 || current_is_vf {
        return false;
    }

    // PF multi-function parts can expose a non-zero VHCA ID per function while
    // still requiring PF mailbox semantics (UID 0). Keep the device-id based
    // PF/VF classification authoritative unless the PCI ID is explicitly VF-only.
    ConnectXVariant::is_vf_device_id(device_id)
}

fn checked_pow2(field: &str, shift: u32) -> u32 {
    1u32.checked_shl(shift).unwrap_or_else(|| {
        log::warn!(
            target: "mlx5",
            "Ignoring out-of-range {} shift {} from QUERY_HCA_CAP",
            field,
            shift
        );
        0
    })
}

fn read_page_dword(page: &[u8; HCA_CAP_PAGE_LEN], index: usize) -> u32 {
    let off = index * 4;
    u32::from_be_bytes([page[off], page[off + 1], page[off + 2], page[off + 3]])
}

fn log_hca_cap_page(label: &str, page: &[u8; HCA_CAP_PAGE_LEN]) {
    if !cfg!(feature = "debug_mlx5_cmd") {
        return;
    }
    let view = crate::structs::caps::HcaCapLayout::new(page);
    log::info!(
        target: "mlx5",
        "[mlx5-diag] {} dw00={:#010x} dw01={:#010x} dw06={:#010x} dw07={:#010x} dw08={:#010x} dw13={:#010x} dw16={:#010x} dw27={:#010x} dw31={:#010x} dw36={:#010x} dw48={:#010x}",
        label,
        read_page_dword(page, 0),
        read_page_dword(page, 1),
        read_page_dword(page, 6),
        read_page_dword(page, 7),
        read_page_dword(page, 8),
        read_page_dword(page, 13),
        read_page_dword(page, 16),
        read_page_dword(page, 27),
        read_page_dword(page, 31),
        read_page_dword(page, 36),
        read_page_dword(page, 48),
    );
    log::info!(
        target: "mlx5",
        "[mlx5-diag] {} fields: hca_cap_2={} vhca_id={:#x} num_ports={} log_max_qp_sz={} log_max_cq_sz={} log_max_eq_sz={} log_max_cq={} log_max_eq={} log_max_mkey={} log_max_rq={} log_max_sq={} log_max_tir={} log_max_tis={} log_max_tis_per_sq={} log_max_td={} driver_version={} mkey_by_name={} vhca_state={} num_vhca_ports={} sw_owner_id={}",
        label,
        view.hca_cap_2(),
        view.vhca_id(),
        view.num_ports(),
        view.log_max_qp_sz(),
        view.log_max_cq_sz(),
        view.log_max_eq_sz(),
        view.log_max_cq(),
        view.log_max_eq(),
        view.log_max_mkey(),
        view.log_max_rq(),
        view.log_max_sq(),
        view.log_max_tir(),
        view.log_max_tis(),
        view.log_max_tis_per_sq(),
        view.log_max_transport_domain(),
        view.driver_version(),
        view.mkey_by_name(),
        view.vhca_state(),
        view.num_vhca_ports(),
        view.sw_owner_id(),
    );
    log::info!(
        target: "mlx5",
        "[mlx5-diag] {} feature bits: eth_net_offloads={} roce={} atomic={} pg={} port_selection_cap={} roce_rw_supported={}",
        label,
        view.eth_net_offloads(),
        view.roce(),
        view.atomic(),
        view.pg(),
        view.port_selection_cap(),
        view.roce_rw_supported(),
    );
    log::info!(
        target: "mlx5",
        "[mlx5-diag] {} ts: sq_ts_format={} rq_ts_format={}",
        label,
        view.sq_ts_format(),
        view.rq_ts_format(),
    );
}

impl Mlx5Device {
    unsafe fn query_hca_cap_page(
        &mut self,
        cap_type: u16,
        mode: HcaCapQuery,
    ) -> Mlx5Result<[u8; HCA_CAP_PAGE_LEN]> {
        self.cmd.as_ref().ok_or(Mlx5Error::DeviceNotReady)?;
        let mut command_input = CmdMailbox::zeroed();
        let in_mbox = &mut command_input;

        hca::build_query_hca_cap_input(in_mbox, cap_type, mode);
        self.execute_command(CmdOpcode::QueryHcaCap, in_mbox, 16, HCA_CAP_CMD_LEN)?;

        let out_mbox = &*self.cmd_output;
        let mut page = [0u8; HCA_CAP_PAGE_LEN];
        page.copy_from_slice(&out_mbox.data[0x10..0x10 + HCA_CAP_PAGE_LEN]);
        Ok(page)
    }

    unsafe fn set_hca_cap_page(&mut self, cap_type: u16, payload: &[u8]) -> Mlx5Result<()> {
        self.cmd.as_ref().ok_or(Mlx5Error::DeviceNotReady)?;
        let mut command_input = CmdMailbox::zeroed();
        let in_mbox = &mut command_input;

        *in_mbox = CmdMailbox::zeroed();
        crate::cmd::hca::build_set_hca_cap_input(in_mbox, cap_type, payload);
        self.execute_command(CmdOpcode::SetHcaCap, in_mbox, HCA_CAP_CMD_LEN, 16)
            .map_err(crate::error::CommandFailure::cause)
    }

    /// HCA Capabilities の照会と設定
    /// # Errors
    ///
    /// Returns an error if the request is invalid or the required device state cannot be read.
    pub unsafe fn query_and_set_hca_cap(&mut self) -> Mlx5Result<()> {
        log::info!(target: "mlx5", "Querying HCA Capabilities...");
        // A post-INIT_HCA refresh is best effort. Even an early GENERAL
        // failure must not carry pre-INIT checksum permission into new SQs.
        Self::update_ethernet_caps(self.hca_caps.as_mut(), None);
        let general = self.query_hca_cap_page(hca::MLX5_CAP_GENERAL, HcaCapQuery::Current)?;
        let general_max = self.query_hca_cap_page(hca::MLX5_CAP_GENERAL, HcaCapQuery::Maximum)?;
        let cap_view = crate::structs::caps::HcaCapLayout::new(&general);
        let max_view = crate::structs::caps::HcaCapLayout::new(&general_max);
        // GENERAL.eth_net_offloads advertises the page, not checksum support.
        // Leave csum_cap at its disabled default until Ethernet Current succeeds.
        let mut caps = HcaCaps::default();

        log_hca_cap_page("QUERY_HCA_CAP(CUR)", &general);
        log_hca_cap_page("QUERY_HCA_CAP(MAX)", &general_max);

        caps.max_cq = checked_pow2("log_max_cq", max_view.log_max_cq());
        caps.max_sq = checked_pow2("log_max_sq", max_view.log_max_sq());
        caps.max_rq = checked_pow2("log_max_rq", max_view.log_max_rq());
        caps.max_eq = checked_pow2("log_max_eq", max_view.log_max_eq()).max(1);
        caps.max_mkey = checked_pow2("log_max_mkey", max_view.log_max_mkey()).max(1);
        caps.max_msix = caps.max_eq;
        caps.max_mtu = crate::defs::MLX5_MAX_MTU;
        caps.num_ports = cap_view
            .num_ports()
            .clamp(1, crate::defs::MLX5_MAX_PORTS as u32) as u8;
        caps.hca_cap_2 = cap_view.hca_cap_2();
        caps.log_max_cq_sz = max_view.log_max_cq_sz() as u8;
        caps.log_max_sq_sz = max_view.log_max_qp_sz() as u8;
        caps.log_max_rq_sz = max_view.log_max_qp_sz() as u8;
        caps.log_max_tir = max_view.log_max_tir() as u8;
        caps.log_max_tis = max_view.log_max_tis() as u8;
        caps.log_max_tis_per_sq = max_view.log_max_tis_per_sq() as u8;
        caps.log_max_transport_domain = max_view.log_max_transport_domain() as u8;
        caps.log_max_eq_sz = max_view.log_max_eq_sz() as u8;
        caps.driver_version_cap = cap_view.driver_version();
        caps.vhca_state_cap = cap_view.vhca_state();
        caps.vport_group_manager = cap_view.vport_group_manager();
        caps.cqe_compression = cap_view.cqe_compression();
        caps.mkey_by_name = cap_view.mkey_by_name();
        caps.roce = cap_view.roce();
        caps.roce_rw_supported = cap_view.roce_rw_supported();
        caps.atomic_cap = cap_view.atomic();
        caps.pg_cap = cap_view.pg();
        caps.port_selection_cap = cap_view.port_selection_cap();
        caps.sq_ts_format = cap_view.sq_ts_format() as u8;
        caps.rq_ts_format = cap_view.rq_ts_format() as u8;
        caps.vhca_id = cap_view.vhca_id() as u16;
        caps.eswitch_manager = cap_view.eswitch_manager();
        caps.num_vhca_ports = cap_view.num_vhca_ports() as u16;
        caps.sw_owner_id_cap = cap_view.sw_owner_id();
        caps.max_sge = max_view
            .max_sgl_for_optimized_performance()
            .min(u8::MAX as u32) as u8;
        caps.relaxed_ordering_write = cap_view.relaxed_ordering_write();
        caps.relaxed_ordering_read = cap_view.relaxed_ordering_read();
        caps.relaxed_ordering_read_pci_enabled = cap_view.relaxed_ordering_read_pci_enabled();

        if !crate::defs::ConnectXVariant::is_vf_device_id(self.device_id)
            && (caps.max_sq <= 1 || caps.max_rq <= 1)
        {
            log::warn!(
                target: "mlx5",
                "Suspicious PF queue capability decode: device_id={:#x} vhca_id={:#x} max_sq={} max_rq={} cur_log_max_sq={} max_log_max_sq={} cur_log_max_rq={} max_log_max_rq={} cur_log_max_qp_sz={} max_log_max_qp_sz={} cur_log_max_tis={} max_log_max_tis={} cur_log_max_tis_per_sq={} max_log_max_tis_per_sq={} cur_log_max_td={} max_log_max_td={}",
                self.device_id,
                cap_view.vhca_id(),
                caps.max_sq,
                caps.max_rq,
                cap_view.log_max_sq(),
                max_view.log_max_sq(),
                cap_view.log_max_rq(),
                max_view.log_max_rq(),
                cap_view.log_max_qp_sz(),
                max_view.log_max_qp_sz(),
                cap_view.log_max_tis(),
                max_view.log_max_tis(),
                cap_view.log_max_tis_per_sq(),
                max_view.log_max_tis_per_sq(),
                cap_view.log_max_transport_domain(),
                max_view.log_max_transport_domain()
            );
        }

        if caps.hca_cap_2 {
            match self.query_hca_cap_page(hca::MLX5_CAP_GENERAL_2, HcaCapQuery::Maximum) {
                Ok(general_2_max) => {
                    let general_2_view = crate::structs::caps::HcaCap2Layout::new(&general_2_max);
                    caps.sw_vhca_id_valid_cap = general_2_view.sw_vhca_id_valid();
                }
                Err(err) => {
                    log::warn!(
                        target: "mlx5",
                        "QUERY_HCA_CAP(GENERAL_2 MAX) failed: {:?}",
                        err
                    );
                }
            }
        }

        log::info!(
            target: "mlx5",
            "HCA Caps: ports={}, max_cq={}, max_sq={}, max_rq={}, max_eq={}, max_mkey={}, hw_vhca_id={:#x}, general_2={}, sw_owner_id={}, driver_version={}, sw_vhca_id_valid={}, mkey_by_name={}, roce={}, roce_rw_supported={}, ro_write={}, ro_read={}, ro_read_pci={}, atomic={}, pg={}, port_selection_cap={}, sq_ts_format={}, rq_ts_format={}, wqe_inline_mode={}, log_max_tir={}, log_max_tis={}, log_max_tis_per_sq={}, log_max_td={}",
            caps.num_ports,
            caps.max_cq,
            caps.max_sq,
            caps.max_rq,
            caps.max_eq,
            caps.max_mkey,
            caps.vhca_id,
            caps.hca_cap_2,
            caps.sw_owner_id_cap,
            caps.driver_version_cap,
            caps.sw_vhca_id_valid_cap,
            caps.mkey_by_name,
            caps.roce,
            caps.roce_rw_supported,
            caps.relaxed_ordering_write,
            caps.relaxed_ordering_read,
            caps.relaxed_ordering_read_pci_enabled,
            caps.atomic_cap,
            caps.pg_cap,
            caps.port_selection_cap,
            caps.sq_ts_format,
            caps.rq_ts_format,
            caps.wqe_inline_mode,
            caps.log_max_tir,
            caps.log_max_tis,
            caps.log_max_tis_per_sq,
            caps.log_max_transport_domain,
        );

        // vhca_id が 0 以外であれば VF (または SF) と判定を補正する
        // ただし ECPF の場合は vhca_id が 0 以外でも PF 的な振る舞いをする場合があるため考慮が必要
        if should_refine_to_vf(self.device_id, self.is_ecpf, &caps, self.is_vf) {
            log::info!(target: "mlx5", "Device refined as VF based on vhca_id {:#x}", caps.vhca_id);
            self.is_vf = true;
        } else if caps.vhca_id != 0 && !self.is_ecpf && !self.is_vf {
            log::info!(
                target: "mlx5",
                "Keeping PF classification despite vhca_id {:#x} because device-id {:#x} is PF-class",
                caps.vhca_id,
                self.device_id
            );
        } else if caps.vport_group_manager && self.is_vf {
            log::warn!(target: "mlx5", "Device was marked as VF but has vport_group_manager; treating as PF");
            self.is_vf = false;
        }

        self.hca_caps = Some(caps);
        self.state = crate::device::DeviceState::CapsQueried;
        Ok(())
    }

    /// ETHERNET_OFFLOADS ケーパビリティの照会
    /// # Errors
    ///
    /// Returns an error if the request is invalid or the required device state cannot be read.
    pub unsafe fn query_hca_cap_ethernet(&mut self) -> Mlx5Result<()> {
        Self::update_ethernet_caps(self.hca_caps.as_mut(), None);
        self.cmd.as_ref().ok_or(Mlx5Error::DeviceNotReady)?;
        let mut command_input = CmdMailbox::zeroed();
        let in_mbox = &mut command_input;

        log::info!(target: "mlx5", "Querying ETHERNET_OFFLOADS Capabilities...");
        hca::build_query_hca_cap_input(
            in_mbox,
            hca::MLX5_CAP_ETHERNET_OFFLOADS,
            HcaCapQuery::Current,
        );
        self.execute_command(CmdOpcode::QueryHcaCap, in_mbox, 16, HCA_CAP_CMD_LEN)?;

        Self::update_ethernet_caps(self.hca_caps.as_mut(), Some(&self.cmd_output));
        Ok(())
    }

    fn update_ethernet_caps(caps: Option<&mut HcaCaps>, current: Option<&CmdMailbox>) {
        let Some(out_mbox) = current else {
            // Invalidate only checksum admission. Other cached limits retain
            // their existing fallback policy if a refresh cannot complete.
            if let Some(caps) = caps {
                caps.csum_cap = false;
            }
            return;
        };
        let cap_view = crate::structs::caps::EthOffloadsCapLayout::new(&out_mbox.data[0x10..]);
        let rss_en = cap_view.rss_ind_tbl_cap() != 0;
        let lro_en = cap_view.lro_cap();
        let csum_cap = cap_view.csum_cap();
        let wqe_inline_mode = cap_view.wqe_inline_mode();
        log::info!(
            target: "mlx5",
            "Ethernet Caps: csum={} rss={} lro={} wqe_inline_mode={} reg_umr_sq={}",
            csum_cap,
            rss_en,
            lro_en,
            wqe_inline_mode,
            cap_view.reg_umr_sq(),
        );

        if let Some(caps) = caps {
            caps.rss_en = rss_en;
            caps.lro_en = lro_en;
            caps.csum_cap = csum_cap;
            caps.wqe_inline_mode = wqe_inline_mode;
        }
    }

    /// HCA Capabilities (MAX) の照会
    /// # Errors
    ///
    /// Returns an error if the request is invalid or the required device state cannot be read.
    pub unsafe fn query_hca_cap_max(&mut self) -> Mlx5Result<()> {
        log::info!(target: "mlx5", "Querying HCA Capabilities (MAX)...");
        let general = self.query_hca_cap_page(hca::MLX5_CAP_GENERAL, HcaCapQuery::Maximum)?;
        let cap_view = crate::structs::caps::HcaCapLayout::new(&general);

        log_hca_cap_page("QUERY_HCA_CAP(MAX,standalone)", &general);

        log::info!(
            target: "mlx5",
            "HCA Max Limits: max_cq={}, max_sq={}, max_rq={}, max_eq={}, max_mkey={}",
            checked_pow2("log_max_cq(max)", cap_view.log_max_cq()),
            checked_pow2("log_max_sq(max)", cap_view.log_max_sq()),
            checked_pow2("log_max_rq(max)", cap_view.log_max_rq()),
            checked_pow2("log_max_eq(max)", cap_view.log_max_eq()),
            checked_pow2("log_max_mkey(max)", cap_view.log_max_mkey()),
        );

        Ok(())
    }

    /// ドライバの起動時に必要な全 HCA Capability を一気に取得
    /// # Errors
    ///
    /// Returns an error if the request is invalid or the required device state cannot be read.
    pub unsafe fn query_all_caps(&mut self) -> Mlx5Result<()> {
        self.query_and_set_hca_cap()?;
        if let Err(err) = self.query_hca_cap_max() {
            log::warn!(
                target: "mlx5",
                "QUERY_HCA_CAP(MAX) failed during bootstrap: {:?}; continuing with current caps only",
                err
            );
        }
        self.query_hca_cap_ethernet()?;
        // A later FLOW_TABLE failure does not undo a current Ethernet reply.
        self.query_hca_cap_flow_table()
    }

    /// HCA Capabilities を設定 (SET_HCA_CAP)
    /// # Errors
    ///
    /// Returns an error if the requested state transition is invalid or rejected by the device.
    pub unsafe fn set_hca_cap_general(&mut self) -> Mlx5Result<()> {
        log::info!(target: "mlx5", "Querying current HCA Capabilities for modification...");
        let general = self.query_hca_cap_page(hca::MLX5_CAP_GENERAL, HcaCapQuery::Current)?;
        let general_max = self.query_hca_cap_page(hca::MLX5_CAP_GENERAL, HcaCapQuery::Maximum)?;
        let general_view = crate::structs::caps::HcaCapLayout::new(&general);
        let general_max_view = crate::structs::caps::HcaCapLayout::new(&general_max);
        let mut caps_payload = [0u8; HCA_CAP_PAYLOAD_LEN];
        caps_payload[..HCA_CAP_PAGE_LEN].copy_from_slice(&general);

        {
            let mut cap_view =
                crate::structs::caps::HcaCapLayoutMut::new(&mut caps_payload[..HCA_CAP_PAGE_LEN]);
            cap_view.set_log_uar_page_sz(0);
            if cap_view.cmdif_checksum() != 0 {
                cap_view.set_cmdif_checksum(0);
            }
            if general_max_view.abs_native_port_num() {
                cap_view.set_abs_native_port_num(true);
            }
            if general_max_view.release_all_pages() {
                cap_view.set_release_all_pages(true);
            }
            if general_max_view.mkey_by_name() {
                cap_view.set_mkey_by_name(true);
            }
            if general_view.roce_rw_supported() && general_max_view.roce() {
                cap_view.set_roce(general_view.roce());
            }
            if general_max_view.vhca_state() {
                cap_view.set_vhca_state(true);
                cap_view.set_event_on_vhca_state_allocated(true);
                cap_view.set_event_on_vhca_state_active(true);
                cap_view.set_event_on_vhca_state_in_use(true);
                cap_view.set_event_on_vhca_state_teardown_request(true);
            }
        }

        log::info!(target: "mlx5", "Setting modified HCA Capabilities...");
        self.set_hca_cap_page(crate::cmd::hca::MLX5_CAP_GENERAL, &caps_payload)
    }

    /// # Errors
    ///
    /// Returns an error if the requested state transition is invalid or rejected by the device.
    pub unsafe fn set_hca_cap_roce(&mut self) -> Mlx5Result<()> {
        let general = self.query_hca_cap_page(hca::MLX5_CAP_GENERAL, HcaCapQuery::Current)?;
        let general_max = self.query_hca_cap_page(hca::MLX5_CAP_GENERAL, HcaCapQuery::Maximum)?;
        let general_view = crate::structs::caps::HcaCapLayout::new(&general);
        let general_max_view = crate::structs::caps::HcaCapLayout::new(&general_max);

        if !general_view.roce() || !general_max_view.roce() {
            return Ok(());
        }

        let roce_cur = self.query_hca_cap_page(hca::MLX5_CAP_ROCE, HcaCapQuery::Current)?;
        let roce_max = self.query_hca_cap_page(hca::MLX5_CAP_ROCE, HcaCapQuery::Maximum)?;
        let roce_cur_view = crate::structs::caps::RoceCapLayout::new(&roce_cur);
        let roce_max_view = crate::structs::caps::RoceCapLayout::new(&roce_max);

        if roce_cur_view.sw_r_roce_src_udp_port() || !roce_max_view.sw_r_roce_src_udp_port() {
            return Ok(());
        }

        let mut caps_payload = [0u8; HCA_CAP_PAYLOAD_LEN];
        caps_payload[..HCA_CAP_PAGE_LEN].copy_from_slice(&roce_cur);
        {
            let mut cap_view =
                crate::structs::caps::RoceCapLayoutMut::new(&mut caps_payload[..HCA_CAP_PAGE_LEN]);
            cap_view.set_sw_r_roce_src_udp_port(true);
            if roce_max_view.qp_ooo_transmit_default() {
                cap_view.set_qp_ooo_transmit_default(true);
            }
        }

        log::info!(
            target: "mlx5",
            "Setting RoCE HCA Capabilities (sw_r_roce_src_udp_port=1 qp_ooo_transmit_default={})...",
            roce_max_view.qp_ooo_transmit_default()
        );
        self.set_hca_cap_page(crate::cmd::hca::MLX5_CAP_ROCE, &caps_payload)
    }

    /// # Errors
    ///
    /// Returns an error if the requested state transition is invalid or rejected by the device.
    pub unsafe fn set_hca_cap_atomic(&mut self) -> Mlx5Result<()> {
        let general = self.query_hca_cap_page(hca::MLX5_CAP_GENERAL, HcaCapQuery::Current)?;
        let general_view = crate::structs::caps::HcaCapLayout::new(&general);
        if !general_view.atomic() {
            return Ok(());
        }

        let atomic = self.query_hca_cap_page(hca::MLX5_CAP_ATOMIC, HcaCapQuery::Current)?;
        let atomic_view = crate::structs::caps::AtomicCapLayout::new(&atomic);
        if !atomic_view.supported_atomic_req_8b_endianness_mode_1()
            || atomic_view.atomic_req_8b_endianness_mode() == MLX5_ATOMIC_REQ_MODE_HOST_ENDIANNESS
        {
            return Ok(());
        }

        let mut caps_payload = [0u8; HCA_CAP_PAYLOAD_LEN];
        caps_payload[..HCA_CAP_PAGE_LEN].copy_from_slice(&atomic);
        {
            let mut cap_view = crate::structs::caps::AtomicCapLayoutMut::new(
                &mut caps_payload[..HCA_CAP_PAGE_LEN],
            );
            cap_view.set_atomic_req_8b_endianness_mode(MLX5_ATOMIC_REQ_MODE_HOST_ENDIANNESS);
        }

        log::info!(
            target: "mlx5",
            "Setting ATOMIC HCA Capabilities (atomic_req_8B_endianness_mode=host)..."
        );
        self.set_hca_cap_page(crate::cmd::hca::MLX5_CAP_ATOMIC, &caps_payload)
    }

    /// # Errors
    ///
    /// Returns an error if the requested state transition is invalid or rejected by the device.
    pub unsafe fn set_hca_cap_odp(&mut self) -> Mlx5Result<()> {
        let general = self.query_hca_cap_page(hca::MLX5_CAP_GENERAL, HcaCapQuery::Current)?;
        let general_view = crate::structs::caps::HcaCapLayout::new(&general);
        if !general_view.pg() {
            return Ok(());
        }

        let odp = self.query_hca_cap_page(hca::MLX5_CAP_ODP, HcaCapQuery::Current)?;
        let odp_max = self.query_hca_cap_page(hca::MLX5_CAP_ODP, HcaCapQuery::Maximum)?;
        let odp_max_view = crate::structs::caps::OdpCapLayout::new(&odp_max);
        let mut caps_payload = [0u8; HCA_CAP_PAYLOAD_LEN];
        caps_payload[..HCA_CAP_PAGE_LEN].copy_from_slice(&odp);

        let mut do_set = false;
        let mut mem_page_fault = false;
        {
            let mut cap_view =
                crate::structs::caps::OdpCapLayoutMut::new(&mut caps_payload[..HCA_CAP_PAGE_LEN]);

            if odp_max_view.mem_page_fault() && odp_max_view.memory_page_fault_page_prefetch() {
                cap_view.set_mem_page_fault(true);
                mem_page_fault = true;
                do_set = true;
            } else {
                if odp_max_view.transport_ud_srq_receive() {
                    cap_view.set_transport_ud_srq_receive(true);
                    do_set = true;
                }
                if odp_max_view.transport_rc_srq_receive() {
                    cap_view.set_transport_rc_srq_receive(true);
                    do_set = true;
                }
                if odp_max_view.transport_xrc_srq_receive() {
                    cap_view.set_transport_xrc_srq_receive(true);
                    do_set = true;
                }
                if odp_max_view.transport_xrc_send() {
                    cap_view.set_transport_xrc_send(true);
                    do_set = true;
                }
                if odp_max_view.transport_xrc_receive() {
                    cap_view.set_transport_xrc_receive(true);
                    do_set = true;
                }
                if odp_max_view.transport_xrc_write() {
                    cap_view.set_transport_xrc_write(true);
                    do_set = true;
                }
                if odp_max_view.transport_xrc_read() {
                    cap_view.set_transport_xrc_read(true);
                    do_set = true;
                }
                if odp_max_view.transport_xrc_atomic() {
                    cap_view.set_transport_xrc_atomic(true);
                    do_set = true;
                }
                if odp_max_view.transport_dc_srq_receive() {
                    cap_view.set_transport_dc_srq_receive(true);
                    do_set = true;
                }
                if odp_max_view.transport_dc_send() {
                    cap_view.set_transport_dc_send(true);
                    do_set = true;
                }
                if odp_max_view.transport_dc_receive() {
                    cap_view.set_transport_dc_receive(true);
                    do_set = true;
                }
                if odp_max_view.transport_dc_write() {
                    cap_view.set_transport_dc_write(true);
                    do_set = true;
                }
                if odp_max_view.transport_dc_read() {
                    cap_view.set_transport_dc_read(true);
                    do_set = true;
                }
                if odp_max_view.transport_dc_atomic() {
                    cap_view.set_transport_dc_atomic(true);
                    do_set = true;
                }
            }
        }

        if !do_set {
            return Ok(());
        }

        log::info!(
            target: "mlx5",
            "Setting ODP HCA Capabilities (scheme={})...",
            if mem_page_fault { "memory" } else { "transport" }
        );
        self.set_hca_cap_page(crate::cmd::hca::MLX5_CAP_ODP, &caps_payload)
    }

    /// # Errors
    ///
    /// Returns an error if the requested state transition is invalid or rejected by the device.
    pub unsafe fn set_hca_cap_port_selection(&mut self) -> Mlx5Result<()> {
        let general = self.query_hca_cap_page(hca::MLX5_CAP_GENERAL, HcaCapQuery::Current)?;
        let general_view = crate::structs::caps::HcaCapLayout::new(&general);
        if !general_view.port_selection_cap() {
            return Ok(());
        }

        let port_sel_cur =
            self.query_hca_cap_page(hca::MLX5_CAP_PORT_SELECTION, HcaCapQuery::Current)?;
        let port_sel_max =
            self.query_hca_cap_page(hca::MLX5_CAP_PORT_SELECTION, HcaCapQuery::Maximum)?;
        let port_sel_cur_view = crate::structs::caps::PortSelectionCapLayout::new(&port_sel_cur);
        let port_sel_max_view = crate::structs::caps::PortSelectionCapLayout::new(&port_sel_max);

        if port_sel_cur_view.port_select_flow_table_bypass()
            || !port_sel_max_view.port_select_flow_table_bypass()
        {
            return Ok(());
        }

        let mut caps_payload = [0u8; HCA_CAP_PAYLOAD_LEN];
        caps_payload[..HCA_CAP_PAGE_LEN].copy_from_slice(&port_sel_cur);
        {
            let mut cap_view = crate::structs::caps::PortSelectionCapLayoutMut::new(
                &mut caps_payload[..HCA_CAP_PAGE_LEN],
            );
            cap_view.set_port_select_flow_table_bypass(true);
        }

        log::info!(
            target: "mlx5",
            "Setting PORT_SELECTION HCA Capabilities (flow_table_bypass=1)..."
        );
        self.set_hca_cap_page(crate::cmd::hca::MLX5_CAP_PORT_SELECTION, &caps_payload)
    }

    /// # Errors
    ///
    /// Returns an error if the requested state transition is invalid or rejected by the device.
    pub unsafe fn set_hca_cap_general_2(&mut self) -> Mlx5Result<()> {
        let caps = self.hca_caps.as_ref().ok_or(Mlx5Error::DeviceNotReady)?;
        if !caps.hca_cap_2 || !caps.sw_vhca_id_valid_cap || self.sw_vhca_id == 0 {
            return Ok(());
        }

        log::info!(
            target: "mlx5",
            "Setting GENERAL_2 HCA Capabilities (sw_vhca_id={:#x})...",
            self.sw_vhca_id
        );
        let general_2 = self.query_hca_cap_page(hca::MLX5_CAP_GENERAL_2, HcaCapQuery::Current)?;
        let mut caps_payload = [0u8; HCA_CAP_PAYLOAD_LEN];
        caps_payload[..HCA_CAP_PAGE_LEN].copy_from_slice(&general_2);
        {
            let mut cap_view =
                crate::structs::caps::HcaCap2LayoutMut::new(&mut caps_payload[..HCA_CAP_PAGE_LEN]);
            cap_view.set_sw_vhca_id_valid(true);
            cap_view.set_sw_vhca_id(self.sw_vhca_id);
        }
        self.set_hca_cap_page(crate::cmd::hca::MLX5_CAP_GENERAL_2, &caps_payload)
    }

    /// FLOW_TABLE ケーパビリティの照会
    /// # Errors
    ///
    /// Returns an error if the request is invalid or the required device state cannot be read.
    pub unsafe fn query_hca_cap_flow_table(&mut self) -> Mlx5Result<()> {
        self.cmd.as_ref().ok_or(Mlx5Error::DeviceNotReady)?;
        let mut command_input = CmdMailbox::zeroed();
        let in_mbox = &mut command_input;

        log::info!(target: "mlx5", "Querying FLOW_TABLE Capabilities...");
        hca::build_query_hca_cap_input(in_mbox, hca::MLX5_CAP_FLOW_TABLE, HcaCapQuery::Current);
        self.execute_command(CmdOpcode::QueryHcaCap, in_mbox, 16, HCA_CAP_CMD_LEN)?;

        let out_mbox = &*self.cmd_output;
        // NIC Receive Flow Table サポートの確認
        let nic_rx_ft = (out_mbox.data[0x10] & 0x01) != 0;
        log::debug!(target: "mlx5", "Flow Table Caps: nic_rx_ft={}", nic_rx_ft);

        if let Some(caps) = self.hca_caps.as_mut() {
            caps.nic_rx_ft = nic_rx_ft;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_refresh_requires_a_fresh_ethernet_reply() {
        let mut caps = HcaCaps {
            csum_cap: true,
            max_sq: 128,
            wqe_inline_mode: 2,
            ..HcaCaps::default()
        };
        // No accepted Current reply, even if the prior sweep succeeded.
        Mlx5Device::update_ethernet_caps(Some(&mut caps), None);
        assert!(!caps.csum_cap);
        assert_eq!((caps.max_sq, caps.wqe_inline_mode), (128, 2));

        // Linux v6.12 mlx5_ifc_query_hca_cap_out_bits: payload at 0x10;
        // per_protocol_networking_offload_caps starts with csum, ..., lro.
        let mut reply = CmdMailbox::zeroed();
        reply.data[0x10] = 0x80;
        Mlx5Device::update_ethernet_caps(Some(&mut caps), Some(&reply));
        assert!(caps.csum_cap);
        assert!(!caps.lro_en);

        reply.data[0x10] = 0x20;
        Mlx5Device::update_ethernet_caps(Some(&mut caps), Some(&reply));
        assert!(!caps.csum_cap);
        assert!(caps.lro_en);
    }
}
