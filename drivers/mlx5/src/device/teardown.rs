// ============================================================================
// drivers/mlx5/src/device/teardown.rs - MLX5 Device Teardown
// ============================================================================

extern crate alloc;
use crate::cmd::CmdMailbox;
use crate::cmd::flow::*; // flow-related command builders
use crate::cmd::hca::*; // HCA lifecycle commands
use crate::cmd::queues::*; // queue-related command builders
use crate::cmd::res::*; // resource-management commands (dealloc etc)
use crate::defs::{CmdOpcode, MLX5_CMD_MBOX_SIZE};
use crate::device::{DeviceState, Mlx5Device};
use crate::error::{CommandFailure, Mlx5Result};

// Keep the doorbell and the exact grant (also for unusable BAR geometry)
// until DEALLOC_UAR completes under its allocating UID.
fn release_uar_grant(
    inventory: &mut alloc::vec::Vec<super::UarAllocation>,
    execute: impl FnOnce(u16, CmdOpcode, &CmdMailbox, u32, u32) -> Result<(), CommandFailure>,
    detach_doorbell: impl FnOnce(u32),
) -> Mlx5Result<()> {
    let Some(allocation) = inventory.last() else {
        return Ok(());
    };
    let mut input = CmdMailbox::zeroed();
    build_dealloc_uar_input(&mut input, allocation.number);
    execute(allocation.uid, CmdOpcode::DeallocUar, &input, 0x10, 0x10)?;
    detach_doorbell(allocation.number);
    inventory.pop();
    Ok(())
}

enum SelfHcaStop {
    Teardown { graceful: bool },
    Disable,
}

impl SelfHcaStop {
    fn submit(
        self,
        execute: impl FnOnce(CmdOpcode, &CmdMailbox, u32, u32) -> Result<(), CommandFailure>,
    ) -> Result<(), CommandFailure> {
        let mut input = CmdMailbox::zeroed();
        // Linux adc218676eef mlx5_ifc_teardown_hca_{in,out}_bits and
        // mlx5_ifc_disable_hca_{in,out}_bits: graceful teardown and
        // self disable are inline. DISABLE ends one dword after the syndrome.
        match self {
            Self::Teardown { graceful } => {
                build_teardown_hca_input(&mut input, graceful);
                // The unused force profile needs separate capability and
                // completion-state handling. Keep its legacy path unchanged.
                let length = if graceful {
                    0x10
                } else {
                    MLX5_CMD_MBOX_SIZE as u32
                };
                execute(CmdOpcode::TeardownHca, &input, length, length)
            }
            Self::Disable => execute(CmdOpcode::DisableHca, &input, 0x10, 0x0c),
        }
    }
}

enum TransportObject {
    Tir(u32),
    Tis(u32),
    Rqt(u32),
}

impl TransportObject {
    // Linux v6.12 mlx5_ifc.h:7820–7861, 7928–7947: each command and
    // response is 16 bytes. The object number follows reserved/op_mod.
    fn destroy(
        self,
        execute: impl FnOnce(CmdOpcode, &CmdMailbox, u32, u32) -> Result<(), CommandFailure>,
    ) -> Result<(), CommandFailure> {
        let mut input = CmdMailbox::zeroed();
        let opcode = match self {
            Self::Tir(number) => {
                build_destroy_tir_input(&mut input, number);
                CmdOpcode::DestroyTir
            }
            Self::Tis(number) => {
                build_destroy_tis_input(&mut input, number);
                CmdOpcode::DestroyTis
            }
            Self::Rqt(number) => {
                build_destroy_rqt_input(&mut input, number);
                CmdOpcode::DestroyRqt
            }
        };
        execute(opcode, &input, 0x10, 0x10)
    }
}

enum FlowRelease {
    Entry { table: u32, index: u32 },
    Group { table: u32, group: u32 },
    Table(u32),
}

impl FlowRelease {
    // Linux v6.12 (adc218676eef) mlx5_ifc.h: mlx5_ifc_delete_fte_in_bits,
    // mlx5_ifc_destroy_flow_group_in_bits and mlx5_ifc_destroy_flow_table_in_bits
    // place the identifiers beyond the 16-byte inline header.
    fn submit(
        self,
        execute: impl FnOnce(CmdOpcode, &CmdMailbox, u32, u32) -> Result<(), CommandFailure>,
    ) -> Result<(), CommandFailure> {
        let mut input = CmdMailbox::zeroed();
        let opcode = match self {
            Self::Entry { table, index } => {
                build_delete_flow_table_entry_input(&mut input, table, index);
                CmdOpcode::DeleteFlowTableEntry
            }
            Self::Group { table, group } => {
                build_destroy_flow_group_input(&mut input, table, group);
                CmdOpcode::DestroyFlowGroup
            }
            Self::Table(table) => {
                build_destroy_flow_table_input(&mut input, table);
                CmdOpcode::DestroyFlowTable
            }
        };
        execute(opcode, &input, 0x40, 0x10)
    }
}

// A failed or uncertain command keeps this record and stops teardown
// before any of its parent resources can be released.
fn finish_flow_release<T>(
    inventory: &mut alloc::vec::Vec<T>,
    completion: Mlx5Result<()>,
) -> Mlx5Result<()> {
    completion?;
    inventory.pop();
    Ok(())
}

impl Mlx5Device {
    /// # Errors
    ///
    /// Returns an error if the resource is invalid, still in use, or cannot be released.
    /// Completed releases remove their inventory entry; any failure retains
    /// the entire unreleased suffix. An unknown command outcome blocks a new
    /// attempt before mailbox mutation. Reset/reconciliation remains separate.
    ///
    /// # Safety
    /// The device's command and queue DMA must remain retained throughout this
    /// finalization, including its error return. The caller must exclude every
    /// TX/RX/interrupt entry before starting, and may reclaim backing only after
    /// its separate lease close/quiescence protocol succeeds.
    #[deny(unsafe_op_in_unsafe_fn)]
    pub unsafe fn teardown_full(&mut self) -> Mlx5Result<()> {
        if self.state == DeviceState::StoppedCommandRetained {
            return Err(crate::error::Mlx5Error::CommandTransportBusy);
        }
        if self.firmware_pages.is_none() {
            // Failed command construction has no hardware consumer. Retire the
            // actual preparation prefix before dropping its retained MMIO owner.
            if let Some(command) = self.cmd.as_mut() {
                command.close_unpublished()?;
            }
            self.cmd = None;
            self.state = DeviceState::Uninitialized;
            return Ok(());
        }
        let command = self
            .cmd
            .as_ref()
            .ok_or(crate::error::Mlx5Error::DeviceNotReady)?;
        if !command.is_idle() {
            return Err(crate::error::Mlx5Error::DeviceNotReady);
        }
        self.tx_path_enabled = false;
        for index in 0..self.sqs.len() {
            let Some(number) = self.sqs[index].number() else {
                continue;
            };
            // SAFETY: the caller retains SQ backing and excludes all queue users
            // as required by this finalizer's contract, including on failure.
            unsafe { self.transition_sq_to_error(number) }?;
        }
        for index in 0..self.rqs.len() {
            let Some(number) = self.rqs[index].number() else {
                continue;
            };
            // SAFETY: the caller retains RQ backing and excludes all queue users
            // as required by this finalizer's contract, including on failure.
            unsafe { self.transition_rq_to_error(number) }?;
        }

        // LOOP_PROOF: mode=condition; reason=Each successful hardware release removes exactly one owned entry, failure returns with the remainder retained.;
        while let Some(entry) = self.flow_entries.last() {
            let (table, index) = (entry.table_id, entry.index);
            // SAFETY: this device still owns the entry and its parent table.
            let result = unsafe { self.delete_flow_table_entry_hw(table, index) };
            finish_flow_release(&mut self.flow_entries, result)?;
        }
        // LOOP_PROOF: mode=condition; reason=Success removes one group, failure retains the unreleased suffix.;
        while let Some(group) = self.flow_groups.last() {
            let (table, group) = (group.table_id, group.group_id);
            // SAFETY: all owned entries were removed before their parent group.
            let result = unsafe { self.destroy_flow_group_hw(table, group) };
            finish_flow_release(&mut self.flow_groups, result)?;
        }
        // LOOP_PROOF: mode=condition; reason=Success removes one table, failure retains the unreleased suffix.;
        while let Some(table) = self.flow_tables.last() {
            let table = table.table_id;
            // SAFETY: the table's owned groups and entries were released first.
            let result = unsafe { self.destroy_flow_table_hw(table) };
            finish_flow_release(&mut self.flow_tables, result)?;
        }
        // LOOP_PROOF: mode=condition; reason=Success removes one TIR, failure retains its ownership entry.;
        while let Some(tir) = self.tir_list.last() {
            let number = tir.tirn;
            // SAFETY: flows were released before the owned TIR.
            unsafe { self.destroy_tir_hw(number) }?;
            self.tir_list.pop();
        }
        // LOOP_PROOF: mode=condition; reason=An owned TIS is removed only after release, borrowed TIS entries surrender no hardware ownership.;
        while let Some(tis) = self.tis_list.last() {
            let (number, owned) = (tis.tisn, tis.destroy_on_teardown());
            if owned {
                // SAFETY: only an owned firmware grant is destroyed.
                unsafe { self.destroy_tis_hw(number) }?;
            }
            self.tis_list.pop();
        }
        // LOOP_PROOF: mode=condition; reason=Success removes one RQT, failure retains the unreleased suffix.;
        while let Some(table) = self.rq_tables.last() {
            let number = table.rqtn;
            // SAFETY: TIR references were removed before this owned RQT.
            unsafe { self.destroy_rqt_hw(number) }?;
            self.rq_tables.pop();
        }
        // RAM retirement follows acknowledged firmware destruction. Unknown
        // creation/destruction and failed unmap retain their exact queue owners.
        // LOOP_PROOF: mode=condition; reason=Each successful SQ retirement removes the last owner, while destruction or DMA-close failure returns with that owner retained.;
        while !self.sqs.is_empty() {
            self.retire_last_send_queue()?;
        }
        // LOOP_PROOF: mode=condition; reason=Each successful RQ retirement removes the last owner, while destruction or DMA-close failure returns with that owner retained.;
        while !self.rqs.is_empty() {
            self.retire_last_receive_queue()?;
        }
        // Completion/event owners are removed only after firmware destruction
        // and successful RAM close. Quiesced entries retain failed-unmap state.
        // LOOP_PROOF: mode=condition; reason=Each successful CQ retirement removes the last owner, while destruction or DMA-close failure returns with that owner retained.;
        while !self.cqs.is_empty() {
            self.retire_last_completion_queue()?;
        }
        // LOOP_PROOF: mode=condition; reason=Each successful EQ retirement removes the last owner, while destruction or DMA-close failure returns with that owner retained.;
        while !self.eqs.is_empty() {
            self.retire_last_event_queue()?;
        }
        self.tx_cq_by_sq.clear();
        self.rx_cq_by_rq.clear();

        if let Some(index) = self.owned_mkey.index() {
            // SAFETY: all DMA queues using the owned MKEY were destroyed first.
            unsafe { self.destroy_mkey_hw(index) }?;
        }
        if let Some(number) = self.underlay_qp.number() {
            // SAFETY: the stored QP is an owned firmware grant retained on failure.
            unsafe { self.destroy_qp_hw(number) }?;
        }
        if let Some(number) = self.pd_allocation.owned_number() {
            // SAFETY: owned PD consumers were destroyed before this release.
            unsafe { self.dealloc_pd_hw(number) }?;
        } else {
            // A compatibility PD (including a later MKEY selection of 1)
            // carries no release authority.
            self.pd_allocation = super::PdAllocation::Unassigned;
            self.pd = 0;
        }
        if let Some(number) = self.td_allocation.owned_number() {
            // SAFETY: owned TD consumers were destroyed before this release.
            unsafe { self.dealloc_td_hw(number) }?;
        } else {
            self.td_allocation = super::TdAllocation::Unassigned;
            self.td = 0;
        }
        // LOOP_PROOF: mode=condition; reason=The checked release consumes one recorded UAR only after a known completion, failure keeps its UID and grant.;
        while !self.allocated_uars.is_empty() {
            // SAFETY: this finalizer retains command DMA and all queues are destroyed.
            unsafe { self.release_last_uar() }?;
        }
        // SAFETY: queue teardown succeeded, command DMA and firmware page leases remain live.
        unsafe { self.teardown_hca_hw(true) }?;
        self.finish_fw_pages()?;
        // SAFETY: the firmware pages were successfully returned before HCA disable.
        unsafe { self.disable_hca_hw() }?;
        // DISABLE_HCA/TEARDOWN_HCA do not revoke the programmed command
        // address. Record completed progress before testing RAM retirement.
        self.state = DeviceState::StoppedCommandRetained;
        if let Some(command) = self.cmd.as_mut() {
            command.close_unpublished()?;
        }
        self.cmd = None;
        self.state = DeviceState::Uninitialized;
        self.resources_allocated = false;
        Ok(())
    }

    fn retire_last_completion_queue(&mut self) -> Mlx5Result<()> {
        use crate::error::Mlx5Error;
        let index = self
            .cqs
            .len()
            .checked_sub(1)
            .ok_or(Mlx5Error::InvalidParameter)?;
        if let crate::queue_memory::QueueRetireAction::Destroy(number) =
            self.cqs[index].grant.begin_retirement()?
        {
            // SAFETY: teardown excludes queue users and removed the queue's
            // firmware consumers before entering this retirement boundary.
            let result = self.destroy_completion_grant(number);
            self.cqs[index].grant.finish_destruction(result)?;
        }
        // SAFETY: no accepted CREATE_CQ exists, or DESTROY_CQ completed after
        // all consumers were destroyed. The recorded state survives unmap failure.
        unsafe { self.cqs[index].memory.close_quiesced() }?;
        self.cqs.pop();
        Ok(())
    }

    fn retire_last_event_queue(&mut self) -> Mlx5Result<()> {
        use crate::error::Mlx5Error;
        let index = self
            .eqs
            .len()
            .checked_sub(1)
            .ok_or(Mlx5Error::InvalidParameter)?;
        if let crate::queue_memory::QueueRetireAction::Destroy(number) =
            self.eqs[index].grant.begin_retirement()?
        {
            // SAFETY: teardown excludes queue users and removed the queue's
            // firmware consumers before entering this retirement boundary.
            let result = self.destroy_event_grant(number);
            self.eqs[index].grant.finish_destruction(result)?;
        }
        // SAFETY: no accepted CREATE_EQ exists, or DESTROY_EQ completed after
        // all consumers were destroyed. The recorded state survives unmap failure.
        unsafe { self.eqs[index].memory.close_quiesced() }?;
        self.eqs.pop();
        Ok(())
    }

    fn destroy_work_grant(
        &mut self,
        opcode: CmdOpcode,
        number: u32,
    ) -> Result<(), crate::error::CommandFailure> {
        let mut input = CmdMailbox::zeroed();
        match opcode {
            CmdOpcode::DestroySq => build_destroy_sq_input(&mut input, number),
            CmdOpcode::DestroyRq => build_destroy_rq_input(&mut input, number),
            CmdOpcode::DestroyRmp => build_destroy_rmp_input(&mut input, number),
            _ => unreachable!("work queue retirement selects a matching destroy opcode"),
        }
        self.execute_command(opcode, &input, 0x10, 0x10)
    }

    fn retire_last_send_queue(&mut self) -> Mlx5Result<()> {
        let index = self.sqs.len() - 1;
        if let crate::queue_memory::QueueRetireAction::Destroy(number) =
            self.sqs[index].grant.begin_retirement()?
        {
            let result = self.destroy_work_grant(CmdOpcode::DestroySq, number);
            self.sqs[index].grant.finish_destruction(result)?;
        }
        // SAFETY: no creation was accepted, or acknowledged DESTROY_SQ stopped
        // this grant. Its recorded quiescence survives RAM close failure.
        unsafe { self.sqs[index].memory.close_quiesced() }?;
        self.sqs.pop();
        Ok(())
    }

    fn retire_last_receive_queue(&mut self) -> Mlx5Result<()> {
        let index = self.rqs.len() - 1;
        if let crate::queue_memory::QueueRetireAction::Destroy(number) =
            self.rqs[index].grant.begin_retirement()?
        {
            let result = self.destroy_work_grant(CmdOpcode::DestroyRq, number);
            self.rqs[index].grant.finish_destruction(result)?;
        }
        if let crate::queue_memory::QueueRetireAction::Destroy(number) =
            self.rqs[index].rmp_grant.begin_retirement()?
        {
            let result = self.destroy_work_grant(CmdOpcode::DestroyRmp, number);
            self.rqs[index].rmp_grant.finish_destruction(result)?;
        }
        // SAFETY: both RQ and RMP consumers are known unpublished or destroyed.
        // Both independent grants are recorded quiesced before any RAM close.
        unsafe { self.rqs[index].memory.close_quiesced() }?;
        self.rqs.pop();
        Ok(())
    }

    fn destroy_completion_grant(&mut self, cqn: u32) -> Result<(), crate::error::CommandFailure> {
        let mut input = CmdMailbox::zeroed();
        build_destroy_cq_input(&mut input, cqn);
        self.execute_command(CmdOpcode::DestroyCq, &input, 0x10, 0x10)
    }

    /// # Errors
    ///
    /// Returns an error if the resource is invalid, still in use, or cannot be released.
    fn destroy_event_grant(&mut self, eqn: u32) -> Result<(), crate::error::CommandFailure> {
        let mut input = CmdMailbox::zeroed();
        build_destroy_eq_input(&mut input, eqn);
        self.execute_command(CmdOpcode::DestroyEq, &input, 0x10, 0x10)
    }

    fn destroy_transport_object(&mut self, object: TransportObject) -> Mlx5Result<()> {
        self.cmd
            .as_ref()
            .ok_or(crate::error::Mlx5Error::DeviceNotReady)?;
        object.destroy(|opcode, input, in_len, out_len| {
            self.execute_command(opcode, input, in_len, out_len)
        })?;
        Ok(())
    }

    /// # Errors
    ///
    /// Returns an error if the resource is invalid, still in use, or cannot be released.
    pub unsafe fn destroy_tir_hw(&mut self, tirn: u32) -> Mlx5Result<()> {
        self.destroy_transport_object(TransportObject::Tir(tirn))
    }

    /// # Errors
    ///
    /// Returns an error if the resource is invalid, still in use, or cannot be released.
    pub unsafe fn destroy_tis_hw(&mut self, tisn: u32) -> Mlx5Result<()> {
        self.destroy_transport_object(TransportObject::Tis(tisn))
    }

    /// # Errors
    ///
    /// Returns an error if the resource is invalid, still in use, or cannot be released.
    pub unsafe fn destroy_qp_hw(&mut self, qpn: u32) -> Mlx5Result<()> {
        if !self.tis_list.is_empty() {
            return Err(crate::error::Mlx5Error::DeviceNotReady);
        }
        let command = self
            .cmd
            .as_mut()
            .ok_or(crate::error::Mlx5Error::DeviceNotReady)?;
        self.underlay_qp.destroy(qpn, command, &mut self.cmd_output)
    }

    /// # Errors
    ///
    /// Returns an error if the resource is invalid, still in use, or cannot be released.
    pub unsafe fn destroy_rqt_hw(&mut self, rqtn: u32) -> Mlx5Result<()> {
        self.destroy_transport_object(TransportObject::Rqt(rqtn))
    }

    fn release_flow_object(&mut self, object: FlowRelease) -> Mlx5Result<()> {
        let cmd = self
            .cmd
            .as_mut()
            .ok_or(crate::error::Mlx5Error::DeviceNotReady)?;
        object.submit(|opcode, input, in_len, out_len| {
            cmd.execute(opcode, input, in_len, &mut self.cmd_output, out_len)
        })?;
        Ok(())
    }

    /// # Errors
    ///
    /// Returns an error if the resource is invalid, still in use, or cannot be released.
    pub unsafe fn destroy_flow_table_hw(&mut self, table_id: u32) -> Mlx5Result<()> {
        self.release_flow_object(FlowRelease::Table(table_id))
    }

    /// # Errors
    ///
    /// Returns an error if the resource is invalid, still in use, or cannot be released.
    pub unsafe fn destroy_flow_group_hw(&mut self, table_id: u32, group_id: u32) -> Mlx5Result<()> {
        self.release_flow_object(FlowRelease::Group {
            table: table_id,
            group: group_id,
        })
    }

    /// # Errors
    ///
    /// Returns an error if the request is invalid, required resources are unavailable, or the device operation fails.
    pub unsafe fn delete_flow_table_entry_hw(
        &mut self,
        table_id: u32,
        flow_index: u32,
    ) -> Mlx5Result<()> {
        self.release_flow_object(FlowRelease::Entry {
            table: table_id,
            index: flow_index,
        })
    }

    /// # Errors
    ///
    /// Returns an error if the resource is invalid, still in use, or cannot be released.
    pub unsafe fn destroy_mkey_hw(&mut self, mkey_index: u32) -> Mlx5Result<()> {
        // A retained queue also covers a failed close after DESTROY. Never
        // retire the key through this public entry before all owners are gone.
        let queues_retired = self.sqs.is_empty()
            && self.rqs.is_empty()
            && self.cqs.is_empty()
            && self.eqs.is_empty();
        let command = self
            .cmd
            .as_mut()
            .ok_or(crate::error::Mlx5Error::DeviceNotReady)?;
        self.owned_mkey
            .destroy(mkey_index, queues_retired, command, &mut self.cmd_output)?;
        self.mkey = 0;
        self.tx_mkey = 0;
        Ok(())
    }

    fn domain_consumers_retired(&self) -> bool {
        self.sqs.is_empty()
            && self.rqs.is_empty()
            && self.cqs.is_empty()
            && self.eqs.is_empty()
            && self.tis_list.is_empty()
            && self.tir_list.is_empty()
            && self.owned_mkey.index().is_none()
            && self.underlay_qp.number().is_none()
    }

    /// # Errors
    ///
    /// Returns an error if the resource is invalid, still in use, or cannot be released.
    pub unsafe fn dealloc_pd_hw(&mut self, pd: u32) -> Mlx5Result<()> {
        let consumers_retired = self.domain_consumers_retired();
        let command = self
            .cmd
            .as_mut()
            .ok_or(crate::error::Mlx5Error::DeviceNotReady)?;
        self.pd_allocation
            .release(pd, consumers_retired, command, &mut self.cmd_output)?;
        self.pd = 0;
        Ok(())
    }

    /// # Errors
    ///
    /// Returns an error if the resource is invalid, still in use, or cannot be released.
    pub unsafe fn dealloc_td_hw(&mut self, td: u32) -> Mlx5Result<()> {
        let consumers_retired = self.domain_consumers_retired();
        let command = self
            .cmd
            .as_mut()
            .ok_or(crate::error::Mlx5Error::DeviceNotReady)?;
        self.td_allocation
            .release(td, consumers_retired, command, &mut self.cmd_output)?;
        self.td = 0;
        Ok(())
    }

    /// # Errors
    ///
    /// Returns an error if the resource is invalid, still in use, or cannot be released.
    /// Releases the recorded grant under its allocating UID, never by an
    /// ambient page number. Doorbell authority is removed only on completion.
    #[deny(unsafe_op_in_unsafe_fn)]
    unsafe fn release_last_uar(&mut self) -> Mlx5Result<()> {
        use crate::error::Mlx5Error;
        if !self.sqs.is_empty()
            || !self.rqs.is_empty()
            || !self.cqs.is_empty()
            || !self.eqs.is_empty()
        {
            return Err(Mlx5Error::DeviceNotReady);
        }
        if self.allocated_uars.is_empty() {
            return Ok(());
        }
        let command = self.cmd.as_mut().ok_or(Mlx5Error::DeviceNotReady)?;
        if !command.is_idle() {
            return Err(Mlx5Error::DeviceNotReady);
        }
        release_uar_grant(
            &mut self.allocated_uars,
            |uid, opcode, input, in_len, out_len| {
                let previous_uid = command.uid();
                command.set_uid(uid);
                let result = command.execute(opcode, input, in_len, &mut self.cmd_output, out_len);
                command.set_uid(previous_uid);
                result
            },
            |number| {
                if self.uar.as_ref().is_some_and(|uar| uar.number() == number) {
                    self.uar = None;
                }
            },
        )
    }

    fn submit_self_hca_stop(&mut self, stop: SelfHcaStop) -> Mlx5Result<()> {
        let cmd = self
            .cmd
            .as_mut()
            .ok_or(crate::error::Mlx5Error::DeviceNotReady)?;
        stop.submit(|opcode, input, in_len, out_len| {
            cmd.execute(opcode, input, in_len, &mut self.cmd_output, out_len)
        })?;
        Ok(())
    }

    /// # Errors
    ///
    /// Returns an error if the resource is invalid, still in use, or cannot be released.
    pub unsafe fn teardown_hca_hw(&mut self, graceful: bool) -> Mlx5Result<()> {
        self.submit_self_hca_stop(SelfHcaStop::Teardown { graceful })
    }

    /// # Errors
    ///
    /// Returns an error if the requested state transition is invalid or rejected by the device.
    pub unsafe fn disable_hca_hw(&mut self) -> Mlx5Result<()> {
        self.submit_self_hca_stop(SelfHcaStop::Disable)
    }

    /// # Errors
    ///
    /// Returns an error if the request is invalid, required resources are unavailable, or the device operation fails.
    pub unsafe fn transition_sq_to_error(&mut self, sqn: u32) -> Mlx5Result<()> {
        self.cmd
            .as_ref()
            .ok_or(crate::error::Mlx5Error::DeviceNotReady)?;
        let mut command_input = CmdMailbox::zeroed();
        let in_mbox = &mut command_input;
        build_modify_sq_input(
            in_mbox,
            sqn,
            crate::defs::WqState::Ready as u8,
            crate::defs::WqState::Error as u8,
        );
        self.execute_command(CmdOpcode::ModifySq, in_mbox, 0x110, 0x10)?;
        Ok(())
    }

    /// # Errors
    ///
    /// Returns an error if the request is invalid, required resources are unavailable, or the device operation fails.
    pub unsafe fn transition_rq_to_error(&mut self, rqn: u32) -> Mlx5Result<()> {
        self.cmd
            .as_ref()
            .ok_or(crate::error::Mlx5Error::DeviceNotReady)?;
        let mut command_input = CmdMailbox::zeroed();
        let in_mbox = &mut command_input;
        build_modify_rq_input(
            in_mbox,
            rqn,
            crate::defs::WqState::Ready as u8,
            crate::defs::WqState::Error as u8,
        );
        self.execute_command(CmdOpcode::ModifyRq, in_mbox, 0x110, 0x10)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Mlx5Error;

    #[test]
    fn graceful_hca_stop_submits_exact_inline_mailboxes_and_preserves_outcomes() {
        for completion in [
            Ok(()),
            Err(CommandFailure::Rejected(3)),
            Err(CommandFailure::NotPublished(Mlx5Error::DeviceNotReady)),
            Err(CommandFailure::OutcomeUnknown(Mlx5Error::CommandTimeout)),
        ] {
            for (stop, opcode, reply_len) in [
                (SelfHcaStop::Teardown { graceful: true }, 0x103, 16),
                (SelfHcaStop::Disable, 0x105, 12),
            ] {
                let mut submitted = false;
                let result = stop.submit(|op, input, in_len, out_len| {
                    submitted = true;
                    assert_eq!((op as u16, in_len, out_len), (opcode, 16, reply_len));
                    // Only the opcode is inserted later. UID is reserved;
                    // op_mod, graceful profile and self function ID are zero.
                    assert!(!crate::cmd::CmdQueue::opcode_uses_uid(op));
                    assert_eq!(&input.data[..16], &[0; 16]);
                    completion
                });
                assert!(submitted);
                assert_eq!(result, completion);
            }
        }
    }

    #[test]
    fn uar_release_submits_only_the_recorded_page_and_allocating_uid() {
        // Linux adc218676eef mlx5_ifc_alloc_uar_out_bits and
        // mlx5_ifc_dealloc_uar_in_bits both place uar at bit 72.
        for (id, completion) in [
            ([0x12, 0x34, 0x56], Ok(())),
            ([0, 0, 0], Err(CommandFailure::Rejected(3))),
            (
                [0xff, 0xff, 0xff],
                Err(CommandFailure::OutcomeUnknown(Mlx5Error::CommandTimeout)),
            ),
            (
                [0x80, 0, 1],
                Err(CommandFailure::NotPublished(Mlx5Error::DeviceNotReady)),
            ),
        ] {
            let mut reply = CmdMailbox::zeroed();
            reply.data[8] = 0xab;
            reply.data[9..12].copy_from_slice(&id);
            let allocation = crate::device::UarAllocation {
                number: parse_alloc_uar_output(&reply),
                uid: 0x2345,
            };
            reply.data.fill(0);
            let mut expected = [0u8; 16];
            expected[9..12].copy_from_slice(&id);
            let mut submitted = false;
            let number = u32::from_be_bytes([0, id[0], id[1], id[2]]);
            assert_eq!(allocation.number, number);
            let mut inventory = alloc::vec![
                crate::device::UarAllocation { number: 7, uid: 0 },
                allocation,
            ];
            let mut detached = None;
            let result = release_uar_grant(
                &mut inventory,
                |uid, opcode, input, in_len, out_len| {
                    submitted = true;
                    assert!(crate::cmd::CmdQueue::opcode_uses_uid(opcode));
                    assert_eq!(
                        (uid, opcode as u16, in_len, out_len),
                        (0x2345, 0x803, 16, 16)
                    );
                    assert_eq!(&input.data[..16], &expected);
                    completion
                },
                |n| detached = Some(n),
            );
            assert!(submitted);
            assert_eq!(result, completion.map_err(CommandFailure::cause));
            assert_eq!(detached, completion.is_ok().then_some(number));
            assert_eq!(inventory.len(), if completion.is_ok() { 1 } else { 2 });
            assert_eq!((inventory[0].number, inventory[0].uid), (7, 0));
            if completion.is_err() {
                assert_eq!((inventory[1].number, inventory[1].uid), (number, 0x2345));
            }
        }
    }

    #[test]
    fn flow_release_submits_exact_nic_rx_mailboxes_and_preserves_outcomes() {
        // Linux adc218676eef, mlx5_ifc.h: table_id at bit 168 in all three;
        // destroy_flow_group_in.group_id at 192, delete_fte_in.flow_index at 256.
        let mut table = [0u8; 64];
        table[21..24].copy_from_slice(&[0xab, 0xcd, 0xef]);
        let mut group = table;
        group[24..28].copy_from_slice(&[0, 0x12, 0x34, 0x56]);
        let mut entry = table;
        entry[32..36].copy_from_slice(&[0, 0, 0, 64]);
        for (release, opcode, expected, completion) in [
            (
                FlowRelease::Entry {
                    table: 0xabcdef,
                    index: 64,
                },
                0x938,
                entry,
                Ok(()),
            ),
            (
                FlowRelease::Group {
                    table: 0xabcdef,
                    group: 0x123456,
                },
                0x934,
                group,
                Err(CommandFailure::Rejected(3)),
            ),
            (
                FlowRelease::Table(0xabcdef),
                0x931,
                table,
                Err(CommandFailure::OutcomeUnknown(Mlx5Error::CommandTimeout)),
            ),
            (
                FlowRelease::Table(0xabcdef),
                0x931,
                table,
                Err(CommandFailure::NotPublished(Mlx5Error::DeviceNotReady)),
            ),
        ] {
            let mut submitted = false;
            let result = release.submit(|op, input, in_len, out_len| {
                submitted = true;
                assert_eq!(op as u16, opcode);
                assert_eq!((in_len, out_len), (64, 16));
                // The transport inserts the opcode after this boundary.
                assert_eq!(&input.data[..64], &expected);
                completion
            });
            assert!(submitted);
            assert_eq!(result, completion);
        }
    }

    #[test]
    fn flow_release_consumes_only_the_acknowledged_record() {
        use crate::flow::{FlowTable, FlowTableType};
        let table = |table_id| FlowTable {
            table_id,
            table_type: FlowTableType::NicRx,
            size: 128,
            level: 0,
        };
        for completion in [
            Err(CommandFailure::NotPublished(Mlx5Error::DeviceNotReady)),
            Err(CommandFailure::Rejected(3)),
            Err(CommandFailure::OutcomeUnknown(Mlx5Error::CommandTimeout)),
            Ok(()),
        ] {
            let mut inventory = alloc::vec![table(7), table(0xabcdef)];
            let last = inventory.last().unwrap().table_id;
            let result = FlowRelease::Table(last).submit(|_, input, _, _| {
                assert_eq!(&input.data[21..24], &[0xab, 0xcd, 0xef]);
                completion
            });
            let status = finish_flow_release(&mut inventory, result.map_err(Into::into));
            assert_eq!(status, completion.map_err(CommandFailure::cause));
            assert_eq!(inventory[0].table_id, 7);
            if completion.is_ok() {
                assert_eq!(inventory.len(), 1);
            } else {
                assert_eq!(inventory.len(), 2);
                assert_eq!(inventory[1].table_id, 0xabcdef);
            }
        }
    }

    #[test]
    fn transport_destroy_submits_only_the_inline_ifc_command_and_preserves_outcomes() {
        for (object, opcode, id, completion) in [
            (
                TransportObject::Tir(0x123456),
                0x902,
                [0x12, 0x34, 0x56],
                Ok(()),
            ),
            (
                TransportObject::Tis(0xabcdef),
                0x914,
                [0xab, 0xcd, 0xef],
                Err(CommandFailure::Rejected(3)),
            ),
            (
                TransportObject::Rqt(0xff0011),
                0x918,
                [0xff, 0x00, 0x11],
                Err(CommandFailure::OutcomeUnknown(Mlx5Error::CommandTimeout)),
            ),
            (
                TransportObject::Tir(0xffffff),
                0x902,
                [0xff, 0xff, 0xff],
                Err(CommandFailure::NotPublished(Mlx5Error::DeviceNotReady)),
            ),
        ] {
            let mut submitted = false;
            let result = object.destroy(|op, input, in_len, out_len| {
                submitted = true;
                assert_eq!(op as u16, opcode);
                assert_eq!((in_len, out_len), (16, 16));
                // The transport supplies opcode and UID, not op_mod or the ID.
                assert_eq!(&input.data[..9], &[0; 9]);
                assert_eq!(&input.data[9..12], &id);
                assert_eq!(&input.data[12..16], &[0; 4]);
                completion
            });
            assert!(submitted);
            assert_eq!(result, completion);
        }
    }
}
