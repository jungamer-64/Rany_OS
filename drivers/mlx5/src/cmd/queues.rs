// ============================================================================
// drivers/mlx5/src/cmd/queues.rs - Queue Management Commands
// ============================================================================

use crate::cmd::CmdMailbox;
use crate::defs::{
    MLX5_CMD_MBOX_SIZE, MLX5_PAGE_SIZE, MLX5_QUEUE_PAS_OFFSET, MLX5_RX_WQE_MAX_SUPPORTED_SIZE,
    MLX5_SQ_LOG_STRIDE, MLX5_SQ_STRIDE,
};
use crate::structs::queues::{
    CqContextLayout, EqContextLayout, RmpContextLayout, RqContextLayout, SqContextLayout,
};
use crate::structs::{get_bits_u32, get_bits_u64};

const CREATE_EQ_EVENT_MASK_OFFSET: usize = 0x58;
const CREATE_EQ_EVENT_MASK_LEN: usize = 0x20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuerySqInfo {
    pub state: u8,
    pub flush_in_error_en: bool,
    pub min_wqe_inline_mode: u8,
    pub cqn: u32,
    pub tis_lst_sz: u16,
    pub tis_num_0: u32,
    pub wq_type: u8,
    pub pd: u32,
    pub uar_page: u32,
    pub dbr_addr: u64,
    pub log_wq_stride: u8,
    pub log_wq_pg_sz: u8,
    pub log_wq_sz: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryRqInfo {
    pub state: u8,
    pub mem_rq_type: u8,
    pub flush_in_error_en: bool,
    pub scatter_fcs: bool,
    pub vlan_strip: bool,
    pub cqn: u32,
    pub rmpn: u32,
    pub wq_type: u8,
    pub end_padding_mode: u8,
    pub pd: u32,
    pub uar_page: u32,
    pub dbr_addr: u64,
    pub log_wq_stride: u8,
    pub log_wq_pg_sz: u8,
    pub log_wq_sz: u8,
}

fn encode_eq_event_mask(event_mask: u64, field: &mut [u8]) {
    field.fill(0);
    if field.len() >= 8 {
        field[..8].copy_from_slice(&event_mask.to_be_bytes());
    }
}

fn rq_slot_size_bytes(log_wq_stride: u8) -> usize {
    let stride = 1usize << (log_wq_stride as usize);
    stride.max(crate::defs::WQEBB_SIZE)
}

/// CREATE_EQ コマンド入力の構築
pub fn build_create_eq_input(
    in_mbox: &mut CmdMailbox,
    log_eq_size: u8,
    eq_buf_pa: u64,
    uar_page: u32,
    msix_vector: u32,
    event_bitmask: u64,
) {
    *in_mbox = CmdMailbox::zeroed();
    let mut layout = EqContextLayout::new(&mut in_mbox.data[0x10..]);

    layout.set_page_offset(0);
    layout.set_log_eq_size(log_eq_size);
    layout.set_uar_page(uar_page);
    layout.set_intr(msix_vector);
    layout.set_log_page_size(0);
    encode_eq_event_mask(
        event_bitmask,
        &mut in_mbox.data
            [CREATE_EQ_EVENT_MASK_OFFSET..CREATE_EQ_EVENT_MASK_OFFSET + CREATE_EQ_EVENT_MASK_LEN],
    );

    let eq_bytes = (1usize << (log_eq_size as usize)) * crate::regs::eqe::EQE_SIZE;
    let eq_pages = eq_bytes.div_ceil(MLX5_PAGE_SIZE);
    for i in 0..eq_pages {
        let off = MLX5_QUEUE_PAS_OFFSET + i * 8;
        if off + 8 <= MLX5_CMD_MBOX_SIZE {
            in_mbox.write_be64(off, eq_buf_pa + (i as u64) * (MLX5_PAGE_SIZE as u64));
        }
    }
}

/// CREATE_EQ 出力からEQ番号を解析
pub fn parse_create_eq_output(out_mbox: &CmdMailbox) -> u32 {
    out_mbox.data[0x0B] as u32
}

/// DESTROY_EQ コマンド入力の構築
pub fn build_destroy_eq_input(in_mbox: &mut CmdMailbox, eqn: u32) {
    *in_mbox = CmdMailbox::zeroed();
    // Unlike the other queues, CREATE_EQ grants only an 8-bit event number.
    in_mbox.data[0x0b] = eqn as u8;
}

// Linux v6.12 mlx5_ifc.h:7892, 7958, 8000, 8188. The 24-bit number
// returned by CREATE follows the reserved/op_mod dword in DESTROY.
fn build_destroy_queue24_input(in_mbox: &mut CmdMailbox, number: u32) {
    *in_mbox = CmdMailbox::zeroed();
    in_mbox.write_be32(0x08, number & 0x00ff_ffff);
}

/// CREATE_CQ コマンド入力の構築
pub fn build_create_cq_input(
    in_mbox: &mut CmdMailbox,
    log_cq_size: u8,
    cq_buf_pa: u64,
    db_pa: u64,
    uar_page: u32,
    eqn: u32,
    cqe_comp: bool,
) {
    *in_mbox = CmdMailbox::zeroed();
    let mut layout = CqContextLayout::new(&mut in_mbox.data[0x10..]);

    layout.set_page_offset(0);
    layout.set_log_cq_size(log_cq_size);
    layout.set_uar_page(uar_page);
    layout.set_c_eqn(eqn);
    layout.set_log_page_size(0);
    layout.set_cqe_comp_en(cqe_comp);
    layout.set_dbr_addr(db_pa);

    let cq_bytes = (1usize << (log_cq_size as usize)) * crate::regs::cqe::SIZE;
    let cq_pages = cq_bytes.div_ceil(MLX5_PAGE_SIZE);
    for i in 0..cq_pages {
        let off = MLX5_QUEUE_PAS_OFFSET + i * 8;
        if off + 8 <= MLX5_CMD_MBOX_SIZE {
            in_mbox.write_be64(off, cq_buf_pa + (i as u64) * (MLX5_PAGE_SIZE as u64));
        }
    }
}

/// CREATE_CQ 出力からCQ番号を解析
pub fn parse_create_cq_output(out_mbox: &CmdMailbox) -> u32 {
    out_mbox.read_be24(0x09)
}

/// DESTROY_CQ コマンド入力の構築
pub fn build_destroy_cq_input(in_mbox: &mut CmdMailbox, cqn: u32) {
    build_destroy_queue24_input(in_mbox, cqn);
}

/// MODIFY_CQ (Moderation) コマンド入力の構築
pub fn build_modify_cq_moderation_input(
    in_mbox: &mut CmdMailbox,
    cqn: u32,
    period_usec: u16,
    count: u16,
) {
    *in_mbox = CmdMailbox::zeroed();
    // CQN [23:0]
    in_mbox.write_be32(0x04, cqn & 0x00FF_FFFF);

    let ctx_base = 0x10;
    // byte 0x10 (dword 4): [31:16]=cq_period, [15:0]=cq_max_count
    in_mbox.write_be16(ctx_base, period_usec);
    in_mbox.write_be16(ctx_base + 0x02, count);

    // field_select: bit 0 = cq_period, bit 1 = cq_max_count
    in_mbox.write_be32(0x08, 0x0000_0003);
}

/// CREATE_SQ コマンド入力の構築
#[expect(
    clippy::too_many_arguments,
    reason = "encodes the independent fields of one firmware queue command"
)]
pub fn build_create_sq_input(
    in_mbox: &mut CmdMailbox,
    log_sq_size: u8,
    sq_buf_pa: u64,
    db_pa: u64,
    cqn: u32,
    pd: u32,
    uar_page: u32,
    tisn: u32,
    min_inline_mode: u8,
    allow_swp: bool,
    ts_format: u8,
) {
    *in_mbox = CmdMailbox::zeroed();
    let mut layout = SqContextLayout::new(&mut in_mbox.data[0x20..]);

    layout.set_state(crate::defs::WqState::Reset as u8);
    layout.set_flush_in_error_en(true);
    layout.set_min_wqe_inline_mode(min_inline_mode & 0x7);
    layout.set_allow_swp(allow_swp);
    layout.set_ts_format(ts_format & 0x3);
    layout.set_cqn(cqn);
    layout.set_tis_lst_sz(1);
    layout.set_tis_num_0(tisn);

    {
        let mut wq = layout.wq();
        wq.set_wq_type(1); // cyclic
        wq.set_pd(pd);
        wq.set_uar_page(uar_page);
        wq.set_dbr_addr(db_pa);
        wq.set_log_wq_stride(MLX5_SQ_LOG_STRIDE);
        wq.set_log_wq_pg_sz(0); // 4KB
        wq.set_log_wq_sz(log_sq_size);
    }

    let sq_bytes = (1usize << (log_sq_size as usize)) * MLX5_SQ_STRIDE;
    let sq_pages = sq_bytes.div_ceil(MLX5_PAGE_SIZE);
    for i in 0..sq_pages {
        let off = MLX5_QUEUE_PAS_OFFSET + i * 8;
        if off + 8 <= MLX5_CMD_MBOX_SIZE {
            in_mbox.write_be64(off, sq_buf_pa + (i as u64) * (MLX5_PAGE_SIZE as u64));
        }
    }
}

/// CREATE_SQ 出力からSQ番号を解析
pub fn parse_create_sq_output(out_mbox: &CmdMailbox) -> u32 {
    out_mbox.read_be24(0x09)
}

/// QUERY_SQ コマンド入力の構築
pub fn build_query_sq_input(in_mbox: &mut CmdMailbox, sqn: u32) {
    *in_mbox = CmdMailbox::zeroed();
    // query_sq_in.sqn lives at byte 0x09 (24 bits) after op_mod.
    in_mbox.write_be32(0x08, sqn & 0x00FF_FFFF);
}

/// QUERY_SQ 出力から SQ コンテキストを解析
pub fn parse_query_sq_output(out_mbox: &CmdMailbox) -> QuerySqInfo {
    let sqc = &out_mbox.data[0x20..];
    let wq = &sqc[0x30..];

    QuerySqInfo {
        state: get_bits_u32(sqc, 8, 4) as u8,
        flush_in_error_en: get_bits_u32(sqc, 3, 1) != 0,
        min_wqe_inline_mode: get_bits_u32(sqc, 5, 3) as u8,
        cqn: get_bits_u32(sqc, 72, 24),
        tis_lst_sz: get_bits_u32(sqc, 256, 16) as u16,
        tis_num_0: get_bits_u32(sqc, 360, 24),
        wq_type: get_bits_u32(wq, 0, 4) as u8,
        pd: get_bits_u32(wq, 72, 24),
        uar_page: get_bits_u32(wq, 104, 24),
        dbr_addr: get_bits_u64(wq, 128),
        log_wq_stride: get_bits_u32(wq, 268, 4) as u8,
        log_wq_pg_sz: get_bits_u32(wq, 275, 5) as u8,
        log_wq_sz: get_bits_u32(wq, 283, 5) as u8,
    }
}

/// DESTROY_SQ コマンド入力の構築
pub fn build_destroy_sq_input(in_mbox: &mut CmdMailbox, sqn: u32) {
    build_destroy_queue24_input(in_mbox, sqn);
}

/// MODIFY_SQ コマンド入力の構築
pub fn build_modify_sq_input(
    in_mbox: &mut CmdMailbox,
    sqn: u32,
    current_state: u8,
    next_state: u8,
) {
    *in_mbox = CmdMailbox::zeroed();
    let sq_state_and_num = (((current_state as u32) & 0x0F) << 28) | (sqn & 0x00FF_FFFF);
    // For state transition, leave modify_bitmask cleared and use
    // sq_state + ctx.state only.
    in_mbox.write_be32(0x08, sq_state_and_num);
    let mut layout = SqContextLayout::new(&mut in_mbox.data[0x20..]);
    layout.set_state(next_state);
}

/// CREATE_RQ コマンド入力の構築
#[expect(
    clippy::too_many_arguments,
    reason = "encodes the independent fields of one firmware queue command"
)]
pub fn build_create_rq_input(
    in_mbox: &mut CmdMailbox,
    log_rq_size: u8,
    rq_buf_pa: u64,
    db_pa: u64,
    cqn: u32,
    pd: u32,
    uar_page: u32,
    scatter_fcs: bool,
    vlan_strip: bool,
) {
    build_create_rq_input_with_mem_type(
        in_mbox,
        log_rq_size,
        rq_buf_pa,
        db_pa,
        cqn,
        pd,
        uar_page,
        scatter_fcs,
        vlan_strip,
        0,
        None,
    );
}

/// CREATE_RQ コマンド入力の構築（mem_rq_type 指定）
#[expect(
    clippy::too_many_arguments,
    reason = "encodes the independent fields of one firmware queue command"
)]
pub fn build_create_rq_input_with_mem_type(
    in_mbox: &mut CmdMailbox,
    log_rq_size: u8,
    rq_buf_pa: u64,
    db_pa: u64,
    cqn: u32,
    pd: u32,
    uar_page: u32,
    scatter_fcs: bool,
    vlan_strip: bool,
    mem_rq_type: u8,
    rmpn: Option<u32>,
) {
    build_create_rq_input_with_options(
        in_mbox,
        log_rq_size,
        rq_buf_pa,
        db_pa,
        cqn,
        pd,
        uar_page,
        scatter_fcs,
        vlan_strip,
        mem_rq_type,
        rmpn,
        true, // flush_in_error_en
        1,    // wq_type=cyclic
        1,    // end_padding_mode=ALIGN
        4,    // log_wq_stride=16B data segment
    );
}

/// CREATE_RQ コマンド入力の構築（互換性探索用オプション付き）
#[expect(
    clippy::too_many_arguments,
    reason = "encodes the independent fields of one firmware queue command"
)]
pub fn build_create_rq_input_with_options(
    in_mbox: &mut CmdMailbox,
    log_rq_size: u8,
    rq_buf_pa: u64,
    db_pa: u64,
    cqn: u32,
    pd: u32,
    uar_page: u32,
    scatter_fcs: bool,
    vlan_strip: bool,
    mem_rq_type: u8,
    rmpn: Option<u32>,
    flush_in_error_en: bool,
    wq_type: u8,
    end_padding_mode: u8,
    log_wq_stride: u8,
) {
    *in_mbox = CmdMailbox::zeroed();
    let mut layout = RqContextLayout::new(&mut in_mbox.data[0x20..]);
    layout.set_state(crate::defs::WqState::Reset as u8);
    layout.set_mem_rq_type(mem_rq_type & 0x0f);
    layout.set_flush_in_error_en(flush_in_error_en);
    layout.set_scatter_fcs(scatter_fcs);
    layout.set_vlan_strip(vlan_strip);
    layout.set_cqn(cqn);
    if (mem_rq_type & 0x0f) == 1
        && let Some(rmpn) = rmpn
    {
        layout.set_rmpn(rmpn);
    }

    {
        let mut wq = layout.wq();
        wq.set_wq_type(wq_type & 0x0f);
        wq.set_end_padding_mode(end_padding_mode & 0x03);
        wq.set_pd(pd);
        // Direct RQ bring-up relies on the doorbell record and observed
        // hardware behavior keeps QUERY_RQ.wq.uar_page at 0 for this path.
        let _ = uar_page;
        wq.set_dbr_addr(db_pa);
        wq.set_log_wq_stride(log_wq_stride & 0x0f);
        wq.set_log_wq_pg_sz(0); // 4KB
        wq.set_log_wq_sz(log_rq_size);
    }

    let rq_bytes = (1usize << (log_rq_size as usize)) * rq_slot_size_bytes(log_wq_stride);
    let rq_pages = rq_bytes.div_ceil(MLX5_PAGE_SIZE);
    for i in 0..rq_pages {
        let off = MLX5_QUEUE_PAS_OFFSET + i * 8;
        if off + 8 <= MLX5_CMD_MBOX_SIZE {
            in_mbox.write_be64(off, rq_buf_pa + (i as u64) * (MLX5_PAGE_SIZE as u64));
        }
    }
}

/// CREATE_RMP コマンド入力の構築
pub fn build_create_rmp_input(
    in_mbox: &mut CmdMailbox,
    log_rmp_size: u8,
    rmp_buf_pa: u64,
    db_pa: u64,
    pd: u32,
    uar_page: u32,
) {
    build_create_rmp_input_with_options(
        in_mbox,
        log_rmp_size,
        rmp_buf_pa,
        db_pa,
        pd,
        uar_page,
        0, // RST
        true,
        1, // cyclic
        1, // ALIGN
        4, // 16-byte basic cyclic descriptor
    );
}

/// CREATE_RMP コマンド入力の構築（互換性探索用オプション付き）
#[expect(
    clippy::too_many_arguments,
    reason = "encodes the independent fields of one firmware queue command"
)]
pub fn build_create_rmp_input_with_options(
    in_mbox: &mut CmdMailbox,
    log_rmp_size: u8,
    rmp_buf_pa: u64,
    db_pa: u64,
    pd: u32,
    uar_page: u32,
    state: u8,
    basic_cyclic_rcv_wqe: bool,
    wq_type: u8,
    end_padding_mode: u8,
    log_wq_stride: u8,
) {
    *in_mbox = CmdMailbox::zeroed();
    let mut layout = RmpContextLayout::new(&mut in_mbox.data[0x20..]);
    layout.set_state(state);
    layout.set_basic_cyclic_rcv_wqe(basic_cyclic_rcv_wqe);

    {
        let mut wq = layout.wq();
        wq.set_wq_type(wq_type);
        wq.set_end_padding_mode(end_padding_mode & 0x3);
        wq.set_pd(pd);
        // RMP-backed receive contexts also use the doorbell record directly.
        let _ = uar_page;
        wq.set_dbr_addr(db_pa);
        wq.set_log_wq_stride(log_wq_stride);
        wq.set_log_wq_pg_sz(0); // 4KB
        wq.set_log_wq_sz(log_rmp_size);
    }

    let rmp_bytes = (1usize << (log_rmp_size as usize)) * MLX5_RX_WQE_MAX_SUPPORTED_SIZE;
    let rmp_pages = rmp_bytes.div_ceil(MLX5_PAGE_SIZE);
    for i in 0..rmp_pages {
        let off = MLX5_QUEUE_PAS_OFFSET + i * 8;
        if off + 8 <= MLX5_CMD_MBOX_SIZE {
            in_mbox.write_be64(off, rmp_buf_pa + (i as u64) * (MLX5_PAGE_SIZE as u64));
        }
    }
}

/// CREATE_RMP 出力からRMP番号を解析
pub fn parse_create_rmp_output(out_mbox: &CmdMailbox) -> u32 {
    out_mbox.read_be24(0x09)
}

/// Firmware snapshot of RMP descriptor geometry, before accepting CPU layout.
#[derive(Debug, Clone, Copy)]
pub(crate) struct QueryRmpInfo {
    pub(crate) state: u8,
    pub(crate) basic_cyclic: bool,
    pub(crate) signature: bool,
    pub(crate) wq_type: u8,
    pub(crate) padding: u8,
    pub(crate) pd: u32,
    pub(crate) dbr_addr: u64,
    pub(crate) log_stride: u8,
    pub(crate) log_size: u8,
}

pub(crate) fn parse_query_rmp_output(output: &CmdMailbox) -> QueryRmpInfo {
    let context = &output.data[0x20..];
    let work = &context[0x30..];
    QueryRmpInfo {
        state: get_bits_u32(context, 8, 4) as u8,
        basic_cyclic: get_bits_u32(context, 32, 1) != 0,
        signature: get_bits_u32(work, 4, 1) != 0,
        wq_type: get_bits_u32(work, 0, 4) as u8,
        padding: get_bits_u32(work, 5, 2) as u8,
        pd: get_bits_u32(work, 72, 24),
        dbr_addr: get_bits_u64(work, 128),
        log_stride: get_bits_u32(work, 268, 4) as u8,
        log_size: get_bits_u32(work, 283, 5) as u8,
    }
}

/// DESTROY_RMP コマンド入力の構築
pub fn build_destroy_rmp_input(in_mbox: &mut CmdMailbox, rmpn: u32) {
    build_destroy_queue24_input(in_mbox, rmpn);
}

/// MODIFY_RMP コマンド入力の構築
pub fn build_modify_rmp_input(
    in_mbox: &mut CmdMailbox,
    rmpn: u32,
    current_state: u8,
    next_state: u8,
) {
    *in_mbox = CmdMailbox::zeroed();
    let rmp_state_and_num = (((current_state as u32) & 0x0F) << 28) | (rmpn & 0x00FF_FFFF);
    in_mbox.write_be32(0x08, rmp_state_and_num);
    let mut layout = RmpContextLayout::new(&mut in_mbox.data[0x20..]);
    layout.set_state(next_state);
}

/// CREATE_RQ 出力からRQ番号を解析
pub fn parse_create_rq_output(out_mbox: &CmdMailbox) -> u32 {
    out_mbox.read_be24(0x09)
}

/// QUERY_RQ コマンド入力の構築
pub fn build_query_rq_input(in_mbox: &mut CmdMailbox, rqn: u32) {
    *in_mbox = CmdMailbox::zeroed();
    // query_rq_in.rqn lives at byte 0x09 (24 bits) after op_mod.
    in_mbox.write_be32(0x08, rqn & 0x00FF_FFFF);
}

/// QUERY_RQ 出力から RQ コンテキストを解析
pub fn parse_query_rq_output(out_mbox: &CmdMailbox) -> QueryRqInfo {
    let rqc = &out_mbox.data[0x20..];
    let wq = &rqc[0x30..];

    QueryRqInfo {
        state: get_bits_u32(rqc, 8, 4) as u8,
        mem_rq_type: get_bits_u32(rqc, 4, 4) as u8,
        flush_in_error_en: get_bits_u32(rqc, 13, 1) != 0,
        scatter_fcs: get_bits_u32(rqc, 2, 1) != 0,
        vlan_strip: get_bits_u32(rqc, 3, 1) == 0,
        cqn: get_bits_u32(rqc, 72, 24),
        rmpn: get_bits_u32(rqc, 136, 24),
        wq_type: get_bits_u32(wq, 0, 4) as u8,
        end_padding_mode: get_bits_u32(wq, 5, 2) as u8,
        pd: get_bits_u32(wq, 72, 24),
        uar_page: get_bits_u32(wq, 104, 24),
        dbr_addr: get_bits_u64(wq, 128),
        log_wq_stride: get_bits_u32(wq, 268, 4) as u8,
        log_wq_pg_sz: get_bits_u32(wq, 275, 5) as u8,
        log_wq_sz: get_bits_u32(wq, 283, 5) as u8,
    }
}

/// DESTROY_RQ コマンド入力の構築
pub fn build_destroy_rq_input(in_mbox: &mut CmdMailbox, rqn: u32) {
    build_destroy_queue24_input(in_mbox, rqn);
}

/// MODIFY_RQ コマンド入力の構築
pub fn build_modify_rq_input(
    in_mbox: &mut CmdMailbox,
    rqn: u32,
    current_state: u8,
    next_state: u8,
) {
    *in_mbox = CmdMailbox::zeroed();
    let rq_state_and_num = (((current_state as u32) & 0x0F) << 28) | (rqn & 0x00FF_FFFF);
    // For state transition, leave modify_bitmask cleared and use
    // rq_state + ctx.state only.
    in_mbox.write_be32(0x08, rq_state_and_num);
    let mut layout = RqContextLayout::new(&mut in_mbox.data[0x20..]);
    layout.set_state(next_state);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::defs::eq_event_mask;
    use crate::structs::get_bits_u32;

    #[test]
    fn create_eq_sets_ifc_required_fields() {
        let mut in_mbox = CmdMailbox::zeroed();
        build_create_eq_input(&mut in_mbox, 8, 0x1000, 0x123, 0x4, eq_event_mask::STANDARD);

        let ctx = &in_mbox.data[0x10..];
        assert_eq!(get_bits_u32(ctx, 20, 4), 0);
        assert_eq!(get_bits_u32(ctx, 84, 6), 0);
        assert_eq!(get_bits_u32(ctx, 99, 5), 8);
        assert_eq!(get_bits_u32(ctx, 104, 24), 0x123);
        assert_eq!(get_bits_u32(ctx, 180, 12), 0x4);
        assert_eq!(get_bits_u32(ctx, 195, 5), 0);
        assert_eq!(
            &in_mbox.data[CREATE_EQ_EVENT_MASK_OFFSET..CREATE_EQ_EVENT_MASK_OFFSET + 8],
            &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2e, 0x01]
        );
    }

    #[test]
    fn create_cq_sets_ifc_required_fields() {
        let mut in_mbox = CmdMailbox::zeroed();
        build_create_cq_input(&mut in_mbox, 6, 0x4000, 0x5000, 0x123, 0x456, false);

        let ctx = &in_mbox.data[0x10..];
        assert_eq!(get_bits_u32(ctx, 20, 4), 0);
        assert_eq!(get_bits_u32(ctx, 84, 6), 0);
        assert_eq!(get_bits_u32(ctx, 99, 5), 6);
        assert_eq!(get_bits_u32(ctx, 104, 24), 0x123);
        assert_eq!(get_bits_u32(ctx, 160, 32), 0x456);
        assert_eq!(get_bits_u32(ctx, 195, 5), 0);
        assert_eq!(get_bits_u32(ctx, 17, 1), 0);
        assert_eq!(in_mbox.read_be64(0x48), 0x5000);
    }

    #[test]
    fn create_cq_enables_cqe_compression_bit() {
        let mut in_mbox = CmdMailbox::zeroed();
        build_create_cq_input(&mut in_mbox, 6, 0x4000, 0x5000, 0x123, 0x456, true);
        let ctx = &in_mbox.data[0x10..];
        assert_eq!(get_bits_u32(ctx, 17, 1), 1);
    }

    #[test]
    fn destroy_eq_uses_only_the_eight_bit_grant() {
        // Linux v6.12 mlx5_ifc.h:8864–8873, 8145–8156.
        let mut mailbox = CmdMailbox::zeroed();
        mailbox.data[8..12].copy_from_slice(&[0xab, 0xcd, 0xef, 0x7a]);
        let number = parse_create_eq_output(&mailbox);
        assert_eq!(number, 0x7a);
        mailbox.data[..16].fill(0xff);
        build_destroy_eq_input(&mut mailbox, number);
        assert_eq!(
            &mailbox.data[..16],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x7a, 0, 0, 0, 0]
        );
    }

    #[test]
    fn destroy_queues_use_the_returned_24_bit_grant_not_op_mod() {
        fn check(parse: fn(&CmdMailbox) -> u32, destroy: fn(&mut CmdMailbox, u32)) {
            let mut mailbox = CmdMailbox::zeroed();
            mailbox.data[8..12].copy_from_slice(&[0xab, 0xcd, 0xef, 0x7a]);
            let number = parse(&mailbox);
            assert_eq!(number, 0xcdef7a);
            mailbox.data[..16].fill(0xff);
            destroy(&mut mailbox, number);
            assert_eq!(
                &mailbox.data[..16],
                &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0xcd, 0xef, 0x7a, 0, 0, 0, 0]
            );
        }
        check(parse_create_sq_output, build_destroy_sq_input);
        check(parse_create_rq_output, build_destroy_rq_input);
        check(parse_create_rmp_output, build_destroy_rmp_input);
        check(parse_create_cq_output, build_destroy_cq_input);
    }

    #[test]
    fn parse_create_eq_output_reads_eqn_from_ifc_offset() {
        let mut out_mbox = CmdMailbox::zeroed();
        out_mbox.data[0x0B] = 0x7A;
        assert_eq!(parse_create_eq_output(&out_mbox), 0x7A);
    }

    #[test]
    fn parse_create_cq_output_reads_cqn_from_ifc_offset() {
        let mut out_mbox = CmdMailbox::zeroed();
        out_mbox.data[0x09] = 0xAB;
        out_mbox.data[0x0A] = 0xCD;
        out_mbox.data[0x0B] = 0x12;
        assert_eq!(parse_create_cq_output(&out_mbox), 0x00ab_cd12);
    }

    #[test]
    fn query_sq_input_uses_ifc_object_offset() {
        let mut in_mbox = CmdMailbox::zeroed();
        build_query_sq_input(&mut in_mbox, 0x123456);
        assert_eq!(in_mbox.read_be32(0x08), 0x0012_3456);
    }

    #[test]
    fn query_rq_input_uses_ifc_object_offset() {
        let mut in_mbox = CmdMailbox::zeroed();
        build_query_rq_input(&mut in_mbox, 0x234567);
        assert_eq!(in_mbox.read_be32(0x08), 0x0023_4567);
    }

    #[test]
    fn create_sq_uses_64b_wqe_stride() {
        let mut in_mbox = CmdMailbox::zeroed();
        build_create_sq_input(
            &mut in_mbox,
            8,
            0x1000,
            0x2000,
            0x123,
            0x456,
            0x789,
            0xabc,
            1,
            true,
            1,
        );

        assert_eq!(get_bits_u32(&in_mbox.data[0x50..], 268, 4), 6);
        assert_eq!(get_bits_u32(&in_mbox.data[0x20..], 5, 3), 1);
        assert_eq!(get_bits_u32(&in_mbox.data[0x20..], 13, 1), 1);
        assert_eq!(get_bits_u32(&in_mbox.data[0x20..], 26, 2), 1);
    }

    #[test]
    fn create_rq_uses_16b_wqe_stride() {
        let mut in_mbox = CmdMailbox::zeroed();
        build_create_rq_input(
            &mut in_mbox,
            8,
            0x3000,
            0x4000,
            0x123,
            0x456,
            0x789,
            false,
            false,
        );

        let ctx = &in_mbox.data[0x20..];
        assert_eq!(get_bits_u32(ctx, 4, 4), 0); // mem_rq_type (MEMORY_RQ_INLINE)
        assert_eq!(get_bits_u32(ctx, 13, 1), 1); // flush_in_error_en
        assert_eq!(get_bits_u32(ctx, 72, 24), 0x123); // cqn
        assert_eq!(get_bits_u32(&in_mbox.data[0x50..], 5, 2), 1); // end_padding_mode=ALIGN
        assert_eq!(get_bits_u32(&in_mbox.data[0x50..], 268, 4), 4); // log_wq_stride
    }

    #[test]
    fn create_rq_64b_stride_expands_pas_list() {
        let mut in_mbox = CmdMailbox::zeroed();
        build_create_rq_input_with_options(
            &mut in_mbox,
            8,
            0x8000,
            0x9000,
            0x123,
            0x456,
            0x789,
            false,
            false,
            0,
            None,
            true,
            1,
            1,
            6,
        );

        assert_eq!(get_bits_u32(&in_mbox.data[0x50..], 268, 4), 6);
        assert_eq!(in_mbox.read_be64(0x110), 0x8000);
        assert_eq!(in_mbox.read_be64(0x118), 0x9000);
        assert_eq!(in_mbox.read_be64(0x120), 0xa000);
        assert_eq!(in_mbox.read_be64(0x128), 0xb000);
        assert_eq!(in_mbox.read_be64(0x130), 0);
    }

    #[test]
    fn create_rq_with_mem_type_one_sets_rmpn() {
        let mut in_mbox = CmdMailbox::zeroed();
        build_create_rq_input_with_mem_type(
            &mut in_mbox,
            8,
            0x3000,
            0x4000,
            0x123,
            0x456,
            0x789,
            false,
            false,
            1,
            Some(0x00ab_cdef),
        );

        let ctx = &in_mbox.data[0x20..];
        assert_eq!(get_bits_u32(ctx, 4, 4), 1);
        assert_eq!(get_bits_u32(ctx, 136, 24), 0x00ab_cdef & 0x00ff_ffff);
    }

    #[test]
    fn create_rmp_input_sets_context_and_pas_fields() {
        let mut in_mbox = CmdMailbox::zeroed();
        build_create_rmp_input_with_options(
            &mut in_mbox,
            8,
            0x8000,
            0x9000,
            0x123,
            0x456,
            crate::defs::WqState::Reset as u8,
            true,
            0,
            0,
            6,
        );

        let ctx = &in_mbox.data[0x20..];
        assert_eq!(get_bits_u32(ctx, 8, 4), crate::defs::WqState::Reset as u32);
        assert_eq!(get_bits_u32(ctx, 32, 1), 1);
        assert_eq!(get_bits_u32(&in_mbox.data[0x50..], 0, 4), 0);
        assert_eq!(get_bits_u32(&in_mbox.data[0x50..], 5, 2), 0);
        assert_eq!(get_bits_u32(&in_mbox.data[0x50..], 72, 24), 0x123);
        assert_eq!(in_mbox.read_be64(0x60), 0x9000);
        assert_eq!(in_mbox.read_be64(0x110), 0x8000);
    }

    #[test]
    fn modify_sq_uses_ifc_offsets() {
        let mut in_mbox = CmdMailbox::zeroed();
        build_modify_sq_input(
            &mut in_mbox,
            0x12345,
            crate::defs::WqState::Reset as u8,
            crate::defs::WqState::Ready as u8,
        );

        assert_eq!(in_mbox.read_be32(0x08), 0x0001_2345);
        assert_eq!(in_mbox.read_be64(0x10), 0x0);
        assert_eq!(
            get_bits_u32(&in_mbox.data[0x20..], 8, 4),
            crate::defs::WqState::Ready as u32
        );
    }

    #[test]
    fn modify_rq_uses_ifc_offsets() {
        let mut in_mbox = CmdMailbox::zeroed();
        build_modify_rq_input(
            &mut in_mbox,
            0x23456,
            crate::defs::WqState::Reset as u8,
            crate::defs::WqState::Ready as u8,
        );

        assert_eq!(in_mbox.read_be32(0x08), 0x0002_3456);
        assert_eq!(in_mbox.read_be64(0x10), 0x0);
        assert_eq!(
            get_bits_u32(&in_mbox.data[0x20..], 8, 4),
            crate::defs::WqState::Ready as u32
        );
    }
}
