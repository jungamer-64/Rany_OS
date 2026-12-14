// ============================================================================
// drivers/mlx5/src/cmd/flow.rs - Flow Table & Steering Commands
// ============================================================================

use crate::cmd::CmdMailbox;
use crate::error::{Mlx5Error, Mlx5Result};
use crate::flow::{FlowAction, FlowTableConfig, MatchCriteria, MatchValue};
use crate::structs::set_bits_u32;

const FT_TABLE_TYPE_BIT: usize = 128;
const FT_CTX_LEVEL_BIT: usize = 200;
const FT_CTX_LOG_SIZE_BIT: usize = 216;

const FG_TABLE_TYPE_BIT: usize = 128;
const FG_GROUP_TYPE_BIT: usize = 140;
const FG_TABLE_ID_BIT: usize = 168;
const FG_START_FLOW_INDEX_BIT: usize = 224;
const FG_END_FLOW_INDEX_BIT: usize = 288;
const FG_MATCH_DEFINER_ID_BIT: usize = 336;
const FG_MATCH_CRITERIA_ENABLE_BIT: usize = 504;
const FG_MATCH_CRITERIA_BASE: usize = 0x40;

const FTE_TABLE_TYPE_BIT: usize = 128;
const FTE_TABLE_ID_BIT: usize = 168;
const FTE_FLOW_INDEX_BIT: usize = 256;
const FTE_FLOW_CONTEXT_GROUP_ID_BIT: usize = 544;
const FTE_FLOW_CONTEXT_ACTION_BIT: usize = 624;
const FTE_FLOW_CONTEXT_DEST_LIST_SIZE_BIT: usize = 648;
const FTE_MATCH_VALUE_BASE: usize = 0x80;
const FTE_DEST_BASE: usize = 0x340;

const DEST_TYPE_TIR: u32 = 0x2;
const FLOW_GROUP_TYPE_TCAM_SUBTABLE: u32 = 0x0;
const MATCH_CRITERIA_ENABLE_OUTER_HEADERS: u32 = 1 << 0;

/// CREATE_FLOW_TABLE コマンド入力の構築
pub fn build_create_flow_table_input(in_mbox: &mut CmdMailbox, config: &FlowTableConfig) {
    *in_mbox = CmdMailbox::zeroed();
    set_bits_u32(
        &mut in_mbox.data,
        FT_TABLE_TYPE_BIT,
        8,
        config.table_type as u32,
    );
    set_bits_u32(&mut in_mbox.data, FT_CTX_LEVEL_BIT, 8, config.level as u32);
    set_bits_u32(
        &mut in_mbox.data,
        FT_CTX_LOG_SIZE_BIT,
        8,
        config.log_size as u32,
    );
}

/// CREATE_FLOW_TABLE 出力からテーブルIDを解析
pub fn parse_create_flow_table_output(out_mbox: &CmdMailbox) -> u32 {
    out_mbox.read_be24(0x09)
}

/// DESTROY_FLOW_TABLE コマンド入力の構築
pub fn build_destroy_flow_table_input(in_mbox: &mut CmdMailbox, table_id: u32) {
    *in_mbox = CmdMailbox::zeroed();
    set_bits_u32(
        &mut in_mbox.data,
        FT_TABLE_TYPE_BIT,
        8,
        crate::flow::FlowTableType::NicRx as u32,
    );
    set_bits_u32(
        &mut in_mbox.data,
        FG_TABLE_ID_BIT,
        24,
        table_id & 0x00ff_ffff,
    );
}

/// CREATE_FLOW_GROUP コマンド入力の構築
///
/// # Errors
/// The generic L4 flag cannot identify a TCP or UDP mask. Reject it rather
/// than programming an unrelated or broader match.
pub fn build_create_flow_group_input(
    in_mbox: &mut CmdMailbox,
    table_id: u32,
    start_index: u32,
    end_index: u32,
    criteria: &MatchCriteria,
) -> Mlx5Result<()> {
    if criteria.outer_l4 {
        return Err(Mlx5Error::NotSupported);
    }
    *in_mbox = CmdMailbox::zeroed();
    set_bits_u32(
        &mut in_mbox.data,
        FG_TABLE_TYPE_BIT,
        8,
        crate::flow::FlowTableType::NicRx as u32,
    );
    set_bits_u32(
        &mut in_mbox.data,
        FG_GROUP_TYPE_BIT,
        4,
        FLOW_GROUP_TYPE_TCAM_SUBTABLE,
    );
    set_bits_u32(
        &mut in_mbox.data,
        FG_TABLE_ID_BIT,
        24,
        table_id & 0x00ff_ffff,
    );
    set_bits_u32(&mut in_mbox.data, FG_START_FLOW_INDEX_BIT, 32, start_index);
    set_bits_u32(&mut in_mbox.data, FG_END_FLOW_INDEX_BIT, 32, end_index);
    set_bits_u32(&mut in_mbox.data, FG_MATCH_DEFINER_ID_BIT, 16, 0);

    let mut criteria_enable = 0u32;
    if criteria.outer_l2 || criteria.outer_l3 {
        criteria_enable |= MATCH_CRITERIA_ENABLE_OUTER_HEADERS;
    }
    set_bits_u32(
        &mut in_mbox.data,
        FG_MATCH_CRITERIA_ENABLE_BIT,
        8,
        criteria_enable,
    );

    if (criteria_enable & MATCH_CRITERIA_ENABLE_OUTER_HEADERS) != 0 {
        let mut outer = crate::structs::cmd::FteMatchSetLyr24Layout::new(
            &mut in_mbox.data[FG_MATCH_CRITERIA_BASE..],
        )
        .ok_or(Mlx5Error::InvalidParameter)?;
        if criteria.outer_l2 {
            // Match on destination MAC for unicast/broadcast steering.
            outer.dmac_mut().fill(0xff);
        }
        if criteria.outer_l3 {
            outer.set_ip_protocol(0xff);
            // IPv4 and IPv6 use the same two address unions.
            outer.src_ipv6_mut().fill(0xff);
            outer.dst_ipv6_mut().fill(0xff);
        }
    }
    Ok(())
}

/// CREATE_FLOW_GROUP 出力からグループIDを解析
pub fn parse_create_flow_group_output(out_mbox: &CmdMailbox) -> u32 {
    out_mbox.read_be24(0x09)
}

/// DESTROY_FLOW_GROUP コマンド入力の構築
pub fn build_destroy_flow_group_input(in_mbox: &mut CmdMailbox, table_id: u32, group_id: u32) {
    *in_mbox = CmdMailbox::zeroed();
    set_bits_u32(
        &mut in_mbox.data,
        FG_TABLE_TYPE_BIT,
        8,
        crate::flow::FlowTableType::NicRx as u32,
    );
    set_bits_u32(
        &mut in_mbox.data,
        FG_TABLE_ID_BIT,
        24,
        table_id & 0x00ff_ffff,
    );
    set_bits_u32(&mut in_mbox.data, 192, 32, group_id);
}

/// SET_FLOW_TABLE_ENTRY コマンド入力の構築
///
/// # Errors
/// Reject mixed address families and ports without a protocol-specific group
/// mask before the caller can submit an ambiguous entry.
pub fn build_set_flow_table_entry_input(
    in_mbox: &mut CmdMailbox,
    table_id: u32,
    flow_index: u32,
    group_id: u32,
    action: FlowAction,
    destination_tirn: Option<u32>,
    match_value: &MatchValue,
) -> Mlx5Result<()> {
    if match_value.src_port.is_some() || match_value.dst_port.is_some() {
        return Err(Mlx5Error::NotSupported);
    }
    let ipv4 = match_value.src_ipv4.is_some() || match_value.dst_ipv4.is_some();
    let ipv6 = match_value.src_ipv6.is_some() || match_value.dst_ipv6.is_some();
    if ipv4 && ipv6 {
        return Err(Mlx5Error::InvalidParameter);
    }
    *in_mbox = CmdMailbox::zeroed();
    set_bits_u32(
        &mut in_mbox.data,
        FTE_TABLE_TYPE_BIT,
        8,
        crate::flow::FlowTableType::NicRx as u32,
    );
    set_bits_u32(
        &mut in_mbox.data,
        FTE_TABLE_ID_BIT,
        24,
        table_id & 0x00ff_ffff,
    );
    set_bits_u32(&mut in_mbox.data, FTE_FLOW_INDEX_BIT, 32, flow_index);
    set_bits_u32(
        &mut in_mbox.data,
        FTE_FLOW_CONTEXT_GROUP_ID_BIT,
        32,
        group_id,
    );
    set_bits_u32(
        &mut in_mbox.data,
        FTE_FLOW_CONTEXT_ACTION_BIT,
        16,
        action as u32,
    );

    // default: no forwarding destinations (e.g., drop)
    set_bits_u32(
        &mut in_mbox.data,
        FTE_FLOW_CONTEXT_DEST_LIST_SIZE_BIT,
        24,
        0,
    );
    if let Some(tirn) = destination_tirn {
        set_bits_u32(
            &mut in_mbox.data,
            FTE_FLOW_CONTEXT_DEST_LIST_SIZE_BIT,
            24,
            1,
        );
        set_bits_u32(&mut in_mbox.data[FTE_DEST_BASE..], 0, 8, DEST_TYPE_TIR);
        set_bits_u32(
            &mut in_mbox.data[FTE_DEST_BASE..],
            8,
            24,
            tirn & 0x00ff_ffff,
        );
    }

    let mut layout =
        crate::structs::cmd::FteMatchSetLyr24Layout::new(&mut in_mbox.data[FTE_MATCH_VALUE_BASE..])
            .ok_or(Mlx5Error::InvalidParameter)?;

    // Outer L2
    if let Some(mac) = match_value.dst_mac {
        layout.dmac_mut().copy_from_slice(&mac);
    }
    if let Some(mac) = match_value.src_mac {
        layout.smac_mut().copy_from_slice(&mac);
    }
    if let Some(etype) = match_value.ethertype {
        layout.set_ethertype(etype);
    }

    // Outer L3
    if let Some(proto) = match_value.ip_protocol {
        layout.set_ip_protocol(proto);
    }
    if let Some(ip) = match_value.src_ipv4 {
        layout.src_ipv4_mut().copy_from_slice(&ip.to_be_bytes());
    }
    if let Some(ip) = match_value.dst_ipv4 {
        layout.dst_ipv4_mut().copy_from_slice(&ip.to_be_bytes());
    }
    if let Some(ip6) = match_value.src_ipv6 {
        layout.src_ipv6_mut().copy_from_slice(&ip6);
    }
    if let Some(ip6) = match_value.dst_ipv6 {
        layout.dst_ipv6_mut().copy_from_slice(&ip6);
    }

    Ok(())
}

/// DELETE_FLOW_TABLE_ENTRY コマンド入力の構築
pub fn build_delete_flow_table_entry_input(
    in_mbox: &mut CmdMailbox,
    table_id: u32,
    flow_index: u32,
) {
    *in_mbox = CmdMailbox::zeroed();
    set_bits_u32(
        &mut in_mbox.data,
        FTE_TABLE_TYPE_BIT,
        8,
        crate::flow::FlowTableType::NicRx as u32,
    );
    set_bits_u32(
        &mut in_mbox.data,
        FTE_TABLE_ID_BIT,
        24,
        table_id & 0x00ff_ffff,
    );
    set_bits_u32(&mut in_mbox.data, FTE_FLOW_INDEX_BIT, 32, flow_index);
}

/// CREATE_RQT コマンド入力の構築
pub fn build_create_rqt_input(in_mbox: &mut CmdMailbox, rq_numbers: &[u32], log_rqt_size: u8) {
    *in_mbox = CmdMailbox::zeroed();
    let ctx_base = 0x10;
    in_mbox.write_be32(ctx_base, log_rqt_size as u32);
    in_mbox.write_be32(ctx_base + 0x04, rq_numbers.len() as u32);
    for (i, &rqn) in rq_numbers.iter().enumerate() {
        let off = 0x20 + i * 4;
        if off + 4 <= crate::defs::MLX5_CMD_MBOX_SIZE {
            in_mbox.write_be32(off, rqn);
        }
    }
}

/// CREATE_RQT 出力からRQT番号を解析
pub fn parse_create_rqt_output(out_mbox: &CmdMailbox) -> u32 {
    out_mbox.read_be24(0x09)
}

/// DESTROY_RQT コマンド入力の構築
pub fn build_destroy_rqt_input(in_mbox: &mut CmdMailbox, rqtn: u32) {
    *in_mbox = CmdMailbox::zeroed();
    in_mbox.write_be32(0x04, rqtn & 0x00FF_FFFF);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::structs::get_bits_u32;

    #[test]
    fn create_flow_table_sets_ifc_fields() {
        let mut in_mbox = CmdMailbox::zeroed();
        let cfg = FlowTableConfig {
            table_type: crate::flow::FlowTableType::NicRx,
            log_size: 7,
            level: 3,
        };
        build_create_flow_table_input(&mut in_mbox, &cfg);
        assert_eq!(get_bits_u32(&in_mbox.data, FT_TABLE_TYPE_BIT, 8), 0);
        assert_eq!(get_bits_u32(&in_mbox.data, FT_CTX_LEVEL_BIT, 8), 3);
        assert_eq!(get_bits_u32(&in_mbox.data, FT_CTX_LOG_SIZE_BIT, 8), 7);
    }

    #[test]
    fn create_flow_group_sets_ifc_fields() {
        let mut in_mbox = CmdMailbox::zeroed();
        let criteria = MatchCriteria {
            outer_l2: true,
            ..Default::default()
        };
        build_create_flow_group_input(&mut in_mbox, 0x12345, 0, 63, &criteria).unwrap();

        assert_eq!(get_bits_u32(&in_mbox.data, FG_TABLE_TYPE_BIT, 8), 0);
        assert_eq!(get_bits_u32(&in_mbox.data, FG_GROUP_TYPE_BIT, 4), 0);
        assert_eq!(get_bits_u32(&in_mbox.data, FG_TABLE_ID_BIT, 24), 0x12345);
        assert_eq!(get_bits_u32(&in_mbox.data, FG_START_FLOW_INDEX_BIT, 32), 0);
        assert_eq!(get_bits_u32(&in_mbox.data, FG_END_FLOW_INDEX_BIT, 32), 63);
        assert_eq!(
            get_bits_u32(&in_mbox.data, FG_MATCH_CRITERIA_ENABLE_BIT, 8),
            1
        );
        // Golden mailbox offsets, independent of the codec: mlx5_ifc.h v6.12
        // create_flow_group_in (8822–8859) and outer_headers (534–571).
        let mut mask = [0u8; 64];
        mask[8..14].fill(0xff);
        assert_eq!(&in_mbox.data[0x40..0x80], &mask);
        assert_eq!(&in_mbox.data[0x80..0xc0], &[0; 64]);
    }

    #[test]
    fn set_fte_sets_destination_and_match_fields() {
        let mut in_mbox = CmdMailbox::zeroed();
        let mv = MatchValue {
            dst_mac: Some([1, 2, 3, 4, 5, 6]),
            ..Default::default()
        };
        build_set_flow_table_entry_input(
            &mut in_mbox,
            0x23456,
            0x11,
            0x22,
            FlowAction::Allow,
            Some(0x34567),
            &mv,
        )
        .unwrap();

        assert_eq!(get_bits_u32(&in_mbox.data, FTE_TABLE_TYPE_BIT, 8), 0);
        assert_eq!(get_bits_u32(&in_mbox.data, FTE_TABLE_ID_BIT, 24), 0x23456);
        assert_eq!(get_bits_u32(&in_mbox.data, FTE_FLOW_INDEX_BIT, 32), 0x11);
        assert_eq!(
            get_bits_u32(&in_mbox.data, FTE_FLOW_CONTEXT_GROUP_ID_BIT, 32),
            0x22
        );
        assert_eq!(
            get_bits_u32(&in_mbox.data, FTE_FLOW_CONTEXT_DEST_LIST_SIZE_BIT, 24),
            1
        );
        assert_eq!(
            get_bits_u32(&in_mbox.data[FTE_DEST_BASE..], 0, 8),
            DEST_TYPE_TIR
        );
        assert_eq!(get_bits_u32(&in_mbox.data[FTE_DEST_BASE..], 8, 24), 0x34567);
        // set_fte_in.flow_context.match_value starts at byte 128
        // (mlx5_ifc.h v6.12, lines 4799–4827 and 3570–3598).
        let mut expected = [0u8; 64];
        expected[8..14].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        assert_eq!(&in_mbox.data[0x80..0xc0], &expected);
        assert_eq!(&in_mbox.data[0xc0..0x100], &[0; 64]);
    }

    #[test]
    fn wildcard_has_no_match_and_ip_masks_stop_before_misc() {
        let mut mailbox = CmdMailbox::zeroed();
        let criteria = MatchCriteria {
            outer_l3: true,
            ..Default::default()
        };
        build_create_flow_group_input(&mut mailbox, 1, 0, 63, &criteria).unwrap();
        let mut mask = [0u8; 64];
        mask[16] = 0xff;
        mask[32..64].fill(0xff);
        assert_eq!(&mailbox.data[0x40..0x80], &mask);
        assert_eq!(&mailbox.data[0x80..0xc0], &[0; 64]);
        build_create_flow_group_input(&mut mailbox, 1, 64, 127, &MatchCriteria::default()).unwrap();
        assert_eq!(mailbox.data[0x3f], 0);
        assert_eq!(&mailbox.data[0x40..0xc0], &[0; 128]);
        encode_entry(&mut mailbox, &MatchValue::default()).unwrap();
        assert_eq!(&mailbox.data[0x80..0x100], &[0; 128]);
    }

    fn encode_entry(mailbox: &mut CmdMailbox, value: &MatchValue) -> Mlx5Result<()> {
        build_set_flow_table_entry_input(mailbox, 1, 64, 2, FlowAction::Allow, Some(3), value)
    }

    #[test]
    fn outer_addresses_share_ip_slots_without_clobbering_l2_or_protocol() {
        let mut mailbox = CmdMailbox::zeroed();
        let ipv4 = MatchValue {
            src_mac: Some([1, 2, 3, 4, 5, 6]),
            dst_mac: Some([11, 12, 13, 14, 15, 16]),
            ethertype: Some(0x0800),
            ip_protocol: Some(17),
            src_ipv4: Some(0xc000_0201),
            dst_ipv4: Some(0xcb00_7102),
            ..Default::default()
        };
        encode_entry(&mut mailbox, &ipv4).unwrap();
        let mut expected = [0u8; 64];
        expected[..14].copy_from_slice(&[1, 2, 3, 4, 5, 6, 8, 0, 11, 12, 13, 14, 15, 16]);
        expected[16] = 17;
        expected[44..48].copy_from_slice(&[192, 0, 2, 1]);
        expected[60..64].copy_from_slice(&[203, 0, 113, 2]);
        assert_eq!(&mailbox.data[0x80..0xc0], &expected);
        assert_eq!(&mailbox.data[0xc0..0x100], &[0; 64]);

        let ipv6 = MatchValue {
            src_ipv6: Some([0x11; 16]),
            dst_ipv6: Some([0x22; 16]),
            ..Default::default()
        };
        encode_entry(&mut mailbox, &ipv6).unwrap();
        assert_eq!(&mailbox.data[0xa0..0xb0], &[0x11; 16]);
        assert_eq!(&mailbox.data[0xb0..0xc0], &[0x22; 16]);
        assert_eq!(&mailbox.data[0xc0..0x100], &[0; 64]);
    }

    #[test]
    fn ambiguous_selectors_are_rejected_before_firmware_submission() {
        let mut mailbox = CmdMailbox::zeroed();
        let l4 = MatchCriteria {
            outer_l4: true,
            ..Default::default()
        };
        assert_eq!(
            build_create_flow_group_input(&mut mailbox, 1, 0, 63, &l4),
            Err(Mlx5Error::NotSupported)
        );
        let ports = MatchValue {
            dst_port: Some(53),
            ..Default::default()
        };
        assert_eq!(
            encode_entry(&mut mailbox, &ports),
            Err(Mlx5Error::NotSupported)
        );
        let mixed = MatchValue {
            src_ipv4: Some(1),
            src_ipv6: Some([2; 16]),
            ..Default::default()
        };
        assert_eq!(
            encode_entry(&mut mailbox, &mixed),
            Err(Mlx5Error::InvalidParameter)
        );
    }
}
