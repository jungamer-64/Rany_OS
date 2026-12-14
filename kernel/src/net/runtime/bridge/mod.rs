// ============================================================================
// kernel/src/net/runtime/bridge/mod.rs - Network stack glue
// ============================================================================
//!
//! ネットワークドライバと NetworkStack を接続する stack glue モジュール。
//! 具体的な interface を伴う RX/TX と interface 別統計を担当します。

use crate::net::obs::{
    observability_in,
    trace::{NetEventKind, NetLayer},
};
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::device;
use crate::net::runtime::manager::NetIfId;

use crate::sync::PoisonRwLock;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_api::resource::net::PacketByteCount;
use kernel_api::service::netdev::{
    NET_RX_FLAG_IP_CSUM_VERIFIED, NET_RX_FLAG_L4_CSUM_VERIFIED, ReceivedPacket, RxSubmitError,
};

extern crate alloc;

// ============================================================================
// Bridge State
// ============================================================================

#[derive(Debug, Clone, Copy)]
pub struct StackGlueInterfaceStats {
    pub if_id: NetIfId,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub initialized: bool,
}

/// Per-interface counters. Entries exist from port registration until the
/// interface is removed; the datapath updates them under the shared lock.
struct InterfaceCounters {
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
}

impl InterfaceCounters {
    const fn new(tx_packets: u64, rx_packets: u64) -> Self {
        Self {
            tx_packets: AtomicU64::new(tx_packets),
            rx_packets: AtomicU64::new(rx_packets),
        }
    }

    fn snapshot(&self, if_id: NetIfId) -> StackGlueInterfaceStats {
        StackGlueInterfaceStats {
            if_id,
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            initialized: true,
        }
    }
}

pub(crate) struct NetBridgeRuntimeState {
    if_stats: PoisonRwLock<BTreeMap<NetIfId, InterfaceCounters>>,
}

impl NetBridgeRuntimeState {
    pub const fn new() -> Self {
        Self {
            if_stats: PoisonRwLock::new(BTreeMap::new()),
        }
    }
}

fn runtime_state_for(runtime: NetRuntimeHandle) -> &'static NetBridgeRuntimeState {
    &runtime.context().bridge
}

/// Create the counters of a newly bound interface.
pub(crate) fn register_stack_glue_interface_in(runtime: NetRuntimeHandle, if_id: NetIfId) {
    runtime_state_for(runtime)
        .if_stats
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .entry(if_id)
        .or_insert(InterfaceCounters::new(0, 0));
}

fn count_interface_packet_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    counter: impl FnOnce(&InterfaceCounters) -> &AtomicU64,
) {
    if let Some(counters) = runtime_state_for(runtime)
        .if_stats
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&if_id)
    {
        counter(counters).fetch_add(1, Ordering::Relaxed);
    }
}

// ============================================================================
// Transmit Bridge
// ============================================================================

pub(crate) fn transmit_from_stack_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    frame: device::TxFrame,
    meta: kernel_api::service::netdev::NetTxMeta,
) -> Result<(), device::TxAdmissionError> {
    let frame_len = frame.total_len();
    let admitted = device::transmit_frame_in(runtime, if_id, frame, meta);
    let observability = observability_in(runtime);

    match &admitted {
        Ok(()) => {
            count_interface_packet_in(runtime, if_id, |counters| &counters.tx_packets);
            observability.counters().record_tx(frame_len);
            observability
                .trace()
                .push(NetLayer::Driver, NetEventKind::Tx, "device queued tx");
        }
        Err(error) => {
            observability.counters().record_error();
            observability.trace().push(
                NetLayer::Driver,
                NetEventKind::Error,
                error.cause().as_str(),
            );
        }
    }
    admitted
}

// ============================================================================
// Receive Bridge
// ============================================================================

/// Enqueue a device completion after port and interface admission. Protocol
/// dispatch checks the interface again because work can wait in this queue.
pub(super) fn enqueue_received_frame(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    received: ReceivedPacket,
) -> Result<(), RxSubmitError> {
    let observability = observability_in(runtime);
    let (mut packet, meta) = received.into_parts();
    if let Some(header_size) = PacketByteCount::new(meta.layout().header_len())
        && packet.try_advance(header_size).is_err()
    {
        observability.counters().record_drop();
        return Err(RxSubmitError::InvalidFrame);
    }
    if meta.flags() & NET_RX_FLAG_IP_CSUM_VERIFIED != 0 {
        packet.meta_mut().set_ip_csum_verified();
    }
    if meta.flags() & NET_RX_FLAG_L4_CSUM_VERIFIED != 0 {
        packet.meta_mut().set_l4_csum_verified();
    }

    compute_and_set_flow_hash(&mut packet);
    if let Err(cause) = super::command::try_enqueue_ingress_packet_in(runtime, if_id, packet) {
        observability.counters().record_drop();
        observability
            .trace()
            .push(NetLayer::Driver, NetEventKind::Error, cause.as_str());
        return Err(cause);
    }
    observability
        .counters()
        .record_rx(meta.layout().payload_len());
    observability
        .trace()
        .push(NetLayer::Driver, NetEventKind::Rx, "rx packet");
    count_interface_packet_in(runtime, if_id, |counters| &counters.rx_packets);
    Ok(())
}

fn compute_and_set_flow_hash(packet: &mut crate::net::datapath::mempool::PacketRef) {
    use crate::net::l2::ethernet::{EtherType, EthernetFrame};
    let Some((ethertype, data)) =
        EthernetFrame::parse(packet.data()).and_then(|frame| frame.network_payload())
    else {
        packet.meta_mut().flow_hash = 0;
        return;
    };
    let flow_hash = if ethertype == EtherType::Ipv4 && data.len() >= 20 {
        let ihl = (data[0] & 0x0F) as usize * 4;
        let proto = data[9];
        let frag_id = u16::from_be_bytes([data[4], data[5]]);
        let src_ip = u32::from_be_bytes([data[12], data[13], data[14], data[15]]);
        let dst_ip = u32::from_be_bytes([data[16], data[17], data[18], data[19]]);
        let frag_off = u16::from_be_bytes([data[6], data[7]]) & 0x3FFF;
        let is_frag = frag_off != 0; // More Fragments bit or a non-zero offset

        if is_frag {
            crate::net::datapath::optimization::FlowAffinity::hash_5tuple(
                src_ip, dst_ip, frag_id, frag_id, proto,
            )
        } else if (proto == 6 || proto == 17) && data.len() >= ihl + 4 {
            let l4_offset = ihl;
            let src_port = u16::from_be_bytes([data[l4_offset], data[l4_offset + 1]]);
            let dst_port = u16::from_be_bytes([data[l4_offset + 2], data[l4_offset + 3]]);
            crate::net::datapath::optimization::FlowAffinity::hash_5tuple(
                src_ip, dst_ip, src_port, dst_port, proto,
            )
        } else {
            crate::net::datapath::optimization::FlowAffinity::hash_5tuple(
                src_ip, dst_ip, 0, 0, proto,
            )
        }
    } else if ethertype == EtherType::Ipv6 && data.len() >= 40 {
        // XOR-fold 128-bit addresses into u32 for Toeplitz hash
        let src_folded = u32::from_be_bytes([data[8], data[9], data[10], data[11]])
            ^ u32::from_be_bytes([data[12], data[13], data[14], data[15]])
            ^ u32::from_be_bytes([data[16], data[17], data[18], data[19]])
            ^ u32::from_be_bytes([data[20], data[21], data[22], data[23]]);
        let dst_folded = u32::from_be_bytes([data[24], data[25], data[26], data[27]])
            ^ u32::from_be_bytes([data[28], data[29], data[30], data[31]])
            ^ u32::from_be_bytes([data[32], data[33], data[34], data[35]])
            ^ u32::from_be_bytes([data[36], data[37], data[38], data[39]]);
        let mut next_header = data[6];
        let mut offset = 40usize; // past IPv6 base header

        // Walk extension headers to find Fragment Header or L4 header
        // Extension headers: Hop-by-Hop(0), Routing(43), Destination(60)
        // Fragment Header: 44
        // LOOP_PROOF: mode=bounded; bound=6; reason=IPv6 extension header chain is limited (Hop-by-Hop, Routing, Fragment, Destination, AH, ESP);
        for _ in 0..6 {
            match next_header {
                0 | 43 | 60 => {
                    // Extension header: next_header at offset, length at offset+1 (in 8-byte units excl. first 8)
                    if offset + 2 > data.len() {
                        break;
                    }
                    next_header = data[offset];
                    let ext_len = (data[offset + 1] as usize + 1) * 8;
                    offset += ext_len;
                }
                44 => {
                    // Fragment Header (8 bytes): next_header, reserved, frag_off+M, identification
                    if offset + 8 > data.len() {
                        return {
                            packet.meta_mut().flow_hash =
                                crate::net::datapath::optimization::FlowAffinity::hash_5tuple(
                                    src_folded,
                                    dst_folded,
                                    0,
                                    0,
                                    next_header,
                                );
                        };
                    }
                    let frag_proto = data[offset]; // next header after fragment
                    let frag_id = u32::from_be_bytes([
                        data[offset + 4],
                        data[offset + 5],
                        data[offset + 6],
                        data[offset + 7],
                    ]);
                    // Use (src, dst, frag_id_hi16, frag_id_lo16, proto) for fragment affinity
                    let frag_id_hi = (frag_id >> 16) as u16;
                    let frag_id_lo = (frag_id & 0xFFFF) as u16;
                    packet.meta_mut().flow_hash =
                        crate::net::datapath::optimization::FlowAffinity::hash_5tuple(
                            src_folded,
                            dst_folded,
                            frag_id_hi ^ frag_id_lo,
                            frag_id_lo,
                            frag_proto,
                        );
                    return;
                }
                _ => break, // L4 or unknown — stop walking
            }
        }

        // No Fragment Header found; hash by L4 ports if TCP/UDP
        if (next_header == 6 || next_header == 17) && offset + 4 <= data.len() {
            let src_port = u16::from_be_bytes([data[offset], data[offset + 1]]);
            let dst_port = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
            crate::net::datapath::optimization::FlowAffinity::hash_5tuple(
                src_folded,
                dst_folded,
                src_port,
                dst_port,
                next_header,
            )
        } else {
            crate::net::datapath::optimization::FlowAffinity::hash_5tuple(
                src_folded,
                dst_folded,
                0,
                0,
                next_header,
            )
        }
    } else {
        0
    };
    packet.meta_mut().flow_hash = flow_hash;
}

pub fn get_stack_glue_stats_for_interface_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
) -> Option<StackGlueInterfaceStats> {
    runtime_state_for(runtime)
        .if_stats
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&if_id)
        .map(|counters| counters.snapshot(if_id))
}

pub fn list_stack_glue_stats_in(runtime: NetRuntimeHandle) -> Vec<StackGlueInterfaceStats> {
    runtime_state_for(runtime)
        .if_stats
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(if_id, counters)| counters.snapshot(*if_id))
        .collect()
}

pub(crate) fn replace_stack_glue_interface_stats_in(
    runtime: NetRuntimeHandle,
    restored: Vec<StackGlueInterfaceStats>,
) {
    let mut stats = runtime_state_for(runtime)
        .if_stats
        .write()
        .unwrap_or_else(|e| e.into_inner());
    stats.clear();
    stats.extend(restored.into_iter().map(|entry| {
        (
            entry.if_id,
            InterfaceCounters::new(entry.tx_packets, entry.rx_packets),
        )
    }));
}

pub(crate) fn remove_stack_glue_interface_in(runtime: NetRuntimeHandle, if_id: NetIfId) {
    runtime_state_for(runtime)
        .if_stats
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&if_id);
}

#[cfg(test)]
mod tests {
    use super::compute_and_set_flow_hash;
    use crate::net::datapath::optimization::FlowAffinity;
    use crate::net::l4::test_support::packet_fixture_with_data;

    fn check_affinity(ether_type: u16, ip: &[u8], expected: u32) {
        for tagged in [false, true] {
            let mut frame = [0u8; 96];
            let offset = if tagged {
                frame[12..16].copy_from_slice(&[0x81, 0, 0, 7]);
                16
            } else {
                12
            };
            frame[offset..offset + 2].copy_from_slice(&ether_type.to_be_bytes());
            frame[offset + 2..offset + 2 + ip.len()].copy_from_slice(ip);
            let mut packet = packet_fixture_with_data(&frame);
            compute_and_set_flow_hash(&mut packet);
            assert_eq!(packet.meta().flow_hash, expected);
            assert_eq!(packet.data(), &frame);
        }
    }

    #[test]
    fn vlan_ipv4_options_and_fragments_keep_flow_affinity() {
        let mut ip = [0u8; 40];
        ip[0] = 0x46;
        ip[2..4].copy_from_slice(&40u16.to_be_bytes());
        ip[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        ip[9] = 17;
        ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
        ip[16..20].copy_from_slice(&[224, 0, 0, 251]);
        ip[24..28].copy_from_slice(&[0x12, 0x34, 0x14, 0xe9]);
        let expected = |a, b| FlowAffinity::hash_5tuple(0x0a00_0001, 0xe000_00fb, a, b, 17);
        check_affinity(0x0800, &ip, expected(0x1234, 5353));
        for field in [0x2000u16, 2] {
            ip[6..8].copy_from_slice(&field.to_be_bytes());
            check_affinity(0x0800, &ip, expected(0x1234, 0x1234));
        }
    }

    #[test]
    fn vlan_ipv6_extensions_and_fragments_keep_flow_affinity() {
        let mut ip = [0u8; 72];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&32u16.to_be_bytes());
        ip[23] = 1;
        ip[39] = 2;
        ip[40] = 6; // Hop-by-Hop header followed by TCP.
        ip[48..52].copy_from_slice(&[0x12, 0x34, 0, 80]);
        check_affinity(0x86dd, &ip, FlowAffinity::hash_5tuple(1, 2, 0x1234, 80, 6));
        ip[40] = 44; // Hop-by-Hop followed by Fragment.
        ip[48..56].copy_from_slice(&[6, 0, 0, 1, 0x12, 0x34, 0x56, 0x78]);
        for field in [1u16, 16] {
            ip[50..52].copy_from_slice(&field.to_be_bytes());
            check_affinity(
                0x86dd,
                &ip,
                FlowAffinity::hash_5tuple(1, 2, 0x1234 ^ 0x5678, 0x5678, 6),
            );
        }
    }
}
