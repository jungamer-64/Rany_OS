// ============================================================================
// kernel/src/net/runtime/stack/core_impl/protocol_impl/mod.rs - ランタイム / スタック / コア実装 / プロトコル実装 モジュール
// ============================================================================
//! Contains protocol-level `impl NetworkStack` methods, split into sub-files
//! by protocol responsibility:
//!
//!   - `arp.rs`      — ARP packet processing, request/reply/probe sending, ARP cache
//!   - `icmp.rs`     — ICMP processing, error messages, PMTUD, echo request/reply
//!   - `udp_tx.rs`   — UDP raw send, packet-native TX, MAC resolution
//!   - (this file)   — DHCP lease, TCP/UDP data processing,
//!                      transmit wrapper, configuration, periodic maintenance

use super::*;

mod arp;
mod icmp;
mod udp_tx;

impl NetworkStack {
    pub fn process_udp_payload(
        &mut self,
        if_id: crate::net::runtime::manager::NetIfId,
        packet: crate::net::payload::OwnedPayloadWindow,
        src_ip: Ipv4Address,
        dst_ip: Ipv4Address,
        ttl: u8,
        current_time: u64,
    ) {
        let resolved_if_id = if_id;
        if !self.interfaces.contains_key(&resolved_if_id) {
            return;
        }
        let result = UdpProcessor::process_window_on(
            self.runtime,
            resolved_if_id,
            packet,
            src_ip,
            dst_ip,
            ttl,
        );
        match result {
            Ok(()) => {}
            Err((UdpResult::NoEndpoint, original_packet)) => {
                if let Some(stats) = self.interface_stats(resolved_if_id) {
                    stats.record_dropped();
                }
                if !dst_ip.is_broadcast() && !dst_ip.is_multicast() {
                    self.send_icmp_error_payload(
                        resolved_if_id,
                        src_ip,
                        DestUnreachCode::PortUnreachable,
                        None,
                        original_packet,
                        current_time,
                    );
                }
            }
            Err((UdpResult::DeliveryRejected, _)) => {
                if let Some(stats) = self.interface_stats(resolved_if_id) {
                    stats.record_dropped();
                }
            }
            Err((UdpResult::ChecksumError | UdpResult::Invalid, _)) => {
                if let Some(stats) = self.interface_stats(resolved_if_id) {
                    stats.record_rx_error();
                }
            }
        }
    }

    pub(crate) fn process_udp_payload_v6(
        &mut self,
        if_id: crate::net::runtime::manager::NetIfId,
        packet: crate::net::payload::OwnedPayloadWindow,
        src: crate::net::l3::ipv6::Ipv6Address,
        dst: crate::net::l3::ipv6::Ipv6Address,
        hop_limit: u8,
    ) {
        let resolved_if_id = if_id;
        if !self.interfaces.contains_key(&resolved_if_id) {
            return;
        }
        let result = UdpProcessor::process_window_v6_on(
            self.runtime,
            resolved_if_id,
            packet,
            src,
            dst,
            hop_limit,
        );
        match result {
            Ok(()) => {}
            Err((UdpResult::NoEndpoint, original_packet)) => {
                if let Some(stats) = self.interface_stats(resolved_if_id) {
                    stats.record_dropped();
                }
                self.send_icmpv6_error_payload(resolved_if_id, src, 4, original_packet);
            }
            Err((UdpResult::DeliveryRejected, _)) => {
                if let Some(stats) = self.interface_stats(resolved_if_id) {
                    stats.record_dropped();
                }
            }
            Err((UdpResult::ChecksumError | UdpResult::Invalid, _)) => {
                if let Some(stats) = self.interface_stats(resolved_if_id) {
                    stats.record_rx_error();
                }
            }
        }
    }
}
