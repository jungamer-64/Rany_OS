// ============================================================================
// kernel/src/net/runtime/stack/core_impl/protocol_impl/udp_tx.rs - ランタイム / スタック / コア実装 / プロトコル実装 / udp tx
// ============================================================================
//! UDP raw send helpers (IPv4), MAC address resolution via ARP/IGMP multicast,
//! and packet-owned UDP TX.

use super::*;
use crate::net::l4::udp::{UdpPorts, build_datagram, datagram_length};

impl NetworkStack {
    pub(crate) fn resolve_ipv4_next_hop_on(
        &mut self,
        if_id: super::NetIfId,
        dst_ip: Ipv4Address,
        config: &NetworkConfig,
        current_time: u64,
    ) -> Option<Ipv4Address> {
        if dst_ip.is_loopback() {
            return None;
        }

        if config.ipv4.is_local(&dst_ip) {
            return Some(dst_ip);
        }

        if let Some(state) = self.interfaces.get_mut(&if_id) {
            state.redirect_cache.set_time(current_time);
            if let Some(redirected_gateway) = state.redirect_cache.get(dst_ip) {
                return Some(redirected_gateway);
            }
        }

        if let Ok(Some(route)) =
            crate::net::runtime::manager::lookup_ipv4_route_in(self.runtime, dst_ip)
            && route.if_id == if_id
        {
            return Some(route.gateway.unwrap_or(dst_ip));
        }

        if !config.ipv4.gateway.is_any() {
            return Some(config.ipv4.gateway);
        }

        None
    }
}
