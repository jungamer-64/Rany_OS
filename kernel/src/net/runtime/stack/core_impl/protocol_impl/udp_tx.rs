// ============================================================================
// kernel/src/net/runtime/stack/core_impl/protocol_impl/udp_tx.rs - ランタイム / スタック / コア実装 / プロトコル実装 / udp tx
// ============================================================================
//! IPv4 egress path selection and UDP transmission.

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

        let state = self.current_arp_state_mut(if_id)?;
        state.redirect_cache.set_time(current_time);
        if let Some(redirected_gateway) = state.redirect_cache.get(dst_ip) {
            return Some(redirected_gateway);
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

    pub(crate) fn send_ipv4_udp(
        &mut self,
        if_id: NetIfId,
        source: Option<Ipv4Address>,
        destination: Ipv4Address,
        ports: UdpPorts,
        data: crate::net::l4::udp::UdpPayload,
        ttl: u8,
    ) -> Result<IpSendOutcome, NetworkError> {
        let (config, source) = self
            .resolve_ipv4_egress_on(if_id, source)
            .inspect_err(|_| self.record_dropped_on(if_id))?;
        let length = datagram_length(data.total_len())?;
        validate_ipv4_payload_len(usize::from(length))?;
        if !crate::net::security::firewall::check_egress_in(
            self.runtime,
            source.octets(),
            destination.octets(),
            IpProtocol::Udp.into(),
            ports.source(),
            ports.destination(),
            0,
        ) {
            self.record_dropped_on(if_id);
            return Err(NetworkError::PermissionDenied);
        }

        let now = self.current_time();
        let mac = match self.ipv4_neighbor(if_id, destination, &config, now)? {
            Ipv4Neighbor::Resolved(mac) => mac,
            Ipv4Neighbor::Resolving(next_hop) => {
                return self
                    .defer_ipv4_packet(
                        if_id,
                        PendingIpv4Packet {
                            next_hop,
                            dst: destination,
                            src: source,
                            payload: PendingIpv4Payload::Udp {
                                src_port: ports.source(),
                                dst_port: ports.destination(),
                                ttl,
                                data,
                            },
                            queued_at: now,
                        },
                    )
                    .map_err(|(cause, _)| cause);
            }
        };
        let pseudo = crate::net::l3::ipv4::pseudo_header_checksum(
            source,
            destination,
            IpProtocol::Udp,
            length,
        );
        let datagram = build_datagram(self.runtime, ports, length, data, pseudo)?;
        let path_mtu = self.effective_ipv4_pmtu(if_id, destination, now);
        self.send_ipv4_l4_payload_with_pmtu(
            if_id,
            config.mac,
            mac,
            source,
            destination,
            IpProtocol::Udp,
            ttl,
            TxBody::Owned(datagram),
            path_mtu,
        )
        .map(|()| IpSendOutcome::PortAccepted)
    }

    pub(in crate::net::runtime::stack::core_impl) fn ipv4_neighbor(
        &mut self,
        if_id: NetIfId,
        destination: Ipv4Address,
        config: &NetworkConfig,
        now: u64,
    ) -> Result<Ipv4Neighbor, NetworkError> {
        if destination.is_loopback() {
            return Ok(Ipv4Neighbor::Resolved(config.mac));
        }
        if destination.is_broadcast() || config.ipv4.is_directed_broadcast(destination) {
            return Ok(Ipv4Neighbor::Resolved(MacAddress::BROADCAST));
        }
        if destination.is_multicast() {
            return Ok(Ipv4Neighbor::Resolved(multicast_ip_to_mac(destination)));
        }
        let next_hop = self
            .resolve_ipv4_next_hop_on(if_id, destination, config, now)
            .ok_or(NetworkError::NetworkUnreachable)?;
        Ok(match self.arp_resolve_on(if_id, next_hop, now)? {
            Some(mac) => Ipv4Neighbor::Resolved(mac),
            None => Ipv4Neighbor::Resolving(next_hop),
        })
    }

    pub(in crate::net::runtime::stack::core_impl) fn defer_ipv4_packet(
        &mut self,
        if_id: NetIfId,
        pending: PendingIpv4Packet,
    ) -> Result<IpSendOutcome, (NetworkError, PendingIpv4Payload)> {
        // Topology can change between the cache miss and queue admission.
        let Some(state) = self.current_arp_state_mut(if_id) else {
            return Err((NetworkError::NetworkUnreachable, pending.payload));
        };
        let next_hop = pending.next_hop;
        state
            .arp_pending_queue
            .try_enqueue(pending)
            .map_err(|pending| (NetworkError::ResourceExhausted, pending.payload))?;
        self.send_arp_request_on(if_id, next_hop);
        Ok(IpSendOutcome::WaitingForNeighbor)
    }

    pub(in crate::net::runtime::stack::core_impl) fn probe_ipv4_neighbor(
        &mut self,
        if_id: NetIfId,
        destination: Ipv4Address,
        now: u64,
    ) -> Option<MacAddress> {
        // Loopback is selected by the caller before resolving a physical neighbor.
        if destination.is_loopback() {
            return None;
        }
        let config = self.interface_config_or_runtime(if_id)?;
        match self.ipv4_neighbor(if_id, destination, &config, now).ok()? {
            Ipv4Neighbor::Resolved(mac) => Some(mac),
            Ipv4Neighbor::Resolving(next_hop) => {
                self.send_arp_request_on(if_id, next_hop);
                None
            }
        }
    }
}

#[cfg(test)]
#[test]
fn broadcast_resolution_uses_the_egress_subnet() {
    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    let mut stack = NetworkStack::new_in(runtime);
    let mut config = NetworkConfig::default();
    config.ipv4.address = Ipv4Address::new([192, 0, 2, 254]);
    let destination = Ipv4Address::new([192, 0, 2, 255]);
    for last_octet in [0, 128, 254, 255] {
        config.ipv4.subnet_mask = Ipv4Address::new([255, 255, 255, last_octet]);
        let next = stack.ipv4_neighbor(NetIfId(0), destination, &config, 0);
        assert_eq!(
            matches!(next, Ok(Ipv4Neighbor::Resolved(MacAddress::BROADCAST))),
            last_octet < 254
        );
    }
}
