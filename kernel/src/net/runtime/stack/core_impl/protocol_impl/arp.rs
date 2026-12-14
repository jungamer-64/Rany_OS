// ============================================================================
// kernel/src/net/runtime/stack/core_impl/protocol_impl/arp.rs - ランタイム / スタック / コア実装 / プロトコル実装 / ARP
// ============================================================================
//! ARP packet processing, ARP reply/request/probe sending, and ARP cache access.

use super::*;
use crate::net::runtime::NetRuntimeHandle;

impl NetworkStack {
    // Topology refresh is nonblocking. An unapplied revision cannot prove
    // that a cached neighbor or a probe still belongs to the current link.
    fn current_arp_state(&self, if_id: NetIfId) -> Option<&InterfaceStackState> {
        if !self.ingress_topology_ready() {
            return None;
        }
        self.interfaces.get(&if_id)
    }

    pub(super) fn current_arp_state_mut(
        &mut self,
        if_id: NetIfId,
    ) -> Option<&mut InterfaceStackState> {
        if !self.ingress_topology_ready() {
            return None;
        }
        self.interfaces.get_mut(&if_id)
    }

    /// Process ARP packet
    pub fn process_arp(
        &mut self,
        runtime: NetRuntimeHandle,
        if_id: super::NetIfId,
        data: &[u8],
        current_time: u64,
        src_mac: MacAddress,
    ) {
        let Some(state) = self.current_arp_state(if_id) else {
            return;
        };
        let link_epoch = state.link_epoch;
        let result = state.arp.process(data, current_time, src_mac);

        match result {
            ArpResult::SendReply {
                target_mac,
                target_ip,
            } => {
                self.send_arp_reply_on(if_id, target_mac, target_ip);
            }
            ArpResult::CacheUpdated {
                resolved_ip,
                resolved_mac,
            } => {
                crate::net::l2::arp::notify_arp_resolved_in(
                    runtime,
                    if_id,
                    *resolved_ip.as_bytes(),
                    *resolved_mac.as_bytes(),
                );
                self.drain_arp_pending_on(if_id, &resolved_ip);
                let ip_bytes = *resolved_ip.as_bytes();
                let mac_bytes = *resolved_mac.as_bytes();
                crate::net::runtime::command::broadcast_command_in(runtime, move || {
                    crate::net::runtime::command::RuntimeCommand::Control(
                        crate::net::runtime::command::ControlCommand::NeighborResolvedV4 {
                            if_id,
                            link_epoch,
                            ip: ip_bytes,
                            mac: mac_bytes,
                        },
                    )
                });
            }
            ArpResult::SendGratuitous => {
                self.send_gratuitous_arp_on(if_id);
            }
            ArpResult::Ignored | ArpResult::Invalid => {}
        }
    }

    pub(crate) fn send_gratuitous_arp_on(&mut self, if_id: super::NetIfId) {
        let mut packet = match self.alloc_ethernet_frame_packet(60) {
            Some(packet) => packet,
            None => return,
        };
        let Some(state) = self.interfaces.get(&if_id) else {
            return;
        };
        let config = state.config;

        if let Some(mut frame) = EthernetFrameMut::new(packet.data_mut()) {
            frame
                .set_destination(MacAddress::BROADCAST)
                .set_source(config.mac)
                .set_ether_type(EtherType::Arp);

            let payload = frame.payload_mut();
            if let Some(len) = state.arp.build_gratuitous(payload) {
                frame.set_payload_len(len);
                frame.pad_to_minimum();
                let frame_len = frame.as_bytes().len();
                drop(frame);
                if set_packet_visible_len(&mut packet, frame_len).is_ok()
                    && let Ok(payload) =
                        kernel_api::resource::net::PacketPayload::try_single(packet)
                {
                    // Gratuitous ARP is best-effort; rejection only returns
                    // this freshly generated frame for immediate release.
                    drop(self.transmit_frame_on(if_id, TxFrame::whole(payload)));
                }
            }
        }
    }

    pub(crate) fn send_arp_reply_on(
        &mut self,
        if_id: super::NetIfId,
        target_mac: MacAddress,
        target_ip: Ipv4Address,
    ) {
        let mut packet = match self.alloc_ethernet_frame_packet(60) {
            Some(packet) => packet,
            None => return,
        };
        let Some(state) = self.interfaces.get(&if_id) else {
            return;
        };
        let config = state.config;

        // Build Ethernet frame
        if let Some(mut frame) = EthernetFrameMut::new(packet.data_mut()) {
            frame
                .set_destination(target_mac)
                .set_source(config.mac)
                .set_ether_type(EtherType::Arp);

            let payload = frame.payload_mut();
            if let Some(len) = state.arp.build_reply(payload, target_mac, target_ip) {
                frame.set_payload_len(len);
                frame.pad_to_minimum();
                let frame_len = frame.as_bytes().len();
                drop(frame);
                if set_packet_visible_len(&mut packet, frame_len).is_ok()
                    && let Ok(payload) =
                        kernel_api::resource::net::PacketPayload::try_single(packet)
                {
                    // An ARP reply has no higher-layer retry owner; release
                    // a rejected generated frame at this boundary.
                    drop(self.transmit_frame_on(if_id, TxFrame::whole(payload)));
                }
            }
        }
    }

    /// Send an ARP request via a specific interface.
    pub fn send_arp_request_on(&mut self, if_id: super::NetIfId, target_ip: Ipv4Address) {
        self.send_arp_request_on_registered_interface(if_id, target_ip, self.current_time())
            .unwrap_or(());
    }

    fn send_arp_request_on_registered_interface(
        &mut self,
        if_id: super::NetIfId,
        target_ip: Ipv4Address,
        current_time: u64,
    ) -> Option<()> {
        if self.interfaces.get(&if_id).is_none() {
            return None;
        }

        let mut packet = match self.alloc_ethernet_frame_packet(60) {
            Some(packet) => packet,
            None => return Some(()),
        };

        let Some(packet_len) =
            self.prepare_arp_request_on_interface(if_id, target_ip, current_time, &mut packet)
        else {
            return Some(());
        };

        if set_packet_visible_len(&mut packet, packet_len).is_ok()
            && let Ok(payload) = kernel_api::resource::net::PacketPayload::try_single(packet)
            && self
                .transmit_frame_on(if_id, TxFrame::whole(payload))
                .is_ok()
        {
            self.mark_arp_request_sent_on_interface(if_id, target_ip, current_time);
        }
        Some(())
    }

    /// Build an ARP request frame into `packet` for a pinned interface.
    ///
    /// Returns the final frame length when packet construction succeeds.
    fn prepare_arp_request_on_interface(
        &mut self,
        if_id: super::NetIfId,
        target_ip: Ipv4Address,
        current_time: u64,
        packet: &mut PacketRef,
    ) -> Option<usize> {
        let state = self.interfaces.get_mut(&if_id)?;
        if state.arp.cache().is_pending(target_ip, current_time) {
            return None;
        }

        let mut frame = EthernetFrameMut::new(packet.data_mut())?;
        frame
            .set_destination(MacAddress::BROADCAST)
            .set_source(state.config.mac)
            .set_ether_type(EtherType::Arp);

        let len = state.arp.build_request(frame.payload_mut(), target_ip)?;
        frame.set_payload_len(len);
        frame.pad_to_minimum();
        Some(frame.as_bytes().len())
    }

    /// Mark an ARP request as sent for interface-scoped pending tracking.
    fn mark_arp_request_sent_on_interface(
        &mut self,
        if_id: super::NetIfId,
        target_ip: Ipv4Address,
        current_time: u64,
    ) {
        if let Some(state) = self.interfaces.get_mut(&if_id) {
            state.arp.request_sent(target_ip, current_time);
        }
    }

    /// Send an ARP probe (RFC 5227 / RFC 2131 Section 2.2)
    ///
    /// Probes are sent with sender_ip = 0.0.0.0 to detect address conflicts
    /// without polluting other hosts' ARP caches with unverified information.
    /// Success means local TX admission and a pending reply in this cache,
    /// not completion by the NIC.
    pub fn send_arp_probe_on(&mut self, if_id: super::NetIfId, target_ip: Ipv4Address) -> bool {
        let Some(state) = self.current_arp_state(if_id) else {
            return false;
        };
        let mut packet = match self.alloc_ethernet_frame_packet(60) {
            Some(packet) => packet,
            None => return false,
        };
        let current_time = self.current_time();

        // Build Ethernet frame (broadcast)
        if let Some(mut frame) = EthernetFrameMut::new(packet.data_mut()) {
            frame
                .set_destination(MacAddress::BROADCAST)
                .set_source(state.config.mac)
                .set_ether_type(EtherType::Arp);

            let payload = frame.payload_mut();
            if let Some(len) = state.arp.build_probe(payload, target_ip) {
                frame.set_payload_len(len);
                frame.pad_to_minimum();
                let frame_len = frame.as_bytes().len();
                drop(frame);
                if set_packet_visible_len(&mut packet, frame_len).is_ok()
                    && let Ok(payload) =
                        kernel_api::resource::net::PacketPayload::try_single(packet)
                    && self
                        .transmit_frame_on(if_id, TxFrame::whole(payload))
                        .is_ok()
                {
                    state.arp.request_sent(target_ip, current_time);
                    return state.arp.cache().is_pending(target_ip, current_time);
                }
            }
        }
        false
    }

    /// Only a miss on a current interface may start resolution.
    /// A missing or stale interface must not deliver a cached MAC or issue ARP.
    pub(crate) fn arp_resolve_on(
        &self,
        if_id: super::NetIfId,
        ip: Ipv4Address,
        current_time: u64,
    ) -> Result<Option<MacAddress>, NetworkError> {
        let state = self
            .current_arp_state(if_id)
            .ok_or(NetworkError::NetworkUnreachable)?;
        Ok(state.arp.resolve(ip, current_time))
    }

    /// Query only observed entries, not synthetic mappings such as broadcast.
    pub(crate) fn has_resolved_arp_on(
        &self,
        if_id: super::NetIfId,
        ip: Ipv4Address,
    ) -> Option<bool> {
        self.current_arp_state(if_id)?
            .arp
            .cache()
            .has_resolved(ip, self.current_time())
    }

    /// A delayed notification must neither revive an old mapping nor drain
    /// datagrams waiting on the replacement link.
    pub(crate) fn apply_arp_resolution_on(
        &mut self,
        if_id: NetIfId,
        link_epoch: u64,
        ip: Ipv4Address,
        mac: MacAddress,
        current_time: u64,
    ) {
        let Some(state) = self.current_arp_state(if_id) else {
            return;
        };
        if state.link_epoch != link_epoch {
            return;
        }
        state.arp.cache().insert(ip, mac, current_time);
        self.drain_arp_pending_on(if_id, &ip);
    }

    /// Insert an entry into a specific interface's ARP cache.
    pub fn arp_cache_insert_on(
        &mut self,
        if_id: super::NetIfId,
        ip: Ipv4Address,
        mac: MacAddress,
        current_time: u64,
    ) {
        if let Some(state) = self.interfaces.get_mut(&if_id) {
            state.arp.cache().insert(ip, mac, current_time);
        }
    }

    /// Get ARP cache entries (for debugging)
    pub fn arp_cache(&self) -> Vec<(Ipv4Address, MacAddress)> {
        let mut entries = Vec::new();
        for state in self.interfaces.values() {
            entries.extend(
                state
                    .arp
                    .cache()
                    .all_entries()
                    .into_iter()
                    .filter(|e| e.state == crate::net::l2::arp::ArpEntryState::Resolved)
                    .map(|e| (e.ip, e.mac)),
            );
        }
        entries
    }

    /// Drain pending IPv4 packets for a resolved IP
    fn drain_arp_pending_queue(
        &mut self,
        if_id: super::NetIfId,
        resolved_ip: &Ipv4Address,
        pending: Vec<crate::net::runtime::stack::PendingIpv4Packet>,
    ) {
        if pending.is_empty() {
            return;
        }

        log::debug!(
            "ARP: Draining {} pending packets for {} on {:?}",
            pending.len(),
            resolved_ip,
            if_id
        );

        for pkt in pending {
            match pkt.payload {
                crate::net::runtime::stack::PendingIpv4Payload::Udp {
                    src_port,
                    dst_port,
                    ttl,
                    data,
                } => {
                    let _ = self.send_ipv4_udp(
                        if_id,
                        Some(pkt.src),
                        pkt.dst,
                        crate::net::l4::udp::UdpPorts::new(src_port, dst_port),
                        data,
                        ttl,
                    );
                }
                PendingIpv4Payload::Tcp { ttl, segment } => {
                    let _ = self.send_ipv4_tcp(if_id, pkt.src, pkt.dst, segment, ttl);
                }
                PendingIpv4Payload::Raw(payload) => {
                    let _ = self.send_raw_ipv4_payload_on(if_id, payload);
                }
            }
        }
    }

    pub(crate) fn drain_arp_pending_on(
        &mut self,
        if_id: super::NetIfId,
        resolved_ip: &Ipv4Address,
    ) {
        let now = self.current_time();
        let pending = if let Some(state) = self.interfaces.get_mut(&if_id) {
            state.arp_pending_queue.drain_for(resolved_ip, now)
        } else {
            Vec::new()
        };

        self.drain_arp_pending_queue(if_id, resolved_ip, pending);
    }
}

#[cfg(test)]
#[test]
fn arp_link_epoch_retires_neighbors_pending_data_and_delayed_publications() {
    use crate::net::l4::test_support::packet_fixture_with_data;
    use crate::net::l4::types::EndpointError;
    use crate::net::l4::udp::{UdpPayload, UdpPorts};
    use crate::net::runtime::command::{ControlCommand, RuntimeCommand};
    use crate::net::runtime::command_handler::{EventHandleResult, RuntimeCommandHandler};
    use crate::net::runtime::manager::{self, LinkState, PrimaryPreference};
    use core::task::{Context, Poll, Waker};

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    manager::init_network_manager_in(runtime);
    let if_id = manager::register_interface_in(runtime, "arp", PrimaryPreference::Auto).unwrap();
    let mut config = NetworkConfig::default();
    config.ipv4.address = Ipv4Address::new([10, 0, 0, 7]);
    manager::set_interface_config_in(runtime, if_id, config).unwrap();
    manager::set_interface_link_state_in(runtime, if_id, LinkState::Up).unwrap();
    let mut stack = NetworkStack::new_in(runtime);
    stack.refresh_interface_topology();
    stack.update_time(100);
    let old = stack.interfaces[&if_id].link_epoch;
    let peer = Ipv4Address::new([10, 0, 0, 8]);
    let waiting = Ipv4Address::new([10, 0, 0, 9]);
    let absent = Ipv4Address::new([10, 0, 0, 10]);
    let mac = MacAddress::new([2, 0, 0, 0, 0, 8]);
    let resolve = |stack: &mut NetworkStack, ip: Ipv4Address| {
        let command = RuntimeCommand::Control(ControlCommand::ArpResolveRequest {
            if_id,
            target_ip: ip.octets(),
        });
        RuntimeCommandHandler::new().dispatch(runtime, command, Some(stack))
    };
    let publish = |stack: &mut NetworkStack, link_epoch, ip: Ipv4Address| {
        let command = RuntimeCommand::Control(ControlCommand::NeighborResolvedV4 {
            if_id,
            link_epoch,
            ip: ip.octets(),
            mac: *mac.as_bytes(),
        });
        assert!(matches!(
            RuntimeCommandHandler::new().dispatch(runtime, command, Some(stack)),
            EventHandleResult::Success
        ));
    };
    let pending = |ip| PendingIpv4Packet {
        next_hop: ip,
        dst: ip,
        src: config.ipv4.address,
        payload: PendingIpv4Payload::Udp {
            src_port: 30000,
            dst_port: 30001,
            ttl: 64,
            data: UdpPayload::Data(
                PacketPayload::try_single(packet_fixture_with_data(b"pending")).unwrap(),
            ),
        },
        queued_at: 100,
    };
    let enqueue = |stack: &mut NetworkStack| {
        let state = stack.interfaces.get_mut(&if_id).unwrap();
        state.arp.request_sent(waiting, 100);
        assert!(
            state
                .arp_pending_queue
                .try_enqueue(pending(waiting))
                .is_ok()
        );
    };
    publish(&mut stack, old, peer);
    enqueue(&mut stack);
    config.ipv4.dns = Some(Ipv4Address::new([10, 0, 0, 53]));
    manager::set_interface_config_in(runtime, if_id, config).unwrap();
    stack.refresh_interface_topology();
    assert_eq!(stack.has_resolved_arp_on(if_id, peer), Some(true));
    assert!(
        stack.interfaces[&if_id]
            .arp
            .cache()
            .is_pending(waiting, 100)
    );
    assert_eq!(stack.interfaces[&if_id].arp_pending_queue.packets.len(), 1);

    // No worker saw the down snapshot. A missed nonblocking refresh must
    // still prevent both a stale conflict decision and a new probe.
    let now = crate::time::get_uptime_ms();
    let mut waiter = runtime
        .context()
        .arp_waiters
        .register(if_id, peer.octets(), now)
        .unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    manager::set_interface_link_state_in(runtime, if_id, LinkState::Down).unwrap();
    manager::set_interface_link_state_in(runtime, if_id, LinkState::Up).unwrap();
    let guard = runtime.context().manager.lock().ok().expect("manager");
    stack.refresh_interface_topology();
    assert_eq!(stack.has_resolved_arp_on(if_id, peer), None);
    for target in [peer, absent] {
        assert_eq!(
            stack.arp_resolve_on(if_id, target, 100),
            Err(NetworkError::NetworkUnreachable)
        );
        assert!(matches!(
            resolve(&mut stack, target),
            EventHandleResult::ProtocolError(EndpointError::NetworkUnreachable)
        ));
    }
    assert!(waiter.poll(&mut cx, now).is_pending());
    drop(guard);
    assert!(!stack.send_arp_probe_on(if_id, peer));
    assert!(matches!(
        stack.ipv4_neighbor(if_id, peer, &config, 100),
        Err(NetworkError::NetworkUnreachable)
    ));
    let send = |stack: &mut NetworkStack| {
        stack.send_ipv4_udp(
            if_id,
            None,
            absent,
            UdpPorts::new(30000, 30001),
            UdpPayload::Empty,
            64,
        )
    };
    assert!(matches!(
        send(&mut stack),
        Err(NetworkError::NetworkUnreachable)
    ));
    // Even an already prepared datagram cannot join the old pending queue.
    assert!(matches!(
        stack.defer_ipv4_packet(if_id, pending(absent)),
        Err((
            NetworkError::NetworkUnreachable,
            PendingIpv4Payload::Udp {
                data: UdpPayload::Data(_),
                ..
            }
        ))
    ));
    assert_eq!(stack.interfaces[&if_id].arp_pending_queue.packets.len(), 1);

    stack.refresh_interface_topology();
    let fresh = stack.interfaces[&if_id].link_epoch;
    assert_ne!(fresh, old);
    assert_eq!(stack.has_resolved_arp_on(if_id, peer), Some(false));
    assert_eq!(stack.arp_resolve_on(if_id, peer, 100), Ok(None));
    assert!(
        !stack.interfaces[&if_id]
            .arp
            .cache()
            .is_pending(waiting, 100)
    );
    assert!(
        stack.interfaces[&if_id]
            .arp_pending_queue
            .packets
            .is_empty()
    );
    enqueue(&mut stack);
    publish(&mut stack, old, waiting);
    assert!(
        stack.interfaces[&if_id]
            .arp
            .cache()
            .is_pending(waiting, 100)
    );
    assert_eq!(stack.interfaces[&if_id].arp_pending_queue.packets.len(), 1);
    publish(&mut stack, old, peer);
    assert_eq!(stack.has_resolved_arp_on(if_id, peer), Some(false));
    publish(&mut stack, fresh, peer);
    assert_eq!(stack.arp_resolve_on(if_id, peer, 100), Ok(Some(mac)));
    assert!(matches!(
        resolve(&mut stack, peer),
        EventHandleResult::Success
    ));
    assert!(matches!(waiter.poll(&mut cx, now), Poll::Ready(Ok(found)) if found == mac));
    assert!(matches!(
        send(&mut stack),
        Ok(IpSendOutcome::WaitingForNeighbor)
    ));
    assert_eq!(stack.interfaces[&if_id].arp_pending_queue.packets.len(), 2);
}
