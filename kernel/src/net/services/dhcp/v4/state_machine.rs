// ============================================================================
// kernel/src/net/services/dhcp/v4/state_machine.rs - サービス / DHCP / v4 / 状態機械
// ============================================================================

use super::{
    DHCP_CLIENT_PORT, DHCP_MAGIC_COOKIE, DHCP_MAX_MESSAGE_SIZE, DHCP_SERVER_PORT, DhcpClient,
    DhcpHeader, DhcpLease, DhcpMessageType, DhcpOperation, DhcpOption, DhcpResponseResult,
    DhcpState,
};
use crate::net::l3::ipv4::Ipv4Address;
use crate::net::l4::udp::UdpPorts;
use crate::net::payload::alloc_packet_with_headroom_in;
use crate::net::runtime::command::{
    CommandFuture, ControlCommand, RuntimeCommand, new_command_channel_in, send_command_in,
};
use crate::net::runtime::manager::NetIfId;
use core::sync::atomic::Ordering;
use kernel_api::resource::net::{DEFAULT_PACKET_HEADROOM, PacketPayload};

fn send_dhcpv4_packet_on(
    runtime: crate::net::runtime::NetRuntimeHandle,
    if_id: NetIfId,
    src_ip: Ipv4Address,
    src_port: u16,
    dst_ip: Ipv4Address,
    dst_port: u16,
    payload: kernel_api::resource::net::PacketPayload,
    ttl: u8,
) -> bool {
    crate::net::runtime::command::enqueue_udp_send_on_with_src_in(
        runtime,
        if_id,
        src_ip,
        dst_ip,
        UdpPorts::new(src_port, dst_port),
        payload,
        ttl,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArpProbeDecision {
    Defer,
    Restart,
    Request,
    Decline,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct OfferProbe {
    xid: u32,
    offer: DhcpLease,
    link_epoch: u64,
    sent_at: u64,
}

enum ProbeResult {
    Admission(Option<u64>),
    Observation(Option<bool>),
}

pub(super) struct LeaseRequest {
    phase: DhcpState,
    xid: u32,
    lease: DhcpLease,
}

impl LeaseRequest {
    pub(super) fn capture(client: &DhcpClient, phase: DhcpState) -> Option<Self> {
        let active = client.lease.lock().ok()?;
        let state = client.state.lock().ok()?;
        if *state != phase || !matches!(phase, DhcpState::Renewing | DhcpState::Rebinding) {
            return None;
        }
        Some(Self {
            phase,
            xid: client.xid.load(Ordering::SeqCst),
            lease: (*active)?,
        })
    }

    fn matches(&self, client: &DhcpClient, active: Option<DhcpLease>, phase: DhcpState) -> bool {
        phase == self.phase
            && active == Some(self.lease)
            && client.xid.load(Ordering::SeqCst) == self.xid
    }

    pub(super) fn finish(self, client: &DhcpClient, now: u64, admitted: bool) {
        let Ok(active) = client.lease.lock() else {
            return;
        };
        let Ok(state) = client.state.lock() else {
            return;
        };
        // An ACK, release or phase change can win while the queue wakes its
        // consumer. Never overwrite the new transaction's clock or retry flag.
        if self.matches(client, *active, *state) {
            if admitted {
                client.state_time.store(now, Ordering::SeqCst);
            } else {
                // Retry once on the next periodic drive, not in this call.
                client.renew_requested.store(true, Ordering::SeqCst);
            }
        }
    }
}

impl DhcpClient {
    pub(super) fn generated_payload(&self, bytes: &[u8]) -> Result<PacketPayload, &'static str> {
        let mut packet =
            alloc_packet_with_headroom_in(self.runtime, bytes.len(), DEFAULT_PACKET_HEADROOM)
                .ok_or("Failed to allocate DHCPv4 payload")?;
        packet.data_mut().copy_from_slice(bytes);
        PacketPayload::try_single(packet).map_err(|_| "Invalid DHCPv4 payload")
    }

    fn active_link_epoch(&self) -> Option<u64> {
        crate::net::runtime::manager::operational_link_epoch_in(self.runtime, self.if_id)
    }

    /// Only the current discovery owns its offer and probe clock. Take the
    /// state lock before the offer lock. The periodic drive sends the probe.
    fn apply_offer(&self, xid: u32, lease: DhcpLease) -> Result<DhcpResponseResult, &'static str> {
        let state = self.state.lock().map_err(|_| "DHCP state lock poisoned")?;
        if *state != DhcpState::Selecting || self.xid.load(Ordering::SeqCst) != xid {
            return Err("No matching discovery for OFFER");
        }
        let epoch = self
            .active_link_epoch()
            .ok_or("No active DHCP link for OFFER")?;
        let mut offered = self
            .offered_lease
            .lock()
            .map_err(|_| "Offer lock poisoned")?;
        if offered.is_some_and(|old| old.server_ip != lease.server_ip) {
            return Err("Offer server identifier does not match existing offer");
        }
        *offered = Some(lease);
        self.offered_link_epoch.store(epoch, Ordering::SeqCst);
        self.offered_probe_at.store(0, Ordering::SeqCst);
        Ok(DhcpResponseResult::Offer(lease))
    }

    fn apply_ack(
        &self,
        expected_state: DhcpState,
        xid: u32,
        ack: super::DhcpAckResult,
        current_tick: u64,
    ) -> Result<DhcpResponseResult, &'static str> {
        let mut active = self.lease.lock().map_err(|_| "DHCP lease lock poisoned")?;
        let mut state = self.state.lock().map_err(|_| "DHCP state lock poisoned")?;
        if *state != expected_state || self.xid.load(Ordering::SeqCst) != xid {
            return Err("DHCP transaction changed before ACK");
        }
        *active = Some(ack.lease);
        *state = DhcpState::Bound;
        self.renew_requested.store(false, Ordering::SeqCst);
        self.offered_probe_at.store(0, Ordering::SeqCst);
        self.state_time.store(current_tick, Ordering::SeqCst);
        self.retry_count.store(0, Ordering::SeqCst);
        Ok(DhcpResponseResult::Ack(ack))
    }

    pub(in crate::net::services::dhcp) fn publish_ack(&self, ack: super::DhcpAckResult) {
        let Ok(active) = self.lease.lock() else {
            return;
        };
        if *active != Some(ack.lease) {
            return;
        }
        let super::DhcpAckResult {
            lease,
            dns_servers,
            domain_name,
        } = ack;
        let config = crate::net::l3::ipv4::Ipv4Config {
            address: lease.ip_address,
            subnet_mask: lease.subnet_mask,
            gateway: lease.gateway.unwrap_or(Ipv4Address::ANY),
            dns: dns_servers.first().copied(),
        };
        if let Err(error) = crate::net::runtime::manager::apply_dhcp_ipv4_in(
            self.runtime,
            self.if_id,
            config,
            &dns_servers,
            domain_name,
        ) {
            log::warn!(
                "[NET] DHCPv4: if{} config publication failed: {error:?}",
                self.if_id.0
            );
        }
    }

    fn apply_nak(
        &self,
        expected_state: DhcpState,
        xid: u32,
        server: Ipv4Address,
    ) -> Result<DhcpResponseResult, &'static str> {
        match expected_state {
            DhcpState::Requesting
                if self
                    .offered_lease()
                    .is_some_and(|offer| offer.server_ip == server) => {}
            DhcpState::Renewing if self.lease().is_some_and(|lease| lease.server_ip == server) => {}
            DhcpState::Rebinding => {}
            _ => return Err("Unexpected DHCPNAK"),
        }
        if !self.reset_leases(Some((expected_state, xid))) {
            return Err("DHCP transaction changed before NAK");
        }
        Ok(DhcpResponseResult::Nak)
    }

    pub fn process_response_payload(
        &self,
        payload: kernel_api::resource::net::PacketPayload,
        current_tick: u64,
    ) -> Result<DhcpResponseResult, &'static str> {
        let header = self.validate_header_payload(&payload)?;
        let opts = Self::parse_options_payload(payload);
        let msg_type = opts.message_type.ok_or("No message type in response")?;
        let current_state = self.lock_dhcp_state()?;

        match msg_type {
            DhcpMessageType::Offer => {
                opts.server_id.ok_or("No server identifier in response")?;
                if header.yiaddr() == Ipv4Address::ANY {
                    return Err("Missing yiaddr in Offer");
                }
                let lease = Self::build_lease(&header, &opts, current_tick);
                self.apply_offer(header.xid(), lease)
            }
            DhcpMessageType::Ack => {
                let sid = opts.server_id.ok_or("No server identifier in response")?;
                self.validate_ack_state(current_state, sid, header.yiaddr())?;
                let lease = self.build_ack_lease(current_state, &header, &opts, current_tick)?;
                let ack = super::DhcpAckResult {
                    lease,
                    dns_servers: opts.dns_servers,
                    domain_name: opts.domain_name,
                };
                self.apply_ack(current_state, header.xid(), ack, current_tick)
            }
            DhcpMessageType::Nak => self.apply_nak(
                current_state,
                header.xid(),
                opts.server_id.ok_or("No server identifier in NAK")?,
            ),
            _ => Err("Unexpected message type"),
        }
    }

    /// Build DHCPDECLINE packet for a conflicting IP
    pub fn build_decline(
        &self,
        buffer: &mut [u8],
        declined_ip: Ipv4Address,
        server_ip: Option<Ipv4Address>,
        _current_tick: u64,
    ) -> Result<usize, &'static str> {
        if buffer.len() < DhcpHeader::SIZE + 64 {
            return Err("Buffer too small");
        }

        let xid = self.xid.load(Ordering::SeqCst);

        buffer[0..DhcpHeader::SIZE].fill(0);
        buffer[0] = DhcpOperation::Request as u8;
        buffer[1] = 1; // Ethernet
        buffer[2] = 6; // MAC address length
        buffer[3] = 0; // hops
        buffer[4..8].copy_from_slice(&xid.to_be_bytes());
        buffer[8..10].copy_from_slice(&0u16.to_be_bytes()); // secs
        // RFC 2131 Table 5: DECLINE is broadcast but requests no reply.
        // Leave the BOOTP flags zero in the cleared header.
        buffer[28..34].copy_from_slice(self.mac_address.as_bytes());

        let mut offset = DhcpHeader::SIZE;
        buffer[offset..offset + 4].copy_from_slice(&DHCP_MAGIC_COOKIE);
        offset += 4;

        // Message Type: DECLINE
        buffer[offset] = DhcpOption::MessageType as u8;
        buffer[offset + 1] = 1;
        buffer[offset + 2] = DhcpMessageType::Decline as u8;
        offset += 3;

        // Requested IP (the offending IP)
        buffer[offset] = DhcpOption::RequestedIp as u8;
        buffer[offset + 1] = 4;
        buffer[offset + 2..offset + 6].copy_from_slice(declined_ip.as_bytes());
        offset += 6;

        // Server Identifier (if provided)
        if let Some(sip) = server_ip {
            buffer[offset] = DhcpOption::ServerIdentifier as u8;
            buffer[offset + 1] = 4;
            buffer[offset + 2..offset + 6].copy_from_slice(sip.as_bytes());
            offset += 6;
        }

        // Client identifier
        buffer[offset] = DhcpOption::ClientIdentifier as u8;
        buffer[offset + 1] = 7;
        buffer[offset + 2] = 1; // Ethernet
        buffer[offset + 3..offset + 9].copy_from_slice(self.mac_address.as_bytes());
        offset += 9;

        // End
        buffer[offset] = DhcpOption::End as u8;
        offset += 1;

        Ok(offset)
    }

    /// Send a DHCPDECLINE (best-effort)
    ///
    /// RFC 2131: DHCPDECLINE は src_ip = 0.0.0.0 で送信する。
    pub fn send_decline(&self, declined_ip: Ipv4Address, server_ip: Option<Ipv4Address>) -> bool {
        self.send_decline_packet(declined_ip, server_ip)
    }

    fn send_decline_packet(
        &self,
        declined_ip: Ipv4Address,
        server_ip: Option<Ipv4Address>,
    ) -> bool {
        let mut buf = [0u8; DHCP_MAX_MESSAGE_SIZE];
        match self.build_decline(&mut buf, declined_ip, server_ip, 0) {
            Ok(len) => {
                // Record for tests/diagnostics
                self.last_declined
                    .store(declined_ip.to_u32(), Ordering::SeqCst);

                // RFC 2131 §4.4.4: the server identifier belongs in option 54.
                // The client cannot use the declined address to reach that server.
                self.generated_payload(&buf[..len]).is_ok_and(|payload| {
                    send_dhcpv4_packet_on(
                        self.runtime,
                        self.if_id,
                        Ipv4Address::ANY,
                        DHCP_CLIENT_PORT,
                        Ipv4Address::BROADCAST,
                        DHCP_SERVER_PORT,
                        payload,
                        64,
                    )
                })
            }
            Err(_) => false,
        }
    }

    /// Build DHCPRELEASE packet
    pub fn build_release(
        &self,
        buffer: &mut [u8],
        _current_tick: u64,
    ) -> Result<usize, &'static str> {
        if buffer.len() < DhcpHeader::SIZE + 64 {
            return Err("Buffer too small");
        }

        let xid = self.xid.load(Ordering::SeqCst);

        // Need an active lease
        let lease = match self.lease.lock() {
            Ok(g) => (*g).ok_or("No active lease")?,
            Err(_) => return Err("Lease lock poisoned"),
        };

        buffer[0..DhcpHeader::SIZE].fill(0);
        buffer[0] = DhcpOperation::Request as u8;
        buffer[1] = 1; // Ethernet
        buffer[2] = 6; // MAC address length
        buffer[3] = 0; // hops
        buffer[4..8].copy_from_slice(&xid.to_be_bytes());
        buffer[8..10].copy_from_slice(&0u16.to_be_bytes()); // secs
        buffer[10..12].copy_from_slice(&0u16.to_be_bytes()); // flags

        // ciaddr = current IP
        buffer[12..16].copy_from_slice(lease.ip_address.as_bytes());
        buffer[28..34].copy_from_slice(self.mac_address.as_bytes());

        let mut offset = DhcpHeader::SIZE;
        buffer[offset..offset + 4].copy_from_slice(&DHCP_MAGIC_COOKIE);
        offset += 4;

        // Message Type: RELEASE
        buffer[offset] = DhcpOption::MessageType as u8;
        buffer[offset + 1] = 1;
        buffer[offset + 2] = DhcpMessageType::Release as u8;
        offset += 3;

        // Server Identifier
        buffer[offset] = DhcpOption::ServerIdentifier as u8;
        buffer[offset + 1] = 4;
        buffer[offset + 2..offset + 6].copy_from_slice(lease.server_ip.as_bytes());
        offset += 6;

        // Client identifier
        buffer[offset] = DhcpOption::ClientIdentifier as u8;
        buffer[offset + 1] = 7;
        buffer[offset + 2] = 1; // Ethernet
        buffer[offset + 3..offset + 9].copy_from_slice(self.mac_address.as_bytes());
        offset += 9;

        // End
        buffer[offset] = DhcpOption::End as u8;
        offset += 1;

        Ok(offset)
    }

    /// Send a best-effort DHCPRELEASE before withdrawing the address. A port
    /// departure has no stack with which to send and only withdraws the address.
    pub(crate) fn release(
        &self,
        stack: Option<&mut crate::net::runtime::stack::NetworkStack>,
    ) -> bool {
        let Some(lease) = self.lease() else {
            self.reset_leases(None);
            return false;
        };
        self.last_released
            .store(lease.ip_address.to_u32(), Ordering::SeqCst);
        let mut buf = [0u8; DHCP_MAX_MESSAGE_SIZE];
        let sent = stack.is_some_and(|stack| {
            let Ok(len) = self.build_release(&mut buf, 0) else {
                return false;
            };
            let Ok(payload) = self.generated_payload(&buf[..len]) else {
                return false;
            };
            stack
                .send_ipv4_udp(
                    self.if_id,
                    Some(lease.ip_address),
                    lease.server_ip,
                    UdpPorts::new(DHCP_CLIENT_PORT, DHCP_SERVER_PORT),
                    crate::net::l4::udp::UdpPayload::Data(payload),
                    64,
                )
                .is_ok()
        });
        self.reset_leases(None);
        sent
    }

    async fn send_discover_packet_on(&self, current_tick: u64) -> Result<bool, &'static str> {
        let mut buf = [0u8; DHCP_MAX_MESSAGE_SIZE];
        let len = self.build_discover(&mut buf, current_tick)?;
        let payload = self.generated_payload(&buf[..len])?;
        Ok(send_dhcpv4_packet_on(
            self.runtime,
            self.if_id,
            Ipv4Address::new([0, 0, 0, 0]),
            DHCP_CLIENT_PORT,
            Ipv4Address::new([255, 255, 255, 255]),
            DHCP_SERVER_PORT,
            payload,
            64,
        ))
    }

    fn send_request_packet_on(
        &self,
        phase: DhcpState,
        current_tick: u64,
    ) -> Result<bool, &'static str> {
        let request = match phase {
            DhcpState::Requesting => None,
            DhcpState::Renewing | DhcpState::Rebinding => {
                let Some(request) = LeaseRequest::capture(self, phase) else {
                    return Ok(false);
                };
                Some(request)
            }
            _ => return Ok(false),
        };
        let result = self.queue_request(request.as_ref(), current_tick);
        if let Some(request) = request {
            request.finish(self, current_tick, matches!(result, Ok(true)));
        }
        result
    }

    fn request_addresses(
        &self,
        request: Option<&LeaseRequest>,
    ) -> Result<Option<(Ipv4Address, Ipv4Address)>, &'static str> {
        let Some(request) = request else {
            return Ok((self.lock_dhcp_state()? == DhcpState::Requesting)
                .then_some((Ipv4Address::ANY, Ipv4Address::BROADCAST)));
        };
        let active = self.lease.lock().map_err(|_| "DHCP lease lock poisoned")?;
        let state = self.state.lock().map_err(|_| "DHCP state lock poisoned")?;
        if !request.matches(self, *active, *state) {
            return Ok(None);
        }
        // RFC 2131 §4.4.5: rebinding changes the destination, not the
        // client's still-assigned source address or ciaddr.
        let dst = if request.phase == DhcpState::Renewing {
            request.lease.server_ip
        } else {
            Ipv4Address::BROADCAST
        };
        Ok(Some((request.lease.ip_address, dst)))
    }

    fn queue_request(
        &self,
        request: Option<&LeaseRequest>,
        current_tick: u64,
    ) -> Result<bool, &'static str> {
        let mut buf = [0u8; DHCP_MAX_MESSAGE_SIZE];
        let len = self.build_request(&mut buf, current_tick)?;
        let payload = self.generated_payload(&buf[..len])?;
        let Some((src, dst)) = self.request_addresses(request)? else {
            return Ok(false);
        };
        Ok(send_dhcpv4_packet_on(
            self.runtime,
            self.if_id,
            src,
            DHCP_CLIENT_PORT,
            dst,
            DHCP_SERVER_PORT,
            payload,
            64,
        ))
    }

    /// Send a DHCPINFORM packet.
    ///
    /// RFC 2131: INFORM は既存IPを ciaddr/src_ip に設定し、
    /// 既知サーバーがあればユニキャスト、なければブロードキャストする。
    fn send_inform_packet_on(&self, current_tick: u64) -> Result<bool, &'static str> {
        let lease = self.get_active_lease()?;
        let mut buf = [0u8; DHCP_MAX_MESSAGE_SIZE];
        let len = self.build_inform(&mut buf, current_tick)?;

        let dst = if lease.server_ip == Ipv4Address::new([0, 0, 0, 0]) {
            Ipv4Address::new([255, 255, 255, 255])
        } else {
            lease.server_ip
        };

        let payload = self.generated_payload(&buf[..len])?;
        Ok(send_dhcpv4_packet_on(
            self.runtime,
            self.if_id,
            lease.ip_address,
            DHCP_CLIENT_PORT,
            dst,
            DHCP_SERVER_PORT,
            payload,
            64,
        ))
    }

    /// DHCPINFORM を開始する（即時送信 + Informing 遷移）
    pub fn inform(&self, current_tick: u64) -> Result<bool, &'static str> {
        self.inform_bound(current_tick)
    }

    fn inform_bound(&self, current_tick: u64) -> Result<bool, &'static str> {
        // INFORM は既存アドレスを前提にする
        {
            let active = self.lease.lock().map_err(|_| "DHCP lease lock poisoned")?;
            if active.is_none() {
                return Err("No active lease available");
            }
            let mut state = self.state.lock().map_err(|_| "DHCP state lock poisoned")?;
            *state = DhcpState::Informing;
            self.renew_requested.store(false, Ordering::SeqCst);
            self.state_time.store(current_tick, Ordering::SeqCst);
            self.retry_count.store(0, Ordering::SeqCst);
        }

        self.send_inform_packet_on(current_tick)
    }

    /// Drive DHCP state machine and emit outbound packets when state changes
    /// or retransmission timers fire.
    pub async fn drive(&self, current_tick: u64, tick_rate: u64) -> Result<(), &'static str> {
        self.drive_bound(current_tick, tick_rate).await
    }

    async fn drive_bound(&self, current_tick: u64, tick_rate: u64) -> Result<(), &'static str> {
        self.drive_state(current_tick, tick_rate).await
    }

    async fn drive_state(&self, current_tick: u64, tick_rate: u64) -> Result<(), &'static str> {
        let state_before = self.state();

        // Initial kick: INIT immediately sends DISCOVER.
        if state_before == DhcpState::Init {
            let _ = self.send_discover_packet_on(current_tick).await?;
            return Ok(());
        }

        let transitioned = self.check_timeout(current_tick, tick_rate).await;
        let state_after = self.state();

        // OFFER passed ARP probe and moved into REQUESTING.
        if state_before == DhcpState::Selecting && state_after == DhcpState::Requesting {
            log::info!(
                "[NET] DHCP drive: Selecting->Requesting, sending REQUEST (tick={})",
                current_tick
            );
            match self.send_request_packet_on(state_after, current_tick) {
                Ok(sent) => log::info!("[NET] DHCP REQUEST queued (sent={})", sent),
                Err(e) => {
                    log::error!("[NET] DHCP REQUEST failed: {}", e);
                    return Err(e);
                }
            }
            return Ok(());
        }

        if transitioned {
            log::info!(
                "[NET] DHCP drive: transitioned, state_after={:?} (tick={})",
                state_after,
                current_tick
            );
            match state_after {
                // Selecting retransmit / conflict recovery.
                DhcpState::Selecting => {
                    let _ = self.send_discover_packet_on(current_tick).await?;
                }
                // Requesting, Renewing, Rebinding retransmits.
                DhcpState::Requesting | DhcpState::Renewing | DhcpState::Rebinding => {
                    let _ = self.send_request_packet_on(state_after, current_tick)?;
                }
                // Informing retransmit
                DhcpState::Informing => {
                    let _ = self.send_inform_packet_on(current_tick)?;
                }
                // A retry reset or a link change requires a new discovery.
                DhcpState::Init => {
                    log::info!("[NET] DHCP restarting discovery");
                    let _ = self.send_discover_packet_on(current_tick).await?;
                }
                _ => {}
            }
        }

        Ok(())
    }

    /// Force immediate renew (when bound) or restart discovery.
    pub fn force_renew_or_restart(&self, current_tick: u64) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        match *state {
            DhcpState::Bound | DhcpState::Renewing | DhcpState::Rebinding => {
                *state = DhcpState::Renewing;
                self.renew_requested.store(true, Ordering::SeqCst);
            }
            expected => {
                let xid = self.xid.load(Ordering::SeqCst);
                drop(state);
                if !self.reset_leases(Some((expected, xid))) {
                    return;
                }
            }
        }
        self.state_time.store(current_tick, Ordering::SeqCst);
        self.retry_count.store(0, Ordering::SeqCst);
    }

    /// Withdraw the manager's configuration while the corresponding lease
    /// is still owned. Replica refresh notifications can be lost without
    /// losing the authoritative topology revision.
    fn reset_leases(&self, expected: Option<(DhcpState, u32)>) -> bool {
        let Ok(mut active) = self.lease.lock() else {
            return false;
        };
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if expected
            .is_some_and(|(phase, xid)| *state != phase || self.xid.load(Ordering::SeqCst) != xid)
        {
            return false;
        }
        self.withdraw_lease(&mut active, &mut state);
        true
    }

    fn withdraw_lease(&self, active: &mut Option<DhcpLease>, state: &mut DhcpState) {
        if let Some(lease) = *active {
            let updated = crate::net::runtime::manager::withdraw_dhcp_ipv4_in(
                self.runtime,
                self.if_id,
                lease.ip_address,
            );
            // An absent interface already has no active address or route.
            if let Err(error) = updated {
                log::debug!("[NET] DHCPv4: if{} withdrawal: {:?}", self.if_id.0, error);
            }
        }
        *active = None;
        self.clear_offer();
        *state = DhcpState::Init;
        self.renew_requested.store(false, Ordering::SeqCst);
    }

    // Called with state locked, before exposing INIT to a new discovery.
    fn clear_offer(&self) {
        match self.offered_lease.lock() {
            Ok(mut g) => *g = None,
            Err(_) => log::error!("[NET] DHCP Offer lock poisoned - cannot clear offer"),
        }
        self.offered_link_epoch.store(0, Ordering::SeqCst);
        self.offered_probe_at.store(0, Ordering::SeqCst);
    }

    // --- check_timeout helper: common retry-or-transition pattern ---
    pub(super) fn check_retry_or_transition(
        &self,
        elapsed_secs: u64,
        expected_state: DhcpState,
        xid: u32,
        max_retry_state: DhcpState,
    ) -> bool {
        let retry = self.retry_count.load(Ordering::SeqCst);

        // RFC 2131: Exponential backoff (1, 2, 4, 8, 16, 32, 64 seconds)
        // We use a base interval of 4s * 2^retry, clamped at 64s.
        // We add a small amount of jitter to avoid synchronization (RFC 2131 recommendation).
        let base_interval = (4u64 << core::cmp::min(retry, 4)).min(64);

        // Add jitter ±1s using pseudo-randomness from available source
        let jitter = if retry > 0 {
            let Ok(random_bytes) = crate::net::security::tls::crypto::generate_random() else {
                log::warn!("[NET] DHCPv4: secure retry jitter entropy unavailable");
                return false;
            };
            let rnd = random_bytes[0] as i64;
            (rnd % 3) - 1 // -1, 0, or 1
        } else {
            0
        };
        let interval = (base_interval as i64 + jitter).max(1) as u64;

        if elapsed_secs >= interval {
            let Ok(mut state) = self.state.lock() else {
                return false;
            };
            if *state != expected_state || self.xid.load(Ordering::SeqCst) != xid {
                return false;
            }
            if expected_state == DhcpState::Selecting && self.offered_lease().is_some() {
                // An OFFER won the race with the discovery retry.
                return false;
            }
            let actual_retry = self.retry_count.fetch_add(1, Ordering::SeqCst);
            if actual_retry >= Self::MAX_RETRIES {
                self.retry_count.store(0, Ordering::SeqCst);
                if max_retry_state == DhcpState::Init {
                    self.clear_offer();
                }
                *state = max_retry_state;
            }
            return true;
        }
        false
    }

    fn offer_probe(&self, state: &DhcpState) -> Option<OfferProbe> {
        if *state != DhcpState::Selecting {
            return None;
        }
        Some(OfferProbe {
            xid: self.xid.load(Ordering::SeqCst),
            offer: self.offered_lease()?,
            link_epoch: self.offered_link_epoch.load(Ordering::SeqCst),
            sent_at: self.offered_probe_at.load(Ordering::SeqCst),
        })
    }

    // Called only after proving ownership under the state lock. A down link
    // must not start a discovery; recheck it on the next drive.
    fn check_probe_link(
        &self,
        state: &mut DhcpState,
        probe: OfferProbe,
    ) -> Result<(), ArpProbeDecision> {
        let epoch = self.active_link_epoch().ok_or(ArpProbeDecision::Defer)?;
        if epoch != probe.link_epoch {
            self.clear_offer();
            self.retry_count.store(0, Ordering::SeqCst);
            *state = DhcpState::Init;
            return Err(ArpProbeDecision::Restart);
        }
        Ok(())
    }

    fn arp_conflict_query(
        &self,
        offered_ip: Ipv4Address,
    ) -> (RuntimeCommand, CommandFuture<Option<bool>>) {
        let (reply, result) = new_command_channel_in(self.runtime);
        let command = RuntimeCommand::Control(ControlCommand::CheckArpConflict {
            if_id: self.if_id,
            target_ip: offered_ip.octets(),
            reply,
        });
        (command, result)
    }

    // Either command can finish after a restart, a new offer or a link flap.
    fn finish_arp_probe(&self, probe: OfferProbe, result: ProbeResult) -> ArpProbeDecision {
        let Ok(mut state) = self.state.lock() else {
            return ArpProbeDecision::Defer;
        };
        if self.offer_probe(&state) != Some(probe) {
            return ArpProbeDecision::Defer;
        }
        if let Err(decision) = self.check_probe_link(&mut state, probe) {
            return decision;
        }
        match result {
            ProbeResult::Admission(Some(now)) if probe.sent_at == 0 => {
                // Zero denotes an unsent offer, even on the first tick of boot.
                self.offered_probe_at.store(now.max(1), Ordering::SeqCst);
                ArpProbeDecision::Defer
            }
            ProbeResult::Observation(Some(true)) if probe.sent_at != 0 => {
                self.clear_offer();
                ArpProbeDecision::Decline
            }
            ProbeResult::Observation(Some(false)) if probe.sent_at != 0 => {
                *state = DhcpState::Requesting;
                self.retry_count.store(0, Ordering::SeqCst);
                ArpProbeDecision::Request
            }
            // Unavailable or out-of-phase evidence never authorizes a request.
            _ => ArpProbeDecision::Defer,
        }
    }

    async fn handle_selecting_timeout(
        &self,
        xid: u32,
        current_tick: u64,
        tick_rate: u64,
        elapsed_secs: u64,
    ) -> bool {
        let probe = {
            let Ok(mut state) = self.state.lock() else {
                return false;
            };
            if *state != DhcpState::Selecting || self.xid.load(Ordering::SeqCst) != xid {
                return false;
            }
            let Some(probe) = self.offer_probe(&state) else {
                drop(state);
                return self.check_retry_or_transition(
                    elapsed_secs,
                    DhcpState::Selecting,
                    xid,
                    DhcpState::Init,
                );
            };
            if let Err(decision) = self.check_probe_link(&mut state, probe) {
                return decision == ArpProbeDecision::Restart;
            }
            probe
        };
        let offer = probe.offer;
        let result = if probe.sent_at == 0 {
            let (reply, result) = new_command_channel_in(self.runtime);
            let command = RuntimeCommand::Control(ControlCommand::ArpProbe {
                if_id: self.if_id,
                target_ip: offer.ip_address.octets(),
                reply,
            });
            // Queue admission is not TX admission. Wait without holding DHCP
            // locks and start the full observation interval at the response.
            let admitted = send_command_in(self.runtime, command).await.is_ok() && result.await;
            ProbeResult::Admission(admitted.then(|| current_tick.max(crate::task::current_tick())))
        } else {
            if current_tick.saturating_sub(probe.sent_at) / tick_rate < Self::PROBE_WAIT_SECS {
                return false;
            }
            let (command, result) = self.arp_conflict_query(offer.ip_address);
            if send_command_in(self.runtime, command).await.is_err() {
                return false;
            }
            ProbeResult::Observation(result.await)
        };
        match self.finish_arp_probe(probe, result) {
            ArpProbeDecision::Defer => return false,
            ArpProbeDecision::Decline => {
                log::warn!(
                    "[NET-DHCP] ARP conflict on if{} for offered IP {}",
                    self.if_id.0,
                    offer.ip_address
                );
                let _ = self.send_decline(offer.ip_address, Some(offer.server_ip));
            }
            ArpProbeDecision::Request | ArpProbeDecision::Restart => {}
        }
        true
    }

    fn handle_lease_timeout(
        &self,
        expected: DhcpState,
        xid: u32,
        current_tick: u64,
        tick_rate: u64,
        elapsed_secs: u64,
    ) -> bool {
        // Serialize the deadline decision and withdrawal with ACK acceptance
        // and publication. A delayed poll may cross T1, T2 and expiry at once.
        let Ok(mut active) = self.lease.lock() else {
            return false;
        };
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if *state != expected || self.xid.load(Ordering::SeqCst) != xid {
            return false;
        }
        let Some(lease) = *active else {
            return false;
        };
        if lease.is_expired(current_tick, tick_rate) {
            self.withdraw_lease(&mut active, &mut state);
            self.state_time.store(current_tick, Ordering::SeqCst);
            self.retry_count.store(0, Ordering::SeqCst);
            return true;
        }
        // A manual renew or refused request requests a single new attempt.
        // Consume it under the state lock; expiry and T2 still take priority.
        let forced = self.renew_requested.swap(false, Ordering::SeqCst);
        let next = match expected {
            DhcpState::Bound | DhcpState::Renewing
                if lease.needs_rebind(current_tick, tick_rate) =>
            {
                DhcpState::Rebinding
            }
            DhcpState::Bound if lease.needs_renewal(current_tick, tick_rate) => DhcpState::Renewing,
            DhcpState::Renewing | DhcpState::Rebinding if forced => return true,
            DhcpState::Renewing | DhcpState::Rebinding => {
                // RFC 2131 §4.4.5: wait half the time remaining at the last
                // request (minimum 60 s). Only T2 and expiry change phase.
                let boundary = if expected == DhcpState::Renewing {
                    lease.t2
                } else {
                    lease.lease_time
                };
                let deadline = lease
                    .obtained_at
                    .saturating_add(u64::from(boundary).saturating_mul(tick_rate));
                let last_request = self.state_time.load(Ordering::SeqCst);
                let wait = (deadline.saturating_sub(last_request) / 2)
                    .max(60u64.saturating_mul(tick_rate));
                return current_tick.saturating_sub(last_request) >= wait;
            }
            DhcpState::Informing => {
                drop(state);
                drop(active);
                return self.check_retry_or_transition(
                    elapsed_secs,
                    expected,
                    xid,
                    DhcpState::Bound,
                );
            }
            _ => return false,
        };
        *state = next;
        self.state_time.store(current_tick, Ordering::SeqCst);
        self.retry_count.store(0, Ordering::SeqCst);
        true
    }

    /// タイムアウトをチェック
    pub async fn check_timeout(&self, current_tick: u64, tick_rate: u64) -> bool {
        let (state, xid, state_time) = match self.state.lock() {
            Ok(g) => (
                *g,
                self.xid.load(Ordering::SeqCst),
                self.state_time.load(Ordering::SeqCst),
            ),
            Err(_) => {
                log::error!("[NET] DHCP State lock poisoned (check_timeout)");
                return false;
            }
        };
        let elapsed_secs = (current_tick.saturating_sub(state_time)) / tick_rate;

        match state {
            DhcpState::Selecting => {
                self.handle_selecting_timeout(xid, current_tick, tick_rate, elapsed_secs)
                    .await
            }
            DhcpState::Requesting => {
                self.check_retry_or_transition(elapsed_secs, state, xid, DhcpState::Init)
            }
            DhcpState::Bound
            | DhcpState::Informing
            | DhcpState::Renewing
            | DhcpState::Rebinding => {
                self.handle_lease_timeout(state, xid, current_tick, tick_rate, elapsed_secs)
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::l2::ethernet::MacAddress;
    use crate::net::runtime::context::tests::runtime_fixture;

    #[test]
    fn decline_does_not_request_a_broadcast_reply() {
        let client = DhcpClient::new(
            runtime_fixture(),
            NetIfId(1),
            MacAddress::new([2, 0, 0, 0, 1, 1]),
        );
        client.xid.store(0xaabb_ccdd, Ordering::SeqCst);
        let mut bytes = [0xff; DHCP_MAX_MESSAGE_SIZE];
        let len = client
            .build_decline(
                &mut bytes,
                Ipv4Address::new([192, 0, 2, 10]),
                Some(Ipv4Address::new([192, 0, 2, 1])),
                0,
            )
            .unwrap();
        let header = DhcpHeader::decode_from(&bytes[..len]).unwrap();
        assert_eq!(header.flags, [0; 2]);
    }

    fn managed_client(
        runtime: crate::net::runtime::NetRuntimeHandle,
        name: &'static str,
    ) -> DhcpClient {
        use crate::net::runtime::manager::{self, LinkState, PrimaryPreference};
        manager::init_network_manager_in(runtime);
        let id = manager::register_interface_in(runtime, name, PrimaryPreference::Auto).unwrap();
        manager::set_interface_config_in(runtime, id, Default::default()).unwrap();
        manager::set_interface_link_state_in(runtime, id, LinkState::Up).unwrap();
        DhcpClient::new(runtime, id, MacAddress::ZERO)
    }

    fn test_offer() -> DhcpLease {
        DhcpLease {
            ip_address: Ipv4Address::new([10, 0, 0, 8]),
            subnet_mask: Ipv4Address::new([255, 255, 255, 0]),
            gateway: None,
            server_ip: Ipv4Address::new([10, 0, 0, 1]),
            lease_time: 3600,
            t1: 1800,
            t2: 3150,
            obtained_at: 1_000,
        }
    }

    fn current_probe(client: &DhcpClient) -> OfferProbe {
        client.offer_probe(&client.state.lock().unwrap()).unwrap()
    }

    #[test]
    fn probe_admission_cannot_cross_an_admin_flap() {
        use crate::net::runtime::manager;
        let runtime = runtime_fixture();
        let client = managed_client(runtime, "admission");
        *client.state.lock().unwrap() = DhcpState::Selecting;
        client.apply_offer(0, test_offer()).unwrap();
        let old = current_probe(&client);
        manager::set_interface_down_in(runtime, client.if_id).unwrap();
        assert_eq!(
            client.finish_arp_probe(old, ProbeResult::Admission(Some(500))),
            ArpProbeDecision::Defer
        );
        assert_eq!(current_probe(&client).sent_at, 0);
        manager::set_interface_up_in(runtime, client.if_id).unwrap();
        assert_eq!(
            client.finish_arp_probe(old, ProbeResult::Admission(Some(500))),
            ArpProbeDecision::Restart
        );
        assert_eq!(client.state(), DhcpState::Init);
        assert!(client.offered_lease().is_none());

        // Even an identical offer and XID on the new link belong to a new
        // observation. An old completion cannot arm it or clear it.
        *client.state.lock().unwrap() = DhcpState::Selecting;
        client.apply_offer(0, test_offer()).unwrap();
        let fresh = current_probe(&client);
        assert_ne!(fresh.link_epoch, old.link_epoch);
        assert_eq!(
            client.finish_arp_probe(old, ProbeResult::Admission(Some(500))),
            ArpProbeDecision::Defer
        );
        assert_eq!(current_probe(&client).sent_at, 0);
        client.finish_arp_probe(fresh, ProbeResult::Admission(Some(1_000)));
        assert_eq!(current_probe(&client).sent_at, 1_000);

        // The next drive must also notice a flap before it queues any lookup.
        use core::task::{Context, Poll, Waker};
        manager::set_interface_down_in(runtime, client.if_id).unwrap();
        manager::set_interface_up_in(runtime, client.if_id).unwrap();
        let mut tick = core::pin::pin!(client.check_timeout(1_500, 1_000));
        assert_eq!(
            tick.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(true)
        );
        assert_eq!(client.state(), DhcpState::Init);
    }

    #[test]
    fn probe_observation_restarts_after_an_admin_flap_but_not_dns_change() {
        use crate::net::runtime::{manager, stack::NetworkConfig};
        for conflict in [false, true] {
            let runtime = runtime_fixture();
            let client = managed_client(runtime, "observation");
            let arm = || {
                *client.state.lock().unwrap() = DhcpState::Selecting;
                client.apply_offer(0, test_offer()).unwrap();
                client
                    .finish_arp_probe(current_probe(&client), ProbeResult::Admission(Some(1_000)));
                current_probe(&client)
            };
            let old = arm();
            manager::set_interface_down_in(runtime, client.if_id).unwrap();
            manager::set_interface_up_in(runtime, client.if_id).unwrap();
            assert_eq!(
                client.finish_arp_probe(old, ProbeResult::Observation(Some(conflict))),
                ArpProbeDecision::Restart
            );
            assert_eq!(client.state(), DhcpState::Init);
            assert!(client.offered_lease().is_none());
            let fresh = arm();
            assert_eq!(
                client.finish_arp_probe(old, ProbeResult::Observation(Some(conflict))),
                ArpProbeDecision::Defer
            );
            let mut config = NetworkConfig::default();
            config.ipv4.dns = Some(Ipv4Address::new([192, 0, 2, 53]));
            manager::set_interface_config_in(runtime, client.if_id, config).unwrap();
            assert_eq!(
                client.finish_arp_probe(fresh, ProbeResult::Observation(Some(false))),
                ArpProbeDecision::Request
            );
        }
    }

    #[test]
    fn offer_conflicts_require_a_live_arp_entry_on_the_offered_link() {
        use crate::net::runtime::command_handler::{EventHandleResult, RuntimeCommandHandler};
        use crate::net::runtime::stack::NetworkStack;
        use core::task::{Context, Poll, Waker};

        let runtime = runtime_fixture();
        let first = managed_client(runtime, "first");
        let second = managed_client(runtime, "second");
        let mut stack = NetworkStack::new_in(runtime);
        stack.refresh_interface_topology();
        stack.update_time(5_000);
        let offer = test_offer();
        for client in [&first, &second] {
            *client.state.lock().unwrap() = DhcpState::Selecting;
            client.apply_offer(0, offer).unwrap();
            let (reply, mut admission) = new_command_channel_in(runtime);
            let probe = RuntimeCommand::Control(ControlCommand::ArpProbe {
                if_id: client.if_id,
                target_ip: offer.ip_address.octets(),
                reply,
            });
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(
                RuntimeCommandHandler::new().dispatch(runtime, probe, None),
                EventHandleResult::Success
            ));
            let Poll::Ready(admitted) = core::pin::Pin::new(&mut admission).poll(&mut cx) else {
                panic!("missing stack did not complete probe");
            };
            assert!(!admitted);
            client.finish_arp_probe(
                current_probe(client),
                ProbeResult::Admission(admitted.then_some(500)),
            );
            assert_eq!(client.offered_probe_at.load(Ordering::SeqCst), 0);
            assert_eq!(
                client
                    .finish_arp_probe(current_probe(client), ProbeResult::Observation(Some(false))),
                ArpProbeDecision::Defer
            );
            client.finish_arp_probe(current_probe(client), ProbeResult::Admission(Some(1_000)));
            let mut future = core::pin::pin!(client.check_timeout(1_999, 1_000));
            assert_eq!(future.as_mut().poll(&mut cx), Poll::Ready(false));
        }
        stack.arp_cache_insert_on(
            first.if_id,
            offer.ip_address,
            MacAddress::new([2, 0, 0, 0, 0, 8]),
            2_000,
        );
        let query = |client: &DhcpClient, stack: Option<&mut NetworkStack>| {
            let (command, mut answer) = client.arp_conflict_query(offer.ip_address);
            assert!(matches!(
                RuntimeCommandHandler::new().dispatch(runtime, command, stack),
                EventHandleResult::Success
            ));
            let Poll::Ready(result) =
                core::pin::Pin::new(&mut answer).poll(&mut Context::from_waker(Waker::noop()))
            else {
                panic!("ARP conflict query must complete even without a stack");
            };
            result
        };

        let missing = DhcpClient::new(runtime, NetIfId(u16::MAX), MacAddress::ZERO);
        assert_eq!(query(&missing, Some(&mut stack)), None);
        assert_eq!(
            second.finish_arp_probe(
                current_probe(&second),
                ProbeResult::Observation(query(&second, None))
            ),
            ArpProbeDecision::Defer
        );
        assert_eq!(second.state(), DhcpState::Selecting);
        assert_eq!(second.offered_lease(), Some(offer));
        assert_eq!(
            second.finish_arp_probe(
                current_probe(&second),
                ProbeResult::Observation(query(&second, Some(&mut stack)))
            ),
            ArpProbeDecision::Request
        );
        assert_eq!(second.state(), DhcpState::Requesting);
        assert_eq!(
            first.finish_arp_probe(
                current_probe(&first),
                ProbeResult::Observation(query(&first, Some(&mut stack)))
            ),
            ArpProbeDecision::Decline
        );
        assert_eq!(first.state(), DhcpState::Selecting);
        assert!(first.offered_lease().is_none());

        stack.update_time(2_000_000);
        assert_eq!(query(&first, Some(&mut stack)), Some(false));
    }

    #[test]
    fn exhausted_requests_release_the_offer_for_a_new_discovery() {
        use crate::net::l4::test_support::packet_fixture_with_data;
        use core::task::{Context, Poll, Waker};

        let client = managed_client(runtime_fixture(), "retry");
        let discover = |xid: u32, now| {
            // A retransmitted DISCOVER makes the two transaction IDs deterministic.
            client.xid.store(xid, Ordering::SeqCst);
            *client.state.lock().unwrap() = DhcpState::Selecting;
            let mut bytes = [0; DHCP_MAX_MESSAGE_SIZE];
            client.build_discover(&mut bytes, now).unwrap();
            assert_eq!(&bytes[4..8], &xid.to_be_bytes());
        };
        let response = |xid: u32, server, address| {
            let mut bytes = [0; DhcpHeader::SIZE + 14];
            bytes[..3].copy_from_slice(&[DhcpOperation::Reply as u8, 1, 6]);
            bytes[4..8].copy_from_slice(&xid.to_be_bytes());
            bytes[16..20].copy_from_slice(&[10, 0, 0, address]);
            let options = &mut bytes[DhcpHeader::SIZE..];
            options[..4].copy_from_slice(&DHCP_MAGIC_COOKIE);
            options[4..].copy_from_slice(&[
                DhcpOption::MessageType as u8,
                1,
                DhcpMessageType::Offer as u8,
                DhcpOption::ServerIdentifier as u8,
                4,
                10,
                0,
                0,
                server,
                DhcpOption::End as u8,
            ]);
            PacketPayload::try_single(packet_fixture_with_data(&bytes)).unwrap()
        };
        let timeout = |now| {
            let mut future = core::pin::pin!(client.check_timeout(now, 1));
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
        };

        discover(11, 1);
        client
            .process_response_payload(response(11, 1, 10), 2)
            .unwrap();
        let old = client.offered_lease().unwrap();
        let old_pending = current_probe(&client);
        client.finish_arp_probe(old_pending, ProbeResult::Admission(Some(2)));
        let old_probe = current_probe(&client);
        assert_eq!(
            client.finish_arp_probe(old_probe, ProbeResult::Observation(Some(false))),
            ArpProbeDecision::Request
        );
        assert!(
            client
                .process_response_payload(response(11, 1, 12), 3)
                .is_err()
        );
        let mut request = [0; DHCP_MAX_MESSAGE_SIZE];
        let mut now = 4;
        for _ in 0..=DhcpClient::MAX_RETRIES {
            assert_eq!(client.state(), DhcpState::Requesting);
            assert_eq!(client.offered_lease(), Some(old));
            client.build_request(&mut request, now).unwrap();
            now += 66; // Beyond the largest backoff, including jitter.
            assert_eq!(timeout(now), Poll::Ready(true));
        }
        assert_eq!(client.state(), DhcpState::Init);
        assert!(client.offered_lease().is_none());
        assert!(
            client
                .process_response_payload(response(11, 1, 10), now)
                .is_err()
        );

        discover(22, now);
        assert_eq!(timeout(now + 1), Poll::Ready(false));
        client
            .process_response_payload(response(22, 2, 20), now + 2)
            .unwrap();
        assert_eq!(
            client.finish_arp_probe(old_probe, ProbeResult::Observation(Some(true))),
            ArpProbeDecision::Defer
        );
        let fresh = client.offered_lease().unwrap();
        client.finish_arp_probe(old_pending, ProbeResult::Admission(Some(now + 1)));
        assert_eq!(client.offered_probe_at.load(Ordering::SeqCst), 0);
        client.finish_arp_probe(
            current_probe(&client),
            ProbeResult::Admission(Some(now + 2)),
        );
        assert_eq!(
            client.finish_arp_probe(
                current_probe(&client),
                ProbeResult::Observation(Some(false))
            ),
            ArpProbeDecision::Request
        );
        assert!(
            client
                .apply_nak(DhcpState::Requesting, 11, fresh.server_ip)
                .is_err()
        );
        let len = client.build_request(&mut request, now + 3).unwrap();
        let opts = &request[DhcpHeader::SIZE + 4..len];
        assert!(
            opts.windows(6)
                .any(|w| w == [DhcpOption::RequestedIp as u8, 4, 10, 0, 0, 20])
        );
        assert!(
            opts.windows(6)
                .any(|w| w == [DhcpOption::ServerIdentifier as u8, 4, 10, 0, 0, 2])
        );
    }

    #[test]
    fn request_source_matches_ciaddr_across_acquisition_and_rebinding() {
        let client = DhcpClient::new(runtime_fixture(), NetIfId(1), MacAddress::ZERO);
        let lease = DhcpLease {
            ip_address: Ipv4Address::new([192, 168, 10, 10]),
            subnet_mask: Ipv4Address::new([255, 255, 255, 0]),
            gateway: None,
            server_ip: Ipv4Address::new([192, 168, 10, 1]),
            lease_time: 3600,
            t1: 1800,
            t2: 3150,
            obtained_at: 0,
        };
        *client.offered_lease.lock().unwrap() = Some(lease);
        for (phase, source, destination) in [
            (
                DhcpState::Requesting,
                Ipv4Address::ANY,
                Ipv4Address::BROADCAST,
            ),
            (DhcpState::Renewing, lease.ip_address, lease.server_ip),
            (
                DhcpState::Rebinding,
                lease.ip_address,
                Ipv4Address::BROADCAST,
            ),
        ] {
            *client.state.lock().unwrap() = phase;
            *client.lease.lock().unwrap() = (phase != DhcpState::Requesting).then_some(lease);
            let attempt = LeaseRequest::capture(&client, phase);
            let mut bytes = [0; DHCP_MAX_MESSAGE_SIZE];
            client.build_request(&mut bytes, 0).unwrap();
            assert_eq!(&bytes[12..16], source.as_bytes());
            assert_eq!(
                client.request_addresses(attempt.as_ref()).unwrap(),
                Some((source, destination))
            );
        }
    }
}
