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
use crate::net::payload::GeneratedPacketWriter;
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

pub(super) fn dhcpv4_generated_payload(bytes: &[u8]) -> Result<PacketPayload, &'static str> {
    let mut writer = GeneratedPacketWriter::new(bytes.len(), DEFAULT_PACKET_HEADROOM)
        .ok_or("Failed to allocate DHCPv4 payload")?;
    writer
        .write_generated_bytes(bytes)
        .ok_or("Failed to write DHCPv4 payload")?;
    writer.finish().ok_or("Incomplete DHCPv4 payload")
}

impl DhcpClient {
    /// OFFER 受信時の副作用を適用する
    pub(super) fn apply_offer(&self, lease: DhcpLease, current_tick: u64) -> DhcpResponseResult {
        // Best-effort: ARP probe をイベントキュー経由で送信（デッドロック回避）
        let _ = crate::net::runtime::command::try_enqueue_command_in(
            self.runtime,
            crate::net::runtime::command::RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::ArpProbe {
                    if_id: self.if_id,
                    target_ip: *lease.ip_address.as_bytes(),
                },
            ),
        );
        self.offered_probe_at.store(current_tick, Ordering::SeqCst);

        match self.offered_lease.lock() {
            Ok(mut g) => *g = Some(lease),
            Err(_) => log::error!(
                "[NET] DHCP Offer lock poisoned (process_response Offer) - skipping storing offer"
            ),
        }

        DhcpResponseResult::Offer(lease)
    }

    fn apply_ack(
        &self,
        expected_state: DhcpState,
        ack: super::DhcpAckResult,
        current_tick: u64,
    ) -> Result<DhcpResponseResult, &'static str> {
        let mut active = self.lease.lock().map_err(|_| "DHCP lease lock poisoned")?;
        let mut state = self.state.lock().map_err(|_| "DHCP state lock poisoned")?;
        if *state != expected_state {
            return Err("DHCP state changed before ACK");
        }
        *active = Some(ack.lease);
        *state = DhcpState::Bound;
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
        let updated = crate::net::runtime::manager::update_interface_config_in(
            self.runtime,
            self.if_id,
            |config| {
                config.ipv4.address = lease.ip_address;
                config.ipv4.subnet_mask = lease.subnet_mask;
                config.ipv4.gateway = lease.gateway.unwrap_or(Ipv4Address::ANY);
                config.ipv4.dns = dns_servers.first().copied();
            },
        );
        if let Err(error) = updated {
            log::warn!(
                "[NET] DHCPv4: if{} config publication failed: {:?}",
                self.if_id.0,
                error
            );
            return;
        }
        if crate::net::runtime::manager::primary_interface_in(self.runtime) == Some(self.if_id) {
            if !dns_servers.is_empty() {
                crate::net::services::dns::set_ipv4_servers_in(self.runtime, &dns_servers);
            }
            if let Some(domain) = domain_name {
                crate::net::services::dns::set_search_domains_in(self.runtime, &[domain]);
            }
            crate::net::services::mdns::set_local_ip_in(self.runtime, lease.ip_address);
        }
    }

    fn apply_nak(
        &self,
        expected_state: DhcpState,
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
        if !self.reset_leases(Some(expected_state)) {
            return Err("DHCP state changed before NAK");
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
        let current_state = self.state();

        if matches!(msg_type, DhcpMessageType::Offer | DhcpMessageType::Ack) {
            let sid = opts.server_id.ok_or("No server identifier in response")?;
            self.validate_offer_ack(msg_type, &header, sid)?;
        }

        match msg_type {
            DhcpMessageType::Offer => {
                let lease = Self::build_lease(&header, &opts, current_tick);
                Ok(self.apply_offer(lease, current_tick))
            }
            DhcpMessageType::Ack => {
                let lease = self.build_ack_lease(current_state, &header, &opts, current_tick)?;
                let ack = super::DhcpAckResult {
                    lease,
                    dns_servers: opts.dns_servers,
                    domain_name: opts.domain_name,
                };
                self.apply_ack(current_state, ack, current_tick)
            }
            DhcpMessageType::Nak => self.apply_nak(
                current_state,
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
        buffer[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // flags: broadcast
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

                let dst = server_ip.unwrap_or(Ipv4Address::new([255, 255, 255, 255]));
                dhcpv4_generated_payload(&buf[..len]).is_ok_and(|payload| {
                    send_dhcpv4_packet_on(
                        self.runtime,
                        self.if_id,
                        Ipv4Address::new([0, 0, 0, 0]),
                        DHCP_CLIENT_PORT,
                        dst,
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
            let Ok(payload) = dhcpv4_generated_payload(&buf[..len]) else {
                return false;
            };
            stack
                .send_ipv4_udp(
                    self.if_id,
                    Some(lease.ip_address),
                    lease.server_ip,
                    UdpPorts::new(DHCP_CLIENT_PORT, DHCP_SERVER_PORT),
                    payload,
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
        let payload = dhcpv4_generated_payload(&buf[..len])?;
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

    /// Resolve DHCPREQUEST destination address from current state.
    fn request_destination_for_state(&self, state: DhcpState) -> Ipv4Address {
        match state {
            DhcpState::Renewing => match self.lease.lock() {
                Ok(lease) => lease
                    .as_ref()
                    .map(|l| l.server_ip)
                    .unwrap_or(Ipv4Address::new([255, 255, 255, 255])),
                Err(_) => Ipv4Address::new([255, 255, 255, 255]),
            },
            DhcpState::Requesting | DhcpState::Rebinding => Ipv4Address::new([255, 255, 255, 255]),
            _ => Ipv4Address::new([255, 255, 255, 255]),
        }
    }

    async fn send_request_packet_on(&self, current_tick: u64) -> Result<bool, &'static str> {
        let mut buf = [0u8; DHCP_MAX_MESSAGE_SIZE];
        let len = self.build_request(&mut buf, current_tick)?;
        let state = self.state();
        let dst = self.request_destination_for_state(state);
        let src_ip = if state == DhcpState::Renewing {
            // Renewing: ユニキャストで取得済みIPを使用
            match self.lease.lock() {
                Ok(lease) => lease
                    .as_ref()
                    .map(|l| l.ip_address)
                    .unwrap_or(Ipv4Address::new([0, 0, 0, 0])),
                Err(_) => Ipv4Address::new([0, 0, 0, 0]),
            }
        } else {
            // Requesting/Rebinding: src_ip = 0.0.0.0
            Ipv4Address::new([0, 0, 0, 0])
        };
        let payload = dhcpv4_generated_payload(&buf[..len])?;
        Ok(send_dhcpv4_packet_on(
            self.runtime,
            self.if_id,
            src_ip,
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

        let payload = dhcpv4_generated_payload(&buf[..len])?;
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
        let _ = self.get_active_lease()?;

        self.transition_state(DhcpState::Informing);
        self.state_time.store(current_tick, Ordering::SeqCst);
        self.retry_count.store(0, Ordering::SeqCst);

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
            match self.send_request_packet_on(current_tick).await {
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
                    let _ = self.send_request_packet_on(current_tick).await?;
                }
                // Informing retransmit
                DhcpState::Informing => {
                    let _ = self.send_inform_packet_on(current_tick)?;
                }
                // Retry budget exhausted and reset to INIT -> restart discovery.
                DhcpState::Init => {
                    log::warn!("[NET] DHCP retries exhausted, restarting discovery");
                    let _ = self.send_discover_packet_on(current_tick).await?;
                }
                _ => {}
            }
        }

        Ok(())
    }

    /// Force immediate renew (when bound) or restart discovery.
    pub fn force_renew_or_restart(&self, current_tick: u64) {
        let state = self.state();
        match state {
            DhcpState::Bound | DhcpState::Renewing | DhcpState::Rebinding => {
                self.transition_state(DhcpState::Renewing);
            }
            _ => {
                self.reset_leases(Some(state));
            }
        }
        self.state_time.store(current_tick, Ordering::SeqCst);
        self.retry_count.store(0, Ordering::SeqCst);
    }

    // --- check_timeout helper: transition state with error logging ---
    pub(super) fn transition_state(&self, new_state: DhcpState) {
        match self.state.lock() {
            Ok(mut g) => *g = new_state,
            Err(_) => log::error!("[NET] DHCP State lock poisoned - cannot transition state"),
        }
    }

    /// Withdraw the manager's configuration while the corresponding lease
    /// is still owned. Replica refresh notifications can be lost without
    /// losing the authoritative topology revision.
    fn reset_leases(&self, expected_state: Option<DhcpState>) -> bool {
        let Ok(mut active) = self.lease.lock() else {
            return false;
        };
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if expected_state.is_some_and(|expected| *state != expected) {
            return false;
        }
        if let Some(lease) = *active {
            let updated = crate::net::runtime::manager::update_interface_config_in(
                self.runtime,
                self.if_id,
                |config| {
                    if config.ipv4.address == lease.ip_address {
                        config.ipv4.address = Ipv4Address::ANY;
                        config.ipv4.subnet_mask =
                            crate::net::l3::ipv4::Ipv4Config::default().subnet_mask;
                        config.ipv4.gateway = Ipv4Address::ANY;
                        config.ipv4.dns = None;
                    }
                },
            );
            // An absent interface already has no active address or route.
            if let Err(error) = updated {
                log::debug!("[NET] DHCPv4: if{} withdrawal: {:?}", self.if_id.0, error);
            }
        }
        *active = None;
        *state = DhcpState::Init;
        drop(state);
        drop(active);
        match self.offered_lease.lock() {
            Ok(mut g) => *g = None,
            Err(_) => log::error!("[NET] DHCP Offer lock poisoned - cannot clear offer"),
        }
        self.offered_probe_at.store(0, Ordering::SeqCst);
        true
    }

    // --- check_timeout helper: common retry-or-transition pattern ---
    pub(super) fn check_retry_or_transition(
        &self,
        elapsed_secs: u64,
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
            let actual_retry = self.retry_count.fetch_add(1, Ordering::SeqCst);
            if actual_retry >= Self::MAX_RETRIES {
                self.transition_state(max_retry_state);
                self.retry_count.store(0, Ordering::SeqCst);
            }
            return true;
        }
        false
    }

    // --- check_timeout helper: send initial ARP probe for offered IP ---
    pub(super) fn send_initial_arp_probe(
        &self,
        offered_ip: Ipv4Address,
        current_tick: u64,
    ) -> bool {
        // ARP probe をイベントキュー経由で送信（デッドロック回避）
        let _ = crate::net::runtime::command::try_enqueue_command_in(
            self.runtime,
            crate::net::runtime::command::RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::ArpProbe {
                    if_id: self.if_id,
                    target_ip: *offered_ip.as_bytes(),
                },
            ),
        );
        self.offered_probe_at.store(current_tick, Ordering::SeqCst);
        false // wait for probe reply
    }

    // --- check_timeout helper: check ARP cache for address conflict ---
    pub(super) async fn check_arp_conflict(
        &self,
        offered_ip: Ipv4Address,
        _current_tick: u64,
    ) -> bool {
        // ARP解決結果を非同期で取得（RFC 2131 Section 2.2 / RFC 5227）
        // get_arp_cache_in(self.runtime) は現在のARPキャッシュスナップショットを返す
        let entries = crate::net::api::connections::get_arp_cache_in(self.runtime).await;
        for entry in entries {
            // offered_ip に対する解決済みエントリが存在すれば、他者がそのIPを使用中と判断
            if entry.ip == offered_ip.octets() && entry.complete {
                log::warn!(
                    "[NET-DHCP] ARP conflict detected for offered IP {}",
                    offered_ip
                );
                return true;
            }
        }

        // また、将来的な競合を防ぐため、追加のプローブを定期的に送信
        let _ = crate::net::runtime::command::try_enqueue_command_in(
            self.runtime,
            crate::net::runtime::command::RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::ArpProbe {
                    if_id: self.if_id,
                    target_ip: *offered_ip.as_bytes(),
                },
            ),
        );
        false
    }

    // --- check_timeout helper: handle ARP conflict by sending DECLINE ---
    pub(super) fn handle_conflict_decline(&self, offered_ip: Ipv4Address, server_ip: Ipv4Address) {
        let _ = self.send_decline(offered_ip, Some(server_ip));
        match self.offered_lease.lock() {
            Ok(mut og) => *og = None,
            Err(_) => log::error!(
                "[NET] DHCP Offer lock poisoned (check_timeout) - cannot clear after decline"
            ),
        }
        self.offered_probe_at.store(0, Ordering::SeqCst);
    }

    // --- check_timeout helper: evaluate ARP probe result ---
    pub(super) async fn check_arp_probe_result(
        &self,
        offered_ip: Ipv4Address,
        server_ip: Ipv4Address,
        current_tick: u64,
        tick_rate: u64,
        probe_at: u64,
    ) -> bool {
        let probe_secs = (current_tick.saturating_sub(probe_at)) / tick_rate;
        if probe_secs < Self::PROBE_WAIT_SECS {
            return false; // still waiting for ARP replies
        }

        if self.check_arp_conflict(offered_ip, current_tick).await {
            self.handle_conflict_decline(offered_ip, server_ip);
            return true; // prompt caller to retry discovery
        }

        // No conflict detected -> move to Requesting to accept offer
        self.transition_state(DhcpState::Requesting);
        // reset retry count for request flow
        self.retry_count.store(0, Ordering::SeqCst);
        true
    }

    // --- check_timeout helper: try ARP probe flow for Selecting ---
    pub(super) async fn try_selecting_arp_probe(
        &self,
        current_tick: u64,
        tick_rate: u64,
    ) -> Option<bool> {
        // Extract offered lease info then release the lock to avoid re-entrance deadlock
        let (offered_ip, server_ip) = {
            let off = self.offered_lease.lock().ok()?;
            let offered = off.as_ref()?;
            (offered.ip_address, offered.server_ip)
        };

        let probe_at = self.offered_probe_at.load(Ordering::SeqCst);
        if probe_at == 0 {
            return Some(self.send_initial_arp_probe(offered_ip, current_tick));
        }
        Some(
            self.check_arp_probe_result(offered_ip, server_ip, current_tick, tick_rate, probe_at)
                .await,
        )
    }

    // --- check_timeout helper: handle Selecting state ---
    pub(super) async fn handle_selecting_timeout(
        &self,
        current_tick: u64,
        tick_rate: u64,
        elapsed_secs: u64,
    ) -> bool {
        // If we have an offered lease, perform ARP probe & check for conflicts
        if let Some(result) = self.try_selecting_arp_probe(current_tick, tick_rate).await {
            return result;
        }
        // No offer yet or fallback to retransmit DISCOVER
        self.check_retry_or_transition(elapsed_secs, DhcpState::Init)
    }

    // --- check_timeout helper: handle Bound state ---
    pub(super) fn handle_bound_timeout(&self, current_tick: u64, tick_rate: u64) -> bool {
        if let Ok(guard) = self.lease.lock() {
            if let Some(lease) = guard.as_ref()
                && lease.needs_renewal(current_tick, tick_rate)
            {
                self.transition_state(DhcpState::Renewing);
                // initialize retry counter and timestamp
                self.state_time.store(current_tick, Ordering::SeqCst);
                self.retry_count.store(0, Ordering::SeqCst);
                return true;
            }
        } else {
            log::error!("[NET] DHCP Lease lock poisoned (check_timeout) - skipping renewal check");
        }
        false
    }

    // --- check_timeout helper: handle Renewing state ---
    pub(super) fn handle_renewing_timeout(
        &self,
        current_tick: u64,
        tick_rate: u64,
        elapsed_secs: u64,
    ) -> bool {
        // If T2 is reached, move to Rebinding
        if let Ok(guard) = self.lease.lock()
            && let Some(lease) = guard.as_ref()
            && lease.needs_rebind(current_tick, tick_rate)
        {
            self.transition_state(DhcpState::Rebinding);
            self.state_time.store(current_tick, Ordering::SeqCst);
            self.retry_count.store(0, Ordering::SeqCst);
            return true;
        }

        // Retransmit renewal requests at retry interval
        self.check_retry_or_transition(elapsed_secs, DhcpState::Rebinding)
    }

    // --- check_timeout helper: handle Rebinding state ---
    pub(super) fn handle_rebinding_timeout(
        &self,
        current_tick: u64,
        tick_rate: u64,
        elapsed_secs: u64,
    ) -> bool {
        // RFC 2131 Section 4.4.5: once the lease expires the address must not be used.
        let expired = match self.lease.lock() {
            Ok(guard) => guard
                .as_ref()
                .is_some_and(|lease| lease.is_expired(current_tick, tick_rate)),
            Err(_) => false,
        };
        if expired {
            log::warn!("[NET] DHCP lease expired while rebinding, restarting discovery");
            if self.reset_leases(Some(DhcpState::Rebinding)) {
                self.state_time.store(current_tick, Ordering::SeqCst);
                self.retry_count.store(0, Ordering::SeqCst);
                return true;
            }
            return false;
        }

        // RFC 2131: Retransmit rebind requests with exponential backoff.
        // If retried too many times, give up and start over.
        let retry = self.retry_count.load(Ordering::SeqCst);

        // Exponential backoff: 4s * 2^retry, clamped at 64s (matching check_retry_or_transition)
        let base_interval = (4u64 << core::cmp::min(retry, 4)).min(64);

        // Add jitter ±1s
        let jitter = if retry > 0 {
            let Ok(random_bytes) = crate::net::security::tls::crypto::generate_random() else {
                log::warn!("[NET] DHCPv4: secure rebind jitter entropy unavailable");
                return false;
            };
            let rnd = random_bytes[0] as i64;
            (rnd % 3) - 1 // -1, 0, or 1
        } else {
            0
        };
        let interval = (base_interval as i64 + jitter).max(1) as u64;

        if elapsed_secs >= interval {
            let actual_retry = self.retry_count.fetch_add(1, Ordering::SeqCst);
            if actual_retry >= Self::MAX_RETRIES {
                // Give up
                if self.reset_leases(Some(DhcpState::Rebinding)) {
                    self.retry_count.store(0, Ordering::SeqCst);
                }
            }
            return true;
        }
        false
    }

    /// タイムアウトをチェック
    pub async fn check_timeout(&self, current_tick: u64, tick_rate: u64) -> bool {
        let state = match self.state.lock() {
            Ok(g) => *g,
            Err(_) => {
                log::error!("[NET] DHCP State lock poisoned (check_timeout) - treating as Init");
                DhcpState::Init
            }
        };
        let state_time = self.state_time.load(Ordering::SeqCst);
        let elapsed_secs = (current_tick.saturating_sub(state_time)) / tick_rate;

        match state {
            DhcpState::Selecting => {
                self.handle_selecting_timeout(current_tick, tick_rate, elapsed_secs)
                    .await
            }
            DhcpState::Requesting => self.check_retry_or_transition(elapsed_secs, DhcpState::Init),
            DhcpState::Bound => self.handle_bound_timeout(current_tick, tick_rate),
            DhcpState::Informing => self.check_retry_or_transition(elapsed_secs, DhcpState::Bound),
            DhcpState::Renewing => {
                self.handle_renewing_timeout(current_tick, tick_rate, elapsed_secs)
            }
            DhcpState::Rebinding => {
                self.handle_rebinding_timeout(current_tick, tick_rate, elapsed_secs)
            }
            _ => false,
        }
    }
}
