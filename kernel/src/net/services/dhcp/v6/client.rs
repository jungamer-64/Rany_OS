// ============================================================================
// kernel/src/net/services/dhcp/v6/client.rs - サービス / DHCP / v6 / クライアント
// ============================================================================

use super::response::{ReplyPurpose, Response, ResponseError, ServerId};
use super::types::*;
use crate::net::l2::ethernet::MacAddress;
use crate::net::l3::ipv6::Ipv6Address;
use crate::net::l4::udp::UdpPorts;
use crate::net::payload::alloc_packet_with_headroom_in;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::command::{RawIpv6Transport, RawSendCommand, enqueue_raw_send_in};
use crate::net::runtime::manager::{self, DhcpV6Assignment, DhcpV6LeaseStatus, NetIfId};
use crate::sync::PoisonLock;
use kernel_api::resource::net::{DEFAULT_PACKET_HEADROOM, PacketPayload};

pub struct DhcpV6Client {
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    mac: MacAddress,
    duid: [u8; 10],
    iaid: u32,
    phase: PoisonLock<Phase>,
}

struct Binding {
    server: ServerId,
    lease: DhcpV6Lease,
    owner: manager::DhcpV6LeaseOwner,
}

struct Exchange {
    link_epoch: u64,
    xid: [u8; 3],
    started_at: u64,
    last_attempt: u64,
    attempts: u32,
}

impl Exchange {
    fn begin(now: u64, link_epoch: u64) -> Result<Self, &'static str> {
        let random = crate::net::security::tls::crypto::generate_random()
            .map_err(|_| "Secure DHCPv6 XID entropy unavailable")?;
        Ok(Self::with_xid(
            [random[0], random[1], random[2]],
            now,
            link_epoch,
        ))
    }

    fn with_xid(xid: [u8; 3], now: u64, link_epoch: u64) -> Self {
        Self {
            link_epoch,
            xid,
            started_at: now,
            last_attempt: now,
            attempts: 0,
        }
    }

    fn due(&self, now: u64, jitter_seed: u8, initial: u64, maximum: u64) -> bool {
        let base = (initial << self.attempts.min(7)).min(maximum);
        let jitter = ((now ^ u64::from(jitter_seed)) % 21) as i64 - 10;
        let interval = (base as i64 * (1000 + jitter * 10)) as u64;
        now.saturating_sub(self.last_attempt) >= interval
    }

    fn attempted(&mut self, now: u64) {
        self.last_attempt = now;
        self.attempts = self.attempts.saturating_add(1);
    }
}

struct Conflict {
    server: ServerId,
    address: Ipv6Address,
}

enum Phase {
    DeclinePending {
        conflict: Conflict,
        link_epoch: u64,
    },
    Declining(Exchange, Conflict),
    Init,
    Soliciting(Exchange),
    Requesting {
        exchange: Exchange,
        server: ServerId,
        offered: Ipv6Address,
    },
    Bound(Binding),
    Renewing(Exchange, Binding),
    Rebinding(Exchange, Binding),
}

impl Phase {
    fn link_epoch(&self) -> Option<u64> {
        match self {
            Self::Init => None,
            Self::DeclinePending { link_epoch, .. } => Some(*link_epoch),
            Self::Declining(exchange, _) => Some(exchange.link_epoch),
            Self::Soliciting(exchange) | Self::Requesting { exchange, .. } => {
                Some(exchange.link_epoch)
            }
            Self::Bound(binding) | Self::Renewing(_, binding) | Self::Rebinding(_, binding) => {
                Some(binding.owner.link_epoch)
            }
        }
    }

    fn binding(&self) -> Option<&Binding> {
        match self {
            Self::Bound(binding) | Self::Renewing(_, binding) | Self::Rebinding(_, binding) => {
                Some(binding)
            }
            _ => None,
        }
    }

    fn state(&self) -> DhcpV6State {
        match self {
            Self::Init => DhcpV6State::Init,
            Self::DeclinePending { .. } | Self::Declining(..) => DhcpV6State::Declining,
            Self::Soliciting(_) => DhcpV6State::SolicitSent,
            Self::Requesting { .. } => DhcpV6State::Requesting,
            Self::Bound(_) => DhcpV6State::Bound,
            Self::Renewing(..) => DhcpV6State::Renewing,
            Self::Rebinding(..) => DhcpV6State::Rebinding,
        }
    }

    fn accepts(&self, kind: DhcpV6MessageType, xid: [u8; 3], server: &ServerId) -> bool {
        match (self, kind) {
            (Self::Declining(exchange, conflict), DhcpV6MessageType::Reply) => {
                exchange.xid == xid && conflict.server.as_bytes() == server.as_bytes()
            }
            (Self::Soliciting(exchange), DhcpV6MessageType::Advertise)
            | (Self::Rebinding(exchange, _), DhcpV6MessageType::Reply) => exchange.xid == xid,
            (
                Self::Requesting {
                    exchange,
                    server: expected,
                    ..
                },
                DhcpV6MessageType::Reply,
            )
            | (
                Self::Renewing(
                    exchange,
                    Binding {
                        server: expected, ..
                    },
                ),
                DhcpV6MessageType::Reply,
            ) => exchange.xid == xid && expected.as_bytes() == server.as_bytes(),
            _ => false,
        }
    }
}

enum ClientMessage<'a> {
    Solicit,
    Request(&'a ServerId, Ipv6Address),
    Renew(&'a Binding),
    Rebind(&'a Binding),
    Release(&'a Binding),
    Decline(&'a Conflict),
}

impl ClientMessage<'_> {
    fn kind(&self) -> DhcpV6MessageType {
        match self {
            Self::Solicit => DhcpV6MessageType::Solicit,
            Self::Request(..) => DhcpV6MessageType::Request,
            Self::Renew(_) => DhcpV6MessageType::Renew,
            Self::Rebind(_) => DhcpV6MessageType::Rebind,
            Self::Release(_) => DhcpV6MessageType::Release,
            Self::Decline(_) => DhcpV6MessageType::Decline,
        }
    }

    fn server(&self) -> Option<&ServerId> {
        match self {
            Self::Request(server, _) => Some(server),
            Self::Decline(conflict) => Some(&conflict.server),
            Self::Renew(binding) | Self::Release(binding) => Some(&binding.server),
            Self::Solicit | Self::Rebind(_) => None,
        }
    }

    fn address(&self) -> Option<Ipv6Address> {
        match self {
            Self::Solicit => None,
            Self::Request(_, offered) => Some(*offered),
            Self::Decline(conflict) => Some(conflict.address),
            Self::Renew(binding) | Self::Rebind(binding) | Self::Release(binding) => {
                Some(binding.lease.addr)
            }
        }
    }
}

impl DhcpV6Client {
    const MAX_RETRIES: u32 = 4;

    #[inline]
    fn all_dhcp_servers_multicast() -> Ipv6Address {
        // RFC 9915 §7.1: All_DHCP_Relay_Agents_and_Servers = ff02::1:2
        Ipv6Address::new([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2])
    }

    fn get_link_local(&self) -> Option<Ipv6Address> {
        crate::net::runtime::manager::assigned_ipv6_link_local_in(self.runtime, self.if_id)
    }

    /// DUID-LL を生成（type=3, hwtype=1 + MAC）
    fn make_duid_ll(mac: &crate::net::l2::ethernet::MacAddress) -> [u8; 10] {
        let mut duid = [0u8; 10];
        duid[0..2].copy_from_slice(&3u16.to_be_bytes());
        duid[2..4].copy_from_slice(&1u16.to_be_bytes());
        duid[4..10].copy_from_slice(mac.as_bytes());
        duid
    }

    pub(crate) fn new(runtime: NetRuntimeHandle, if_id: NetIfId, mac: MacAddress) -> Self {
        let duid = Self::make_duid_ll(&mac);
        let bytes = mac.as_bytes();
        Self {
            runtime,
            if_id,
            mac,
            duid,
            iaid: u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]),
            phase: PoisonLock::new(Phase::Init),
        }
    }

    pub(crate) fn snapshot(&self) -> (DhcpV6State, Option<DhcpV6Lease>) {
        self.phase
            .lock()
            .map_or((DhcpV6State::Init, None), |phase| {
                if phase.link_epoch().is_some_and(|epoch| {
                    manager::operational_link_epoch_in(self.runtime, self.if_id) != Some(epoch)
                }) {
                    return (DhcpV6State::Init, None);
                }
                if let Some(binding) = phase.binding() {
                    return match binding.owner.status(self.runtime) {
                        Ok(DhcpV6LeaseStatus::Current) => (phase.state(), Some(binding.lease)),
                        Ok(DhcpV6LeaseStatus::Duplicate) => (DhcpV6State::Declining, None),
                        _ => (DhcpV6State::Init, None),
                    };
                }
                (phase.state(), None)
            })
    }

    fn encode(
        &self,
        bytes: &mut [u8; 256],
        exchange: &Exchange,
        request: &ClientMessage<'_>,
    ) -> usize {
        bytes[0] = request.kind() as u8;
        bytes[1..4].copy_from_slice(&exchange.xid);
        let mut offset = 4;
        fn option(bytes: &mut [u8], offset: &mut usize, code: u16, data: &[u8]) {
            let start = *offset;
            bytes[start..start + 2].copy_from_slice(&code.to_be_bytes());
            bytes[start + 2..start + 4].copy_from_slice(&(data.len() as u16).to_be_bytes());
            *offset += 4 + data.len();
            bytes[start + 4..*offset].copy_from_slice(data);
        }
        option(bytes, &mut offset, 1, &self.duid);
        if let Some(server) = request.server() {
            option(bytes, &mut offset, 2, server.as_bytes());
        }
        let mut ia = [0; 40];
        ia[..4].copy_from_slice(&self.iaid.to_be_bytes());
        let ia_len = if let Some(address) = request.address() {
            let mut ia_offset = 12;
            let mut iaaddr = [0; 24];
            iaaddr[..16].copy_from_slice(address.as_bytes());
            option(&mut ia, &mut ia_offset, 5, &iaaddr);
            ia_offset
        } else {
            12
        };
        option(bytes, &mut offset, 3, &ia[..ia_len]);
        if !matches!(
            request,
            ClientMessage::Release(_) | ClientMessage::Decline(_)
        ) {
            // RFC 9915 §§18.2, 21.7 and RFC 3646: request recursive DNS
            // servers, the search list and SOL_MAX_RT in a single top-level ORO.
            option(bytes, &mut offset, 6, &[0, 23, 0, 24, 0, 82]);
        }
        // RFC 9915 §21.9: hundredths of a second since the first attempt
        // in this exchange, not since the previous retransmission.
        let elapsed_ms = exchange.last_attempt.saturating_sub(exchange.started_at);
        let elapsed = u16::try_from(elapsed_ms / 10).unwrap_or(u16::MAX);
        option(bytes, &mut offset, 8, &elapsed.to_be_bytes());
        offset
    }

    fn prepare_send(
        &self,
        bytes: &mut [u8; 256],
        exchange: &Exchange,
        request: &ClientMessage<'_>,
    ) -> (Ipv6Address, usize) {
        // RFC 9915 §§14, 21.12: use link multicast even for one selected
        // server. Option 2 carries its DUID; the responder may be a relay.
        (
            Self::all_dhcp_servers_multicast(),
            self.encode(bytes, exchange, request),
        )
    }

    fn send(&self, exchange: &Exchange, request: ClientMessage<'_>) -> Result<(), &'static str> {
        if manager::operational_link_epoch_in(self.runtime, self.if_id) != Some(exchange.link_epoch)
        {
            return Err("DHCPv6 link changed");
        }
        let src = self
            .get_link_local()
            .ok_or("No assigned link-local address")?;
        let mut bytes = [0; 256];
        let (dst, len) = self.prepare_send(&mut bytes, exchange, &request);
        let mut packet = alloc_packet_with_headroom_in(self.runtime, len, DEFAULT_PACKET_HEADROOM)
            .ok_or("Failed to allocate DHCPv6 payload")?;
        packet.data_mut().copy_from_slice(&bytes[..len]);
        let payload = PacketPayload::try_single(packet).map_err(|_| "Invalid DHCPv6 payload")?;
        enqueue_raw_send_in(
            self.runtime,
            RawSendCommand::Ipv6 {
                if_id: self.if_id,
                dst: dst.octets(),
                transport: RawIpv6Transport::Udp {
                    link_epoch: exchange.link_epoch,
                    src: src.octets(),
                    ports: UdpPorts::new(DHCPV6_CLIENT_PORT, DHCPV6_SERVER_PORT),
                    ttl: 64,
                    payload,
                },
            },
        )
        .map_err(|_| "DHCPv6 send queue rejected the message")
    }

    pub(crate) fn receive(
        &self,
        payload: PacketPayload,
        _src: Ipv6Address,
        now: u64,
    ) -> Result<(), ResponseError> {
        let mut phase = self
            .phase
            .lock()
            .map_err(|_| ResponseError::StateUnavailable)?;
        let purpose = match *phase {
            Phase::Declining(..) => ReplyPurpose::Decline,
            _ => ReplyPurpose::Lease,
        };
        let response = Response::parse(&payload, &self.duid, self.iaid, now, purpose)?;
        if !phase.accepts(response.kind(), response.xid(), response.server()) {
            return Err(ResponseError::Unrelated);
        }
        let epoch = phase.link_epoch().ok_or(ResponseError::Unrelated)?;
        match response {
            Response::DeclineAck { .. } => *phase = Phase::Init,
            Response::Advertise {
                server, address, ..
            } => {
                let exchange =
                    Exchange::begin(now, epoch).map_err(ResponseError::PrepareRequest)?;
                self.send(&exchange, ClientMessage::Request(&server, address))
                    .map_err(ResponseError::PrepareRequest)?;
                *phase = Phase::Requesting {
                    exchange,
                    server,
                    offered: address,
                };
            }
            Response::Reply {
                server,
                lease,
                lifetimes,
                dns_servers,
                domain_search,
                ..
            } => {
                // The topology owner stages the address synchronously; DAD gates its later use.
                let assignment = match phase.binding() {
                    Some(binding) => DhcpV6Assignment::Extend(&binding.owner),
                    None => DhcpV6Assignment::Initial {
                        if_id: self.if_id,
                        link_epoch: epoch,
                    },
                };
                let owner = manager::stage_dhcp_ipv6_in(
                    self.runtime,
                    assignment,
                    lease.addr,
                    lifetimes,
                    now,
                    &dns_servers,
                    &domain_search,
                )
                .map_err(ResponseError::ApplyLease)?;
                *phase = Phase::Bound(Binding {
                    server,
                    lease,
                    owner,
                });
            }
        }
        Ok(())
    }

    /// The topology owns DAD. Only the client whose allocation is still
    /// installed may withdraw it and notify its server of a conflict.
    fn reconcile_binding(&self, phase: &mut Phase) -> Result<(), &'static str> {
        let Some(binding) = phase.binding() else {
            return Ok(());
        };
        match binding
            .owner
            .status(self.runtime)
            .map_err(|_| "DHCPv6 topology unavailable")?
        {
            DhcpV6LeaseStatus::Current => return Ok(()),
            DhcpV6LeaseStatus::Revoked => {
                *phase = Phase::Init;
                return Ok(());
            }
            DhcpV6LeaseStatus::Duplicate => {}
        }
        let withdrawn = manager::withdraw_dhcp_ipv6_in(self.runtime, &binding.owner)
            .map_err(|_| "DHCPv6 conflict withdrawal failed")?;
        let old = core::mem::replace(phase, Phase::Init);
        if withdrawn
            && let Phase::Bound(binding)
            | Phase::Renewing(_, binding)
            | Phase::Rebinding(_, binding) = old
        {
            *phase = Phase::DeclinePending {
                conflict: Conflict {
                    server: binding.server,
                    address: binding.lease.addr,
                },
                link_epoch: binding.owner.link_epoch,
            };
        }
        Ok(())
    }

    pub(crate) fn check_timeout(&self, now: u64) -> Result<(), &'static str> {
        let mut phase = self.phase.lock().map_err(|_| "DHCPv6 state unavailable")?;
        let Some(epoch) = manager::operational_link_epoch_in(self.runtime, self.if_id) else {
            *phase = Phase::Init;
            return Ok(());
        };
        if phase.link_epoch().is_some_and(|previous| previous != epoch) {
            *phase = Phase::Init;
        }
        self.reconcile_binding(&mut phase)?;
        if phase
            .binding()
            .is_some_and(|binding| elapsed(now, &binding.lease, binding.lease.valid_lifetime))
        {
            *phase = Phase::Init;
            return Ok(());
        }
        let jitter = self.mac.as_bytes()[5];
        match &mut *phase {
            Phase::DeclinePending {
                conflict,
                link_epoch,
            } => {
                let exchange = Exchange::begin(now, *link_epoch)?;
                let result = self.send(&exchange, ClientMessage::Decline(conflict));
                if let Phase::DeclinePending { conflict, .. } =
                    core::mem::replace(&mut *phase, Phase::Init)
                {
                    *phase = Phase::Declining(exchange, conflict);
                }
                result?;
            }
            Phase::Declining(exchange, conflict) if exchange.due(now, jitter, 1, u64::MAX) => {
                if exchange.attempts >= Self::MAX_RETRIES {
                    *phase = Phase::Init;
                } else {
                    exchange.attempted(now);
                    self.send(exchange, ClientMessage::Decline(conflict))?;
                }
            }
            Phase::Init if self.get_link_local().is_some() => {
                let exchange = Exchange::begin(now, epoch)?;
                self.send(&exchange, ClientMessage::Solicit)?;
                *phase = Phase::Soliciting(exchange);
            }
            Phase::Soliciting(exchange) if exchange.due(now, jitter, 1, 120) => {
                if exchange.attempts >= Self::MAX_RETRIES {
                    *phase = Phase::Init;
                } else {
                    exchange.attempted(now);
                    self.send(exchange, ClientMessage::Solicit)?;
                }
            }
            Phase::Requesting {
                exchange,
                server,
                offered,
            } if exchange.due(now, jitter, 1, 30) => {
                if exchange.attempts >= Self::MAX_RETRIES {
                    *phase = Phase::Init;
                } else {
                    exchange.attempted(now);
                    self.send(exchange, ClientMessage::Request(server, *offered))?;
                }
            }
            Phase::Bound(binding) | Phase::Renewing(_, binding)
                if elapsed(now, &binding.lease, binding.lease.t2) =>
            {
                let exchange = Exchange::begin(now, binding.owner.link_epoch)?;
                self.send(&exchange, ClientMessage::Rebind(binding))?;
                if let Phase::Bound(binding) | Phase::Renewing(_, binding) =
                    core::mem::replace(&mut *phase, Phase::Init)
                {
                    *phase = Phase::Rebinding(exchange, binding);
                }
            }
            Phase::Bound(binding) if elapsed(now, &binding.lease, binding.lease.t1) => {
                let exchange = Exchange::begin(now, binding.owner.link_epoch)?;
                self.send(&exchange, ClientMessage::Renew(binding))?;
                if let Phase::Bound(binding) = core::mem::replace(&mut *phase, Phase::Init) {
                    *phase = Phase::Renewing(exchange, binding);
                }
            }
            Phase::Renewing(exchange, binding) if exchange.due(now, jitter, 10, 600) => {
                exchange.attempted(now);
                self.send(exchange, ClientMessage::Renew(binding))?;
            }
            Phase::Rebinding(exchange, binding) if exchange.due(now, jitter, 10, 600) => {
                exchange.attempted(now);
                self.send(exchange, ClientMessage::Rebind(binding))?;
            }
            _ => {}
        }
        Ok(())
    }

    pub(crate) fn release(&self) {
        self.release_with(|binding| {
            let exchange = Exchange::begin(crate::task::current_tick(), binding.owner.link_epoch)?;
            self.send(&exchange, ClientMessage::Release(binding))
        });
    }

    fn release_with(&self, submit: impl FnOnce(&Binding) -> Result<(), &'static str>) {
        let Ok(mut phase) = self.phase.lock() else {
            return;
        };
        if let Err(error) = self.reconcile_binding(&mut phase) {
            log::warn!("[NET] DHCPv6 release failed: {error}");
            return;
        }
        if let Some(binding) = phase.binding() {
            // RFC 9915 §18.2.7: remove the IA before attempting RELEASE.
            // Serialize against receive() and do not restore it on TX failure.
            let send = match manager::withdraw_dhcp_ipv6_in(self.runtime, &binding.owner) {
                Ok(send) => send,
                Err(error) => {
                    log::warn!("[NET] DHCPv6 lease withdrawal failed: {error:?}");
                    return;
                }
            };
            if send && let Err(error) = submit(binding) {
                log::warn!("[NET] DHCPv6 RELEASE admission failed: {error}");
            }
        }
        *phase = Phase::Init;
    }

    pub(crate) fn force_renew_or_restart(&self, now: u64) -> Result<(), &'static str> {
        let mut phase = self.phase.lock().map_err(|_| "DHCPv6 state unavailable")?;
        self.reconcile_binding(&mut phase)?;
        if matches!(*phase, Phase::DeclinePending { .. } | Phase::Declining(..)) {
            return Ok(());
        }
        let Some(binding) = phase.binding() else {
            *phase = Phase::Init;
            return Ok(());
        };
        let exchange = Exchange::begin(now, binding.owner.link_epoch)?;
        self.send(&exchange, ClientMessage::Renew(binding))?;
        match core::mem::replace(&mut *phase, Phase::Init) {
            Phase::Bound(binding) | Phase::Renewing(_, binding) | Phase::Rebinding(_, binding) => {
                *phase = Phase::Renewing(exchange, binding);
            }
            _ => {}
        }
        Ok(())
    }
}

fn elapsed(now: u64, lease: &DhcpV6Lease, seconds: u32) -> bool {
    seconds != u32::MAX && now.saturating_sub(lease.obtained_at) >= u64::from(seconds) * 1000
}

#[cfg(any(
    all(test, any(feature = "std", target_os = "linux")),
    feature = "qemu-test-export"
))]
pub(crate) mod tests {
    use super::*;
    use crate::net::l3::ipv6::Ipv6Config;
    use crate::net::runtime::manager::{LinkState, PrimaryPreference};
    use crate::net::runtime::stack::NetworkConfig;
    use alloc::vec::Vec;

    const MAC: MacAddress = MacAddress::new([2, 0, 0, 0, 0, 1]);
    const SERVER: Ipv6Address =
        Ipv6Address::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    const ADDRESS: Ipv6Address =
        Ipv6Address::new([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
    const SERVER_ID: [u8; 6] = [0, 3, 0, 1, 2, 3];
    const OTHER_ID: [u8; 6] = [0, 3, 0, 1, 2, 4];
    const XID: [u8; 3] = [1, 2, 3];
    const ORO: [u8; 10] = [0, 6, 0, 6, 0, 23, 0, 24, 0, 82];
    const INITIAL_ELAPSED: [u8; 6] = [0, 8, 0, 2, 0, 0];

    fn assert_initial_options(options: &[u8]) {
        assert_eq!(&options[..ORO.len()], &ORO);
        assert_eq!(&options[ORO.len()..], &INITIAL_ELAPSED);
    }

    fn payload(bytes: &[u8]) -> PacketPayload {
        #[cfg(all(test, any(feature = "std", target_os = "linux")))]
        let packet = crate::net::l4::test_support::packet_fixture_with_data(bytes);
        #[cfg(not(all(test, any(feature = "std", target_os = "linux"))))]
        let packet = {
            let mut packet = crate::net::payload::alloc_packet_with_headroom(bytes.len(), 0)
                .expect("DHCPv6 fixture");
            packet.data_mut().copy_from_slice(bytes);
            packet
        };
        PacketPayload::try_single(packet).expect("DHCPv6 packet")
    }

    fn exchange() -> Exchange {
        Exchange::with_xid(XID, 0, 0)
    }

    fn interface() -> DhcpV6Client {
        #[cfg(all(test, any(feature = "std", target_os = "linux")))]
        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        #[cfg(not(all(test, any(feature = "std", target_os = "linux"))))]
        let runtime = crate::net::runtime::create_runtime().expect("isolated DHCPv6 runtime");
        manager::init_network_manager_in(runtime);
        let if_id = manager::register_interface_in(runtime, "dhcp-v6", PrimaryPreference::Auto)
            .expect("interface");
        let config = NetworkConfig {
            mac: MAC,
            ipv6: Some(Ipv6Config::default()),
            ..NetworkConfig::default()
        };
        manager::set_interface_config_in(runtime, if_id, config).expect("IPv6 config");
        DhcpV6Client::new(runtime, if_id, MAC)
    }

    fn option(bytes: &mut Vec<u8>, kind: u16, value: &[u8]) {
        bytes.extend(kind.to_be_bytes());
        bytes.extend((value.len() as u16).to_be_bytes());
        bytes.extend(value);
    }

    fn response(
        client: &DhcpV6Client,
        kind: DhcpV6MessageType,
        xid: [u8; 3],
        id: &[u8],
        iaid: u32,
        preferred: u32,
        valid: u32,
    ) -> Vec<u8> {
        let mut bytes = alloc::vec![kind as u8, xid[0], xid[1], xid[2]];
        option(&mut bytes, 1, &client.duid);
        if !id.is_empty() {
            option(&mut bytes, 2, id);
        }
        let mut ia = iaid.to_be_bytes().to_vec();
        ia.extend([0; 8]);
        let mut addr = ADDRESS.octets().to_vec();
        addr.extend(preferred.to_be_bytes());
        addr.extend(valid.to_be_bytes());
        option(&mut ia, 5, &addr);
        option(&mut bytes, 3, &ia);
        bytes
    }

    fn server(id: &[u8]) -> ServerId {
        ServerId::parse(crate::net::payload::PayloadSpanRef::from_payload(&payload(
            id,
        )))
        .unwrap()
    }

    fn phase(client: &DhcpV6Client) -> crate::sync::poison_lock::PoisonLockGuard<'_, Phase> {
        client
            .phase
            .lock()
            .unwrap_or_else(|_| panic!("DHCPv6 phase lock"))
    }

    fn requesting() -> Phase {
        Phase::Requesting {
            exchange: exchange(),
            server: server(&SERVER_ID),
            offered: ADDRESS,
        }
    }

    fn set_up(client: &DhcpV6Client) {
        manager::set_interface_link_state_in(client.runtime, client.if_id, LinkState::Up)
            .expect("operational link");
    }

    #[cfg(all(feature = "qemu-test-export", target_os = "none"))]
    fn assign_link_local(client: &DhcpV6Client) {
        use crate::net::runtime::device::tx::TxReceipt;
        use crate::net::runtime::manager::DadEvent;
        use kernel_api::service::netdev::TxDeviceOutcome;

        set_up(client);
        let (receipt, reporter) = TxReceipt::reserve().expect("DAD completion");
        let address = Ipv6Address::from_eui64(MAC.as_bytes());
        let now = crate::task::current_tick();
        assert_eq!(
            manager::update_ipv6_dad_in(
                client.runtime,
                client.if_id,
                address,
                DadEvent::Reserve {
                    nonce: [0; 6],
                    receipt
                }
            ),
            Ok(true)
        );
        reporter.finish(TxDeviceOutcome::Transmitted, now);
        manager::maintain_ipv6_in(client.runtime, now + 1000).unwrap();
        assert_eq!(client.get_link_local(), Some(address));
    }

    fn addresses(client: &DhcpV6Client) -> crate::net::l3::ipv6::address_state::Ipv6AddressSet {
        manager::try_interface_topology_in(client.runtime)
            .unwrap()
            .into_entries()
            .find(|entry| entry.if_id == client.if_id)
            .unwrap()
            .config
            .ipv6
            .unwrap()
            .addresses
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    pub fn test_build_solicit_min_size() {
        let client = interface();
        let mut bytes = [0; 256];
        let len = client.encode(&mut bytes, &exchange(), &ClientMessage::Solicit);
        assert_eq!(&bytes[..4], &[1, 1, 2, 3]);
        assert_eq!(len, 50);
        assert_eq!(&bytes[22..26], &client.iaid.to_be_bytes());
        assert_initial_options(&bytes[34..len]);
    }

    #[cfg(all(test, any(feature = "std", target_os = "linux")))]
    #[test]
    fn elapsed_time_is_cumulative_in_centiseconds_and_saturates() {
        let client = interface();
        let start = 12_345;
        let mut tx = Exchange::with_xid(XID, start, 0);
        let check = |exchange: &Exchange, expected: u16| {
            let mut bytes = [0; 256];
            let len = client.encode(&mut bytes, exchange, &ClientMessage::Solicit);
            assert_eq!(&bytes[1..4], &exchange.xid);
            assert_eq!(&bytes[34..44], &ORO);
            let [hi, lo] = expected.to_be_bytes();
            assert_eq!(&bytes[44..len], &[0, 8, 0, 2, hi, lo]);
        };
        check(&tx, 0);
        for (ms, centiseconds) in [
            (9, 0),
            (10, 1),
            (3_019, 301),
            (655_349, 65_534),
            (655_350, 65_535),
            (655_360, 65_535),
        ] {
            tx.attempted(start + ms);
            check(&tx, centiseconds);
        }
        check(&Exchange::with_xid([4, 5, 6], tx.last_attempt, 0), 0);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    pub fn test_parse_reply_with_iaaddr() {
        let client = interface();
        let bytes = response(
            &client,
            DhcpV6MessageType::Reply,
            XID,
            &SERVER_ID,
            client.iaid,
            60,
            120,
        );
        let parsed = Response::parse(
            &payload(&bytes),
            &client.duid,
            client.iaid,
            1000,
            ReplyPurpose::Lease,
        );
        match parsed {
            Ok(Response::Reply { lease, .. }) => {
                assert_eq!(lease.addr, ADDRESS);
                assert_eq!(
                    (
                        lease.preferred_lifetime,
                        lease.valid_lifetime,
                        lease.t1,
                        lease.t2
                    ),
                    (60, 120, 30, 48)
                );
            }
            _ => panic!("a usable IA Address"),
        }
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    pub fn test_build_request_min_size() {
        let client = interface();
        let mut bytes = [0; 256];
        let server = server(&SERVER_ID);
        let len = client.encode(
            &mut bytes,
            &exchange(),
            &ClientMessage::Request(&server, ADDRESS),
        );
        assert_eq!(&bytes[..4], &[3, 1, 2, 3]);
        assert_eq!(&bytes[18..28], &[0, 2, 0, 6, 0, 3, 0, 1, 2, 3]);
        assert_eq!(&bytes[48..64], ADDRESS.as_bytes());
        assert_eq!(len, 88);
        assert_initial_options(&bytes[72..len]);
    }

    #[cfg(all(test, any(feature = "std", target_os = "linux")))]
    #[test]
    fn request_options_fit_after_the_longest_server_id() {
        let client = interface();
        let mut id = [0x42; 130];
        id[..6].copy_from_slice(&[0, 2, 0, 0, 0, 1]);
        let server = server(&id);
        let mut bytes = [0; 256];
        let len = client.encode(
            &mut bytes,
            &exchange(),
            &ClientMessage::Request(&server, ADDRESS),
        );
        assert_eq!(len, 212);
        assert_eq!(&bytes[22..152], &id);
        assert_initial_options(&bytes[196..len]);
    }

    fn bind_with_dns(client: &DhcpV6Client) -> Ipv6Address {
        set_up(client);
        *phase(client) = requesting();
        let dns = Ipv6Address::new([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53]);
        let mut reply = response(
            client,
            DhcpV6MessageType::Reply,
            XID,
            &SERVER_ID,
            client.iaid,
            60,
            120,
        );
        option(&mut reply, 23, dns.as_bytes());
        option(&mut reply, 24, b"\x03lab\x04test\0");
        client.receive(payload(&reply), SERVER, 1000).unwrap();
        dns
    }

    #[cfg(all(test, any(feature = "std", target_os = "linux")))]
    #[test]
    fn reconnect_invalidates_dns_addresses_and_in_flight_replies() {
        let client = interface();
        bind_with_dns(&client);
        let (runtime, id) = (client.runtime, client.if_id);
        let pending = DhcpV6Client::new(runtime, id, MAC);
        *phase(&pending) = requesting();
        manager::set_interface_link_state_in(runtime, id, LinkState::Down).unwrap();
        set_up(&client);
        assert!(
            manager::primary_services_in(runtime, 1001)
                .unwrap()
                .v6
                .is_none()
        );
        assert!(
            !addresses(&client)
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.address == ADDRESS)
        );
        assert_eq!(client.snapshot().0, DhcpV6State::Init);
        let reply = response(
            &pending,
            DhcpV6MessageType::Reply,
            XID,
            &SERVER_ID,
            pending.iaid,
            60,
            120,
        );
        assert!(matches!(
            pending.receive(payload(&reply), SERVER, 1002),
            Err(ResponseError::ApplyLease(_))
        ));
        client.check_timeout(1003).unwrap();
        assert!(
            manager::primary_services_in(runtime, 1003)
                .unwrap()
                .v6
                .is_none()
        );
        assert!(matches!(*phase(&client), Phase::Init));
    }

    fn conflict(client: &DhcpV6Client) {
        assert_eq!(
            manager::update_ipv6_dad_in(
                client.runtime,
                client.if_id,
                ADDRESS,
                manager::DadEvent::Conflict {
                    received_nonce: None
                }
            ),
            Ok(true)
        );
        assert_eq!(client.snapshot().0, DhcpV6State::Declining);
        assert!(client.snapshot().1.is_none());
    }

    fn decline_reply(client: &DhcpV6Client, xid: [u8; 3], server: &[u8]) -> PacketPayload {
        let mut bytes = alloc::vec![7];
        bytes.extend(xid);
        option(&mut bytes, 1, &client.duid);
        option(&mut bytes, 2, server);
        option(&mut bytes, 13, &[0, 3]);
        payload(&bytes)
    }

    #[cfg(all(test, any(feature = "std", target_os = "linux")))]
    #[test]
    fn duplicate_lease_is_withdrawn_before_decline_and_only_its_server_can_finish_it() {
        let client = interface();
        bind_with_dns(&client);
        conflict(&client);
        assert!(
            manager::primary_services_in(client.runtime, 1001)
                .unwrap()
                .v6
                .is_none()
        );
        client.force_renew_or_restart(1001).unwrap();
        assert!(
            !addresses(&client)
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.address == ADDRESS)
        );
        let Phase::DeclinePending { conflict, .. } =
            core::mem::replace(&mut *phase(&client), Phase::Init)
        else {
            panic!("a duplicate is withdrawn before a new DHCPv6 exchange");
        };
        let mut bytes = [0; 256];
        let len = client.encode(&mut bytes, &exchange(), &ClientMessage::Decline(&conflict));
        assert_eq!(len, 78);
        assert_eq!(&bytes[..4], &[9, 1, 2, 3]);
        assert_eq!(&bytes[8..18], &client.duid);
        assert_eq!(&bytes[22..28], &SERVER_ID);
        assert_eq!(&bytes[28..32], &[0, 3, 0, 40]);
        assert_eq!(&bytes[32..36], &client.iaid.to_be_bytes());
        assert_eq!(&bytes[44..48], &[0, 5, 0, 24]);
        assert_eq!(&bytes[48..64], ADDRESS.as_bytes());
        assert_eq!(&bytes[72..len], &INITIAL_ELAPSED);
        *phase(&client) = Phase::Declining(exchange(), conflict);
        for (xid, id) in [([4, 5, 6], SERVER_ID), (XID, OTHER_ID)] {
            assert!(matches!(
                client.receive(decline_reply(&client, xid, &id), SERVER, 1002),
                Err(ResponseError::Unrelated)
            ));
        }
        client
            .receive(decline_reply(&client, XID, &SERVER_ID), SERVER, 1003)
            .unwrap();
        assert_eq!(client.snapshot().0, DhcpV6State::Init);
        bind_with_dns(&client);
        assert!(
            addresses(&client)
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.address == ADDRESS && !entry.assigned())
        );
    }

    #[cfg(all(test, any(feature = "std", target_os = "linux")))]
    #[test]
    fn exhausted_decline_restarts_discovery_without_a_lease() {
        let client = interface();
        set_up(&client);
        let mut tx = exchange();
        tx.attempts = DhcpV6Client::MAX_RETRIES;
        *phase(&client) = Phase::Declining(
            tx,
            Conflict {
                server: server(&SERVER_ID),
                address: ADDRESS,
            },
        );
        client.check_timeout(60_000).unwrap();
        assert_eq!(client.snapshot().0, DhcpV6State::Init);
    }

    #[cfg(all(test, any(feature = "std", target_os = "linux")))]
    #[test]
    fn reply_publishes_requested_dns_on_the_client_interface() {
        let client = interface();
        let dns = bind_with_dns(&client);
        let services = manager::primary_services_in(client.runtime, 1000).unwrap();
        assert_eq!(services.if_id, client.if_id);
        assert_eq!(services.servers_v6(), &[dns]);
        let lease = services.v6.unwrap();
        assert_eq!(lease.domains.len(), 1);
        assert_eq!(lease.domains[0].as_str(), "lab.test");
    }

    #[cfg(all(test, any(feature = "std", target_os = "linux")))]
    #[test]
    fn release_withdraws_only_dhcp_before_submission_even_when_tx_is_unavailable() {
        use crate::net::l3::ndp::NdpOption;

        let client = interface();
        let dns = bind_with_dns(&client);
        let (runtime, id) = (client.runtime, client.if_id);
        manager::learn_ipv6_ra_in(
            runtime,
            id,
            SERVER,
            120,
            &[
                NdpOption::PrefixInfo {
                    prefix: ADDRESS,
                    prefix_len: 64,
                    on_link: true,
                    autonomous: true,
                    valid_lifetime: 120,
                    preferred_lifetime: 60,
                },
                NdpOption::RecursiveDnsServer {
                    lifetime: 60,
                    servers: alloc::vec![dns],
                },
            ],
            1001,
        )
        .unwrap();
        let contains = |address| {
            addresses(&client)
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.address == address)
        };
        let revision = manager::dns_revision_in(runtime).unwrap();
        assert!(contains(ADDRESS));
        assert_eq!(
            manager::primary_services_in(runtime, 1001)
                .unwrap()
                .servers_v6(),
            &[dns]
        );
        let mut attempted = false;
        client.release_with(|binding| {
            attempted = true;
            assert_eq!(binding.lease.addr, ADDRESS);
            assert!(!contains(ADDRESS));
            assert!(
                manager::primary_services_in(runtime, 1001)
                    .unwrap()
                    .v6
                    .is_none()
            );
            assert_ne!(manager::dns_revision_in(runtime).unwrap(), revision);
            Err("TX unavailable")
        });
        assert!(attempted);
        assert_eq!(client.snapshot().0, DhcpV6State::Init);
        assert!(!contains(ADDRESS));
        assert!(contains(Ipv6Address::from_eui64(MAC.as_bytes())));
        assert!(contains(Ipv6Address::from_prefix_eui64(
            &ADDRESS,
            MAC.as_bytes()
        )));
        assert!(manager::rdnss_server_live_in(runtime, id, dns, 1001));
        client.release_with(|_| panic!("already withdrawn"));
    }

    #[cfg(all(test, any(feature = "std", target_os = "linux")))]
    #[test]
    fn release_cannot_withdraw_a_replacement_with_the_same_address_and_dns() {
        let old = interface();
        let dns = bind_with_dns(&old);
        let current = DhcpV6Client::new(old.runtime, old.if_id, MAC);
        bind_with_dns(&current);
        let revision = manager::dns_revision_in(old.runtime);
        old.release_with(|_| panic!("retired binding"));
        assert_eq!(old.snapshot().0, DhcpV6State::Init);
        assert_eq!(manager::dns_revision_in(old.runtime), revision);
        assert_eq!(
            manager::primary_services_in(old.runtime, 1000)
                .unwrap()
                .servers_v6(),
            &[dns]
        );
        assert!(
            addresses(&current)
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.address == ADDRESS)
        );
        let mut attempted = false;
        current.release_with(|_| {
            attempted = true;
            Ok(())
        });
        assert!(attempted);
        assert!(
            manager::primary_services_in(old.runtime, 1000)
                .unwrap()
                .v6
                .is_none()
        );
    }

    #[cfg(all(test, any(feature = "std", target_os = "linux")))]
    #[test]
    fn release_removes_owned_leases_without_transmitting_across_a_link_change() {
        for reconnect in [false, true] {
            let client = interface();
            bind_with_dns(&client);
            let (runtime, id) = (client.runtime, client.if_id);
            manager::set_interface_down_in(runtime, id).unwrap();
            if reconnect {
                manager::set_interface_up_in(runtime, id).unwrap();
            }
            client.release_with(|_| panic!("not the original operational link"));
            manager::set_interface_up_in(runtime, id).unwrap();
            assert_eq!(client.snapshot().0, DhcpV6State::Init);
            assert!(
                manager::primary_services_in(runtime, 1000)
                    .unwrap()
                    .v6
                    .is_none()
            );
            assert!(
                !addresses(&client)
                    .entries
                    .iter()
                    .flatten()
                    .any(|entry| entry.address == ADDRESS)
            );
        }
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    pub fn test_handle_packet_stores_server_addr_and_duid() {
        let client = interface();
        set_up(&client);
        *phase(&client) = requesting();
        let reply = |xid, id: &[u8], iaid, preferred, valid| {
            response(
                &client,
                DhcpV6MessageType::Reply,
                xid,
                id,
                iaid,
                preferred,
                valid,
            )
        };
        for bytes in [
            reply([3, 2, 1], &SERVER_ID, client.iaid, 60, 120),
            reply(XID, &OTHER_ID, client.iaid, 60, 120),
            reply(XID, &[], client.iaid, 60, 120),
            reply(XID, &SERVER_ID, client.iaid + 1, 60, 120),
            reply(XID, &SERVER_ID, client.iaid, 121, 120),
        ] {
            assert!(client.receive(payload(&bytes), SERVER, 1000).is_err());
            assert_eq!(client.snapshot().0, DhcpV6State::Requesting);
            assert!(client.snapshot().1.is_none());
            assert!(
                !addresses(&client)
                    .entries
                    .iter()
                    .flatten()
                    .any(|entry| entry.address == ADDRESS)
            );
        }
        let mut failed = reply(XID, &SERVER_ID, client.iaid, 60, 120);
        option(&mut failed, 13, &[0, 2]);
        assert!(matches!(
            client.receive(payload(&failed), SERVER, 1000),
            Err(ResponseError::Status(2))
        ));
        let valid = reply(XID, &SERVER_ID, client.iaid, 60, 120);
        client.receive(payload(&valid), SERVER, 1000).unwrap();
        assert_eq!(client.snapshot().0, DhcpV6State::Bound);
        assert_eq!(client.snapshot().1.unwrap().addr, ADDRESS);
        assert!(
            addresses(&client)
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.address == ADDRESS && !entry.assigned())
        );
        assert!(matches!(
            client.receive(payload(&valid), SERVER, 1001),
            Err(ResponseError::Unrelated)
        ));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    pub fn test_advertise_triggers_request_and_requesting_state() {
        let client = interface();
        set_up(&client);
        *phase(&client) = Phase::Soliciting(exchange());
        let unsolicited_reply = response(
            &client,
            DhcpV6MessageType::Reply,
            XID,
            &SERVER_ID,
            client.iaid,
            60,
            120,
        );
        assert!(matches!(
            client.receive(payload(&unsolicited_reply), SERVER, 1000),
            Err(ResponseError::Unrelated)
        ));
        let mut offer = response(
            &client,
            DhcpV6MessageType::Advertise,
            [3, 2, 1],
            &SERVER_ID,
            client.iaid,
            60,
            120,
        );
        assert!(matches!(
            client.receive(payload(&offer), SERVER, 1000),
            Err(ResponseError::Unrelated)
        ));
        offer[1..4].copy_from_slice(&XID);
        assert!(matches!(
            client.receive(payload(&offer), SERVER, 1000),
            Err(ResponseError::PrepareRequest(_))
        ));
        offer.push(0);
        assert!(matches!(
            client.receive(payload(&offer), SERVER, 1000),
            Err(ResponseError::Malformed)
        ));
        assert_eq!(client.snapshot().0, DhcpV6State::SolicitSent);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    pub fn test_requesting_retransmit_exhaustion_goes_to_init() {
        let client = interface();
        set_up(&client);
        let mut request = requesting();
        if let Phase::Requesting { exchange, .. } = &mut request {
            exchange.attempts = DhcpV6Client::MAX_RETRIES;
        }
        *phase(&client) = request;
        client.check_timeout(60_000).unwrap();
        assert_eq!(client.snapshot().0, DhcpV6State::Init);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    pub fn test_bound_to_renewing_and_rebinding_transitions() {
        let client = interface();
        set_up(&client);
        *phase(&client) = requesting();
        let reply = response(
            &client,
            DhcpV6MessageType::Reply,
            XID,
            &SERVER_ID,
            client.iaid,
            60,
            120,
        );
        client.receive(payload(&reply), SERVER, 1000).unwrap();
        let Phase::Bound(binding) = core::mem::replace(&mut *phase(&client), Phase::Init) else {
            panic!("applied lease");
        };
        *phase(&client) = Phase::Renewing(exchange(), binding);
        let other = response(
            &client,
            DhcpV6MessageType::Reply,
            XID,
            &OTHER_ID,
            client.iaid,
            60,
            120,
        );
        assert!(matches!(
            client.receive(payload(&other), SERVER, 1001),
            Err(ResponseError::Unrelated)
        ));
        let Phase::Renewing(_, binding) = core::mem::replace(&mut *phase(&client), Phase::Init)
        else {
            panic!("pending renewal");
        };
        *phase(&client) = Phase::Rebinding(exchange(), binding);
        client.receive(payload(&other), SERVER, 1002).unwrap();
        let phase = phase(&client);
        assert_eq!(phase.binding().unwrap().server.as_bytes(), OTHER_ID);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    fn failed_lease_application_preserves_the_exchange() {
        let client = interface();
        *phase(&client) = requesting();
        let bytes = response(
            &client,
            DhcpV6MessageType::Reply,
            XID,
            &SERVER_ID,
            client.iaid,
            60,
            120,
        );

        assert!(matches!(
            client.receive(payload(&bytes), SERVER, 1000),
            Err(ResponseError::ApplyLease(_))
        ));
        assert!(matches!(*phase(&client), Phase::Requesting { .. }));
        assert!(client.snapshot().1.is_none());

        set_up(&client);
        client.receive(payload(&bytes), SERVER, 1001).unwrap();
        assert_eq!(client.snapshot().0, DhcpV6State::Bound);
        assert_eq!(client.snapshot().1.unwrap().obtained_at, 1001);
    }

    #[cfg(all(feature = "qemu-test-export", target_os = "none"))]
    pub fn test_solicit_advertise_request_reply_complete_flow() {
        failed_lease_application_preserves_the_exchange();
        let client = interface();
        assign_link_local(&client);
        let now = crate::task::current_tick() + 1000;
        client.check_timeout(now).expect("SOLICIT admission");
        let queued_solicit =
            {
                use crate::net::runtime::command::{
                    RuntimeCommand, TransportCommand, command_resources_for_cpu_in,
                };
                let cpu = crate::cpu::CurrentCpu::acquire().expect("SOLICIT CPU");
                let resources = command_resources_for_cpu_in(client.runtime, cpu.id())
                    .expect("DHCPv6 command queue");
                // Link setup can enqueue topology notifications before the datagram.
                core::iter::from_fn(|| resources.command_queue.recv())
                .find(|command| matches!(
                    command,
                    RuntimeCommand::Transport(TransportCommand::RawSend(RawSendCommand::Ipv6 {
                        if_id,
                        transport: RawIpv6Transport::Udp { .. },
                        ..
                    })) if *if_id == client.if_id
                ))
                .expect("admitted SOLICIT")
            };
        let solicit_xid = match &*phase(&client) {
            Phase::Soliciting(exchange) => exchange.xid,
            _ => panic!("SOLICIT exchange"),
        };
        let offer = response(
            &client,
            DhcpV6MessageType::Advertise,
            solicit_xid,
            &SERVER_ID,
            client.iaid,
            60,
            120,
        );
        client
            .receive(payload(&offer), SERVER, now + 1)
            .expect("REQUEST admission");
        let request_xid = match &*phase(&client) {
            Phase::Requesting { exchange, .. } => exchange.xid,
            _ => panic!("REQUEST exchange"),
        };
        let reply = response(
            &client,
            DhcpV6MessageType::Reply,
            request_xid,
            &SERVER_ID,
            client.iaid,
            60,
            120,
        );
        client
            .receive(payload(&reply), SERVER, now + 2)
            .expect("apply REPLY");
        assert_eq!(client.snapshot().0, DhcpV6State::Bound);
        conflict(&client);
        client.check_timeout(now + 3).expect("DECLINE admission");
        let decline_xid = match &*phase(&client) {
            Phase::Declining(exchange, _) => exchange.xid,
            _ => panic!("DECLINE exchange"),
        };
        client
            .check_timeout(now + 2000)
            .expect("DECLINE retransmission");
        client
            .receive(
                decline_reply(&client, decline_xid, &SERVER_ID),
                SERVER,
                now + 2001,
            )
            .expect("NoBinding completes DECLINE");
        client.check_timeout(now + 2002).expect("resume SOLICIT");
        assert_eq!(client.snapshot().0, DhcpV6State::SolicitSent);

        // The same source address can be assigned again on a different link.
        use crate::net::runtime::command_handler::{EventHandleResult, RuntimeCommandHandler};
        manager::set_interface_link_state_in(client.runtime, client.if_id, LinkState::Down)
            .unwrap();
        assign_link_local(&client);
        let mut stack = crate::net::runtime::stack::NetworkStack::new_in(client.runtime);
        assert!(matches!(
            RuntimeCommandHandler::new().dispatch(client.runtime, queued_solicit, Some(&mut stack)),
            EventHandleResult::ProtocolError(
                crate::net::l4::types::EndpointError::NetworkUnreachable
            )
        ));
    }

    #[cfg(all(feature = "qemu-test-export", not(target_os = "none")))]
    pub fn test_solicit_advertise_request_reply_complete_flow() {
        failed_lease_application_preserves_the_exchange();
    }

    #[cfg(all(test, any(feature = "std", target_os = "linux")))]
    #[test]
    fn client_multicasts_exchanges_and_selects_a_server_only_by_duid() {
        let client = interface();
        bind_with_dns(&client);
        let phase = phase(&client);
        let binding = phase.binding().unwrap();
        let offered_by = server(&OTHER_ID);
        for (message, kind, expected_id, size) in [
            (ClientMessage::Solicit, 1, None, 50),
            (
                ClientMessage::Request(&offered_by, ADDRESS),
                3,
                Some(OTHER_ID),
                88,
            ),
            (ClientMessage::Renew(binding), 5, Some(SERVER_ID), 88),
            (ClientMessage::Rebind(binding), 6, None, 78),
            (ClientMessage::Release(binding), 8, Some(SERVER_ID), 78),
        ] {
            let mut bytes = [0; 256];
            let (dst, len) = client.prepare_send(&mut bytes, &exchange(), &message);
            assert_eq!(
                dst.octets(),
                [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2]
            );
            assert_eq!((bytes[0], len), (kind, size));
            if let Some(id) = expected_id {
                assert_eq!(&bytes[18..22], &[0, 2, 0, 6]);
                assert_eq!(&bytes[22..28], &id);
            } else {
                // IA_NA follows Client ID immediately; there is no Server ID.
                assert_eq!(&bytes[18..20], &[0, 3]);
            }
        }
    }

    // Retain the registered guest case name. The selected server's DUID,
    // not its source IP, identifies the destination of a Renew.
    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    pub fn test_renew_uses_known_server_address_for_dst() {
        let client = interface();
        bind_with_dns(&client);
        let phase = phase(&client);
        let binding = phase.binding().unwrap();
        let renew = ClientMessage::Renew(binding);
        let rebind = ClientMessage::Rebind(binding);
        assert_eq!(renew.server().unwrap().as_bytes(), &SERVER_ID);
        assert!(rebind.server().is_none());
        let mut bytes = [0; 256];
        let (dst, len) = client.prepare_send(&mut bytes, &exchange(), &renew);
        assert_eq!(
            dst.octets(),
            [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2]
        );
        assert_eq!(bytes[0], 5);
        assert_eq!(&bytes[22..28], &SERVER_ID);
        assert_initial_options(&bytes[72..len]);
        let len = client.encode(&mut bytes, &exchange(), &rebind);
        assert_eq!(bytes[0], 6);
        assert_eq!(&bytes[18..22], &[0, 3, 0, 40]);
        assert_initial_options(&bytes[62..len]);
        let len = client.encode(&mut bytes, &exchange(), &ClientMessage::Release(binding));
        assert_eq!(bytes[0], 8);
        assert_eq!(&bytes[22..28], &SERVER_ID);
        assert_eq!(&bytes[48..64], ADDRESS.as_bytes());
        assert_eq!(len, 78);
        assert_eq!(&bytes[72..len], &INITIAL_ELAPSED);
    }
}
