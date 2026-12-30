// ============================================================================
// kernel/src/net/l4/udp/mod.rs - L4 / UDP モジュール
// ============================================================================
//! UDP (User Datagram Protocol) Implementation for ExoRust
//!
//! This module implements zero-copy UDP packet processing
//! for the ExoRust networking stack.

use crate::net::l3::ipv4::{IpProtocol, Ipv4Address, pseudo_header_checksum};
use crate::net::l3::ipv6::{Ipv6Address, ipv6_pseudo_header_checksum};
use crate::net::l4::EndpointAddr;
use crate::net::l4::socket::{
    IoWaiterId, Socket, allocate_udp_ephemeral_port_in, bind_udp_dual_stack_in,
    unregister_socket_in,
};
use crate::net::l4::types::EndpointError;
use crate::net::payload::OwnedPayloadWindow;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::manager::NetIfId;
use crate::net::types::InterfaceScope;
use crate::net::types::NetworkError;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use kernel_api::resource::net::PacketPayload;

extern crate alloc;

mod types;
pub use types::*;

/// A UDP message may consist solely of its header. PacketPayload always
/// denotes at least one real byte and never needs a sentinel packet.
#[derive(Debug)]
pub enum UdpPayload {
    Empty,
    Data(PacketPayload),
}

impl UdpPayload {
    pub fn total_len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Data(data) => data.total_len(),
        }
    }
}

#[derive(
    Debug,
    Clone,
    Copy,
    zerocopy::FromBytes,
    zerocopy::IntoBytes,
    zerocopy::KnownLayout,
    zerocopy::Immutable,
    zerocopy::Unaligned,
)]
#[repr(C)]
pub struct UdpHeader {
    /// Source port (big-endian)
    pub src_port: [u8; 2],
    /// Destination port (big-endian)
    pub dst_port: [u8; 2],
    /// Length including header (big-endian)
    pub length: [u8; 2],
    /// Checksum (big-endian)
    pub checksum: [u8; 2],
}

impl UdpHeader {
    /// Header size
    pub const SIZE: usize = 8;

    /// Set source port
    pub fn set_src_port(&mut self, port: u16) {
        self.src_port = port.to_be_bytes();
    }

    /// Set destination port
    pub fn set_dst_port(&mut self, port: u16) {
        self.dst_port = port.to_be_bytes();
    }

    /// Set length
    pub fn set_length(&mut self, len: u16) {
        self.length = len.to_be_bytes();
    }

    /// Set checksum
    pub fn set_checksum(&mut self, checksum: u16) {
        self.checksum = checksum.to_be_bytes();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct UdpPorts {
    source: u16,
    destination: u16,
}

impl UdpPorts {
    pub(crate) const fn new(source: u16, destination: u16) -> Self {
        Self {
            source,
            destination,
        }
    }

    pub(crate) const fn source(self) -> u16 {
        self.source
    }

    pub(crate) const fn destination(self) -> u16 {
        self.destination
    }
}

/// UDP socket address
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UdpAddr {
    /// IPv4 address + port
    V4 { ip: Ipv4Address, port: u16 },
    /// IPv6 address + port
    V6 { ip: Ipv6Address, port: u16 },
}

impl UdpAddr {
    /// Create a new IPv4 UDP address
    pub const fn new(ip: Ipv4Address, port: u16) -> Self {
        UdpAddr::V4 { ip, port }
    }

    /// Create a new IPv6 UDP address
    pub const fn new_v6(ip: Ipv6Address, port: u16) -> Self {
        UdpAddr::V6 { ip, port }
    }

    /// Get port
    pub fn port(&self) -> u16 {
        match *self {
            UdpAddr::V4 { port, .. } => port,
            UdpAddr::V6 { port, .. } => port,
        }
    }

    /// Get IPv4 address if available
    pub fn ip_v4(&self) -> Option<Ipv4Address> {
        match *self {
            UdpAddr::V4 { ip, .. } => Some(ip),
            _ => None,
        }
    }

    /// Get IPv6 address if available
    pub fn ip_v6(&self) -> Option<Ipv6Address> {
        match *self {
            UdpAddr::V6 { ip, .. } => Some(ip),
            _ => None,
        }
    }
}

fn udp_addr_from_socket(addr: EndpointAddr) -> UdpAddr {
    match addr {
        EndpointAddr::V4 { ip, port } => UdpAddr::new(Ipv4Address::new(ip), port),
        EndpointAddr::V6 { ip, port } => UdpAddr::new_v6(Ipv6Address::new(ip), port),
    }
}

fn socket_addr_from_udp(addr: UdpAddr) -> EndpointAddr {
    match addr {
        UdpAddr::V4 { ip, port } => EndpointAddr::new(ip.octets(), port),
        UdpAddr::V6 { ip, port } => EndpointAddr::new_v6(ip.octets(), port),
    }
}

fn socket_error_to_network(err: EndpointError) -> NetworkError {
    match err {
        EndpointError::PermissionDenied => NetworkError::PermissionDenied,
        EndpointError::PortInUse | EndpointError::AddressInUse | EndpointError::AlreadyBound => {
            NetworkError::PortInUse
        }
        EndpointError::Timeout => NetworkError::Timeout,
        EndpointError::Timer(cause) => NetworkError::Timer(cause),
        EndpointError::NotConnected => NetworkError::ConnectionClosed,
        EndpointError::NetworkUnreachable
        | EndpointError::HostUnreachable
        | EndpointError::ProtocolUnreachable => NetworkError::NetworkUnreachable,
        EndpointError::BufferFull => NetworkError::BufferTooSmall,
        EndpointError::ResourceExhausted => NetworkError::ResourceExhausted,
        EndpointError::PartialTransmit {
            accepted_payload_bytes,
        } => NetworkError::PartialTransmit {
            accepted_payload_bytes,
        },
        EndpointError::Internal => NetworkError::LockPoisoned,
        EndpointError::InvalidArgument
        | EndpointError::InvalidStateTransition
        | EndpointError::NotFound
        | EndpointError::AlreadyConnected
        | EndpointError::ConnectionRefused
        | EndpointError::ConnectionReset
        | EndpointError::Interrupted => NetworkError::Unknown,
    }
}

/// Grant admission precedes socket publication and retains its authority until
/// close. A supplied token is scoped to the caller even for unprivileged ports.
fn acquire_udp_bind_grant(
    manager: &crate::security::capability::CapabilityManager,
    caller: crate::domain::DomainId,
    port: u16,
    token: Option<u64>,
) -> Result<Option<crate::security::capability::TokenUse<'_>>, NetworkError> {
    use crate::security::capability::{CAP_NET_BIND, CapabilityError};
    if let Some(token) = token {
        return manager
            .retain_token(caller.as_u64(), token, CAP_NET_BIND)
            .map(Some)
            .map_err(|error| match error {
                CapabilityError::ReclamationBusy => NetworkError::ResourceExhausted,
                CapabilityError::NotPermitted
                | CapabilityError::CapabilityRequired
                | CapabilityError::InvalidCapability => NetworkError::PermissionDenied,
            });
    }
    if port == 0
        || port >= 1024
        || caller == crate::domain::DomainId::KERNEL
        || manager.has_capability(caller.as_u64(), CAP_NET_BIND)
    {
        return Ok(None);
    }
    Err(NetworkError::PermissionDenied)
}

fn configure_udp_socket(
    socket: &Socket,
    scope: InterfaceScope,
    port: u16,
    mut grant: Option<crate::security::capability::TokenUse<'static>>,
) -> Result<(), NetworkError> {
    socket
        .with_inner_mut(|inner| {
            inner.local_addr = Some(EndpointAddr::new_v6([0; 16], port));
            inner.scope = scope;
            let Some(udp) = inner.udp_mut() else {
                return Err(NetworkError::InvalidAddress);
            };
            udp.grant = grant.take();
            Ok(())
        })
        .unwrap_or(Err(NetworkError::Unknown))
}

pub struct UdpEndpoint {
    socket: Socket,
    runtime: NetRuntimeHandle,
    registered: bool,
}

impl core::fmt::Debug for UdpEndpoint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let scope = self
            .socket
            .with_inner(|inner| inner.scope)
            .unwrap_or(InterfaceScope::Any);
        f.debug_struct("UdpEndpoint")
            .field("socket_id", &self.socket.socket_id().raw())
            .field("local_addr", &self.socket.local_addr())
            .field("scope", &scope)
            .finish()
    }
}

impl UdpEndpoint {
    pub(crate) fn bind_in(
        runtime: NetRuntimeHandle,
        scope: InterfaceScope,
        port: u16,
        token: Option<u64>,
    ) -> Result<Self, NetworkError> {
        let grant = acquire_udp_bind_grant(
            crate::security::capability::manager(),
            crate::task::current_subject().domain,
            port,
            token,
        )?;

        let local_port = if port == 0 {
            allocate_udp_ephemeral_port_in(runtime).ok_or(NetworkError::PortInUse)?
        } else {
            port
        };

        let socket = Socket::new_udp_in(runtime);
        if let Err(error) = configure_udp_socket(&socket, scope, local_port, grant) {
            let _ = unregister_socket_in(runtime, socket.socket_id());
            return Err(error);
        }

        if let Err(error) = bind_udp_dual_stack_in(runtime, local_port, scope, socket.socket_id()) {
            let _ = unregister_socket_in(runtime, socket.socket_id());
            return Err(socket_error_to_network(error));
        }

        Ok(Self {
            socket,
            runtime,
            registered: true,
        })
    }

    fn close_internal(&self) {
        let _ = self.socket.close_immediate();
        if self.registered {
            let _ = unregister_socket_in(self.runtime, self.socket.socket_id());
        }
    }

    pub fn set_ttl(&self, ttl: u8) {
        let _ = self.socket.with_inner_mut(|inner| {
            if let Some(udp) = inner.udp_mut() {
                udp.send_ttl = ttl;
            }
        });
    }

    /// Empty datagrams are successful receives. An exhausted waiter registration
    /// does not close the endpoint or consume a datagram.
    pub fn recv(&self) -> UdpRecvFuture {
        UdpRecvFuture {
            socket: self.socket,
            waiter: None,
        }
    }

    pub fn try_recv(&self) -> Option<(NetIfId, UdpAddr, u8, UdpPayload)> {
        self.socket
            .try_recv_udp_payload()
            .ok()
            .map(|(if_id, addr, ttl, payload)| (if_id, udp_addr_from_socket(addr), ttl, payload))
    }

    /// Admit multicast on the selected link until leave or close. For IPv6
    /// only the already-received all-nodes group is available: there is no
    /// MLD, and solicited-node membership is for NDP, not UDP.
    /// Cancellation after enqueue does not undo an IPv4 join.
    pub fn join_multicast_group(
        &self,
        group: impl Into<UdpMulticastGroup>,
    ) -> impl Future<Output = bool> {
        let group = group.into();
        let runtime = self.runtime;
        let socket = self.socket;
        async move {
            let Some(scope) = socket.with_inner(|inner| inner.scope) else {
                return false;
            };
            let group = match group {
                UdpMulticastGroup::V4(group) => group,
                UdpMulticastGroup::V6(group) => {
                    if group != Ipv6Address::ALL_NODES_LINK_LOCAL {
                        return false;
                    }
                    let Ok(path) =
                        crate::net::runtime::manager::resolve_ipv6_path_in(runtime, scope, group)
                    else {
                        return false;
                    };
                    return socket
                        .with_inner_mut(|inner| {
                            if !inner.is_udp_bound()
                                || inner.local_addr.is_none()
                                || !inner.scope.matches_if(path.if_id)
                            {
                                return false;
                            }
                            if let Some(joined) = inner.multicast_link(group) {
                                return joined == path.if_id;
                            }
                            inner.admit_multicast(path.if_id, group, || true)
                        })
                        .unwrap_or(false);
                }
            };
            let Some(if_id) = (match scope {
                InterfaceScope::Pinned(if_id) => {
                    crate::net::runtime::manager::is_interface_operational_in(runtime, if_id)
                        .then_some(if_id)
                }
                InterfaceScope::Any => {
                    crate::net::runtime::manager::lookup_ipv4_route_in(runtime, group)
                        .ok()
                        .flatten()
                        .map(|route| route.if_id)
                }
            }) else {
                return false;
            };
            crate::net::runtime::stack::join_multicast_in(runtime, socket.socket_id(), if_id, group)
                .await
        }
    }

    /// Release the original membership, not a newly selected route. Leave
    /// remains valid after the joined interface goes down.
    pub fn leave_multicast_group(
        &self,
        group: impl Into<UdpMulticastGroup>,
    ) -> impl Future<Output = bool> {
        let group = group.into();
        let socket = self.socket;
        async move {
            match group {
                UdpMulticastGroup::V4(group) => {
                    crate::net::runtime::stack::leave_multicast_in(
                        socket.runtime(),
                        socket.socket_id(),
                        group,
                    )
                    .await
                }
                UdpMulticastGroup::V6(group) => socket
                    .with_inner_mut(|inner| {
                        inner
                            .multicast_link(group)
                            .is_some_and(|id| inner.revoke_multicast(id, group))
                    })
                    .unwrap_or(false),
            }
        }
    }

    /// Success means IP accepted the datagram, possibly for deferred neighbor
    /// resolution. Cancelling after enqueue abandons the reply, not the send.
    pub async fn send(&self, payload: UdpPayload, dst: UdpAddr) -> Result<usize, NetworkError> {
        use crate::net::runtime::command::{
            RuntimeCommand, TransportCommand, new_command_channel_in, send_command_in,
        };
        let (reply, result) = new_command_channel_in(self.runtime);
        send_command_in(
            self.runtime,
            RuntimeCommand::Transport(TransportCommand::UdpSendTo {
                socket_id: self.socket.socket_id(),
                remote: socket_addr_from_udp(dst),
                payload,
                reply,
            }),
        )
        .await
        .map_err(socket_error_to_network)?;
        result.await
    }
}

impl Drop for UdpEndpoint {
    fn drop(&mut self) {
        self.close_internal();
    }
}

pub struct UdpRecvFuture {
    socket: Socket,
    waiter: Option<IoWaiterId>,
}

impl Drop for UdpRecvFuture {
    fn drop(&mut self) {
        if let Some(id) = self.waiter.take() {
            self.socket.cancel_receive(id);
        }
    }
}

impl Future for UdpRecvFuture {
    type Output = Result<(NetIfId, UdpAddr, u8, UdpPayload), NetworkError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.socket
            .poll_recv_udp_payload(&mut this.waiter, cx.waker())
            .map(|result| {
                let (if_id, addr, ttl, payload) = result.map_err(|error| match error {
                    // A receive future can outlive its endpoint's registry entry.
                    EndpointError::NotFound => NetworkError::ConnectionClosed,
                    error => socket_error_to_network(error),
                })?;
                Ok((if_id, udp_addr_from_socket(addr), ttl, payload))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::DomainId;
    use crate::security::capability::{
        CAP_NET_BIND, CAP_NET_RAW, CapabilityError, CapabilityManager, CapabilitySet,
        ReclamationStatus,
    };

    #[test]
    fn waiting_udp_receiver_gets_fifo_datagrams_and_close() {
        use alloc::sync::Arc;
        use alloc::task::Wake;
        use core::sync::atomic::{AtomicUsize, Ordering};
        use core::task::Waker;

        struct WakeCount(AtomicUsize);
        impl Wake for WakeCount {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        let socket = Socket::new_udp_in(runtime);
        let mut recv = UdpRecvFuture {
            socket,
            waiter: None,
        };
        let old_waiter = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waiter = Arc::new(WakeCount(AtomicUsize::new(0)));
        let old_waker = Waker::from(Arc::clone(&old_waiter));
        let waker = Waker::from(Arc::clone(&waiter));
        let mut cx = Context::from_waker(&waker);
        assert!(
            Pin::new(&mut recv)
                .poll(&mut Context::from_waker(&old_waker))
                .is_pending()
        );
        assert!(Pin::new(&mut recv).poll(&mut cx).is_pending());

        let if_id = NetIfId(2);
        let peer = EndpointAddr::new([192, 0, 2, 2], 4567);
        for bytes in [b"first".as_slice(), b"second".as_slice()] {
            let packet = crate::net::l4::test_support::packet_fixture_with_data(bytes);
            socket
                .deliver_udp_payload(
                    if_id,
                    None,
                    peer,
                    63,
                    UdpPayload::Data(PacketPayload::try_single(packet).unwrap()),
                )
                .unwrap();
        }
        assert_eq!(old_waiter.0.load(Ordering::Relaxed), 0);
        assert_eq!(waiter.0.load(Ordering::Relaxed), 1);
        let Poll::Ready(Ok((received_if, source, ttl, UdpPayload::Data(first)))) =
            Pin::new(&mut recv).poll(&mut cx)
        else {
            panic!("first datagram must be ready");
        };
        assert_eq!(
            (received_if, source, ttl),
            (if_id, udp_addr_from_socket(peer), 63)
        );
        assert_eq!(first.segments()[0].data(), b"first");
        let UdpPayload::Data(second) = socket.try_recv_udp_payload().unwrap().3 else {
            panic!("missing second datagram")
        };
        assert_eq!(second.segments()[0].data(), b"second");

        assert!(Pin::new(&mut recv).poll(&mut cx).is_pending());
        assert!(Pin::new(&mut recv).poll(&mut cx).is_pending());
        let wakes_before_close = waiter.0.load(Ordering::Relaxed);
        // Even when the host fixture has no command worker, closing publishes
        // terminal socket state and wakes the reader before command admission.
        let close = socket.close_immediate();
        assert_eq!(close, Err(EndpointError::BufferFull));
        assert_eq!(waiter.0.load(Ordering::Relaxed), wakes_before_close + 1);
        assert!(matches!(
            Pin::new(&mut recv).poll(&mut cx),
            Poll::Ready(Err(NetworkError::ConnectionClosed))
        ));
    }

    #[cfg_attr(any(feature = "std", target_os = "linux"), test)]
    #[cfg_attr(not(any(feature = "std", target_os = "linux")), test_case)]
    fn bind_admission_obeys_port_and_caller_scope() {
        let manager = CapabilityManager::new();
        let caller = DomainId::new(101);
        assert!(matches!(
            acquire_udp_bind_grant(&manager, caller, 1023, None),
            Err(NetworkError::PermissionDenied)
        ));
        assert!(
            acquire_udp_bind_grant(&manager, caller, 1024, None)
                .unwrap()
                .is_none()
        );
        assert!(
            acquire_udp_bind_grant(&manager, caller, 0, None)
                .unwrap()
                .is_none()
        );
        manager.set_capabilities(100, CapabilitySet::with_permitted(CAP_NET_BIND));
        let token = manager
            .grant_capability_with_opts(100, caller.as_u64(), CAP_NET_BIND, None, false)
            .unwrap();
        let grant = acquire_udp_bind_grant(&manager, caller, 1023, Some(token)).unwrap();
        assert_eq!(manager.in_flight_count(token), 1);
        assert!(matches!(
            acquire_udp_bind_grant(&manager, DomainId::new(102), 1024, Some(token)),
            Err(NetworkError::PermissionDenied)
        ));
        assert_eq!(manager.in_flight_count(token), 1);
        drop(grant);
        assert_eq!(manager.in_flight_count(token), 0);
    }

    #[cfg_attr(any(feature = "std", target_os = "linux"), test)]
    #[cfg_attr(not(any(feature = "std", target_os = "linux")), test_case)]
    fn forced_revocation_retains_admitted_bind_until_retirement() {
        let manager = CapabilityManager::new();
        manager.set_capabilities(100, CapabilitySet::with_permitted(CAP_NET_BIND));
        let caller = DomainId::new(101);
        let token = manager
            .grant_capability_with_opts(100, caller.as_u64(), CAP_NET_BIND, None, false)
            .unwrap();
        let grant = acquire_udp_bind_grant(&manager, caller, 80, Some(token)).unwrap();
        manager.revoke_grant(100, token, true).unwrap();
        assert!(matches!(
            manager.reclamation_status(token),
            Some(ReclamationStatus::Revoked { .. })
        ));
        assert_eq!(
            manager.reclaim_token(token),
            Err(CapabilityError::ReclamationBusy)
        );
        assert!(matches!(
            acquire_udp_bind_grant(&manager, caller, 80, Some(token)),
            Err(NetworkError::PermissionDenied)
        ));
        drop(grant);
        assert_eq!(manager.reclaim_token(token), Ok(()));
    }

    #[cfg_attr(any(feature = "std", target_os = "linux"), test)]
    #[cfg_attr(not(any(feature = "std", target_os = "linux")), test_case)]
    fn bind_admission_rejects_wrong_capability_and_expiry() {
        let manager = CapabilityManager::new();
        manager.set_capabilities(
            100,
            CapabilitySet::with_permitted(CAP_NET_BIND | CAP_NET_RAW),
        );
        let caller = DomainId::new(101);
        let wrong_cap = manager
            .grant_capability_with_opts(100, caller.as_u64(), CAP_NET_RAW, None, false)
            .unwrap();
        assert!(matches!(
            acquire_udp_bind_grant(&manager, caller, 80, Some(wrong_cap)),
            Err(NetworkError::PermissionDenied)
        ));
        assert_eq!(manager.in_flight_count(wrong_cap), 0);
        let expired = manager
            .grant_capability_with_opts(100, caller.as_u64(), CAP_NET_BIND, Some(0), false)
            .unwrap();
        assert!(matches!(
            acquire_udp_bind_grant(&manager, caller, 80, Some(expired)),
            Err(NetworkError::PermissionDenied)
        ));
        assert_eq!(manager.in_flight_count(expired), 0);
    }
}
#[cfg(test)]
mod datagram_tests {
    use super::*;
    use crate::net::l4::test_support::packet_fixture_with_data;
    use crate::net::runtime::context::tests::runtime_fixture;
    #[test]
    fn header_only_datagram_to_bound_port() {
        let runtime = runtime_fixture();
        let socket = Socket::new_udp_in(runtime);
        let if_id = NetIfId(3);
        bind_udp_dual_stack_in(runtime, 8080, InterfaceScope::Any, socket.socket_id()).unwrap();
        let owner = packet_fixture_with_data(&[0x30, 0x39, 0x1f, 0x90, 0, 8, 0, 0]);
        let payload = PacketPayload::try_single(owner).unwrap();
        let window = crate::net::payload::OwnedPayloadBounds::checked(&payload, 0, 8)
            .unwrap()
            .take_from(payload)
            .unwrap();
        let result = UdpProcessor::process_window_on(
            runtime,
            if_id,
            window,
            Ipv4Address::new([192, 0, 2, 2]),
            Ipv4Address::new([192, 0, 2, 1]),
            64,
        );
        assert_eq!(result.map_err(|(error, _)| error), Ok(()));
        let (received_if, source, ttl, body) = socket.try_recv_udp_payload().unwrap();
        assert_eq!((received_if, source.port(), ttl), (if_id, 12345, 64));
        assert!(matches!(body, UdpPayload::Empty));
        let v6 =
            |last| Ipv6Address::new([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]);
        // IPv6 pseudo-header for 2001:db8::2 -> 2001:db8::1, UDP 12345 -> 8080.
        let bytes = [0x30, 0x39, 0x1f, 0x90, 0, 8, 0x54, 0xa0];
        let payload = PacketPayload::try_single(packet_fixture_with_data(&bytes)).unwrap();
        let window = crate::net::payload::OwnedPayloadBounds::checked(&payload, 0, 8)
            .unwrap()
            .take_from(payload)
            .unwrap();
        let result = UdpProcessor::process_window_v6_on(runtime, if_id, window, v6(2), v6(1), 255);
        assert_eq!(result.map_err(|(error, _)| error), Ok(()));
        let (received_if, source, ttl, body) = socket.try_recv_udp_payload().unwrap();
        assert_eq!((received_if, source.port(), ttl), (if_id, 12345, 255));
        assert!(matches!(body, UdpPayload::Empty));

        // A valid checksum and matching UDP port are not a subscription.
        // Same source and ports as above, checksum for ff02::fb.
        let dst = Ipv6Address::new([0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb]);
        let bytes = [0x30, 0x39, 0x1f, 0x90, 0, 8, 0x82, 0x5c];
        let payload = PacketPayload::try_single(packet_fixture_with_data(&bytes)).unwrap();
        let window = crate::net::payload::OwnedPayloadBounds::checked(&payload, 0, 8)
            .unwrap()
            .take_from(payload)
            .unwrap();
        let result = UdpProcessor::process_window_v6_on(runtime, if_id, window, v6(2), dst, 255);
        assert_eq!(
            result.map_err(|(error, _)| error),
            Err(UdpResult::DeliveryRejected)
        );
        assert!(socket.try_recv_udp_payload().is_err());
    }

    #[test]
    fn ipv6_multicast_requires_socket_group_and_ingress() {
        use crate::net::runtime::manager::{self, LinkState, PrimaryPreference};
        use crate::net::runtime::stack::NetworkConfig;
        use core::task::Waker;

        let runtime = runtime_fixture();
        manager::init_network_manager_in(runtime);
        let add = |name| {
            let id =
                manager::register_interface_in(runtime, name, PrimaryPreference::Auto).unwrap();
            let config = NetworkConfig {
                ipv6: Some(Default::default()),
                ..NetworkConfig::default()
            };
            manager::set_interface_config_in(runtime, id, config).unwrap();
            manager::set_interface_link_state_in(runtime, id, LinkState::Up).unwrap();
            id
        };
        let a = add("first");
        let b = add("second");
        let endpoint = UdpEndpoint::bind_in(runtime, InterfaceScope::Any, 8080, None).unwrap();
        let src = Ipv6Address::new([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let dst = Ipv6Address::ALL_NODES_LINK_LOCAL;
        let mdns = Ipv6Address::new([0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb]);
        let ingress = |link, group, bytes: &[u8]| {
            let packet = PacketPayload::try_single(packet_fixture_with_data(bytes)).unwrap();
            let window = crate::net::payload::OwnedPayloadBounds::checked(&packet, 0, bytes.len())
                .unwrap()
                .take_from(packet)
                .unwrap();
            UdpProcessor::process_window_v6_on(runtime, link, window, src, group, 255)
                .map_err(|(err, _)| err)
        };
        let empty = &[0x30, 0x39, 0x1f, 0x90, 0, 8, 0x83, 0x56];
        let data = &[0x30, 0x39, 0x1f, 0x90, 0, 9, 0x59, 0x54, 42];
        let rejected = Err(UdpResult::DeliveryRejected);
        assert_eq!(ingress(a, dst, empty), rejected);
        assert_eq!(ingress(a, dst, data), rejected);
        let mut cx = Context::from_waker(Waker::noop());
        let mut join = |group| {
            core::pin::pin!(endpoint.join_multicast_group(group))
                .as_mut()
                .poll(&mut cx)
        };
        assert_eq!(join(src), Poll::Ready(false));
        assert_eq!(join(mdns), Poll::Ready(false));
        assert_eq!(join(dst), Poll::Ready(true));
        assert_eq!(join(dst), Poll::Ready(true));
        assert_eq!(ingress(b, dst, data), rejected);
        assert_eq!(
            ingress(a, mdns, &[0x30, 0x39, 0x1f, 0x90, 0, 8, 0x82, 0x5c]),
            rejected
        );
        assert!(endpoint.try_recv().is_none());
        assert_eq!(ingress(a, dst, data), Ok(()));
        assert_eq!(ingress(a, dst, empty), Ok(()));
        assert_eq!(
            core::pin::pin!(endpoint.leave_multicast_group(dst))
                .as_mut()
                .poll(&mut cx),
            Poll::Ready(true)
        );
        assert_eq!(ingress(a, dst, data), rejected);
        assert!(
            matches!(endpoint.try_recv(), Some((id, _, 255, UdpPayload::Data(p))) if id == a && p.segments()[0].data() == [42])
        );
        assert!(matches!(
            endpoint.try_recv(),
            Some((_, _, _, UdpPayload::Empty))
        ));
        assert!(endpoint.try_recv().is_none());
    }

    #[test]
    fn ipv4_multicast_delivery_tracks_socket_group_and_ingress() {
        use crate::net::runtime::manager::{self, LinkState, PrimaryPreference};
        use crate::net::runtime::stack::{NetworkConfig, NetworkStack};
        let runtime = runtime_fixture();
        manager::init_network_manager_in(runtime);
        let add = |name| {
            let id =
                manager::register_interface_in(runtime, name, PrimaryPreference::Auto).unwrap();
            manager::set_interface_config_in(runtime, id, NetworkConfig::default()).unwrap();
            manager::set_interface_link_state_in(runtime, id, LinkState::Up).unwrap();
            id
        };
        let a = add("first");
        let b = add("second");
        let mut control = NetworkStack::new_in(runtime);
        control.refresh_interface_topology();
        let any = UdpEndpoint::bind_in(runtime, InterfaceScope::Any, 5354, None).unwrap();
        let pinned = UdpEndpoint::bind_in(runtime, InterfaceScope::Pinned(a), 5353, None).unwrap();
        let other = UdpEndpoint::bind_in(runtime, InterfaceScope::Pinned(b), 5353, None).unwrap();
        let mdns = Ipv4Address::new([224, 0, 0, 251]);
        let ingress = |link, dst, port: u16, empty| {
            let mut bytes = [0x30, 0x39, 0, 0, 0, 9, 0, 0, 42];
            bytes[2..4].copy_from_slice(&port.to_be_bytes());
            if empty {
                bytes[5] = 8;
            }
            let len = usize::from(bytes[5]);
            let packet =
                PacketPayload::try_single(packet_fixture_with_data(&bytes[..len])).unwrap();
            let window = crate::net::payload::OwnedPayloadBounds::checked(&packet, 0, len)
                .unwrap()
                .take_from(packet)
                .unwrap();
            // RX has only the runtime, never the bootstrap stack's local IGMP table.
            UdpProcessor::process_window_on(
                runtime,
                link,
                window,
                Ipv4Address::new([192, 0, 2, 2]),
                dst,
                255,
            )
            .map_err(|(reason, _)| reason)
        };
        let rejected = Err(UdpResult::DeliveryRejected);
        let owner = pinned.socket.socket_id();
        assert!(control.join_multicast_group_on(owner, a, mdns, 1));
        assert_eq!(ingress(a, mdns, 5354, false), rejected);
        assert_eq!(ingress(b, mdns, 5353, true), rejected);
        assert!(other.try_recv().is_none());
        assert!(control.join_multicast_group_on(any.socket.socket_id(), a, mdns, 2));
        assert_eq!(ingress(b, mdns, 5354, false), rejected);
        let all_hosts = crate::net::l3::igmp::ALL_HOSTS_GROUP;
        assert_eq!(ingress(a, all_hosts, 5354, true), rejected);
        assert!(any.try_recv().is_none());
        let any_owner = any.socket.socket_id();
        assert!(control.join_multicast_group_on(any_owner, a, all_hosts, 3));
        assert_eq!(ingress(a, all_hosts, 5354, true), Ok(()));
        assert!(matches!(any.try_recv(), Some((_, _, _, UdpPayload::Empty))));
        assert_eq!(ingress(a, all_hosts, 5353, true), rejected);
        assert!(control.leave_multicast_group(any_owner, all_hosts));
        assert_eq!(ingress(a, all_hosts, 5354, true), rejected);
        assert_eq!(ingress(a, mdns, 5353, false), Ok(()));
        assert!(control.leave_multicast_group(owner, mdns));
        assert_eq!(ingress(a, mdns, 5353, false), rejected);
        let (link, _, ttl, UdpPayload::Data(body)) = pinned.try_recv().unwrap() else {
            panic!("leave must preserve the previously admitted packet");
        };
        assert_eq!((link, ttl), (a, 255));
        assert_eq!(body.segments()[0].data(), &[42]);
        assert!(pinned.try_recv().is_none());
        assert_eq!(ingress(a, mdns, 5354, true), Ok(()));
        assert!(matches!(any.try_recv(), Some((_, _, _, UdpPayload::Empty))));
        assert_eq!(ingress(a, Ipv4Address::new([255; 4]), 5353, true), Ok(()));
        assert!(matches!(
            pinned.try_recv(),
            Some((_, _, _, UdpPayload::Empty))
        ));
    }

    #[test]
    fn empty_datagrams_have_bounded_queue_admission() {
        let socket = Socket::new_udp_in(runtime_fixture());
        let deliver = || {
            socket.deliver_udp_payload(
                NetIfId(2),
                None,
                EndpointAddr::new([192, 0, 2, 2], 12345),
                64,
                UdpPayload::Empty,
            )
        };
        for _ in 0..crate::net::l4::socket::RX_SOCKET_RETENTION_LIMIT {
            deliver().unwrap();
        }
        assert!(matches!(
            deliver(),
            Err((EndpointError::BufferFull, UdpPayload::Empty))
        ));
        socket.try_recv_udp_payload().unwrap();
        deliver().unwrap();
    }

    #[test]
    fn cancelled_second_waiter_leaves_first_eligible() {
        use alloc::sync::Arc;
        use alloc::task::Wake;
        use core::sync::atomic::{AtomicUsize, Ordering};
        use core::task::Waker;
        struct Wakes(AtomicUsize);
        impl Wake for Wakes {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let runtime = runtime_fixture();
        let socket = Socket::new_udp_in(runtime);
        let endpoint = UdpEndpoint {
            runtime,
            socket,
            registered: true,
        };
        endpoint.set_ttl(255);
        let mut first = endpoint.recv();
        let count = Arc::new(Wakes(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        assert!(
            Pin::new(&mut first)
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        {
            let mut other = endpoint.recv();
            assert!(
                Pin::new(&mut other)
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        socket
            .deliver_udp_payload(
                NetIfId(3),
                None,
                EndpointAddr::new([192, 0, 2, 2], 80),
                63,
                UdpPayload::Data(
                    PacketPayload::try_single(packet_fixture_with_data(b"hello")).unwrap(),
                ),
            )
            .unwrap();
        assert_eq!(
            socket.with_inner(|inner| inner.udp().unwrap().send_ttl),
            Some(255)
        );
        assert_eq!(
            count.0.load(Ordering::Relaxed),
            1,
            "first waiter wake count"
        );
    }
}
