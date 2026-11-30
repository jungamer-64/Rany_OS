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
    Socket, allocate_udp_ephemeral_port_in, bind_udp_dual_stack_in, unregister_socket_in,
};
use crate::net::l4::types::EndpointError;
use crate::net::payload::OwnedPayloadWindow;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::command::CommandDispatch;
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
#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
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
            udp.ttl = 64;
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
                udp.ttl = ttl;
            }
        });
    }

    pub fn recv(&self) -> UdpRecvFuture {
        UdpRecvFuture {
            socket: self.socket,
        }
    }

    pub fn try_recv(&self) -> Option<(NetIfId, UdpAddr, u8, PacketPayload)> {
        self.socket
            .try_recv_udp_payload()
            .ok()
            .map(|(if_id, addr, ttl, payload)| (if_id, udp_addr_from_socket(addr), ttl, payload))
    }

    pub fn join_multicast_group(&self, group: Ipv4Address) -> impl Future<Output = bool> {
        let runtime = self.runtime;
        let scope = self.socket.with_inner(|inner| inner.scope);
        async move {
            let Some(if_id) = scope.and_then(|scope| match scope {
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
            crate::net::runtime::stack::join_multicast_in(runtime, if_id, group).await
        }
    }

    pub fn leave_multicast_group(&self, group: Ipv4Address) -> impl Future<Output = bool> {
        let runtime = self.runtime;
        let scope = self.socket.with_inner(|inner| inner.scope);
        async move {
            let Some(if_id) = scope.and_then(|scope| match scope {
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
            crate::net::runtime::stack::leave_multicast_in(runtime, if_id, group).await
        }
    }

    pub fn send(&self, payload: PacketPayload, dst: UdpAddr) -> UdpSendFuture {
        let payload_len = payload.total_len();
        UdpSendFuture {
            socket: self.socket,
            payload: Some(payload),
            payload_len,
            dst: socket_addr_from_udp(dst),
            dispatch: CommandDispatch::new_in(self.runtime),
        }
    }
}

impl Drop for UdpEndpoint {
    fn drop(&mut self) {
        self.close_internal();
    }
}

pub struct UdpRecvFuture {
    socket: Socket,
}

impl Future for UdpRecvFuture {
    type Output = Option<(NetIfId, UdpAddr, u8, PacketPayload)>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.socket.poll_recv_udp_payload(cx.waker()).map(|result| {
            result.ok().map(|(if_id, addr, ttl, payload)| {
                (if_id, udp_addr_from_socket(addr), ttl, payload)
            })
        })
    }
}

pub struct UdpSendFuture {
    socket: Socket,
    payload: Option<PacketPayload>,
    payload_len: usize,
    dst: EndpointAddr,
    dispatch: CommandDispatch,
}

impl Future for UdpSendFuture {
    type Output = Result<usize, NetworkError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        {
            let Some(is_bound) = this.socket.with_inner(|inner| inner.is_udp_bound()) else {
                return Poll::Ready(Err(NetworkError::Unknown));
            };
            if !is_bound {
                return Poll::Ready(Err(NetworkError::ConnectionClosed));
            }
        }

        match this.dispatch.poll(cx, || {
            crate::net::runtime::command::RuntimeCommand::Transport(
                crate::net::runtime::command::TransportCommand::UdpSendTo {
                    socket_id: this.socket.socket_id(),
                    payload: this
                        .payload
                        .take()
                        .expect("UdpSendFuture payload already dispatched"),
                    remote: this.dst,
                },
            )
        }) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(this.payload_len)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(socket_error_to_network(err))),
            Poll::Pending => Poll::Pending,
        }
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
        let mut recv = UdpRecvFuture { socket };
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
                .deliver_udp_payload(if_id, peer, 63, PacketPayload::try_single(packet).unwrap())
                .unwrap();
        }
        assert_eq!(old_waiter.0.load(Ordering::Relaxed), 0);
        assert_eq!(waiter.0.load(Ordering::Relaxed), 1);
        let Poll::Ready(Some((received_if, source, ttl, first))) =
            Pin::new(&mut recv).poll(&mut cx)
        else {
            panic!("first datagram must be ready");
        };
        assert_eq!(
            (received_if, source, ttl),
            (if_id, udp_addr_from_socket(peer), 63)
        );
        assert_eq!(first.segments()[0].data(), b"first");
        let second = socket.try_recv_udp_payload().unwrap().3;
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
            Poll::Ready(None)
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
