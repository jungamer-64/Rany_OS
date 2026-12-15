// ============================================================================
// kernel/src/net/l4/socket/entry.rs - L4 / ソケット / エントリ
// ============================================================================
//! Socket value handle backed by registry-owned socket state.

use super::state::UdpWaiterId;
use crate::net::l4::udp::{UdpMulticastGroup, UdpPayload};
use core::task::{Poll, Waker};

use crate::net::l4::types::{EndpointAddr, EndpointError, SocketId, SocketResult};
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::command::{RuntimeCommand, TransportCommand, try_enqueue_command_in};
use crate::net::runtime::manager::NetIfId;
use crate::net::runtime::transport::tcp_table_in;
use kernel_api::resource::net::PacketPayload;

use super::state::{QueuedPayload, ReceivedDatagram, SocketState, TcpSocketState};

fn register_socket(socket: Socket, state: SocketState) {
    if socket
        .runtime
        .context()
        .sockets
        .register(socket, state)
        .is_err()
    {
        log::error!(
            "[NET] socket registry capacity exhausted while registering {:?}",
            socket.socket_id()
        );
    }
}

#[derive(Clone, Copy)]
pub struct Socket {
    socket_id: SocketId,
    runtime: NetRuntimeHandle,
}

impl Socket {
    fn next_socket_id_in(runtime: NetRuntimeHandle) -> SocketId {
        runtime
            .context()
            .sockets
            .generate_socket_id()
            .expect("socket id space exhausted")
    }

    pub(crate) const fn from_registered(socket_id: SocketId, runtime: NetRuntimeHandle) -> Self {
        Self { socket_id, runtime }
    }

    fn notify_tcb_data_received(runtime: NetRuntimeHandle, socket_id: SocketId, pushed: usize) {
        if pushed == 0 {
            return;
        }

        let _ = tcp_table_in(runtime).record_data_received_by_socket_id(socket_id, pushed as u32);
    }

    pub(in crate::net::l4) fn queue_tcp_receive(
        &self,
        inner: &mut SocketState,
        payload: PacketPayload,
    ) -> (usize, Option<PacketPayload>) {
        let available = inner
            .recv_buffer_limit
            .saturating_sub(inner.recv_payload_bytes());
        if available == 0 {
            return (0, Some(payload));
        }

        let payload_len = payload.total_len();
        if payload_len > available {
            return (0, Some(payload));
        }

        let Some(tcp) = inner.tcp_mut() else {
            return (0, Some(payload));
        };
        if tcp.recv_payload_queue.try_reserve(1).is_err()
            || !self
                .runtime
                .context()
                .sockets
                .retention()
                .try_charge(&payload)
        {
            return (0, Some(payload));
        }
        tcp.recv_payload_bytes += payload_len;
        tcp.recv_payload_queue
            .push_back(QueuedPayload::new(payload));
        (payload_len, None)
    }

    pub fn new_tcp_in(runtime: NetRuntimeHandle, state: TcpSocketState) -> Self {
        let socket = Self::from_registered(Self::next_socket_id_in(runtime), runtime);
        register_socket(socket, SocketState::new_tcp(state));
        socket
    }

    pub(crate) fn new_registered_tcp_in(runtime: NetRuntimeHandle, state: TcpSocketState) -> Self {
        Self::new_tcp_in(runtime, state)
    }

    pub fn new_udp_in(runtime: NetRuntimeHandle) -> Self {
        let socket = Self::from_registered(Self::next_socket_id_in(runtime), runtime);
        register_socket(socket, SocketState::new_udp());
        socket
    }

    pub fn new_raw_in(runtime: NetRuntimeHandle) -> Self {
        let socket = Self::from_registered(Self::next_socket_id_in(runtime), runtime);
        register_socket(socket, SocketState::new_raw());
        socket
    }

    pub(crate) fn new_registered_raw_in(runtime: NetRuntimeHandle) -> Self {
        Self::new_raw_in(runtime)
    }

    #[inline(always)]
    pub const fn socket_id(&self) -> SocketId {
        self.socket_id
    }

    #[inline(always)]
    pub const fn runtime(&self) -> NetRuntimeHandle {
        self.runtime
    }

    #[inline]
    pub(crate) fn with_inner<R>(&self, f: impl FnOnce(&SocketState) -> R) -> Option<R> {
        self.runtime
            .context()
            .sockets
            .with_socket_state(self.socket_id, f)
    }

    #[inline]
    pub(crate) fn with_inner_mut<R>(&self, f: impl FnOnce(&mut SocketState) -> R) -> Option<R> {
        self.runtime
            .context()
            .sockets
            .with_socket_state_mut(self.socket_id, f)
    }

    #[inline]
    pub fn is_tcp(&self) -> bool {
        self.with_inner(SocketState::is_tcp).unwrap_or(false)
    }

    #[inline]
    pub fn is_udp(&self) -> bool {
        self.with_inner(SocketState::is_udp).unwrap_or(false)
    }

    #[inline]
    pub fn local_addr(&self) -> Option<EndpointAddr> {
        self.with_inner(|inner| inner.local_addr).flatten()
    }

    #[inline]
    pub fn remote_addr(&self) -> Option<EndpointAddr> {
        self.with_inner(|inner| inner.remote_addr).flatten()
    }

    pub(crate) fn prepare_passive_child(
        &self,
        local: EndpointAddr,
        remote: EndpointAddr,
        if_id: NetIfId,
    ) -> SocketResult<Self> {
        let (nodelay, priority) = self
            .with_inner(|inner| {
                let tcp = inner
                    .tcp()
                    .filter(|tcp| tcp.state == TcpSocketState::Listening)
                    .ok_or(EndpointError::InvalidStateTransition)?;
                if tcp.accept_queue.len() >= tcp.accept_backlog {
                    return Err(EndpointError::BufferFull);
                }
                Ok((tcp.nodelay, inner.priority))
            })
            .ok_or(EndpointError::NotFound)??;
        let registry = &self.runtime.context().sockets;
        let id = registry
            .generate_socket_id()
            .ok_or(EndpointError::ResourceExhausted)?;
        let mut state = SocketState::new_tcp(TcpSocketState::AwaitingAccept {
            listener: self.socket_id,
        });
        state.local_addr = Some(local);
        state.remote_addr = Some(remote);
        state.scope = crate::net::types::InterfaceScope::Pinned(if_id);
        state.priority = priority;
        if let Some(tcp) = state.tcp_mut() {
            tcp.nodelay = nodelay;
        }
        let child = Self::from_registered(id, self.runtime);
        registry.register(child, state)?;
        Ok(child)
    }

    pub(crate) fn publish_passive_child(&self, child: Self) -> SocketResult<()> {
        self.runtime
            .context()
            .sockets
            .publish_tcp_accept(self.socket_id, child.socket_id)
    }

    pub(crate) fn poll_accept(&self, waker: &Waker) -> Poll<SocketResult<(Self, EndpointAddr)>> {
        self.runtime
            .context()
            .sockets
            .poll_tcp_accept(self.socket_id, waker)
    }

    #[cfg(feature = "qemu-test-export")]
    pub fn push_payload(&self, payload: PacketPayload) -> usize {
        self.try_push_payload(payload).unwrap_or(0)
    }

    pub fn try_push_payload(&self, payload: PacketPayload) -> Result<usize, PacketPayload> {
        let mut owner = Some(payload);
        let result = self.with_inner_mut(|inner| {
            let payload = owner.take().expect("TCP receive payload owner is present");
            let (pushed, remainder) = self.queue_tcp_receive(inner, payload);
            if let Some(remainder) = remainder {
                return Err(remainder);
            }
            if pushed > 0 {
                if let Some(tcp) = inner.tcp_mut() {
                    tcp.stats.record_rx_segment(pushed);
                }
                Self::notify_tcb_data_received(self.runtime, self.socket_id, pushed);
                inner.recv_waker.request_wake();
            }
            Ok(pushed)
        });
        match result {
            Some(result) => result,
            None => Err(owner.expect("missing socket preserves the payload owner")),
        }
    }

    pub(crate) fn deliver_udp_payload(
        &self,
        if_id: NetIfId,
        group: Option<UdpMulticastGroup>,
        addr: EndpointAddr,
        ttl: u8,
        payload: UdpPayload,
    ) -> Result<(), (EndpointError, UdpPayload)> {
        let mut owner = Some(payload);
        let result = self
            .with_inner_mut(|inner| {
                if !inner.is_udp_bound() {
                    return Err(EndpointError::NotConnected);
                }
                // Serialize receive admission with join/leave, before retaining
                // backing or taking waiters. Neither host IGMP membership
                // nor IPv6 all-nodes subscribes every UDP port.
                if let Some(group) = group
                    && !inner.is_multicast_member(if_id, group)
                {
                    return Err(EndpointError::PermissionDenied);
                }
                let Some(udp) = inner.udp_mut() else {
                    return Err(EndpointError::InvalidArgument);
                };
                let payload = owner
                    .as_ref()
                    .expect("UDP delivery retains its owner before admission");
                // Empty datagrams have no backing to charge, but consume a queue entry.
                if udp.pending_packets.len() >= super::RX_SOCKET_RETENTION_LIMIT {
                    return Err(EndpointError::BufferFull);
                }
                udp.pending_packets
                    .try_reserve(1)
                    .map_err(|_| EndpointError::ResourceExhausted)?;
                if let UdpPayload::Data(payload) = payload
                    && !self
                        .runtime
                        .context()
                        .sockets
                        .retention()
                        .try_charge(payload)
                {
                    return Err(EndpointError::BufferFull);
                }
                udp.pending_packets.push_back(ReceivedDatagram {
                    if_id,
                    source: addr,
                    ttl,
                    payload: owner.take().expect("accepted UDP payload owner is present"),
                });
                Ok(core::mem::take(&mut udp.waiters))
            })
            .unwrap_or(Err(EndpointError::NotFound));
        result.map(|waiters| waiters.wake()).map_err(|error| {
            (
                error,
                owner.expect("rejected UDP delivery preserves the payload owner"),
            )
        })
    }

    fn dequeue_raw_payload(inner: &mut SocketState) -> SocketResult<(PacketPayload, NetIfId)> {
        if !inner.is_raw_open() {
            return Err(EndpointError::NotConnected);
        }
        inner
            .raw_mut()
            .and_then(|raw| raw.pending_payloads.pop_front())
            .map(|(if_id, payload)| (payload, if_id))
            .ok_or(EndpointError::Timeout)
    }

    #[cfg(any(test, feature = "qemu-test-export"))]
    pub fn try_recv_raw_payload(&self) -> SocketResult<(PacketPayload, NetIfId)> {
        self.with_inner_mut(Self::dequeue_raw_payload)
            .unwrap_or(Err(EndpointError::NotFound))
    }

    pub(in crate::net::l4) fn poll_recv_raw_payload(
        &self,
        waker: &Waker,
    ) -> Poll<SocketResult<(PacketPayload, NetIfId)>> {
        let mut replacement = Some(waker.clone());
        // No gap between observing an empty queue and installing the waiter.
        self.with_inner_mut(|inner| match Self::dequeue_raw_payload(inner) {
            Err(EndpointError::Timeout) => {
                inner.recv_waker.register(&mut replacement);
                Poll::Pending
            }
            result => Poll::Ready(result),
        })
        .unwrap_or(Poll::Ready(Err(EndpointError::NotFound)))
    }

    pub fn deliver_raw_payload(&self, if_id: NetIfId, payload: PacketPayload) -> SocketResult<()> {
        self.with_inner_mut(|inner| {
            if !inner.is_raw_open() {
                return Err(EndpointError::NotConnected);
            }
            let Some(raw) = inner.raw_mut() else {
                return Err(EndpointError::InvalidArgument);
            };
            raw.pending_payloads
                .try_reserve(1)
                .map_err(|_| EndpointError::ResourceExhausted)?;
            if !self
                .runtime
                .context()
                .sockets
                .retention()
                .try_charge(&payload)
            {
                return Err(EndpointError::BufferFull);
            }
            raw.pending_payloads.push_back((if_id, payload));
            inner.recv_waker.request_wake();
            Ok(())
        })
        .unwrap_or(Err(EndpointError::NotFound))?;
        Ok(())
    }

    fn dequeue_udp_payload(
        inner: &mut SocketState,
    ) -> SocketResult<(NetIfId, EndpointAddr, u8, UdpPayload)> {
        if !inner.is_udp_bound() {
            return Err(EndpointError::NotConnected);
        }
        let datagram = inner
            .udp_mut()
            .and_then(|udp| udp.pending_packets.pop_front())
            .ok_or(EndpointError::Timeout)?;
        Ok((
            datagram.if_id,
            datagram.source,
            datagram.ttl,
            datagram.payload,
        ))
    }

    pub fn try_recv_udp_payload(&self) -> SocketResult<(NetIfId, EndpointAddr, u8, UdpPayload)> {
        self.with_inner_mut(Self::dequeue_udp_payload)
            .unwrap_or(Err(EndpointError::NotFound))
    }

    pub(in crate::net::l4) fn cancel_udp_receive(&self, id: UdpWaiterId) {
        let retired = self.with_inner_mut(|inner| inner.udp_mut()?.waiters.cancel(id));
        drop(retired);
    }

    pub(in crate::net::l4) fn poll_recv_udp_payload(
        &self,
        waiter: &mut Option<UdpWaiterId>,
        waker: &Waker,
    ) -> Poll<SocketResult<(NetIfId, EndpointAddr, u8, UdpPayload)>> {
        let mut replacement = Some(waker.clone());
        let mut retired = None;
        self.with_inner_mut(|inner| {
            let Some(udp) = inner.udp_mut() else {
                return Poll::Ready(Err(EndpointError::NotConnected));
            };
            if let Some(id) = waiter.take() {
                retired = udp.waiters.cancel(id);
            }
            match Self::dequeue_udp_payload(inner) {
                Err(EndpointError::Timeout) => {
                    // The socket lock covers both the empty check and registration.
                    *waiter = Some(
                        inner
                            .udp_mut()
                            .ok_or(EndpointError::NotConnected)?
                            .register(&mut replacement)?,
                    );
                    Poll::Pending
                }
                result => Poll::Ready(result),
            }
        })
        .unwrap_or(Poll::Ready(Err(EndpointError::NotFound)))
    }

    pub(crate) fn close_immediate(&self) -> SocketResult<()> {
        let _ = self.with_inner_mut(|inner| {
            inner.mark_closed();

            inner.recv_waker.request_wake();
            inner.send_waker.request_wake();
            inner.connect_waker.request_wake();
            inner.accept_waker.request_wake();
        });

        try_enqueue_command_in(
            self.runtime,
            RuntimeCommand::Transport(TransportCommand::CloseSocket {
                socket_id: self.socket_id,
            }),
        )
        .map_err(|_| EndpointError::BufferFull)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::l4::socket::RX_SOCKET_RETENTION_LIMIT;
    use crate::net::l4::test_support::packet_fixture_with_data;
    use crate::net::runtime::context::tests::runtime_fixture;

    #[test]
    fn dequeued_frames_count_until_the_application_returns_them() {
        let runtime = runtime_fixture();
        let first = Socket::new_raw_in(runtime);
        let second = Socket::new_raw_in(runtime);
        let scope = NetIfId(1);
        let payload = || PacketPayload::try_single(packet_fixture_with_data(b"frame")).unwrap();
        let mut held = alloc::vec::Vec::new();
        for _ in 0..RX_SOCKET_RETENTION_LIMIT {
            first.deliver_raw_payload(scope, payload()).unwrap();
            held.push(first.try_recv_raw_payload().unwrap().0);
        }
        assert_eq!(
            second.deliver_raw_payload(scope, payload()),
            Err(EndpointError::BufferFull)
        );
        drop(held.pop());
        second.deliver_raw_payload(scope, payload()).unwrap();
        assert_eq!(second.try_recv_raw_payload().unwrap().0.total_len(), 5);
    }
}
