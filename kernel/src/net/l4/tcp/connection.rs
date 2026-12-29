// ============================================================================
// kernel/src/net/l4/tcp/connection.rs - L4 / TCP / 接続
// ============================================================================

use super::*;
use crate::net::l4::socket::{IoWaiterId, Socket, TcpCloseRequest, TcpSocketState};
use crate::net::l4::types::{EndpointError, SocketId};
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::command::{
    CommandFuture, CommandReplyPayload, CommandReplyTicket, RuntimeCommand, new_command_channel_in,
    send_command_in, try_enqueue_command_in,
};
use crate::net::runtime::transport::tcp_table_in;
use crate::net::types::InterfaceScope;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use kernel_api::resource::net::PacketPayload;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpError {
    ConnectionClosed,
    ConnectionRefused,
    ConnectionReset,
    Timeout,
    Timer(kernel_api::service::time::TimerError),
    AddressInUse,
    BufferFull,
    InvalidState,
    NetworkUnreachable,
    PermissionDenied,
}

pub struct TcpPayloadSendError {
    cause: TcpError,
    payload: PacketPayload,
}

impl TcpPayloadSendError {
    pub fn into_parts(self) -> (TcpError, PacketPayload) {
        (self.cause, self.payload)
    }
}

pub(crate) fn tcp_error_from_endpoint(error: EndpointError) -> TcpError {
    match error {
        EndpointError::NotConnected => TcpError::ConnectionClosed,
        EndpointError::ConnectionRefused => TcpError::ConnectionRefused,
        EndpointError::ConnectionReset => TcpError::ConnectionReset,
        EndpointError::Timeout => TcpError::Timeout,
        EndpointError::Timer(cause) => TcpError::Timer(cause),
        EndpointError::AddressInUse | EndpointError::PortInUse => TcpError::AddressInUse,
        EndpointError::BufferFull | EndpointError::ResourceExhausted => TcpError::BufferFull,
        EndpointError::NetworkUnreachable => TcpError::NetworkUnreachable,
        EndpointError::PermissionDenied => TcpError::PermissionDenied,
        _ => TcpError::InvalidState,
    }
}

/// Hand a transport command to the runtime, running it in this context when
/// the command queue rejects it, so that a handle-originated request is never
/// lost.
fn submit_transport_command_in(
    runtime: NetRuntimeHandle,
    command: crate::net::runtime::command::TransportCommand,
) {
    if let Err(command) = try_enqueue_command_in(runtime, RuntimeCommand::Transport(command))
        && let crate::net::runtime::command_handler::EventHandleResult::ProtocolError(error) =
            crate::net::runtime::command_handler::drive_command_in(runtime, command)
    {
        // As for a queued command, the handler records a closing socket's
        // admission failure before returning. Never dispatch it twice.
        log::debug!("[TCP] inline transport command failed: {error:?}");
    }
}

fn trigger_tcp_data_ready_in(runtime: NetRuntimeHandle, socket_id: SocketId) {
    submit_transport_command_in(
        runtime,
        crate::net::runtime::command::TransportCommand::TcpDataReady { socket_id },
    );
}

fn poll_tcp_dispatch<T>(
    runtime: NetRuntimeHandle,
    sent: &mut bool,
    command_future: &mut CommandFuture<Result<T, TcpError>>,
    cx: &mut Context<'_>,
    event: RuntimeCommand,
) -> Poll<Result<T, TcpError>>
where
    Result<T, TcpError>: CommandReplyPayload,
{
    if !*sent {
        let mut enqueue = send_command_in(runtime, event);
        match Future::poll(Pin::new(&mut enqueue), cx) {
            Poll::Ready(Ok(())) => {
                *sent = true;
            }
            Poll::Ready(Err(_)) => return Poll::Ready(Err(TcpError::InvalidState)),
            Poll::Pending => return Poll::Pending,
        }
    }

    Future::poll(Pin::new(command_future), cx)
}

struct TcpDialDispatchFuture {
    runtime: NetRuntimeHandle,
    reply: CommandReplyTicket<Result<TcpConnection, TcpError>>,
    command_future: CommandFuture<Result<TcpConnection, TcpError>>,
    sent: bool,
    local: EndpointAddr,
    remote: EndpointAddr,
    scope: InterfaceScope,
}

impl TcpDialDispatchFuture {
    fn new(
        runtime: NetRuntimeHandle,
        scope: InterfaceScope,
        local: EndpointAddr,
        remote: EndpointAddr,
    ) -> Self {
        let (reply, command_future) = new_command_channel_in(runtime);
        Self {
            runtime,
            reply,
            command_future,
            sent: false,
            local,
            remote,
            scope,
        }
    }
}

impl Future for TcpDialDispatchFuture {
    type Output = Result<TcpConnection, TcpError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = unsafe { self.as_mut().get_unchecked_mut() };
        let runtime = this.runtime;
        let local = this.local;
        let remote = this.remote;
        let scope = this.scope;
        let reply = this.reply;
        let event =
            RuntimeCommand::Transport(crate::net::runtime::command::TransportCommand::TcpDial {
                local,
                remote,
                scope,
                reply,
            });
        let sent = &mut this.sent;
        let command_future = &mut this.command_future;
        poll_tcp_dispatch(runtime, sent, command_future, cx, event)
    }
}

struct TcpAcceptorBindDispatchFuture {
    runtime: NetRuntimeHandle,
    reply: CommandReplyTicket<Result<TcpAcceptor, TcpError>>,
    command_future: CommandFuture<Result<TcpAcceptor, TcpError>>,
    sent: bool,
    addr: EndpointAddr,
    scope: InterfaceScope,
    backlog: u32,
}

impl TcpAcceptorBindDispatchFuture {
    fn new(
        runtime: NetRuntimeHandle,
        scope: InterfaceScope,
        addr: EndpointAddr,
        backlog: u32,
    ) -> Self {
        let (reply, command_future) = new_command_channel_in(runtime);
        Self {
            runtime,
            reply,
            command_future,
            sent: false,
            addr,
            scope,
            backlog,
        }
    }
}

impl Future for TcpAcceptorBindDispatchFuture {
    type Output = Result<TcpAcceptor, TcpError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = unsafe { self.as_mut().get_unchecked_mut() };
        let runtime = this.runtime;
        let addr = this.addr;
        let scope = this.scope;
        let backlog = this.backlog;
        let reply = this.reply;
        let event =
            RuntimeCommand::Transport(crate::net::runtime::command::TransportCommand::TcpBind {
                local: addr,
                scope,
                backlog,
                reply,
            });

        let sent = &mut this.sent;
        let command_future = &mut this.command_future;
        poll_tcp_dispatch(runtime, sent, command_future, cx, event)
    }
}

/// An application handle on a TCP connection.
///
/// `close` releases the connection gracefully: queued data and the FIN are
/// sent, and the runtime unregisters the socket when the TCB ends. Dropping an
/// owning handle without `close` aborts the connection (RFC 9293 Section
/// 3.10.5), resetting the peer where the connection is synchronized.
pub struct TcpConnection {
    socket: Socket,
    runtime: NetRuntimeHandle,
}

impl core::fmt::Debug for TcpConnection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TcpConnection")
            .field("socket_id", &self.socket.socket_id().raw())
            .field("local_addr", &self.socket.local_addr())
            .field("peer_addr", &self.socket.remote_addr())
            .finish()
    }
}

impl TcpConnection {
    pub(crate) fn from_socket(socket: Socket) -> Self {
        debug_assert!(socket.is_tcp());
        Self {
            runtime: socket.runtime(),
            socket,
        }
    }

    pub async fn dial_in(runtime: NetRuntimeHandle, addr: EndpointAddr) -> Result<Self, TcpError> {
        Self::dial_scoped_in(runtime, InterfaceScope::Any, addr).await
    }

    pub async fn dial_scoped_in(
        runtime: NetRuntimeHandle,
        scope: InterfaceScope,
        addr: EndpointAddr,
    ) -> Result<Self, TcpError> {
        let local_addr = if addr.is_ipv6() {
            EndpointAddr::new_v6([0; 16], 0)
        } else {
            EndpointAddr::new([0, 0, 0, 0], 0)
        };

        let connection = TcpDialDispatchFuture::new(runtime, scope, local_addr, addr).await?;
        ConnectFuture {
            connection: &connection,
        }
        .await?;
        Ok(connection)
    }

    pub async fn recv_payload(&self) -> Result<Option<PacketPayload>, TcpError> {
        RecvPayloadFuture {
            connection: self,
            waiter: None,
        }
        .await
    }

    pub async fn send_payload(&self, payload: PacketPayload) -> Result<(), TcpPayloadSendError> {
        SendPayloadFuture {
            connection: self,
            payload: Some(payload),
            waiter: None,
        }
        .await
    }

    pub async fn drain_tx(&mut self) -> Result<(), TcpError> {
        DrainTxFuture {
            connection: self,
            waiter: None,
        }
        .await
    }

    /// The runtime owns graceful shutdown until the TCB terminates.
    pub fn close(self) {
        let this = core::mem::ManuallyDrop::new(self);
        let runtime = this.runtime;
        let socket_id = this.socket.socket_id();
        let request = this
            .socket
            .with_inner_mut(|inner| inner.request_tcp_close())
            .unwrap_or(TcpCloseRequest::Release);
        match request {
            TcpCloseRequest::Graceful => submit_transport_command_in(
                runtime,
                crate::net::runtime::command::TransportCommand::CloseSocket { socket_id },
            ),
            TcpCloseRequest::Release => {
                let _ = crate::net::l4::socket::unregister_socket_in(runtime, socket_id);
            }
            TcpCloseRequest::Abort => {
                super::termination::abort_connection_handle_in(runtime, socket_id);
            }
        }
    }
}

impl Drop for TcpConnection {
    fn drop(&mut self) {
        super::termination::abort_connection_handle_in(self.runtime, self.socket.socket_id());
    }
}

/// An application handle on a TCP listener. Dropping the owning handle
/// releases the listener and aborts the connections it has not handed out.
pub struct TcpAcceptor {
    socket: Socket,
    runtime: NetRuntimeHandle,
}

impl core::fmt::Debug for TcpAcceptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TcpAcceptor")
            .field("socket_id", &self.socket.socket_id().raw())
            .field("local_addr", &self.socket.local_addr())
            .finish()
    }
}

impl TcpAcceptor {
    pub(crate) fn from_socket(socket: Socket) -> Self {
        debug_assert!(socket.is_tcp());
        Self {
            runtime: socket.runtime(),
            socket,
        }
    }

    pub async fn bind_scoped_in(
        runtime: NetRuntimeHandle,
        scope: InterfaceScope,
        addr: EndpointAddr,
        backlog: u32,
    ) -> Result<Self, TcpError> {
        TcpAcceptorBindDispatchFuture::new(runtime, scope, addr, backlog).await
    }

    pub async fn next_connection(&mut self) -> Result<(TcpConnection, EndpointAddr), TcpError> {
        AcceptFuture {
            acceptor: self,
            waiting: false,
        }
        .await
    }
}

impl Drop for TcpAcceptor {
    fn drop(&mut self) {
        super::termination::close_listener_in(self.runtime, self.socket.socket_id());
    }
}

pub(crate) struct ConnectFuture<'a> {
    connection: &'a TcpConnection,
}

impl<'a> Future for ConnectFuture<'a> {
    type Output = Result<(), TcpError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut replacement = Some(cx.waker().clone());
        this.connection
            .socket
            .with_inner_mut(|inner| {
                if let Some(err) = inner.last_error.take() {
                    return Poll::Ready(Err(tcp_error_from_endpoint(err)));
                }

                match inner.tcp_state() {
                    Some(TcpSocketState::Connected) => Poll::Ready(Ok(())),
                    Some(TcpSocketState::Closed | TcpSocketState::Closing) => {
                        Poll::Ready(Err(TcpError::ConnectionRefused))
                    }
                    Some(TcpSocketState::Connecting) => {
                        inner.connect_waker.register(&mut replacement);
                        Poll::Pending
                    }
                    _ => Poll::Ready(Err(TcpError::InvalidState)),
                }
            })
            .unwrap_or(Poll::Ready(Err(TcpError::InvalidState)))
    }
}

struct AcceptFuture<'a> {
    acceptor: &'a mut TcpAcceptor,
    waiting: bool,
}

impl Drop for AcceptFuture<'_> {
    fn drop(&mut self) {
        if self.waiting {
            // The exclusive borrow prevents another accept from registering
            // before cancellation. Release the task after both locks drop.
            drop(
                self.acceptor
                    .socket
                    .with_inner_mut(|inner| inner.accept_waker.cancel()),
            );
        }
    }
}

impl Future for AcceptFuture<'_> {
    type Output = Result<(TcpConnection, EndpointAddr), TcpError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let result = self.acceptor.socket.poll_accept(cx.waker());
        self.waiting = result.is_pending();
        result.map(|result| {
            result
                .map(|(socket, addr)| (TcpConnection::from_socket(socket), addr))
                .map_err(tcp_error_from_endpoint)
        })
    }
}

struct RecvPayloadFuture<'a> {
    connection: &'a TcpConnection,
    waiter: Option<IoWaiterId>,
}

impl Drop for RecvPayloadFuture<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.waiter {
            self.connection.socket.cancel_receive(id);
        }
    }
}

impl Future for RecvPayloadFuture<'_> {
    type Output = Result<Option<PacketPayload>, TcpError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let socket = this.connection.socket;
        socket
            .poll_receive(&mut this.waiter, cx.waker(), |inner| {
                if let Some(payload) = inner.recv_payload(None) {
                    let delivered = payload.total_len();
                    if let Some(tcp) = inner.tcp_mut() {
                        tcp.stats.record_rx_delivered(delivered);
                    }
                    // The socket receive budget bounds the charge to a TCP window.
                    let _ = tcp_table_in(socket.runtime())
                        .record_data_consumed_by_socket_id(socket.socket_id(), delivered as u32);
                    return Poll::Ready(Ok(Some(payload)));
                }
                if let Some(error) = inner.last_error {
                    return Poll::Ready(Err(error));
                }
                if inner.tcp_receive_finished() {
                    Poll::Ready(Ok(None))
                } else {
                    Poll::Pending
                }
            })
            .map_err(tcp_error_from_endpoint)
    }
}

struct SendPayloadFuture<'a> {
    connection: &'a TcpConnection,
    payload: Option<PacketPayload>,
    waiter: Option<IoWaiterId>,
}

impl Drop for SendPayloadFuture<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.waiter {
            drop(
                self.connection
                    .socket
                    .with_inner_mut(|inner| inner.send_waker.cancel(id)),
            );
        }
    }
}

impl<'a> Future for SendPayloadFuture<'a> {
    type Output = Result<(), TcpPayloadSendError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        enum SendOutcome {
            Enqueued,
            Pending {
                payload: PacketPayload,
                has_queued_data: bool,
            },
            Ready(TcpError),
        }

        let this = &mut *self;
        let Some(payload) = this.payload.take() else {
            panic!("TCP send future polled after completion");
        };
        let payload_len = payload.total_len();
        let mut owner = Some(payload);
        let mut replacement = Some(cx.waker().clone());

        let mut retired = None;
        let outcome = this
            .connection
            .socket
            .with_inner_mut(|inner| {
                if let Some(id) = this.waiter.take() {
                    retired = inner.send_waker.cancel(id);
                }
                if let Some(err) = inner.last_error.take() {
                    return SendOutcome::Ready(tcp_error_from_endpoint(err));
                }

                if inner.is_tcp_closing_or_closed() {
                    return SendOutcome::Ready(TcpError::ConnectionClosed);
                }

                if !matches!(inner.tcp_state(), Some(TcpSocketState::Connected)) {
                    return SendOutcome::Ready(TcpError::InvalidState);
                }

                if payload_len > inner.send_buffer_limit {
                    return SendOutcome::Ready(TcpError::BufferFull);
                }

                let queued_bytes = inner.send_payload_bytes();
                // The send buffer admits application data independently
                // of the peer/congestion window. The runtime applies the
                // wire window when it prepares a segment.
                let available = inner.send_buffer_limit.saturating_sub(queued_bytes);

                if available < payload_len {
                    let has_queued_data = inner.has_send_data();
                    match inner.send_waker.register(&mut replacement) {
                        Ok(id) => this.waiter = Some(id),
                        Err(error) => return SendOutcome::Ready(tcp_error_from_endpoint(error)),
                    }
                    return SendOutcome::Pending {
                        payload: owner
                            .take()
                            .expect("pending TCP send preserves the payload owner"),
                        has_queued_data,
                    };
                }

                match inner.send_payload(owner.take().expect("admitted TCP send owns the payload"))
                {
                    Ok(()) => {
                        if let Some(tcp) = inner.tcp_mut() {
                            tcp.stats.record_tx_enqueued(payload_len);
                        }
                        SendOutcome::Enqueued
                    }
                    Err((err, payload)) => {
                        owner = Some(payload);
                        SendOutcome::Ready(tcp_error_from_endpoint(err))
                    }
                }
            })
            .unwrap_or(SendOutcome::Ready(TcpError::InvalidState));

        match outcome {
            SendOutcome::Enqueued => {
                trigger_tcp_data_ready_in(
                    this.connection.runtime,
                    this.connection.socket.socket_id(),
                );
                Poll::Ready(Ok(()))
            }
            SendOutcome::Pending {
                payload,
                has_queued_data,
            } => {
                if has_queued_data {
                    trigger_tcp_data_ready_in(
                        this.connection.runtime,
                        this.connection.socket.socket_id(),
                    );
                }
                this.payload = Some(payload);
                Poll::Pending
            }
            SendOutcome::Ready(cause) => Poll::Ready(Err(TcpPayloadSendError {
                cause,
                payload: owner.expect("rejected TCP send preserves the payload owner"),
            })),
        }
    }
}

struct DrainTxFuture<'a> {
    connection: &'a mut TcpConnection,
    waiter: Option<IoWaiterId>,
}

impl Drop for DrainTxFuture<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.waiter {
            drop(
                self.connection
                    .socket
                    .with_inner_mut(|inner| inner.send_waker.cancel(id)),
            );
        }
    }
}

impl<'a> Future for DrainTxFuture<'a> {
    type Output = Result<(), TcpError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut replacement = Some(cx.waker().clone());
        let mut retired = None;
        let has_send_data = match this.connection.socket.with_inner_mut(|inner| {
            if let Some(id) = this.waiter.take() {
                retired = inner.send_waker.cancel(id);
            }
            if let Some(err) = inner.last_error.take() {
                return Err(tcp_error_from_endpoint(err));
            }

            if !inner.has_send_data() {
                return Ok(false);
            }

            this.waiter = Some(
                inner
                    .send_waker
                    .register(&mut replacement)
                    .map_err(tcp_error_from_endpoint)?,
            );
            Ok(true)
        }) {
            Some(Ok(has_send_data)) => has_send_data,
            Some(Err(err)) => return Poll::Ready(Err(err)),
            None => return Poll::Ready(Err(TcpError::InvalidState)),
        };

        if !has_send_data {
            return Poll::Ready(Ok(()));
        }

        trigger_tcp_data_ready_in(this.connection.runtime, this.connection.socket.socket_id());
        Poll::Pending
    }
}
