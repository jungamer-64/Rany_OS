// ============================================================================
// interfaces/kernel_api/src/resource/net.rs - Network resource ABI
// ============================================================================

mod packet;
pub use packet::{
    PacketAcquireError, PacketBackingLease, PacketBufferMemory, PacketDmaRegion, PacketFront,
    PacketPayloadFront, PacketRef, ReceiveRetentionBudget,
};

use crate::service::kernel;
use crate::{KapiError, KapiResult};
use alloc::boxed::Box;
use core::future::Future;
use core::pin::Pin;

pub use crate::types_impl::{
    DEFAULT_PACKET_HEADROOM, InterfaceScope, NetSocketAddr, PacketByteCount, PacketMeta,
    PacketOwnershipError, PacketPayload, PacketPayloadError, PacketPayloadOwnershipError,
    PacketSegments, PacketType, PacketWindowError, RetainedPayload, RetainedPayloadFront,
};

/// # Errors
///
/// Returns an error if the request is invalid, required resources are unavailable, or the operation fails.
pub async fn tcp_connection_dial(
    remote: NetSocketAddr,
    scope: InterfaceScope,
) -> KapiResult<TcpConnection> {
    kernel::instance()
        .net_tcp_connection_dial(remote, scope)
        .await
}

/// # Errors
///
/// Returns an error if the request is invalid, required resources are unavailable, or the operation fails.
pub async fn tcp_acceptor_bind(
    local: NetSocketAddr,
    scope: InterfaceScope,
    backlog: u32,
) -> KapiResult<TcpAcceptor> {
    kernel::instance()
        .net_tcp_acceptor_bind(local, scope, backlog)
        .await
}

/// # Errors
///
/// Returns an error if the supplied configuration is invalid or the required resources cannot be acquired.
pub fn raw_endpoint_open(scope: InterfaceScope) -> KapiResult<RawEndpoint> {
    kernel::instance().net_raw_endpoint_open(scope)
}

pub enum TcpReceiveOutcome {
    Payload(PacketPayload),
    EndOfStream,
}

pub struct PayloadSendError {
    cause: KapiError,
    payload: PacketPayload,
}

impl PayloadSendError {
    pub const fn new(cause: KapiError, payload: PacketPayload) -> Self {
        Self { cause, payload }
    }

    pub const fn cause(&self) -> KapiError {
        self.cause
    }

    pub fn into_parts(self) -> (KapiError, PacketPayload) {
        (self.cause, self.payload)
    }
}

// Native service resources stay with the kernel implementation that opened
// them. They are never exported through the cell ABI or live-update state.
pub type TcpConnection = Box<dyn TcpStream>;
pub type TcpAcceptor = Box<dyn TcpListener>;
pub type RawEndpoint = Box<dyn RawSocket>;

pub type NetworkOperation<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Dropping a connection aborts it. Graceful shutdown transfers the
/// connection to the transport until the outstanding bytes and FIN complete.
pub trait TcpStream: Send + Sync + core::fmt::Debug {
    fn recv_payload(&self) -> NetworkOperation<'_, KapiResult<TcpReceiveOutcome>>;
    fn send_payload(
        &self,
        payload: PacketPayload,
    ) -> NetworkOperation<'_, Result<(), PayloadSendError>>;
    fn close(self: Box<Self>);
}

/// The listener owns pending children until accept hands them to the caller.
pub trait TcpListener: Send + Sync + core::fmt::Debug {
    fn next_connection(&mut self) -> NetworkOperation<'_, KapiResult<TcpConnection>>;
}

/// The kernel checks the current subject's RAW capability on each operation.
pub trait RawSocket: Send + Sync + core::fmt::Debug {
    fn recv_payload(&self) -> NetworkOperation<'_, KapiResult<PacketPayload>>;
    fn send_payload(
        &self,
        payload: PacketPayload,
    ) -> NetworkOperation<'_, Result<(), PayloadSendError>>;
}
