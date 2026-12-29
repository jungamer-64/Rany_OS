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
