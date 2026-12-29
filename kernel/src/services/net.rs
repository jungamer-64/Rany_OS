use crate::net::l4::{raw, tcp};
use alloc::boxed::Box;
use kernel_api::resource::net::{
    self, NetworkOperation, PacketPayload, PayloadSendError, TcpReceiveOutcome,
};
use kernel_api::{KapiResult, error::KapiError};

pub(super) fn stack_scope(
    scope: kernel_api::resource::net::InterfaceScope,
) -> crate::net::types::InterfaceScope {
    match scope {
        kernel_api::resource::net::InterfaceScope::Any => crate::net::types::InterfaceScope::Any,
        kernel_api::resource::net::InterfaceScope::Pinned(if_id) => {
            crate::net::types::InterfaceScope::Pinned(crate::net::runtime::manager::NetIfId(if_id))
        }
    }
}

pub(super) fn endpoint_addr_from_kapi(
    addr: kernel_api::resource::net::NetSocketAddr,
) -> crate::net::l4::EndpointAddr {
    match addr {
        kernel_api::resource::net::NetSocketAddr::V4 { ip, port } => {
            crate::net::l4::EndpointAddr::new(ip, port)
        }
        kernel_api::resource::net::NetSocketAddr::V6 { ip, port } => {
            crate::net::l4::EndpointAddr::new_v6(ip, port)
        }
    }
}

pub(super) fn endpoint_error_to_kapi(error: crate::net::l4::EndpointError) -> KapiError {
    match error {
        crate::net::l4::EndpointError::Timeout => KapiError::Timeout,
        crate::net::l4::EndpointError::Timer(cause) => KapiError::Timer(cause),
        crate::net::l4::EndpointError::ResourceExhausted
        | crate::net::l4::EndpointError::PortInUse
        | crate::net::l4::EndpointError::AddressInUse => KapiError::ResourceExhausted,
        crate::net::l4::EndpointError::PermissionDenied => KapiError::PermissionDenied,
        crate::net::l4::EndpointError::NotFound => KapiError::InvalidHandle,
        _ => KapiError::IoError,
    }
}

pub(super) fn tcp_error_to_kapi(error: crate::net::l4::tcp::TcpError) -> KapiError {
    match error {
        crate::net::l4::tcp::TcpError::Timeout => KapiError::Timeout,
        crate::net::l4::tcp::TcpError::Timer(cause) => KapiError::Timer(cause),
        crate::net::l4::tcp::TcpError::AddressInUse | crate::net::l4::tcp::TcpError::BufferFull => {
            KapiError::ResourceExhausted
        }
        crate::net::l4::tcp::TcpError::PermissionDenied => KapiError::PermissionDenied,
        crate::net::l4::tcp::TcpError::NetworkUnreachable => KapiError::NotFound,
        _ => KapiError::IoError,
    }
}

pub(super) fn authorize_raw() -> KapiResult<()> {
    let caller = super::current_subject().domain.as_u64();
    if crate::security::capability::manager()
        .has_capability(caller, crate::security::capability::CAP_NET_RAW)
    {
        Ok(())
    } else {
        log::warn!(
            "[kernel-services] denied RAW operation for domain {}",
            caller
        );
        Err(KapiError::PermissionDenied)
    }
}

impl net::TcpListener for tcp::TcpAcceptor {
    fn next_connection(&mut self) -> NetworkOperation<'_, KapiResult<net::TcpConnection>> {
        Box::pin(async move {
            let (stream, _) = self.next_connection().await.map_err(tcp_error_to_kapi)?;
            let owner: net::TcpConnection =
                Box::try_new(stream).map_err(|_| KapiError::ResourceExhausted)?;
            Ok(owner)
        })
    }
}

impl net::TcpStream for tcp::TcpConnection {
    fn recv_payload(&self) -> NetworkOperation<'_, KapiResult<TcpReceiveOutcome>> {
        Box::pin(async move {
            Ok(
                match self.recv_payload().await.map_err(tcp_error_to_kapi)? {
                    Some(payload) => TcpReceiveOutcome::Payload(payload),
                    None => TcpReceiveOutcome::EndOfStream,
                },
            )
        })
    }

    fn send_payload(
        &self,
        payload: PacketPayload,
    ) -> NetworkOperation<'_, Result<(), PayloadSendError>> {
        Box::pin(async move {
            self.send_payload(payload).await.map_err(|error| {
                let (cause, payload) = error.into_parts();
                PayloadSendError::new(tcp_error_to_kapi(cause), payload)
            })
        })
    }

    fn close(self: Box<Self>) {
        (*self).close();
    }
}

impl net::RawSocket for raw::RawEndpoint {
    fn recv_payload(&self) -> NetworkOperation<'_, KapiResult<PacketPayload>> {
        Box::pin(async move {
            authorize_raw()?;
            self.recv_payload()
                .await
                .map(|(payload, _)| payload)
                .map_err(endpoint_error_to_kapi)
        })
    }

    fn send_payload(
        &self,
        payload: PacketPayload,
    ) -> NetworkOperation<'_, Result<(), PayloadSendError>> {
        Box::pin(async move {
            if let Err(error) = authorize_raw() {
                return Err(PayloadSendError::new(error, payload));
            }
            self.send_payload(payload).await.map_err(|error| {
                let (cause, payload) = error.into_parts();
                PayloadSendError::new(endpoint_error_to_kapi(cause), payload)
            })
        })
    }
}
