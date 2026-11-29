// ============================================================================
// kernel/src/net/runtime/command_handler/udp.rs - ランタイム / コマンドハンドラ / UDP
// ============================================================================
//! RuntimeCommandHandler UDP系メソッド

use super::*;
use crate::net::l3::ipv4::Ipv4Address;
use crate::net::l4::udp::UdpPorts;
use crate::net::runtime::command_handler::common::endpoint_error_from_network;

impl RuntimeCommandHandler {
    /// SendToイベント処理 (UDP)
    pub(super) fn handle_send_to_with_stack(
        &self,
        runtime: NetRuntimeHandle,
        fd: SocketId,
        remote: EndpointAddr,
        payload: PacketPayload,
        stack: &mut crate::net::runtime::stack::NetworkStack,
    ) -> EventHandleResult {
        let Some(socket) = crate::net::l4::socket::lookup_socket_in(runtime, fd) else {
            return EventHandleResult::SocketNotFound(fd);
        };

        let Some((local_addr, scope)) = socket.with_inner(|inner| (inner.local_addr, inner.scope))
        else {
            return EventHandleResult::SocketNotFound(fd);
        };

        let local_port = local_addr.map(|a| a.port()).unwrap_or(0);
        if local_port == 0 {
            return EventHandleResult::ProtocolError(EndpointError::NotConnected);
        }

        let result = if let Some(dst_v4) = remote.as_ipv4() {
            let dst = Ipv4Address::new(dst_v4);
            let src = local_addr
                .and_then(|addr| addr.as_ipv4())
                .map(Ipv4Address::new)
                .filter(|ip| !ip.is_any());
            let if_id = match crate::net::runtime::manager::resolve_ipv4_interface_in(
                runtime, scope, dst,
            ) {
                Ok(if_id) => if_id,
                Err(error) => {
                    return EventHandleResult::ProtocolError(endpoint_error_from_network(error));
                }
            };
            stack.send_ipv4_udp(
                if_id,
                src,
                dst,
                UdpPorts::new(local_port, remote.port()),
                payload,
                64,
            )
        } else if remote.is_ipv6() && local_addr.is_some_and(|addr| addr.is_ipv6()) {
            let src = local_addr
                .map(|addr| crate::net::l3::ipv6::Ipv6Address::new(addr.as_ipv6()))
                .unwrap_or(crate::net::l3::ipv6::Ipv6Address::UNSPECIFIED);
            let dst = crate::net::l3::ipv6::Ipv6Address::new(remote.as_ipv6());
            stack.send_udp_v6_payload(
                scope,
                src,
                dst,
                UdpPorts::new(local_port, remote.port()),
                payload,
                64,
            )
        } else {
            Err(crate::net::types::NetworkError::NetworkUnreachable)
        };
        match result {
            Ok(_) => EventHandleResult::Success,
            Err(error) => EventHandleResult::ProtocolError(endpoint_error_from_network(error)),
        }
    }
}
