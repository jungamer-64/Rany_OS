// ============================================================================
// kernel/src/net/runtime/command_handler/udp.rs - ランタイム / コマンドハンドラ / UDP
// ============================================================================
//! RuntimeCommandHandler UDP系メソッド

use super::*;
use crate::net::l3::ipv4::Ipv4Address;
use crate::net::l4::udp::{UdpPayload, UdpPorts};
use crate::net::types::NetworkError;

impl RuntimeCommandHandler {
    /// SendToイベント処理 (UDP)
    pub(super) fn handle_send_to_with_stack(
        &self,
        runtime: NetRuntimeHandle,
        fd: SocketId,
        remote: EndpointAddr,
        payload: UdpPayload,
        stack: &mut crate::net::runtime::stack::NetworkStack,
    ) -> Result<usize, NetworkError> {
        let socket = crate::net::l4::socket::lookup_socket_in(runtime, fd)
            .ok_or(NetworkError::ConnectionClosed)?;
        let (local_addr, scope, ttl) = socket
            .with_inner(|inner| {
                if !inner.is_udp_bound() {
                    return None;
                }
                Some((inner.local_addr?, inner.scope, inner.udp()?.send_ttl))
            })
            .flatten()
            .ok_or(NetworkError::ConnectionClosed)?;
        let local_port = local_addr.port();
        let len = payload.total_len();
        let result = if let Some(dst_v4) = remote.as_ipv4() {
            let dst = Ipv4Address::new(dst_v4);
            let src = local_addr
                .as_ipv4()
                .map(Ipv4Address::new)
                .filter(|ip| !ip.is_any());
            let if_id =
                crate::net::runtime::manager::resolve_ipv4_interface_in(runtime, scope, dst)?;
            stack.send_ipv4_udp(
                if_id,
                src,
                dst,
                UdpPorts::new(local_port, remote.port()),
                payload,
                ttl,
            )
        } else if remote.is_ipv6() && local_addr.is_ipv6() {
            let src = crate::net::l3::ipv6::Ipv6Address::new(local_addr.as_ipv6());
            let dst = crate::net::l3::ipv6::Ipv6Address::new(remote.as_ipv6());
            stack.send_udp_v6_payload(
                scope,
                src,
                dst,
                UdpPorts::new(local_port, remote.port()),
                payload,
                ttl,
            )
        } else {
            Err(crate::net::types::NetworkError::NetworkUnreachable)
        };
        result.map(|_| len)
    }
}
