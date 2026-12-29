// ============================================================================
// kernel/src/net/runtime/command_handler/raw.rs - ランタイム / コマンドハンドラ / Raw
// ============================================================================
//! RuntimeCommandHandler Raw送信系メソッド

use crate::net::l3::ipv4::Ipv4Address;
use crate::net::l3::ipv6::Ipv6Address;
use crate::net::l4::types::EndpointError;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::command::{RawIpv4Transport, RawIpv6Transport, RawSendCommand};
use crate::net::runtime::command_handler::{EventHandleResult, RuntimeCommandHandler};
use crate::net::runtime::stack::NetworkStack;

impl RuntimeCommandHandler {
    pub(super) fn handle_raw_send_command(
        &self,
        runtime: NetRuntimeHandle,
        stack: Option<&mut NetworkStack>,
        command: RawSendCommand,
    ) -> EventHandleResult {
        let Some(stack) = stack else {
            return EventHandleResult::ProtocolError(EndpointError::ResourceExhausted);
        };
        let result = match command {
            RawSendCommand::Ipv4 {
                scope,
                dst,
                transport,
            } => {
                let dst = Ipv4Address::new(dst);
                match crate::net::runtime::manager::resolve_ipv4_interface_in(runtime, scope, dst) {
                    Err(_) => Err(EndpointError::NetworkUnreachable),
                    Ok(if_id) => match transport {
                        RawIpv4Transport::Udp {
                            src,
                            ports,
                            ttl,
                            payload,
                        } => stack
                            .send_ipv4_udp(
                                if_id,
                                Some(Ipv4Address::new(src)),
                                dst,
                                ports,
                                crate::net::l4::udp::UdpPayload::Data(payload),
                                ttl,
                            )
                            .map(|_| ())
                            .map_err(super::common::endpoint_error_from_network),
                        RawIpv4Transport::Tcp { src, segment } => {
                            let requested = Ipv4Address::new(src);
                            match stack.resolve_ipv4_egress_on(
                                if_id,
                                (!requested.is_any()).then_some(requested),
                            ) {
                                Err(error) => {
                                    Err(super::common::endpoint_error_from_network(error))
                                }
                                Ok((_, source)) => stack
                                    .send_ipv4_tcp(if_id, source, dst, segment, 64)
                                    .map(|_| ())
                                    .map_err(super::common::endpoint_error_from_network),
                            }
                        }
                    },
                }
            }
            RawSendCommand::Ipv6 {
                scope,
                dst,
                transport,
            } => {
                let dst = Ipv6Address::new(dst);
                match transport {
                    RawIpv6Transport::Udp {
                        link_epoch,
                        src,
                        ports,
                        ttl,
                        payload,
                    } => {
                        let crate::net::types::InterfaceScope::Pinned(if_id) = scope else {
                            return EventHandleResult::ProtocolError(
                                EndpointError::InvalidArgument,
                            );
                        };
                        if crate::net::runtime::manager::operational_link_epoch_in(runtime, if_id)
                            != Some(link_epoch)
                        {
                            return EventHandleResult::ProtocolError(
                                EndpointError::NetworkUnreachable,
                            );
                        }
                        stack
                            .send_udp_v6_payload(
                                scope,
                                Ipv6Address::new(src),
                                dst,
                                ports,
                                crate::net::l4::udp::UdpPayload::Data(payload),
                                ttl,
                            )
                            .map(|_| ())
                            .map_err(super::common::endpoint_error_from_network)
                    }
                    RawIpv6Transport::Tcp { src, segment } => stack
                        .send_tcp_v6_payload(scope, Ipv6Address::new(src), dst, segment)
                        .map(|_| ())
                        .map_err(super::common::endpoint_error_from_network),
                }
            }
        };
        match result {
            Ok(()) => EventHandleResult::Success,
            Err(error) => EventHandleResult::ProtocolError(error),
        }
    }
}
