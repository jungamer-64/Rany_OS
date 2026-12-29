// ============================================================================
// kernel/src/net/runtime/command_handler/lifecycle.rs - ランタイム / コマンドハンドラ / ライフサイクル処理
// ============================================================================
//! RuntimeCommandHandler ソケット制御/ライフサイクル系メソッド

use super::common::{endpoint_error_from_network, finish_command, with_stack};
use crate::net::l4::types::EndpointError;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::command::RuntimeCommand;
use crate::net::runtime::command_handler::{EventHandleResult, RuntimeCommandHandler};
use crate::net::runtime::transport::tcp_table_in;

impl RuntimeCommandHandler {
    pub(super) fn handle_lifecycle_event(
        &self,
        runtime: NetRuntimeHandle,
        event: RuntimeCommand,
        stack: Option<&mut crate::net::runtime::stack::NetworkStack>,
    ) -> EventHandleResult {
        match event {
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::ArpResolveRequest {
                    if_id,
                    target_ip,
                },
            ) => with_stack(stack, |stack| {
                let ip = crate::net::l3::ipv4::Ipv4Address::new(target_ip);
                let current_time = stack.current_time();
                match stack.arp_resolve_on(if_id, ip, current_time) {
                    Ok(Some(mac)) => crate::net::l2::arp::notify_arp_resolved_in(
                        runtime,
                        if_id,
                        target_ip,
                        *mac.as_bytes(),
                    ),
                    Ok(None) => stack.send_arp_request_on(if_id, ip),
                    Err(error) => {
                        return EventHandleResult::ProtocolError(endpoint_error_from_network(
                            error,
                        ));
                    }
                }
                EventHandleResult::Success
            }),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::NdpResolveRequest {
                    if_id,
                    target_ip,
                },
            ) => with_stack(stack, |stack| {
                let ip = crate::net::l3::ipv6::Ipv6Address::new(target_ip);

                if ip.is_multicast() {
                    crate::net::l3::ndp::notify_ndp_resolved_in(
                        runtime,
                        if_id,
                        target_ip,
                        ip.multicast_mac(),
                    );
                    return EventHandleResult::Success;
                }

                let path = crate::net::runtime::manager::Ipv6Path {
                    if_id,
                    next_hop: ip,
                };
                if let Ok(Some(mac)) = stack.resolve_ipv6_neighbor(path) {
                    crate::net::l3::ndp::notify_ndp_resolved_in(
                        runtime,
                        if_id,
                        target_ip,
                        *mac.as_bytes(),
                    );
                }
                EventHandleResult::Success
            }),
            RuntimeCommand::Transport(
                crate::net::runtime::command::TransportCommand::TcpDial {
                    local,
                    remote,
                    scope,
                    reply,
                },
            ) => {
                let result = stack
                    .ok_or(crate::net::l4::tcp::TcpError::InvalidState)
                    .and_then(|stack| {
                        self.make_tcp_connection_with_stack(runtime, local, remote, scope, stack)
                    });
                finish_command(reply, result)
            }
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::MulticastJoin {
                    owner,
                    if_id,
                    group,
                    reply,
                },
            ) => {
                let ip = crate::net::l3::ipv4::Ipv4Address::new(group);
                let success = stack.is_some_and(|stack| {
                    stack.join_multicast_group_on(owner, if_id, ip, crate::task::current_tick())
                });
                finish_command(reply, success)
            }
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::MulticastLeave {
                    owner,
                    group,
                    reply,
                },
            ) => {
                let ip = crate::net::l3::ipv4::Ipv4Address::new(group);
                let success = stack.is_some_and(|stack| stack.leave_multicast_group(owner, ip));
                finish_command(reply, success)
            }
            RuntimeCommand::Transport(
                crate::net::runtime::command::TransportCommand::TcpBind {
                    local,
                    scope,
                    backlog,
                    reply,
                },
            ) => {
                let result = stack
                    .ok_or(crate::net::l4::tcp::TcpError::InvalidState)
                    .and_then(|_| {
                        crate::net::l4::socket::SocketRegistry::listen(
                            runtime, local, scope, backlog,
                        )
                        .map(crate::net::l4::tcp::TcpAcceptor::from_socket)
                        .map_err(crate::net::l4::tcp::tcp_error_from_endpoint)
                    });
                finish_command(reply, result)
            }
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::ProcessLocalTimeouts,
            ) => {
                // NetworkStack内部タイマーの基準時刻を同期する。
                if let Some(stack) = stack {
                    stack.update_time(crate::task::current_tick());
                    stack.process_timeouts();
                }

                // ARP非同期解決待ちのタイムアウト済みウェイターをクリーンアップ
                crate::net::l2::arp::cleanup_arp_waiters_in(runtime);
                // NDP非同期解決待ちのタイムアウト済みウェイターをクリーンアップ
                crate::net::l3::ndp::cleanup_ndp_waiters_in(runtime);
                EventHandleResult::Success
            }
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::ProcessGlobalTimeouts,
            ) => {
                let has_stack = stack.is_some();
                if let Some(stack) = stack {
                    let now = crate::task::current_tick();
                    if let Err(error) = stack.maintain_ipv6_addresses(now) {
                        log::warn!("[NET] IPv6 topology maintenance failed: {:?}", error);
                    }
                    stack.maintain_multicast(now);
                }
                // --- RFC Compliance: Process TCP periodic tasks ---
                // 1. TCB table maintenance (RTO, TimeWait, FinWait2, etc.)
                let now_ms = crate::time::get_uptime_ms();
                tcp_table_in(runtime).maintain(runtime, now_ms);
                // 2. Delayed ACK flushing (RFC 1122 Section 4.2.3.2)
                if has_stack {
                    crate::net::l4::tcp::tcp_rx::flush_delayed_acks_in(runtime, now_ms);
                }
                EventHandleResult::Success
            }
            _ => EventHandleResult::ProtocolError(EndpointError::InvalidStateTransition),
        }
    }
}
