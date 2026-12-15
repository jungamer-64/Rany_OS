// ============================================================================
// kernel/src/net/runtime/command_handler.rs - RuntimeCommandHandler - ネットワークイベントハンドラ
// ============================================================================
//! # RuntimeCommandHandler - ネットワークイベントハンドラ
//!
//! RuntimeCommandHandler, EventHandleResult

// Building block: Socket handler implementation

use crate::net::l4::types::{EndpointAddr, EndpointError, SocketId};
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::command::{
    ControlCommand, IngressCommand, RuntimeCommand, TransportCommand,
};
use crate::net::runtime::stack::NetworkStack;

mod common;
mod control;
mod ingress;
mod lifecycle;
mod query;
mod raw;
mod tcp;
mod udp;
mod utility;

pub use self::common::EventHandleResult;

use self::common::with_stack;

#[derive(Default)]
pub(crate) struct RuntimeCommandHandler;

impl RuntimeCommandHandler {
    pub(crate) const fn new() -> Self {
        Self
    }

    /// Synchronous callers without a shared stack guard publish immediately.
    pub(crate) fn dispatch(
        &self,
        runtime: NetRuntimeHandle,
        event: RuntimeCommand,
        stack: Option<&mut NetworkStack>,
    ) -> EventHandleResult {
        self.dispatch_deferred(runtime, event, stack)
            .publish_reply()
    }

    #[must_use]
    pub(super) fn dispatch_deferred(
        &self,
        runtime: NetRuntimeHandle,
        event: RuntimeCommand,
        mut stack: Option<&mut NetworkStack>,
    ) -> EventHandleResult {
        if let Some(stack) = stack.as_deref_mut() {
            stack.refresh_interface_topology();
        }

        match event {
            RuntimeCommand::Ingress(event) => with_stack(stack, |stack| {
                match event {
                    IngressCommand::Packet { if_id, packet } => {
                        self.receive_frame(runtime, if_id, packet, stack);
                    }
                    IngressCommand::ReassembledIpv6 {
                        if_id,
                        link_epoch,
                        payload,
                    } => {
                        self.receive_reassembled_ipv6(runtime, if_id, link_epoch, payload, stack);
                    }
                }
                EventHandleResult::Success
            }),
            RuntimeCommand::Transport(TransportCommand::TcpDataReady { socket_id }) => {
                self.handle_data_ready_in(runtime, socket_id)
            }
            RuntimeCommand::Transport(TransportCommand::CloseSocket { socket_id }) => {
                self.handle_close_in(runtime, socket_id)
            }
            RuntimeCommand::Transport(TransportCommand::UdpSendTo {
                socket_id,
                payload,
                remote,
                reply,
            }) => {
                let result = match stack {
                    Some(stack) => {
                        self.handle_send_to_with_stack(runtime, socket_id, remote, payload, stack)
                    }
                    None => Err(crate::net::types::NetworkError::ResourceExhausted),
                };
                common::finish_command(reply, result)
            }
            RuntimeCommand::Transport(TransportCommand::RawSend(command)) => {
                self.handle_raw_send_command(runtime, stack, command)
            }
            RuntimeCommand::Control(ControlCommand::IcmpEchoRequest {
                target,
                sequence,
                owner,
            }) => with_stack(stack, |stack| {
                let target_ip = crate::net::l3::ipv4::Ipv4Address::new(target);
                let Ok(if_id) = crate::net::runtime::manager::resolve_ipv4_interface_in(
                    runtime,
                    crate::net::types::InterfaceScope::Any,
                    target_ip,
                ) else {
                    return EventHandleResult::ProtocolError(EndpointError::NetworkUnreachable);
                };
                match stack.send_icmp_echo_request_on(if_id, target_ip, sequence, owner) {
                    Ok(()) => EventHandleResult::Success,
                    Err(_) => EventHandleResult::ProtocolError(EndpointError::ResourceExhausted),
                }
            }),
            RuntimeCommand::Control(ControlCommand::DhcpRelease { reply }) => {
                self.handle_dhcp_release(runtime, reply, stack)
            }
            RuntimeCommand::Transport(
                TransportCommand::TcpDial { .. } | TransportCommand::TcpBind { .. },
            )
            | RuntimeCommand::Control(
                ControlCommand::ArpResolveRequest { .. }
                | ControlCommand::NdpResolveRequest { .. }
                | ControlCommand::MulticastJoin { .. }
                | ControlCommand::MulticastLeave { .. }
                | ControlCommand::ProcessLocalTimeouts
                | ControlCommand::ProcessGlobalTimeouts,
            ) => self.handle_lifecycle_event(runtime, event, stack),
            RuntimeCommand::Control(
                ControlCommand::GetDhcpState { .. }
                | ControlCommand::ListDhcpStates { .. }
                | ControlCommand::DhcpRenew { .. }
                | ControlCommand::DhcpDiscover { .. }
                | ControlCommand::DhcpInform { .. }
                | ControlCommand::DhcpLastDeclined { .. }
                | ControlCommand::DhcpLastReleased { .. }
                | ControlCommand::GetTcpConnections { .. },
            ) => self.handle_query_event(runtime, event),
            RuntimeCommand::Control(
                ControlCommand::ArpProbe { .. }
                | ControlCommand::CheckArpConflict { .. }
                | ControlCommand::GetPrimaryInterfaceConfig { .. }
                | ControlCommand::GetInterfaceConfig { .. }
                | ControlCommand::ListInterfaceConfigs { .. }
                | ControlCommand::GetInterfaceStats { .. }
                | ControlCommand::ListInterfaceStats { .. }
                | ControlCommand::ListInterfaces { .. }
                | ControlCommand::GetNetworkSnapshot { .. }
                | ControlCommand::GetNetworkRecentEvents { .. }
                | ControlCommand::FirewallEnable { .. }
                | ControlCommand::FirewallDisable { .. }
                | ControlCommand::FirewallStatus { .. }
                | ControlCommand::FirewallListRules { .. }
                | ControlCommand::FirewallStats { .. }
                | ControlCommand::FirewallAddRule { .. }
                | ControlCommand::FirewallRemoveRule { .. }
                | ControlCommand::FirewallClearRules { .. }
                | ControlCommand::FirewallSetDefaultPolicy { .. }
                | ControlCommand::GetArpCache { .. }
                | ControlCommand::ArpInsert { .. }
                | ControlCommand::GetUdpEndpoints { .. }
                | ControlCommand::InterfaceTopologyDirty { .. }
                | ControlCommand::NeighborResolvedV4 { .. }
                | ControlCommand::NeighborCacheV6 { .. },
            ) => self.handle_utility_event(runtime, event, stack),
        }
    }
}

/// Run a rejected queue command synchronously using the caller's CPU resources.
pub(crate) fn drive_command_in(
    runtime: NetRuntimeHandle,
    command: RuntimeCommand,
) -> EventHandleResult {
    if command.dispatch_without_stack_guard() {
        // A rejected send/close may already be running in a stack callback.
        return RuntimeCommandHandler::new().dispatch(runtime, command, None);
    }
    let stack = crate::net::runtime::stack::stack_in(runtime).ok();
    let mut guard = stack.as_deref().and_then(|stack| stack.lock().ok());
    let result = RuntimeCommandHandler::new().dispatch_deferred(
        runtime,
        command,
        guard.as_deref_mut().and_then(Option::as_mut),
    );
    drop(guard);
    result.publish_reply()
}

/// ネットワークイベント処理の初期化
pub fn init_network_event_handler() {
    // イベントキューは既に初期化済み（NETWORK_EVENT_QUEUE）
    // runtime_command_task の登録は、scheduler 初期化後の起動シーケンスが担当する。
    log::info!("Network: Event handler initialized");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::l4::tcp::TcpError;
    use crate::net::runtime::command::new_command_channel_in;
    use crate::net::runtime::context::tests::runtime_fixture;
    use crate::net::types::InterfaceScope;
    use core::future::Future;
    use core::task::{Context, Poll, Waker};

    #[test]
    fn unavailable_stack_completes_queued_transport_and_runtime_replies() {
        let runtime = runtime_fixture();
        let cpu = runtime
            .context()
            .cpu_resources(crate::cpu::CpuId::BOOTSTRAP)
            .expect("bootstrap command queue");
        let (bind_reply, bind) = new_command_channel_in(runtime);
        let (firewall_reply, firewall) = new_command_channel_in(runtime);
        assert!(
            cpu.command_queue
                .send(RuntimeCommand::Transport(TransportCommand::TcpBind {
                    local: EndpointAddr::new([0, 0, 0, 0], 8080),
                    scope: InterfaceScope::Any,
                    backlog: 1,
                    reply: bind_reply,
                }))
        );
        assert!(
            cpu.command_queue
                .send(RuntimeCommand::Control(ControlCommand::FirewallStatus {
                    reply: firewall_reply,
                }))
        );
        let handler = RuntimeCommandHandler::new();
        for _ in 0..2 {
            let command = cpu.command_queue.recv().expect("queued command");
            assert!(matches!(
                handler.dispatch(runtime, command, None),
                EventHandleResult::Success
            ));
        }

        let mut context = Context::from_waker(Waker::noop());
        assert!(matches!(
            core::pin::pin!(bind).as_mut().poll(&mut context),
            Poll::Ready(Err(TcpError::InvalidState))
        ));
        let Poll::Ready(status) = core::pin::pin!(firewall).as_mut().poll(&mut context) else {
            panic!("firewall state should be returned without a CPU stack");
        };
        assert_eq!(
            status,
            crate::net::api::firewall::firewall_status_text_in(runtime)
        );
    }
}
