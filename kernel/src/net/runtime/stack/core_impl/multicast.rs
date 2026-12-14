//! Socket-owned receive permissions and their bootstrap-only IGMP projection.
//! A socket ID is never recycled in its runtime. Close revokes delivery
//! immediately; the next reconciliation reaps any stale reverse entries.

use super::*;
use crate::net::l3::igmp::MAX_MULTICAST_GROUPS;
use crate::net::l4::types::SocketId;
use crate::net::runtime::manager;

impl NetworkStack {
    fn multicast_topology_ready(&self) -> bool {
        !self.needs_interface_topology_revision(manager::current_interface_topology_revision_in(
            self.runtime,
        ))
    }

    pub(crate) fn join_multicast_group_on(
        &mut self,
        owner: SocketId,
        if_id: NetIfId,
        group: Ipv4Address,
        now: u64,
    ) -> bool {
        if !group.is_multicast() || !self.reconcile_multicast(now) {
            return false;
        }
        let runtime = self.runtime;
        runtime
            .context()
            .sockets
            .with_socket_state_mut(owner, |socket| {
                if !socket.is_udp_bound()
                    || socket.local_addr.is_none()
                    || !socket.scope.matches_if(if_id)
                    || !self.multicast_topology_ready()
                {
                    return false;
                }
                // An Any route change cannot silently move an existing subscription.
                if let Some(joined) = socket.multicast_link(group) {
                    return self
                        .interfaces
                        .get(&joined)
                        .is_some_and(|state| state.igmp.is_member(group));
                }
                socket.admit_multicast(if_id, group, || self.attach_multicast(owner, if_id, group))
            })
            .unwrap_or(false)
    }

    // Called with the owner locked. Only this stack updates the reverse index.
    fn attach_multicast(&mut self, owner: SocketId, if_id: NetIfId, group: Ipv4Address) -> bool {
        let Some(state) = self.interfaces.get_mut(&if_id) else {
            return false;
        };
        let mut link_groups = 0;
        for membership in self.multicast.iter_mut().filter(|m| m.if_id == if_id) {
            link_groups += 1;
            if membership.group == group {
                if !state.igmp.is_member(group) || membership.owners.try_reserve(1).is_err() {
                    return false;
                }
                membership.owners.push(owner);
                return true;
            }
        }
        // Suspended groups retain their slots while IGMP replay retries.
        let mut owners = Vec::new();
        if link_groups >= MAX_MULTICAST_GROUPS
            || self.multicast.try_reserve(1).is_err()
            || owners.try_reserve(1).is_err()
            || state.igmp.join_group(group).is_err()
        {
            return false;
        }
        owners.push(owner);
        self.multicast.push(MulticastMembership {
            if_id,
            group,
            owners,
        });
        true
    }

    pub(crate) fn leave_multicast_group(&mut self, owner: SocketId, group: Ipv4Address) -> bool {
        let runtime = self.runtime;
        runtime
            .context()
            .sockets
            .with_socket_state_mut(owner, |socket| {
                let Some(if_id) = socket.multicast_link(group) else {
                    return false;
                };
                let Some(index) = self
                    .multicast
                    .iter()
                    .position(|m| m.if_id == if_id && m.group == group)
                else {
                    return false;
                };
                let membership = &mut self.multicast[index];
                let Some(position) = membership.owners.iter().position(|id| *id == owner) else {
                    return false;
                };
                if !socket.revoke_multicast(if_id, group) {
                    return false;
                }
                membership.owners.swap_remove(position);
                if membership.owners.is_empty() {
                    self.multicast.swap_remove(index);
                    if let Some(state) = self.interfaces.get_mut(&if_id) {
                        let _ = state.igmp.leave_group(group);
                    }
                }
                true
            })
            .unwrap_or(false)
    }

    /// A temporary link loss suspends subscriptions; interface removal revokes them.
    pub(super) fn reconcile_multicast(&mut self, now: u64) -> bool {
        if !self.multicast_topology_ready() {
            return false;
        }
        self.update_time(now);
        for state in self.interfaces.values_mut() {
            state.igmp.update_time(now);
        }
        let runtime = self.runtime;
        let sockets = &runtime.context().sockets;
        // Sample before pruning: a concurrent close must remain visible next pass.
        let retired = sockets.multicast_retirements();
        let reap = retired != self.multicast_retirements_seen;
        self.multicast.retain_mut(|membership| {
            let if_id = membership.if_id;
            let group = membership.group;
            if reap {
                membership.owners.retain(|&id| {
                    sockets
                        .with_socket_state(id, |socket| socket.is_multicast_member(if_id, group))
                        .unwrap_or(false)
                });
            }
            let Some(state) = self.interfaces.get_mut(&if_id) else {
                if matches!(manager::get_interface_in(runtime, if_id), Ok(None)) {
                    for &id in &membership.owners {
                        let _ = sockets.with_socket_state_mut(id, |socket| {
                            socket.revoke_multicast(if_id, group)
                        });
                    }
                    return false;
                }
                return !membership.owners.is_empty();
            };
            if membership.owners.is_empty() {
                let _ = state.igmp.leave_group(group);
                return false;
            }
            if !state.igmp.is_member(group) {
                let _ = state.igmp.join_group(group);
            }
            true
        });
        self.multicast_retirements_seen = retired;
        true
    }

    pub(super) fn flush_multicast(&mut self) {
        if self.multicast_topology_ready() {
            self.send_pending_igmp_reports();
        }
    }

    pub(crate) fn maintain_multicast(&mut self, now: u64) {
        if self.reconcile_multicast(now) {
            self.flush_multicast();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::l3::igmp::PendingIgmpReportKind;
    use crate::net::l4::udp::UdpEndpoint;
    use crate::net::runtime::command::{ControlCommand, RuntimeCommand, new_command_channel_in};
    use crate::net::runtime::command_handler::{EventHandleResult, RuntimeCommandHandler};
    use crate::net::runtime::manager::{LinkState, PrimaryPreference};
    use crate::net::types::InterfaceScope;
    use core::future::Future;
    use core::task::{Context, Poll, Waker};

    const GROUP: Ipv4Address = Ipv4Address::new([224, 0, 0, 251]);

    fn fixture() -> (NetworkStack, NetIfId, NetIfId) {
        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        manager::init_network_manager_in(runtime);
        let add = |name| {
            let id =
                manager::register_interface_in(runtime, name, PrimaryPreference::Auto).unwrap();
            manager::set_interface_config_in(runtime, id, NetworkConfig::default()).unwrap();
            manager::set_interface_link_state_in(runtime, id, LinkState::Up).unwrap();
            id
        };
        let a = add("first");
        let b = add("second");
        let mut stack = NetworkStack::new_in(runtime);
        stack.refresh_interface_topology();
        (stack, a, b)
    }

    fn bind(
        runtime: NetRuntimeHandle,
        scope: InterfaceScope,
        id: NetIfId,
        port: u16,
    ) -> (UdpEndpoint, SocketId) {
        let endpoint = UdpEndpoint::bind_in(runtime, scope, port, None).unwrap();
        let socket = crate::net::l4::socket::find_udp_by_port_in(runtime, port, id).unwrap();
        (endpoint, socket.socket_id())
    }

    fn dispatch(stack: &mut NetworkStack, owner: SocketId, join: Option<NetIfId>) -> bool {
        let runtime = stack.runtime;
        let (reply, mut result) = new_command_channel_in(runtime);
        let group = GROUP.octets();
        let command = match join {
            Some(if_id) => ControlCommand::MulticastJoin {
                owner,
                if_id,
                group,
                reply,
            },
            None => ControlCommand::MulticastLeave {
                owner,
                group,
                reply,
            },
        };
        assert!(matches!(
            RuntimeCommandHandler::new().dispatch(
                runtime,
                RuntimeCommand::Control(command),
                Some(stack)
            ),
            EventHandleResult::Success
        ));
        let Poll::Ready(ok) =
            core::pin::Pin::new(&mut result).poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("membership command did not complete");
        };
        ok
    }

    fn reports(stack: &mut NetworkStack, id: NetIfId) -> Vec<PendingIgmpReportKind> {
        stack
            .interfaces
            .get_mut(&id)
            .unwrap()
            .igmp
            .take_pending_report_entries()
            .into_iter()
            .map(|entry| entry.kind)
            .collect()
    }

    fn subscribed(stack: &NetworkStack, owner: SocketId, id: NetIfId, group: Ipv4Address) -> bool {
        stack
            .runtime
            .context()
            .sockets
            .with_socket_state(owner, |socket| socket.is_multicast_member(id, group))
            .unwrap_or(false)
    }

    #[test]
    fn multicast_last_owner_is_per_link_and_dropped_sockets_are_reaped() {
        let (mut stack, a, b) = fixture();
        let (_first, first) = bind(stack.runtime, InterfaceScope::Any, a, 5001);
        let (second_endpoint, second) = bind(stack.runtime, InterfaceScope::Pinned(a), a, 5002);
        let (_other, other) = bind(stack.runtime, InterfaceScope::Pinned(b), b, 5003);
        assert!(dispatch(&mut stack, first, Some(a)));
        assert!(dispatch(&mut stack, first, Some(b))); // repeat after route change
        assert!(subscribed(&stack, first, a, GROUP));
        assert!(!subscribed(&stack, first, b, GROUP));
        assert!(!dispatch(&mut stack, second, Some(b))); // wrong pin
        assert!(dispatch(&mut stack, second, Some(a)));
        assert!(!dispatch(&mut stack, other, None));
        assert!(dispatch(&mut stack, other, Some(b)));
        assert_eq!(
            reports(&mut stack, a),
            [PendingIgmpReportKind::UnsolicitedJoinStateChange]
        );
        assert_eq!(
            reports(&mut stack, b),
            [PendingIgmpReportKind::UnsolicitedJoinStateChange]
        );
        assert!(dispatch(&mut stack, first, None));
        assert!(!subscribed(&stack, first, a, GROUP));
        assert!(subscribed(&stack, second, a, GROUP));
        assert!(!dispatch(&mut stack, first, None));
        assert!(stack.interfaces[&a].igmp.is_member(GROUP));
        assert!(reports(&mut stack, a).is_empty());
        // No CloseSocket command is dispatched by this fixture.
        let sockets = &stack.runtime.context().sockets;
        let before = sockets.multicast_retirements();
        drop(second_endpoint);
        assert_eq!(sockets.multicast_retirements(), before + 1);
        assert!(!subscribed(&stack, second, a, GROUP));
        assert!(stack.reconcile_multicast(stack.current_time()));
        assert_eq!(stack.multicast_retirements_seen, before + 1);
        assert!(!stack.interfaces[&a].igmp.is_member(GROUP));
        assert_eq!(
            reports(&mut stack, a),
            [PendingIgmpReportKind::LeaveStateChange]
        );
        assert!(stack.interfaces[&b].igmp.is_member(GROUP));
        assert!(reports(&mut stack, b).is_empty());
        assert!(!dispatch(&mut stack, second, Some(a)));
        assert!(dispatch(&mut stack, other, None));
        assert!(stack.multicast.is_empty());
    }

    #[test]
    fn multicast_permission_requires_admission_and_retires_with_interface() {
        let (mut stack, a, b) = fixture();
        let runtime = stack.runtime;
        let (_endpoint, owner) = bind(runtime, InterfaceScope::Any, a, 5012);
        let sockets = &runtime.context().sockets;
        let admitted = sockets
            .with_socket_state_mut(owner, |socket| socket.admit_multicast(a, GROUP, || false));
        assert_eq!(admitted, Some(false));
        assert!(!subscribed(&stack, owner, a, GROUP));
        assert!(dispatch(&mut stack, owner, Some(a)));
        manager::unregister_interface_in(runtime, a).unwrap();
        stack.refresh_interface_topology();
        assert!(stack.reconcile_multicast(101));
        assert!(!subscribed(&stack, owner, a, GROUP));
        assert!(dispatch(&mut stack, owner, Some(b)));
        assert!(subscribed(&stack, owner, b, GROUP));

        // Even without unregister or command delivery, immediate close
        // revokes admission under the same lock as datagram delivery.
        let before = sockets.multicast_retirements();
        let socket = sockets.get(owner).unwrap();
        let _ = socket.close_immediate();
        assert!(sockets.get(owner).is_some());
        assert_eq!(sockets.multicast_retirements(), before + 1);
        assert!(!subscribed(&stack, owner, b, GROUP));
        assert!(stack.reconcile_multicast(102));
        assert!(stack.multicast.is_empty());
    }

    #[test]
    fn multicast_replays_live_owners_but_not_stale_reports_on_link_change() {
        let (mut stack, a, _) = fixture();
        let runtime = stack.runtime;
        let (_endpoint, owner) = bind(runtime, InterfaceScope::Pinned(a), a, 5011);
        assert!(stack.join_multicast_group_on(owner, a, GROUP, 100));
        let old = Ipv4Address::new([239, 1, 2, 3]);
        assert!(stack.join_multicast_group_on(owner, a, old, 100));
        assert!(stack.leave_multicast_group(owner, old));
        // Down and up coalesce into a single refresh. Do not replay old leave.
        manager::set_interface_link_state_in(runtime, a, LinkState::Down).unwrap();
        manager::set_interface_link_state_in(runtime, a, LinkState::Up).unwrap();
        stack.refresh_interface_topology();
        assert!(stack.reconcile_multicast(101));
        assert_eq!(
            reports(&mut stack, a),
            [PendingIgmpReportKind::UnsolicitedJoinStateChange]
        );
        assert!(stack.interfaces[&a].igmp.is_member(GROUP));
        assert!(!stack.interfaces[&a].igmp.is_member(old));
        let mut config = NetworkConfig::default();
        config.ipv4.dns = Some(Ipv4Address::new([192, 0, 2, 53]));
        manager::set_interface_config_in(runtime, a, config).unwrap();
        stack.refresh_interface_topology();
        assert!(stack.reconcile_multicast(102));
        assert!(reports(&mut stack, a).is_empty());
        manager::set_interface_link_state_in(runtime, a, LinkState::Down).unwrap();
        assert!(dispatch(&mut stack, owner, None));
        manager::set_interface_link_state_in(runtime, a, LinkState::Up).unwrap();
        stack.refresh_interface_topology();
        assert!(stack.reconcile_multicast(103));
        assert!(!stack.interfaces[&a].igmp.is_member(GROUP));
        assert!(reports(&mut stack, a).is_empty());
    }
}
