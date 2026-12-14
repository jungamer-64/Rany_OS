//! Bootstrap-owned subscriptions and their per-link IGMP projection.
//! A socket ID is never recycled in its runtime. Closing a socket is thus
//! authoritative even when its best-effort close command was not admitted.

use super::*;
use crate::net::l3::igmp::MAX_MULTICAST_GROUPS;
use crate::net::l4::types::SocketId;
use crate::net::runtime::manager;

fn live_owner(runtime: NetRuntimeHandle, owner: SocketId, if_id: NetIfId) -> bool {
    runtime
        .context()
        .sockets
        .with_socket_state(owner, |socket| {
            socket.is_udp_bound() && socket.local_addr.is_some() && socket.scope.matches_if(if_id)
        })
        .unwrap_or(false)
}

impl NetworkStack {
    fn multicast_topology_ready(&self) -> bool {
        !self.needs_interface_topology_revision(manager::current_interface_topology_revision_in(
            self.runtime,
        ))
    }

    /// The endpoint operation names just a group. Repeating it cannot
    /// silently migrate an existing membership when an Any route changes.
    pub(crate) fn join_multicast_group_on(
        &mut self,
        owner: SocketId,
        if_id: NetIfId,
        group: Ipv4Address,
        now: u64,
    ) -> bool {
        if !group.is_multicast()
            || !self.reconcile_multicast(now)
            || !live_owner(self.runtime, owner, if_id)
        {
            return false;
        }

        let mut count = 0;
        let mut link_groups = 0;
        for membership in &self.multicast {
            if membership.if_id == if_id {
                link_groups += 1;
            }
            if membership.owners.contains(&owner) {
                if membership.group == group {
                    return self
                        .interfaces
                        .get(&membership.if_id)
                        .is_some_and(|state| state.igmp.is_member(group));
                }
                count += 1;
            }
        }
        if count >= MAX_MULTICAST_GROUPS {
            return false;
        }
        let Some(state) = self.interfaces.get_mut(&if_id) else {
            return false;
        };
        // Reserving owner storage precedes any externally visible join.
        if let Some(membership) = self
            .multicast
            .iter_mut()
            .find(|m| m.if_id == if_id && m.group == group)
        {
            if membership.owners.try_reserve(1).is_err() || !state.igmp.is_member(group) {
                return false;
            }
            membership.owners.push(owner);
            return true;
        }

        // An admitted group still owns its slot while a restored link
        // retries a transient failure to rebuild its IGMP projection.
        if link_groups >= MAX_MULTICAST_GROUPS {
            return false;
        }
        let mut owners = Vec::new();
        if self.multicast.try_reserve(1).is_err()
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
        let Some((index, position)) =
            self.multicast
                .iter()
                .enumerate()
                .find_map(|(i, membership)| {
                    if membership.group != group {
                        return None;
                    }
                    membership
                        .owners
                        .iter()
                        .position(|id| *id == owner)
                        .map(|pos| (i, pos))
                })
        else {
            return false;
        };
        let membership = &mut self.multicast[index];
        membership.owners.swap_remove(position);
        if membership.owners.is_empty() {
            let retired = self.multicast.swap_remove(index);
            if let Some(state) = self.interfaces.get_mut(&retired.if_id) {
                let _ = state.igmp.leave_group(group);
            }
        }
        true
    }

    /// Reap closed owners before transmitting any reports. A temporary link
    /// loss suspends subscriptions; a fresh processor rejoins only live ones.
    pub(super) fn reconcile_multicast(&mut self, now: u64) -> bool {
        if !self.multicast_topology_ready() {
            return false;
        }
        self.update_time(now);
        for state in self.interfaces.values_mut() {
            state.igmp.update_time(now);
        }
        let runtime = self.runtime;
        self.multicast.retain_mut(|membership| {
            let if_id = membership.if_id;
            membership
                .owners
                .retain(|&id| live_owner(runtime, id, if_id));
            let Some(state) = self.interfaces.get_mut(&if_id) else {
                return !membership.owners.is_empty()
                    && !matches!(manager::get_interface_in(runtime, if_id), Ok(None));
            };
            if membership.owners.is_empty() {
                let _ = state.igmp.leave_group(membership.group);
                return false;
            }
            if !state.igmp.is_member(membership.group) {
                // Keep the admitted owners and retry a transient allocation
                // failure on the next bootstrap tick.
                let _ = state.igmp.join_group(membership.group);
            }
            true
        });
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

    #[test]
    fn multicast_last_owner_is_per_link_and_dropped_sockets_are_reaped() {
        let (mut stack, a, b) = fixture();
        let (_first, first) = bind(stack.runtime, InterfaceScope::Any, a, 5001);
        let (second_endpoint, second) = bind(stack.runtime, InterfaceScope::Pinned(a), a, 5002);
        let (_other, other) = bind(stack.runtime, InterfaceScope::Pinned(b), b, 5003);
        assert!(dispatch(&mut stack, first, Some(a)));
        assert!(dispatch(&mut stack, first, Some(b))); // repeat after route change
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
        assert!(!dispatch(&mut stack, first, None));
        assert!(stack.interfaces[&a].igmp.is_member(GROUP));
        assert!(reports(&mut stack, a).is_empty());
        // No CloseSocket command is dispatched by this fixture.
        drop(second_endpoint);
        assert!(stack.reconcile_multicast(stack.current_time()));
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
