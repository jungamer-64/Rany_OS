// ============================================================================
// kernel/src/net/runtime/command_handler/utility.rs - ランタイム / コマンドハンドラ / 補助処理
// ============================================================================
//! RuntimeCommandHandler Utility/Config/Firewall系メソッド

use crate::net::l2::ethernet::MacAddress;
use crate::net::l4::types::EndpointError;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::command::RuntimeCommand;
use crate::net::runtime::command_handler::common::{finish_command, with_stack};
use crate::net::runtime::command_handler::{EventHandleResult, RuntimeCommandHandler};
use crate::net::runtime::manager::NetIfId;

impl RuntimeCommandHandler {
    pub(super) fn handle_utility_event(
        &self,
        runtime: NetRuntimeHandle,
        event: RuntimeCommand,
        stack: Option<&mut crate::net::runtime::stack::NetworkStack>,
    ) -> EventHandleResult {
        match event {
            RuntimeCommand::Control(crate::net::runtime::command::ControlCommand::ArpProbe {
                if_id,
                target_ip,
                reply,
            }) => {
                let ip = crate::net::l3::ipv4::Ipv4Address::new(target_ip);
                finish_command(
                    reply,
                    stack.is_some_and(|stack| stack.send_arp_probe_on(if_id, ip)),
                )
            }
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::CheckArpConflict {
                    if_id,
                    target_ip,
                    reply,
                },
            ) => {
                let ip = crate::net::l3::ipv4::Ipv4Address::new(target_ip);
                finish_command(
                    reply,
                    stack.and_then(|stack| stack.has_resolved_arp_on(if_id, ip)),
                )
            }
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::GetPrimaryInterfaceConfig { reply },
            ) => {
                let result =
                    crate::net::api::config::primary_interface_config_from_runtime_in(runtime);
                finish_command(reply, result)
            }
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::GetInterfaceConfig { if_id, reply },
            ) => finish_command(
                reply,
                crate::net::api::config::get_interface_config_from_runtime_in(
                    runtime,
                    NetIfId(if_id),
                ),
            ),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::ListInterfaceConfigs { reply },
            ) => finish_command(
                reply,
                crate::net::api::config::list_interface_configs_from_runtime_in(runtime),
            ),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::GetInterfaceStats { if_id, reply },
            ) => finish_command(
                reply,
                crate::net::api::config::interface_stats_snapshot_with_stack_in(
                    runtime,
                    NetIfId(if_id),
                    stack.as_deref(),
                ),
            ),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::ListInterfaceStats { reply },
            ) => finish_command(
                reply,
                crate::net::api::config::list_interface_stats_with_stack_in(
                    runtime,
                    stack.as_deref(),
                ),
            ),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::ListInterfaces { reply },
            ) => finish_command(
                reply,
                crate::net::api::config::list_interfaces_from_runtime_in(runtime),
            ),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::GetNetworkSnapshot { reply },
            ) => finish_command(reply, crate::net::obs::snapshot_in(runtime)),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::GetNetworkRecentEvents {
                    limit,
                    reply,
                },
            ) => finish_command(
                reply,
                crate::net::obs::observability_in(runtime)
                    .trace()
                    .recent(limit),
            ),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::FirewallEnable { reply },
            ) => finish_command(reply, crate::net::security::firewall::enable_in(runtime)),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::FirewallDisable { reply },
            ) => finish_command(reply, crate::net::security::firewall::disable_in(runtime)),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::FirewallStatus { reply },
            ) => finish_command(
                reply,
                crate::net::api::firewall::firewall_status_text_in(runtime),
            ),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::FirewallListRules { reply },
            ) => finish_command(
                reply,
                crate::net::api::firewall::firewall_list_rules_text_in(runtime),
            ),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::FirewallStats { reply },
            ) => finish_command(
                reply,
                crate::net::api::firewall::firewall_stats_text_in(runtime),
            ),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::FirewallAddRule { rule, reply },
            ) => finish_command(
                reply,
                crate::net::security::firewall::add_rule_in(runtime, rule)
                    .map_err(alloc::string::String::from),
            ),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::FirewallRemoveRule { id, reply },
            ) => finish_command(
                reply,
                crate::net::security::firewall::remove_rule_in(runtime, id)
                    .map_err(alloc::string::String::from),
            ),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::FirewallClearRules { reply },
            ) => finish_command(
                reply,
                crate::net::security::firewall::clear_rules_in(runtime)
                    .map_err(alloc::string::String::from),
            ),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::FirewallSetDefaultPolicy {
                    direction,
                    action,
                    reply,
                },
            ) => finish_command(
                reply,
                crate::net::security::firewall::set_default_policy_in(runtime, direction, action)
                    .map_err(alloc::string::String::from),
            ),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::GetArpCache { reply },
            ) => {
                let entries: alloc::vec::Vec<_> = stack
                    .into_iter()
                    .flat_map(|stack| stack.arp_cache().into_iter())
                    .map(|(ip, mac)| crate::net::api::connections::ArpCacheEntry {
                        ip: *ip.as_bytes(),
                        mac: *mac.as_bytes(),
                        complete: true,
                    })
                    .collect();
                finish_command(reply, entries)
            }
            RuntimeCommand::Control(crate::net::runtime::command::ControlCommand::ArpInsert {
                if_id,
                ip,
                mac,
            }) => with_stack(stack, |stack| {
                let now = stack.current_time();
                let ipv4 = crate::net::l3::ipv4::Ipv4Address::new(ip);
                let mac_addr = MacAddress::new(mac);
                stack.arp_cache_insert_on(if_id, ipv4, mac_addr, now);
                EventHandleResult::Success
            }),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::NeighborResolvedV4 {
                    if_id,
                    link_epoch,
                    ip,
                    mac,
                },
            ) => with_stack(stack, |stack| {
                let now = stack.current_time();
                let ipv4 = crate::net::l3::ipv4::Ipv4Address::new(ip);
                let mac_addr = crate::net::l2::ethernet::MacAddress::new(mac);
                stack.apply_arp_resolution_on(if_id, link_epoch, ipv4, mac_addr, now);
                EventHandleResult::Success
            }),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::NeighborCacheV6 {
                    if_id,
                    link_epoch,
                    ip,
                    update,
                    observed_at,
                },
            ) => with_stack(stack, |stack| {
                stack.apply_ndp_peer_update(if_id, link_epoch, ip, update, observed_at);
                EventHandleResult::Success
            }),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::GetUdpEndpoints { reply },
            ) => finish_command(
                reply,
                crate::net::api::connections::udp_endpoint_infos_from_runtime_in(runtime),
            ),
            RuntimeCommand::Control(
                crate::net::runtime::command::ControlCommand::InterfaceTopologyDirty { revision },
            ) => with_stack(stack, |stack| {
                if !stack.needs_interface_topology_revision(revision) {
                    return EventHandleResult::Success;
                }

                if let Some(topology) =
                    crate::net::runtime::manager::try_interface_topology_in(runtime)
                {
                    stack.reconcile_interface_topology(topology);
                }
                EventHandleResult::Success
            }),
            _ => EventHandleResult::ProtocolError(EndpointError::InvalidStateTransition),
        }
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn arp_control_updates_expire_on_the_receiving_stacks_clock() {
    use crate::net::l3::ipv4::Ipv4Address;
    use crate::net::runtime::command::ControlCommand;
    use crate::net::runtime::manager::{self, LinkState, PrimaryPreference};
    use crate::net::runtime::stack::{NetworkConfig, NetworkStack};

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    manager::init_network_manager_in(runtime);
    let if_id =
        manager::register_interface_in(runtime, "arp-clock", PrimaryPreference::Auto).unwrap();
    let mut config = NetworkConfig::default();
    config.ipv4.address = Ipv4Address::new([192, 0, 2, 1]);
    manager::set_interface_config_in(runtime, if_id, config).unwrap();
    manager::set_interface_link_state_in(runtime, if_id, LinkState::Up).unwrap();
    let link_epoch = manager::operational_link_epoch_in(runtime, if_id).unwrap();
    let mut stack = NetworkStack::new_in(runtime);
    let handler = RuntimeCommandHandler::new();
    let manual = Ipv4Address::new([192, 0, 2, 2]);
    let learned = Ipv4Address::new([192, 0, 2, 3]);
    let mac = [2, 0, 0, 0, 0, 2];
    let inserted = 1_500_000;
    for (now, command) in [
        (
            inserted,
            ControlCommand::ArpInsert {
                if_id,
                ip: manual.octets(),
                mac,
            },
        ),
        (
            inserted + 1,
            ControlCommand::NeighborResolvedV4 {
                if_id,
                link_epoch,
                ip: learned.octets(),
                mac,
            },
        ),
    ] {
        stack.update_time(now);
        assert!(matches!(
            handler.dispatch(runtime, RuntimeCommand::Control(command), Some(&mut stack)),
            EventHandleResult::Success
        ));
    }

    // The cache retains an entry at exactly 20 minutes, not one ms later.
    let deadline = inserted + 20 * 60 * 1000;
    stack.update_time(deadline);
    for ip in [manual, learned] {
        assert_eq!(
            stack.arp_resolve_on(if_id, ip, stack.current_time()),
            Ok(Some(MacAddress::new(mac)))
        );
    }
    stack.update_time(deadline + 1);
    assert_eq!(stack.has_resolved_arp_on(if_id, manual), Some(false));
    assert_eq!(stack.has_resolved_arp_on(if_id, learned), Some(true));
    stack.update_time(deadline + 2);
    assert_eq!(stack.has_resolved_arp_on(if_id, learned), Some(false));
}
