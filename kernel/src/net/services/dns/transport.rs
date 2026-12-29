// ============================================================================
// kernel/src/net/services/dns/transport.rs - サービス / DNS / transport
// ============================================================================

use super::*;
use crate::net::runtime::manager;
use crate::net::types::InterfaceScope;

impl DnsServerAddr {
    pub(super) fn scope(self) -> InterfaceScope {
        match self {
            Self::PrimaryV4 { if_id, .. }
            | Self::PrimaryV6 { if_id, .. }
            | Self::AdvertisedV6 { if_id, .. } => InterfaceScope::Pinned(if_id),
            Self::V4(_) | Self::ConfiguredV6(_) => InterfaceScope::Any,
        }
    }

    pub(super) fn is_live(self, runtime: NetRuntimeHandle) -> bool {
        match self {
            Self::PrimaryV4 { address, if_id } => {
                manager::primary_services_in(runtime, crate::task::current_tick())
                    .is_some_and(|link| link.if_id == if_id && link.servers_v4().contains(&address))
            }
            Self::PrimaryV6 { address, if_id } => {
                manager::primary_services_in(runtime, crate::task::current_tick())
                    .is_some_and(|link| link.if_id == if_id && link.servers_v6().contains(&address))
            }
            Self::AdvertisedV6 { address, if_id } => {
                manager::rdnss_server_live_in(runtime, if_id, address, crate::task::current_tick())
            }
            Self::V4(_) | Self::ConfiguredV6(_) => true,
        }
    }
}

impl DnsClient {
    /// Explicit servers take precedence per family. Automatic choices are
    /// pinned to their owner for every UDP retry and TCP fallback.
    pub(super) fn resolver_servers(
        &self,
        primary: Option<&manager::PrimaryServices>,
        now: u64,
    ) -> Vec<DnsServerAddr> {
        let v4 = self.configured_ipv4_servers();
        let v6 = self.configured_ipv6_servers();
        let mut servers = Vec::new();
        if let Some(link) = primary.filter(|_| v4.is_empty()) {
            servers.extend(
                link.servers_v4()
                    .iter()
                    .map(|&address| DnsServerAddr::PrimaryV4 {
                        address,
                        if_id: link.if_id,
                    }),
            );
        } else {
            servers.extend(v4.into_iter().map(DnsServerAddr::V4));
        }
        if let Some(link) = primary.filter(|_| v6.is_empty()) {
            servers.extend(
                link.servers_v6()
                    .iter()
                    .map(|&address| DnsServerAddr::PrimaryV6 {
                        address,
                        if_id: link.if_id,
                    }),
            );
        } else {
            servers.extend(v6.into_iter().map(DnsServerAddr::ConfiguredV6));
        }
        // Preserve the existing fallback across operational links, preferring
        // the primary advertisement without losing the link-local zone.
        if let Ok(advertised) = manager::rdnss_servers_in(self.runtime, now) {
            let preferred = primary.map(|link| link.if_id);
            for on_primary in [true, false] {
                for &(if_id, address) in &advertised {
                    if (Some(if_id) == preferred) == on_primary {
                        servers.push(DnsServerAddr::AdvertisedV6 { address, if_id });
                    }
                }
            }
        }
        servers
    }

    pub(super) fn sample_policy(&self, now: u64) -> Option<ResolverPolicy> {
        let revision = manager::dns_revision_in(self.runtime);
        let primary = manager::primary_services_in(self.runtime, now);
        let policy = ResolverPolicy {
            revision,
            servers: self.resolver_servers(primary.as_ref(), now),
            domains: Self::search_domains_snapshot(primary.as_ref()),
        };
        // Do not publish a mixed view if topology changed between the
        // primary and advertised-server reads.
        (revision == manager::dns_revision_in(self.runtime)).then_some(policy)
    }

    pub(super) fn resolver_policy(&self) -> Option<Arc<ResolverPolicy>> {
        // Serialize *before* reading the clock and topology. Otherwise a
        // suspended reader can rotate both caches back to an older view.
        // Manager and manual locks are released before taking cache locks.
        let _selection = self.policy_selection.lock().ok()?;
        let policy = Arc::new(self.sample_policy(crate::task::current_tick())?);
        if let Ok(mut cache) = self.ipv4_cache.lock() {
            cache.select_policy(&policy);
        }
        if let Ok(mut cache) = self.ipv6_cache.lock() {
            cache.select_policy(&policy);
        }
        Some(policy)
    }

    pub(super) fn policy_is_current(&self, policy: &ResolverPolicy, now: u64) -> bool {
        self.sample_policy(now).as_ref() == Some(policy)
    }

    pub(super) async fn query_internal_name(
        &self,
        name: DnsNameOwned,
        qtype: DnsQueryType,
    ) -> Result<DnsResponseView, &'static str> {
        let policy = self.resolver_policy().ok_or("DNS settings changed")?;
        self.query_servers_with_failover(&policy, name, qtype).await
    }

    fn bind_udp_socket(
        &self,
        scope: InterfaceScope,
    ) -> Result<crate::net::l4::udp::UdpEndpoint, &'static str> {
        crate::net::l4::udp::UdpEndpoint::bind_in(self.runtime, scope, 0, None)
            .map_err(|_| "Failed to bind UDP")
    }

    pub(super) async fn query_servers_with_failover(
        &self,
        policy: &ResolverPolicy,
        name: DnsNameOwned,
        qtype: DnsQueryType,
    ) -> Result<DnsResponseView, &'static str> {
        if policy.servers.is_empty() {
            return Err("No DNS server configured");
        }
        let mut last_error = "DNS query timed out";
        let mut retained_name = name;

        for &server in &policy.servers {
            let socket = match self.bind_udp_socket(server.scope()) {
                Ok(socket) => socket,
                Err(error) => {
                    last_error = error;
                    continue;
                }
            };
            match self
                .query_single_server(&socket, server, retained_name, qtype, policy)
                .await
            {
                Ok(response) if self.policy_is_current(policy, crate::task::current_tick()) => {
                    return Ok(response);
                }
                Ok(_) => return Err("DNS settings changed"),
                Err((name, err)) => {
                    retained_name = name;
                    last_error = err;
                }
            }
        }
        Err(last_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::l3::ipv4::Ipv4Config;
    use crate::net::l3::ipv6::{Ipv6Config, address_state::AddressLifetimes};
    use crate::net::l3::ndp::NdpOption;
    use crate::net::runtime::manager::{self as m, NetIfId};
    use crate::net::runtime::stack::NetworkConfig;

    fn add(runtime: NetRuntimeHandle, name: &'static str, ipv4: Ipv4Config) -> NetIfId {
        let id = m::register_interface_in(runtime, name, m::PrimaryPreference::Auto).unwrap();
        let config = NetworkConfig {
            ipv4,
            ipv6: Some(Ipv6Config::default()),
            ..NetworkConfig::default()
        };
        m::set_interface_config_in(runtime, id, config).unwrap();
        m::set_interface_link_state_in(runtime, id, m::LinkState::Up).unwrap();
        id
    }

    #[test]
    fn dns_cache_rejects_late_answers_after_primary_aba_and_override() {
        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        m::init_network_manager_in(runtime);
        let client = DnsClient::new(runtime, 1000);
        let ip = Ipv4Address::new([192, 0, 2, 1]);
        let config = Ipv4Config {
            dns: Some(ip),
            ..Ipv4Config::default()
        };
        let a = add(runtime, "first", config);
        let b = add(runtime, "second", config);
        let name = DnsNormalizedName::parse_ascii("host.test").unwrap();
        let old = client.resolver_policy().unwrap();
        {
            let mut cache = client
                .ipv4_cache
                .lock()
                .unwrap_or_else(|_| panic!("DNS cache lock poisoned"));
            cache.insert(
                &old,
                name.clone(),
                DnsCachedAnswer::Positive(alloc::vec![ip]),
                1,
                100,
            );
            assert!(matches!(
                cache.lookup(&old, &name, 1099),
                Some(DnsCachedAnswer::Positive(_))
            ));
            assert!(cache.lookup(&old, &name, 1100).is_none());
        }
        client
            .ipv6_cache
            .lock()
            .unwrap_or_else(|_| panic!("DNS cache lock poisoned"))
            .insert(&old, name.clone(), DnsCachedAnswer::Negative, 60, 100);
        m::set_primary_interface_in(runtime, b).unwrap();
        m::set_primary_interface_in(runtime, a).unwrap();
        let new = client.resolver_policy().unwrap();
        assert_eq!(old.servers, new.servers);
        assert!(!client.policy_is_current(&old, 101));
        assert!(
            client
                .ipv6_cache
                .lock()
                .unwrap_or_else(|_| panic!("DNS cache lock poisoned"))
                .lookup(&new, &name, 101)
                .is_none()
        );
        {
            let mut cache = client
                .ipv4_cache
                .lock()
                .unwrap_or_else(|_| panic!("DNS cache lock poisoned"));
            assert!(cache.lookup(&new, &name, 101).is_none());
            cache.insert(&new, name.clone(), DnsCachedAnswer::Negative, 60, 101);
            for ttl in [0, 60] {
                cache.insert(
                    &old,
                    name.clone(),
                    DnsCachedAnswer::Positive(alloc::vec![ip]),
                    ttl,
                    102,
                );
            }
            assert!(matches!(
                cache.lookup(&new, &name, 102),
                Some(DnsCachedAnswer::Negative)
            ));
        }
        client.add_ipv4_server(ip);
        let manual = client.resolver_policy().unwrap();
        assert_ne!(new.servers, manual.servers);
        assert!(
            client
                .ipv4_cache
                .lock()
                .unwrap_or_else(|_| panic!("DNS cache lock poisoned"))
                .lookup(&manual, &name, 103)
                .is_none()
        );
    }

    #[test]
    fn dns_policy_tracks_secondary_rdnss_expiry_and_link_reuse() {
        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        m::init_network_manager_in(runtime);
        let client = DnsClient::new(runtime, 1000);
        let _primary = add(runtime, "first", Ipv4Config::default());
        let second = add(runtime, "second", Ipv4Config::default());
        let server = Ipv6Address::from_eui64(&[2, 1, 2, 3, 4, 5]);
        let router = Ipv6Address::from_eui64(&[4, 1, 2, 3, 4, 5]);
        let announce = |now| {
            m::learn_ipv6_ra_in(
                runtime,
                second,
                router,
                0,
                &[NdpOption::RecursiveDnsServer {
                    lifetime: 1,
                    servers: alloc::vec![server],
                }],
                now,
            )
            .unwrap()
        };
        announce(100);
        let old = client.sample_policy(100).unwrap();
        announce(200);
        assert!(client.policy_is_current(&old, 1199));
        assert!(!client.policy_is_current(&old, 1200));
        announce(1300);
        let revived = client.sample_policy(1300).unwrap();
        assert_ne!(old, revived);
        m::set_interface_link_state_in(runtime, second, m::LinkState::Down).unwrap();
        m::set_interface_link_state_in(runtime, second, m::LinkState::Up).unwrap();
        announce(1400);
        assert!(!client.policy_is_current(&revived, 1400));
    }

    #[test]
    fn primary_dns_tracks_renewal_withdrawal_and_manual_overrides() {
        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        m::init_network_manager_in(runtime);
        let ip = |n| Ipv4Address::new([192, 0, 2, n]);
        let config = |n| Ipv4Config {
            address: ip(n),
            dns: Some(ip(n + 1)),
            ..Ipv4Config::default()
        };
        let a = add(runtime, "static", config(2));
        let b = add(runtime, "leased", Ipv4Config::default());
        crate::net::services::initialize_for_runtime(runtime);
        let client = shared_client_in(runtime).unwrap();
        let name = |text| DnsNormalizedName::parse_ascii(text).unwrap();
        let search =
            || DnsClient::search_domains_snapshot(m::primary_services_in(runtime, 0).as_ref());
        m::apply_dhcp_ipv4_in(
            runtime,
            b,
            config(8),
            &[ip(9), ip(10)],
            Some(name("b.test")),
        )
        .unwrap();
        assert_eq!(client.ipv4_servers_snapshot(), [ip(3)]);
        assert!(search().is_empty());
        m::set_primary_interface_in(runtime, b).unwrap();
        assert_eq!(client.ipv4_servers_snapshot(), [ip(9), ip(10)]);
        assert_eq!(search(), [name("b.test")]);
        let server = client.resolver_servers(m::primary_services_in(runtime, 0).as_ref(), 0)[0];
        assert_eq!(server.scope(), InterfaceScope::Pinned(b));
        m::apply_dhcp_ipv4_in(runtime, a, config(4), &[ip(5)], Some(name("a.test"))).unwrap();
        m::withdraw_dhcp_ipv4_in(runtime, a, ip(4)).unwrap();
        assert_eq!(client.ipv4_servers_snapshot(), [ip(9), ip(10)]);
        m::apply_dhcp_ipv4_in(
            runtime,
            b,
            Ipv4Config {
                address: ip(8),
                ..Ipv4Config::default()
            },
            &[],
            None,
        )
        .unwrap();
        assert!(client.ipv4_servers_snapshot().is_empty());
        assert!(search().is_empty());
        assert!(!server.is_live(runtime));
        m::unregister_interface_in(runtime, b).unwrap();
        assert_eq!(client.ipv4_servers_snapshot(), [ip(3)]);
        add_ipv4_server_in(runtime, ip(53));
        m::apply_dhcp_ipv4_in(runtime, a, config(6), &[ip(7)], Some(name("auto.test"))).unwrap();
        assert_eq!(client.ipv4_servers_snapshot(), [ip(53)]);
        assert_eq!(search(), [name("auto.test")]);
        m::unregister_interface_in(runtime, a).unwrap();
        assert_eq!(client.ipv4_servers_snapshot(), [ip(53)]);
    }

    #[test]
    fn primary_dhcpv6_expires_and_rdnss_keeps_link_local_scope() {
        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        m::init_network_manager_in(runtime);
        let a = add(runtime, "first", Ipv4Config::default());
        let b = add(runtime, "second", Ipv4Config::default());
        let client = DnsClient::new(runtime, 1000);
        let server = Ipv6Address::from_eui64(&[2, 1, 2, 3, 4, 5]);
        let router = Ipv6Address::from_eui64(&[4, 1, 2, 3, 4, 5]);
        let option = |lifetime| NdpOption::RecursiveDnsServer {
            lifetime,
            servers: alloc::vec![server],
        };
        for id in [a, b] {
            m::learn_ipv6_ra_in(runtime, id, router, 0, &[option(60)], 100).unwrap();
        }
        let domain = DnsNormalizedName::parse_ascii("leased.test").unwrap();
        let address = Ipv6Address::new([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        m::stage_dhcp_ipv6_in(
            runtime,
            m::DhcpV6Assignment::Initial {
                if_id: b,
                link_epoch: m::operational_link_epoch_in(runtime, b).unwrap(),
            },
            address,
            AddressLifetimes {
                preferred_until: 900,
                valid_until: 1000,
            },
            100,
            &[server],
            core::slice::from_ref(&domain),
        )
        .unwrap();
        let servers =
            |now| client.resolver_servers(m::primary_services_in(runtime, now).as_ref(), now);
        let search =
            |now| DnsClient::search_domains_snapshot(m::primary_services_in(runtime, now).as_ref());
        assert!(search(100).is_empty());
        m::set_primary_interface_in(runtime, b).unwrap();
        assert_eq!(search(999), [domain]);
        let ra = |if_id| DnsServerAddr::AdvertisedV6 {
            address: server,
            if_id,
        };
        assert_eq!(
            servers(999),
            [
                DnsServerAddr::PrimaryV6 {
                    address: server,
                    if_id: b
                },
                ra(b),
                ra(a)
            ]
        );
        assert_eq!(servers(1000), [ra(b), ra(a)]);
        assert!(search(1000).is_empty());
        m::learn_ipv6_ra_in(runtime, b, router, 0, &[option(0)], 1001).unwrap();
        assert_eq!(servers(1001), [ra(a)]);
        m::set_interface_link_state_in(runtime, a, m::LinkState::Down).unwrap();
        assert!(servers(1002).is_empty());
    }
}
