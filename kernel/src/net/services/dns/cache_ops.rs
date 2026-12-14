// ============================================================================
// kernel/src/net/services/dns/cache_ops.rs - サービス / DNS / cache ops
// ============================================================================

use super::*;
use crate::net::runtime::manager;
use alloc::string::String;

fn dns_public_span_to_string(span: crate::net::payload::PayloadSpanRef<'_>) -> String {
    let mut out = String::with_capacity(span.total_len());
    for index in 0..span.total_len() {
        if let Some(byte) = span.byte_at(index) {
            out.push(byte as char);
        }
    }
    out
}

fn dns_name_view_to_string(payload: &PacketPayload, name: &DnsNameView) -> Option<String> {
    let mut out = String::with_capacity(name.text_len());
    for (index, label) in name.labels().iter().enumerate() {
        if index > 0 {
            out.push('.');
        }
        out.push_str(&dns_public_span_to_string(label.span(payload)?));
    }
    Some(out)
}

fn dns_txt_view_to_string(payload: &PacketPayload, txt: &DnsTxtView) -> Option<String> {
    let mut out = String::with_capacity(txt.text_len());
    for span in txt.spans() {
        out.push_str(&dns_public_span_to_string(span.span(payload)?));
    }
    Some(out)
}

enum CacheLookup<A> {
    Hit(A),
    Negative,
    Miss,
}

fn lookup_cached<A: Copy>(
    cache: &PoisonLock<DnsCache<A>>,
    policy: &ResolverPolicy,
    key: &DnsNormalizedName,
    current_tick: u64,
) -> CacheLookup<A> {
    let Ok(cache) = cache.lock() else {
        return CacheLookup::Miss;
    };
    match cache.lookup(policy, key, current_tick) {
        Some(DnsCachedAnswer::Positive(addresses)) => addresses
            .first()
            .copied()
            .map_or(CacheLookup::Miss, CacheLookup::Hit),
        Some(DnsCachedAnswer::Negative) => CacheLookup::Negative,
        None => CacheLookup::Miss,
    }
}

/// Owner name that the next answer record must carry.
enum ChainOwner<'a> {
    Query(&'a DnsNameOwned),
    Alias(&'a DnsNameView),
}

impl ChainOwner<'_> {
    fn owns(&self, payload: &PacketPayload, record: &DnsRecordMeta) -> bool {
        let ordering = match self {
            Self::Query(name) => compare_dns_name_view_to_owned(payload, &record.name, name),
            Self::Alias(alias) => {
                compare_dns_name_ranges(payload, record.name.labels(), payload, alias.labels())
            }
        };
        ordering == CmpOrdering::Equal
    }
}

/// Addresses of `qtype` reached from the query name through at most
/// [`DNS_MAX_CNAME_DEPTH`] CNAME records (RFC 1034 Section 3.6.2), with the
/// smallest TTL along the chain.
fn chain_addresses<A>(
    response: &DnsResponseView,
    query: &DnsNameOwned,
    qtype: DnsQueryType,
    select: &impl Fn(&DnsRecordData) -> Option<A>,
) -> (Vec<A>, u32) {
    let payload = &response.payload;
    let answers = || {
        response
            .records
            .iter()
            .filter(|record| record.rclass == DnsRecordClass::Known(DnsQueryClass::IN))
    };
    let mut owner = ChainOwner::Query(query);
    let mut ttl = u32::MAX;
    let mut addresses = Vec::new();
    for _ in 0..=DNS_MAX_CNAME_DEPTH {
        for record in
            answers().filter(|record| record.rtype.is(qtype) && owner.owns(payload, record))
        {
            if let Some(address) = select(&record.data) {
                if addresses.try_reserve(1).is_err() {
                    break;
                }
                addresses.push(address);
                ttl = ttl.min(record.ttl);
            }
        }
        if !addresses.is_empty() {
            return (addresses, ttl);
        }
        let alias = answers().find_map(|record| match &record.data {
            DnsRecordData::Name(target)
                if record.rtype.is(DnsQueryType::CNAME) && owner.owns(payload, record) =>
            {
                Some((target, record.ttl))
            }
            _ => None,
        });
        let Some((target, alias_ttl)) = alias else {
            break;
        };
        ttl = ttl.min(alias_ttl);
        owner = ChainOwner::Alias(target);
    }
    (addresses, ttl)
}

/// Only cache addresses here. A missing chain is not evidence of NODATA;
/// negative admission needs the matching response's authority section.
fn admit_answer<A: Copy>(
    cache: &PoisonLock<DnsCache<A>>,
    policy: &ResolverPolicy,
    key: DnsNormalizedName,
    query: &DnsNameOwned,
    qtype: DnsQueryType,
    response: &DnsResponseView,
    select: impl Fn(&DnsRecordData) -> Option<A>,
    client: &DnsClient,
) -> Option<A> {
    let (addresses, ttl) = chain_addresses(response, query, qtype, &select);
    let current_tick = crate::task::current_tick();
    if !client.policy_is_current(policy, current_tick) {
        return None;
    }
    let first = addresses.first().copied()?;
    if let Ok(mut cache) = cache.lock() {
        cache.insert(
            policy,
            key,
            DnsCachedAnswer::Positive(addresses),
            ttl,
            current_tick,
        );
    }
    Some(first)
}

impl DnsClient {
    async fn resolve_address<A: Copy>(
        &self,
        name_text: &str,
        policy: &ResolverPolicy,
        qtype: DnsQueryType,
        cache: &PoisonLock<DnsCache<A>>,
        select: impl Fn(&DnsRecordData) -> Option<A>,
    ) -> Option<A> {
        let current_tick = crate::task::current_tick();
        let name = self.query_name(name_text).ok()?;
        let key = DnsNormalizedName::from_name(&name)?;
        let cached = lookup_cached(cache, policy, &key, current_tick);
        if !matches!(cached, CacheLookup::Miss)
            && !self.policy_is_current(policy, crate::task::current_tick())
        {
            return None;
        }
        match cached {
            CacheLookup::Hit(address) => {
                self.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some(address);
            }
            CacheLookup::Negative => {
                self.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            CacheLookup::Miss => {
                self.stats.cache_misses.fetch_add(1, Ordering::Relaxed);
            }
        }

        let query = self.query_name(name_text).ok()?;
        let response = self
            .query_servers_with_failover(policy, name, qtype)
            .await
            .ok()?;
        admit_answer(cache, policy, key, &query, qtype, &response, select, self)
    }

    /// Resolves a single-label `name` under each search domain in order,
    /// then `name` as given (RFC 1536 Section 6 limits the search list to
    /// single-label names).
    async fn resolve_searched<A: Copy>(
        &self,
        name: &str,
        qtype: DnsQueryType,
        cache: &PoisonLock<DnsCache<A>>,
        select: impl Fn(&DnsRecordData) -> Option<A> + Copy,
    ) -> Option<A> {
        // Keep suffixes and DHCP servers on the same link across awaits.
        let policy = self.resolver_policy()?;
        let trimmed = name.strip_suffix('.').unwrap_or(name);
        if !trimmed.is_empty() && !name.ends_with('.') && !trimmed.contains('.') {
            for domain in &policy.domains {
                if !self.policy_is_current(&policy, crate::task::current_tick()) {
                    return None;
                }
                let candidate = alloc::format!("{}.{}", trimmed, domain.as_str());
                if let Some(address) = self
                    .resolve_address(&candidate, &policy, qtype, cache, select)
                    .await
                {
                    return Some(address);
                }
            }
        }
        if !policy.domains.is_empty()
            && !self.policy_is_current(&policy, crate::task::current_tick())
        {
            return None;
        }
        self.resolve_address(name, &policy, qtype, cache, select)
            .await
    }

    pub async fn resolve_ipv4(&self, name: &str) -> Option<Ipv4Address> {
        self.resolve_searched(name, DnsQueryType::A, &self.ipv4_cache, |data| match data {
            DnsRecordData::A(addr) => Some(*addr),
            _ => None,
        })
        .await
    }

    pub async fn resolve_ipv6(&self, name: &str) -> Option<Ipv6Address> {
        self.resolve_searched(
            name,
            DnsQueryType::AAAA,
            &self.ipv6_cache,
            |data| match data {
                DnsRecordData::AAAA(addr) => Some(*addr),
                _ => None,
            },
        )
        .await
    }

    pub async fn resolve_txt(&self, name: &str) -> Option<Vec<String>> {
        let name = self.query_name(name).ok()?;
        let response = self
            .query_internal_name(name, DnsQueryType::TXT)
            .await
            .ok()?;
        let payload = &response.payload;
        let records = response
            .records
            .iter()
            .filter_map(|record| match &record.data {
                DnsRecordData::TXT(value) => dns_txt_view_to_string(payload, value),
                _ => None,
            })
            .collect::<Vec<_>>();
        (!records.is_empty()).then_some(records)
    }

    pub async fn resolve_srv(&self, name: &str) -> Option<Vec<DnsSrvRecord>> {
        let name = self.query_name(name).ok()?;
        let response = self
            .query_internal_name(name, DnsQueryType::SRV)
            .await
            .ok()?;
        let payload = &response.payload;
        let records = response
            .records
            .iter()
            .filter_map(|record| match &record.data {
                DnsRecordData::SRV {
                    priority,
                    weight,
                    port,
                    target,
                } => Some(DnsSrvRecord {
                    priority: *priority,
                    weight: *weight,
                    port: *port,
                    target: dns_name_view_to_string(payload, target)?,
                }),
                _ => None,
            })
            .collect::<Vec<_>>();
        (!records.is_empty()).then_some(records)
    }

    pub async fn resolve_mx(&self, name: &str) -> Option<Vec<DnsMxRecord>> {
        let name = self.query_name(name).ok()?;
        let response = self
            .query_internal_name(name, DnsQueryType::MX)
            .await
            .ok()?;
        let payload = &response.payload;
        let records = response
            .records
            .iter()
            .filter_map(|record| match &record.data {
                DnsRecordData::MX(preference, exchange) => Some(DnsMxRecord {
                    preference: *preference,
                    exchange: dns_name_view_to_string(payload, exchange)?,
                }),
                _ => None,
            })
            .collect::<Vec<_>>();
        (!records.is_empty()).then_some(records)
    }

    pub async fn resolve_ptr_ipv4(&self, ip: Ipv4Address) -> Option<String> {
        let octets = ip.octets();
        let query = alloc::format!(
            "{}.{}.{}.{}.in-addr.arpa",
            octets[3],
            octets[2],
            octets[1],
            octets[0]
        );
        let name = self.query_name(&query).ok()?;
        let response = self
            .query_internal_name(name, DnsQueryType::PTR)
            .await
            .ok()?;
        let payload = &response.payload;
        response
            .records
            .iter()
            .find_map(|record| match &record.data {
                DnsRecordData::Name(name) => dns_name_view_to_string(payload, name),
                _ => None,
            })
    }

    pub async fn resolve_ptr_ipv6(&self, ip: Ipv6Address) -> Option<String> {
        let octets = ip.octets();
        let mut query = alloc::string::String::new();
        for byte in octets.iter().rev() {
            use alloc::fmt::Write as _;
            let _ = write!(query, "{:x}.{:x}.", byte & 0x0f, byte >> 4);
        }
        query.push_str("ip6.arpa");
        let name = self.query_name(&query).ok()?;
        let response = self
            .query_internal_name(name, DnsQueryType::PTR)
            .await
            .ok()?;
        let payload = &response.payload;
        response
            .records
            .iter()
            .find_map(|record| match &record.data {
                DnsRecordData::Name(name) => dns_name_view_to_string(payload, name),
                _ => None,
            })
    }

    /// DNSクライアントのメインループ（非同期）
    ///
    /// キャッシュの定期的なクリーンアップなどを行います。
    pub async fn run(&self) -> Result<(), &'static str> {
        let cpu = crate::cpu::CurrentCpu::acquire()
            .map(|current| current.id())
            .ok_or("DNS service requires a CPU-local execution context")?;
        log::info!("[NET] DNS client task started on CPU {}", cpu);
        log::info!("[NET][boot] DNS client task stage: registering first cleanup timer");

        // LOOP_PROOF: mode=event; reason=The DNS service awaits its five-second cleanup timer on each iteration and returns when timer admission fails.;
        loop {
            crate::task::sleep_ms(5000)
                .await
                .map_err(|_| "DNS cleanup timer failed")?;

            let now = crate::task::current_tick();
            if let Ok(mut cache) = self.ipv4_cache.lock() {
                cache.cleanup(now);
            }
            if let Ok(mut cache) = self.ipv6_cache.lock() {
                cache.cleanup(now);
            }
        }
    }

    /// IPv4 DNSサーバーを追加
    pub fn add_ipv4_server(&self, server: Ipv4Address) {
        let Ok(_selection) = self.policy_selection.lock() else {
            return;
        };
        match self.ipv4_servers.lock() {
            Ok(mut servers) => {
                if !servers.contains(&server) && servers.len() < DNS_MAX_SERVERS {
                    servers.push(server);
                }
            }
            Err(_) => log::error!(
                "[NET] DNS IPv4 Servers lock poisoned (add_ipv4_server) - operation skipped"
            ),
        }
    }

    /// IPv6 DNSサーバーを追加
    pub fn add_ipv6_server(&self, server: Ipv6Address) {
        let Ok(_selection) = self.policy_selection.lock() else {
            return;
        };
        match self.ipv6_servers.lock() {
            Ok(mut servers) => {
                if !servers.contains(&server) && servers.len() < DNS_MAX_SERVERS {
                    servers.push(server);
                }
            }
            Err(_) => log::error!(
                "[NET] DNS IPv6 Servers lock poisoned (add_ipv6_server) - operation skipped"
            ),
        }
    }

    pub(super) fn search_domains_snapshot(
        primary: Option<&manager::PrimaryServices>,
    ) -> Vec<DnsNormalizedName> {
        let mut domains = Vec::new();
        if let Some(link) = primary {
            // DHCPv6 supplies an ordered list. Append the DHCPv4 domain if distinct.
            if let Some(lease) = &link.v6 {
                domains.extend(lease.domains.iter().cloned());
            }
            if let Some(lease) = &link.v4
                && let Some(domain) = lease.domains.first()
                && domains.len() < DNS_MAX_SEARCH_DOMAINS
                && !domains.contains(domain)
            {
                domains.push(domain.clone());
            }
        }
        domains
    }

    pub(crate) fn ipv4_servers_snapshot(&self) -> Vec<Ipv4Address> {
        let mut servers = self.configured_ipv4_servers();
        if servers.is_empty()
            && let Some(link) =
                manager::primary_services_in(self.runtime, crate::task::current_tick())
        {
            servers.extend_from_slice(link.servers_v4());
        }
        servers
    }

    pub(crate) fn ipv6_servers_snapshot(&self) -> Vec<Ipv6Address> {
        let mut servers = self.configured_ipv6_servers();
        if servers.is_empty()
            && let Some(link) =
                manager::primary_services_in(self.runtime, crate::task::current_tick())
        {
            servers.extend_from_slice(link.servers_v6());
        }
        servers
    }

    pub(super) fn configured_ipv4_servers(&self) -> Vec<Ipv4Address> {
        match self.ipv4_servers.lock() {
            Ok(servers) => servers.iter().take(DNS_MAX_SERVERS).copied().collect(),
            Err(_) => {
                log::error!("[NET] DNS IPv4 Servers lock poisoned - no servers available");
                Vec::new()
            }
        }
    }

    pub(super) fn configured_ipv6_servers(&self) -> Vec<Ipv6Address> {
        match self.ipv6_servers.lock() {
            Ok(servers) => servers.iter().take(DNS_MAX_SERVERS).copied().collect(),
            Err(_) => {
                log::error!("[NET] DNS IPv6 Servers lock poisoned - no servers available");
                Vec::new()
            }
        }
    }

    /// NXDOMAIN covers the name; NODATA covers only the queried type (RFC 2308 §5).
    pub(super) fn cache_negative_response_for_name(
        &self,
        question: &super::parser::DnsQuestion<'_>,
        rcode: DnsResponseCode,
        ttl: u32,
        current_tick: u64,
    ) {
        let policy = question.policy;
        let nxdomain = rcode == DnsResponseCode::NameError;
        if (!nxdomain && rcode != DnsResponseCode::NoError)
            || !self.policy_is_current(policy, current_tick)
        {
            return;
        }
        let Some(key) = DnsNormalizedName::from_name(question.name) else {
            return;
        };
        if (nxdomain || question.kind == DnsQueryType::A)
            && let Ok(mut cache) = self.ipv4_cache.lock()
        {
            cache.insert(
                policy,
                key.clone(),
                DnsCachedAnswer::Negative,
                ttl,
                current_tick,
            );
        }
        if (nxdomain || question.kind == DnsQueryType::AAAA)
            && let Ok(mut cache) = self.ipv6_cache.lock()
        {
            cache.insert(policy, key, DnsCachedAnswer::Negative, ttl, current_tick);
        }
    }

    /// 統計情報を取得
    pub fn stats(&self) -> &DnsStats {
        &self.stats
    }

    /// Number of live cache entries per address family `(A, AAAA)`.
    pub fn cache_len(&self) -> (usize, usize) {
        let now = crate::task::current_tick();
        let Some(policy) = self.sample_policy(now) else {
            return (0, 0);
        };
        let v4 = self
            .ipv4_cache
            .lock()
            .map_or(0, |cache| cache.live_len(&policy, now));
        let v6 = self
            .ipv6_cache
            .lock()
            .map_or(0, |cache| cache.live_len(&policy, now));
        (v4, v6)
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn positive_rr_ttl_controls_caching_without_losing_the_address() {
    use super::parser::{DnsQuestion, DnsReply};
    use crate::net::l4::test_support::packet_fixture_with_data;

    let payload = |data: &[u8]| PacketPayload::try_single(packet_fixture_with_data(data)).unwrap();
    let data = payload(b"host");
    let name = DnsNameOwned {
        labels: alloc::vec![PayloadRange::checked(&data, 0, 4).unwrap()],
        payload: data,
    };
    let client = DnsClient::new(crate::net::runtime::context::tests::runtime_fixture(), 1000);
    let policy = client.resolver_policy().unwrap();
    let question = DnsQuestion {
        id: 0x0123,
        name: &name,
        kind: DnsQueryType::A,
        policy: &policy,
    };
    for (wire_ttl, expected) in [
        (0x7fff_ffffu32, 0x7fff_ffff),
        (0x8000_0001, 0),
        (60, 60),
        (0, 0),
    ] {
        let mut reply =
            b"\x01\x23\x81\x80\0\x01\0\x01\0\0\0\0\x04host\0\0\x01\0\x01\xc0\x0c\0\x01\0\x01"
                .to_vec();
        reply.extend_from_slice(&wire_ttl.to_be_bytes());
        reply.extend_from_slice(&[0, 4, 192, 0, 2, 1]);
        let DnsReply::Answer(Ok(response)) = client.parse_reply(payload(&reply), &question) else {
            panic!("matching A response");
        };
        assert_eq!(response.records[0].ttl, expected);
        let address = admit_answer(
            &client.ipv4_cache,
            &policy,
            DnsNormalizedName::from_name(&name).unwrap(),
            &name,
            question.kind,
            &response,
            |data| match data {
                DnsRecordData::A(ip) => Some(*ip),
                _ => None,
            },
            &client,
        );
        assert_eq!(address, Some(Ipv4Address::new([192, 0, 2, 1])));
        assert_eq!(client.cache_len(), (usize::from(expected != 0), 0));
    }
}
