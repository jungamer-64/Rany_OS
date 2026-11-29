// ============================================================================
// kernel/src/net/services/dns/tcp_constants.rs - DNS over TCP constants
// ============================================================================

use super::*;
use alloc::boxed::Box;

/// DNSクライアントを初期化
pub fn init_in(runtime: crate::net::runtime::NetRuntimeHandle, tick_rate: u64) {
    match super::shared_client_lock_in(runtime).lock() {
        Ok(mut clients) => {
            clients.get_or_insert_with(|| Box::leak(Box::new(DnsClient::new(runtime, tick_rate))));
        }
        Err(_) => log::error!("[NET] DNS Global lock poisoned (init) - initialization skipped"),
    }
}

/// IPv4 DNSサーバーを設定
pub fn set_ipv4_servers_in(
    runtime: crate::net::runtime::NetRuntimeHandle,
    servers: &[Ipv4Address],
) {
    match super::shared_client_lock_in(runtime).lock() {
        Ok(g) => {
            if let Some(client) = g.as_ref() {
                client.set_ipv4_servers(servers);
            }
        }
        Err(_) => {
            log::error!("[NET] DNS Global lock poisoned (set_ipv4_servers) - operation skipped")
        }
    }
}

/// IPv6 DNSサーバーを設定
pub fn set_ipv6_servers_in(
    runtime: crate::net::runtime::NetRuntimeHandle,
    servers: &[Ipv6Address],
) {
    match super::shared_client_lock_in(runtime).lock() {
        Ok(g) => {
            if let Some(client) = g.as_ref() {
                client.set_ipv6_servers(servers);
            }
        }
        Err(_) => {
            log::error!("[NET] DNS Global lock poisoned (set_ipv6_servers) - operation skipped")
        }
    }
}

/// 検索ドメインを設定
pub fn set_search_domains_in(
    runtime: crate::net::runtime::NetRuntimeHandle,
    domains: &[DnsNormalizedName],
) {
    match super::shared_client_lock_in(runtime).lock() {
        Ok(g) => {
            if let Some(client) = g.as_ref() {
                client.set_search_domains(domains);
            }
        }
        Err(_) => {
            log::error!("[NET] DNS Global lock poisoned (set_search_domains) - operation skipped")
        }
    }
}

/// IPv6 DNSサーバーを追加
pub fn add_ipv6_server_in(runtime: crate::net::runtime::NetRuntimeHandle, server: Ipv6Address) {
    match super::shared_client_lock_in(runtime).lock() {
        Ok(g) => {
            if let Some(client) = g.as_ref() {
                client.add_ipv6_server(server);
            }
        }
        Err(_) => {
            log::error!("[NET] DNS Global lock poisoned (add_ipv6_server) - operation skipped")
        }
    }
}

/// IPv4 DNSサーバーを追加
pub fn add_ipv4_server_in(runtime: crate::net::runtime::NetRuntimeHandle, server: Ipv4Address) {
    match super::shared_client_lock_in(runtime).lock() {
        Ok(g) => {
            if let Some(client) = g.as_ref() {
                client.add_ipv4_server(server);
            }
        }
        Err(_) => {
            log::error!("[NET] DNS Global lock poisoned (add_ipv4_server) - operation skipped")
        }
    }
}

/// 非同期でIPv4アドレスを解決
///
/// Names under `local.` are link-local and resolved only by mDNS
/// (RFC 6762 Section 3).
pub async fn resolve_ipv4_in(
    runtime: crate::net::runtime::NetRuntimeHandle,
    name: &str,
) -> Option<Ipv4Address> {
    if let Some(local) =
        DnsNormalizedName::parse_ascii(name).filter(|name| name.as_str().ends_with(".local"))
    {
        return crate::net::services::mdns::resolve_ipv4_in(runtime, &local).await;
    }

    let client = match super::shared_client_lock_in(runtime).lock() {
        Ok(g) => *g,
        Err(_) => None,
    }?;

    // 2. 非同期解決を実行
    client.resolve_ipv4(name).await
}

/// 非同期でIPv6アドレスを解決
pub async fn resolve_ipv6_in(
    runtime: crate::net::runtime::NetRuntimeHandle,
    name: &str,
) -> Option<Ipv6Address> {
    let client = match super::shared_client_lock_in(runtime).lock() {
        Ok(g) => *g,
        Err(_) => None,
    }?;

    client.resolve_ipv6(name).await
}

/// 非同期でTXTレコードを解決
pub async fn resolve_txt_in(
    runtime: crate::net::runtime::NetRuntimeHandle,
    name: &str,
) -> Option<Vec<alloc::string::String>> {
    let client = match super::shared_client_lock_in(runtime).lock() {
        Ok(g) => *g,
        Err(_) => None,
    }?;

    client.resolve_txt(name).await
}

/// 非同期でSRVレコードを解決
pub async fn resolve_srv_in(
    runtime: crate::net::runtime::NetRuntimeHandle,
    name: &str,
) -> Option<Vec<DnsSrvRecord>> {
    let client = match super::shared_client_lock_in(runtime).lock() {
        Ok(g) => *g,
        Err(_) => None,
    }?;

    client.resolve_srv(name).await
}

/// 非同期でMXレコードを解決
pub async fn resolve_mx_in(
    runtime: crate::net::runtime::NetRuntimeHandle,
    name: &str,
) -> Option<Vec<DnsMxRecord>> {
    let client = match super::shared_client_lock_in(runtime).lock() {
        Ok(g) => *g,
        Err(_) => None,
    }?;

    client.resolve_mx(name).await
}

/// 非同期でIPv4逆引き（PTR）を解決
pub async fn resolve_ptr_ipv4_in(
    runtime: crate::net::runtime::NetRuntimeHandle,
    ip: Ipv4Address,
) -> Option<alloc::string::String> {
    let client = match super::shared_client_lock_in(runtime).lock() {
        Ok(g) => *g,
        Err(_) => None,
    }?;

    client.resolve_ptr_ipv4(ip).await
}

/// 非同期でIPv6逆引き（PTR）を解決
pub async fn resolve_ptr_ipv6_in(
    runtime: crate::net::runtime::NetRuntimeHandle,
    ip: Ipv6Address,
) -> Option<alloc::string::String> {
    let client = match super::shared_client_lock_in(runtime).lock() {
        Ok(g) => *g,
        Err(_) => None,
    }?;

    client.resolve_ptr_ipv6(ip).await
}
