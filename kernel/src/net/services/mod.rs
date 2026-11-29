// ============================================================================
// kernel/src/net/services/mod.rs - アプリケーション層サービス
// ============================================================================
//! # アプリケーション層サービス
//!
//! DHCP, DNS, mDNS, NTP, HTTP のクライアント/サーバ実装。

pub mod dhcp;
pub mod dns;
pub mod http;
pub mod mdns;
pub mod ntp;

pub(super) fn initialize_for_runtime(runtime: crate::net::runtime::NetRuntimeHandle) {
    use crate::net::l3::ipv4::Ipv4Address;
    use crate::net::runtime::manager;

    let ipv4 = manager::primary_interface_in(runtime)
        .and_then(|if_id| manager::get_interface_in(runtime, if_id).ok().flatten())
        .and_then(|interface| interface.config)
        .map(|config| config.ipv4);
    dns::init_in(runtime, 1_000);
    if let Some(server) = ipv4.and_then(|config| config.dns) {
        dns::set_ipv4_servers_in(runtime, &[server]);
    }
    let local_ip = ipv4.map_or(Ipv4Address::ANY, |config| config.address);
    mdns::init_in(runtime, alloc::string::String::from("ranyos"), local_ip);
}

pub(crate) fn maintain_background_services(runtime: crate::net::runtime::NetRuntimeHandle) {
    if let Err(error) = dns::start_background_task(runtime) {
        log::warn!("[DNS] background task admission failed: {error:?}");
    }
    if let Err(error) = mdns::start_background_task(runtime) {
        log::warn!("[mDNS] background task admission failed: {error:?}");
    }
}
