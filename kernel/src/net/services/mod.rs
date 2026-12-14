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
    // Topology-owned settings are read from the current primary, never
    // seeded into the resolver's explicit overrides at boot.
    dns::init_in(runtime, 1_000);
    mdns::init_primary_in(runtime, alloc::string::String::from("ranyos"));
}

pub(crate) fn maintain_background_services(runtime: crate::net::runtime::NetRuntimeHandle) {
    if let Err(error) = dns::start_background_task(runtime) {
        log::warn!("[DNS] background task admission failed: {error:?}");
    }
    if let Err(error) = mdns::start_background_task(runtime) {
        log::warn!("[mDNS] background task admission failed: {error:?}");
    }
}
