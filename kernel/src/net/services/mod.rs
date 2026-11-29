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

pub(crate) fn maintain_background_services(runtime: crate::net::runtime::NetRuntimeHandle) {
    if let Err(error) = dns::start_background_task(runtime) {
        log::warn!("[DNS] background task admission failed: {error:?}");
    }
    if let Err(error) = mdns::start_background_task(runtime) {
        log::warn!("[mDNS] background task admission failed: {error:?}");
    }
}
