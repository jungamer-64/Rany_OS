// ============================================================================
// kernel/src/net/services/http/server/router.rs - サービス / HTTP / サーバ / router
// ============================================================================

use alloc::string::String;
use alloc::{format, vec::Vec};
use core::sync::atomic::Ordering;

use crate::net::payload::GeneratedPacketWriter;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::services::http::types::{
    ConnectionDirective, HttpHeaderName, HttpHeaderValue, HttpInboundRequest, HttpMethod,
    HttpResponse, HttpStatusCode,
};
use kernel_api::resource::net::{DEFAULT_PACKET_HEADROOM, PacketPayload};

use super::{LocalAuthority, index_html};
use crate::net::services::http::client::HttpClientError;
use crate::security::capability::{CAP_SYS_ADMIN, CAP_SYS_PTRACE};

#[derive(Debug, PartialEq, Eq)]
enum Route {
    Index,
    Health,
    Stats,
    Info,
    Logs,
    Executors,
    Memory,
    Echo,
    NotFound,
}

impl Route {
    // Classify once, then authorize and dispatch the same value. Neither
    // request headers nor a second string comparison can change the route.
    fn authorized(
        request: &HttpInboundRequest,
        authority: LocalAuthority,
    ) -> Result<Self, HttpClientError> {
        let route = match request.method {
            HttpMethod::Get if request.uri_eq("/") => Self::Index,
            HttpMethod::Get if request.uri_eq("/health") => Self::Health,
            HttpMethod::Get if request.uri_eq("/stats") => Self::Stats,
            HttpMethod::Get if request.uri_eq("/info") => Self::Info,
            HttpMethod::Get if request.uri_eq("/logs") => Self::Logs,
            HttpMethod::Get if request.uri_eq("/executors") => Self::Executors,
            HttpMethod::Get if request.uri_eq("/memory") => Self::Memory,
            HttpMethod::Post if request.uri_eq("/echo") => Self::Echo,
            _ => Self::NotFound,
        };

        match route {
            Self::Index | Self::Health | Self::Echo | Self::NotFound => {}
            Self::Logs => {
                if !authority.0.has_capability(CAP_SYS_ADMIN) {
                    return Err(HttpClientError::LocalAccessDenied("CAP_SYS_ADMIN"));
                }
            }
            Self::Stats | Self::Info | Self::Executors | Self::Memory => {
                if !authority.0.has_capability(CAP_SYS_PTRACE) {
                    return Err(HttpClientError::LocalAccessDenied("CAP_SYS_PTRACE"));
                }
            }
        }
        Ok(route)
    }
}

pub(super) fn respond(
    runtime: NetRuntimeHandle,
    request: HttpInboundRequest,
    authority: LocalAuthority,
) -> Result<PacketPayload, HttpClientError> {
    let route = Route::authorized(&request, authority)?;
    let state = super::http_runtime_in(runtime);
    state.total_requests.fetch_add(1, Ordering::Relaxed);
    state
        .bytes_rx
        .fetch_add(request.payload.total_len() as u64, Ordering::Relaxed);

    let response = match route {
        Route::Index => build_index_response(),
        Route::Health => build_health_response_in(runtime),
        Route::Stats => build_stats_response(runtime),
        Route::Info => build_info_response(),
        Route::Logs => build_log_response(),
        Route::Executors => build_executor_stats_response(),
        Route::Memory => build_memory_info_response(),
        Route::Echo => build_echo_response(request),
        Route::NotFound => {
            build_json_response(HttpStatusCode::NOT_FOUND, "{\"status\":\"not_found\"}")
        }
    };
    response
        .or_else(|_| {
            build_json_response(
                HttpStatusCode::SERVICE_UNAVAILABLE,
                "{\"status\":\"service_unavailable\"}",
            )
        })
        .map_err(|_| HttpClientError::ReadError)
}

fn aggregate_port_runtime_stats_in(runtime: NetRuntimeHandle) -> (usize, u64, u64, u64, u64) {
    let port_ids = crate::net::runtime::device::list_port_ids_in(runtime);
    let mut rx_packets = 0u64;
    let mut tx_packets = 0u64;
    let mut tx_errors = 0u64;
    let mut rx_errors = 0u64;

    for port_id in &port_ids {
        if let Some(stats) = crate::net::runtime::device::port_stats_in(runtime, *port_id) {
            rx_packets = rx_packets.saturating_add(stats.rx_packets);
            tx_packets = tx_packets.saturating_add(stats.tx_packets);
            tx_errors = tx_errors.saturating_add(stats.tx_errors);
            rx_errors = rx_errors.saturating_add(stats.rx_errors);
        }
    }

    (port_ids.len(), rx_packets, tx_packets, tx_errors, rx_errors)
}

fn build_health_response_in(
    runtime: NetRuntimeHandle,
) -> Result<PacketPayload, HttpResponseBuildError> {
    let (ports, rx_packets, tx_packets, tx_errors, rx_errors) =
        aggregate_port_runtime_stats_in(runtime);
    let body = format!(
        "{{\"status\":\"ok\",\"port_runtime\":{},\"ports\":{},\"rx\":{},\"tx\":{},\"tx_errors\":{},\"rx_errors\":{}}}",
        if crate::net::runtime::device::is_initialized_in(runtime) {
            "true"
        } else {
            "false"
        },
        ports,
        rx_packets,
        tx_packets,
        tx_errors,
        rx_errors
    );
    build_json_response(HttpStatusCode::OK, &body)
}

fn build_echo_response(
    request: HttpInboundRequest,
) -> Result<PacketPayload, HttpResponseBuildError> {
    if let Some(body) = request.into_body_payload() {
        build_payload_response(HttpStatusCode::OK, "application/octet-stream", body, &[])
    } else {
        build_json_response(HttpStatusCode::BAD_REQUEST, "{\"status\":\"missing_body\"}")
    }
}

fn build_index_response() -> Result<PacketPayload, HttpResponseBuildError> {
    build_html_response(HttpStatusCode::OK, index_html::INDEX_HTML)
}

fn build_log_response() -> Result<PacketPayload, HttpResponseBuildError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(crate::io::log::HISTORY_BYTES)
        .map_err(|_| HttpResponseBuildError::AllocationFailed)?;
    bytes.resize(crate::io::log::HISTORY_BYTES, 0);
    let snapshot = crate::io::log::snapshot(&mut bytes);
    let truncated = if snapshot.truncated { "true" } else { "false" };
    build_custom_response_with_headers(
        HttpStatusCode::OK,
        "text/plain; charset=utf-8",
        snapshot.text,
        &[("X-Log-Truncated", truncated)],
    )
}

fn build_executor_stats_response() -> Result<PacketPayload, HttpResponseBuildError> {
    let Some(snapshot) = crate::task::scheduler_snapshot() else {
        return build_json_response(HttpStatusCode::SERVICE_UNAVAILABLE, "[]");
    };

    let mut json = String::from("[\n");
    for (i, queue) in snapshot.run_queues.iter().enumerate() {
        if i > 0 {
            json.push_str(",\n");
        }
        json.push_str(&format!(
            r#"  {{
    "cpu_id": {},
    "ready_tasks": {},
    "scheduler_task_count": {},
    "scheduler_poll_count": {}
  }}"#,
            queue.cpu, queue.ready_tasks, snapshot.task_count, snapshot.poll_count
        ));
    }
    json.push_str("\n]");

    build_json_response(HttpStatusCode::OK, &json)
}

fn build_memory_info_response() -> Result<PacketPayload, HttpResponseBuildError> {
    let (free_frames, total_frames) = crate::mm::phys::frame_allocator::frame_allocator_stats();
    let total_kb = total_frames as u64 * 4;
    let free_kb = free_frames * 4;
    let used_kb = total_kb.saturating_sub(free_kb);
    let (heap_used, heap_free) = crate::heap::heap_stats();
    let json = format!(
        r#"{{
    "physical_memory": {{ "total_kb": {}, "free_kb": {}, "used_kb": {} }},
    "heap": {{ "used_bytes": {}, "free_bytes": {} }}
}}
"#,
        total_kb, free_kb, used_kb, heap_used, heap_free
    );
    build_json_response(HttpStatusCode::OK, &json)
}

fn build_stats_response(
    runtime: NetRuntimeHandle,
) -> Result<PacketPayload, HttpResponseBuildError> {
    let state = super::http_runtime_in(runtime);
    let requests = state.total_requests.load(Ordering::Relaxed);
    let bytes_rx = state.bytes_rx.load(Ordering::Relaxed);
    let bytes_tx = state.bytes_tx.load(Ordering::Relaxed);
    let connections = state.active_connections.load(Ordering::Acquire);

    let (heap_used, heap_free) = crate::heap::heap_stats();
    let timer_ticks = crate::interrupts::get_timer_ticks();

    let json = format!(
        r#"{{
    "server": "ExoRust HTTP",
    "version": "0.3.0",
    "stats": {{
        "requests": {},
        "bytes_received": {},
        "bytes_sent": {},
        "active_connections": {}
    }},
    "system": {{
        "heap_used": {},
        "heap_free": {},
        "timer_ticks": {}
    }}
}}"#,
        requests, bytes_rx, bytes_tx, connections, heap_used, heap_free, timer_ticks
    );

    build_json_response(HttpStatusCode::OK, &json)
}

fn build_info_response() -> Result<PacketPayload, HttpResponseBuildError> {
    let domain_stats = crate::domain::get_domain_stats();
    let sas_stats = crate::sas::stats();
    let spectre = crate::security::spectre::status_summary();

    let json = format!(
        r#"{{
    "kernel": {{
        "name": "ExoRust",
        "version": "0.3.0",
        "architecture": "x86_64",
        "design": "Single Address Space + Single Privilege Level"
    }},
    "domains": {{
        "total": {},
        "running": {},
        "stopped": {}
    }},
    "sas": {{
        "regions": {},
        "objects": {},
        "domains": {}
    }},
    "security": {{
        "ibrs": {},
        "stibp": {},
        "ssbd": {},
        "retpoline": {}
    }}
}}"#,
        domain_stats.total,
        domain_stats.running,
        domain_stats.stopped,
        sas_stats.total_regions,
        sas_stats.total_objects,
        sas_stats.domains,
        spectre.ibrs_enabled,
        spectre.stibp_enabled,
        spectre.ssbd_enabled,
        spectre.using_retpoline
    );

    build_json_response(HttpStatusCode::OK, &json)
}

fn build_json_response(
    status: HttpStatusCode,
    body: &str,
) -> Result<PacketPayload, HttpResponseBuildError> {
    build_custom_response(status, "application/json", body)
}

fn build_html_response(
    status: HttpStatusCode,
    body: &str,
) -> Result<PacketPayload, HttpResponseBuildError> {
    build_custom_response(status, "text/html; charset=utf-8", body)
}

#[derive(Debug, Clone, Copy)]
enum HttpResponseBuildError {
    AllocationFailed,
    InvalidHeader,
}

fn build_payload_response(
    status: HttpStatusCode,
    content_type: &'static str,
    body: PacketPayload,
    additional_headers: &[(&str, &str)],
) -> Result<PacketPayload, HttpResponseBuildError> {
    let mut response = HttpResponse::new(status, status.reason_phrase()).header_typed(
        HttpHeaderName::ContentType,
        HttpHeaderValue::from_static(content_type),
    );
    for (name, value) in additional_headers {
        response = response
            .header(name, value)
            .ok_or(HttpResponseBuildError::InvalidHeader)?;
    }
    response
        .header_typed(
            HttpHeaderName::Connection,
            HttpHeaderValue::from_static(ConnectionDirective::Close.as_header_value()),
        )
        .body_payload(body)
        .ok_or(HttpResponseBuildError::AllocationFailed)?
        .into_payload()
        .ok_or(HttpResponseBuildError::AllocationFailed)
}

fn build_custom_response_with_headers(
    status: HttpStatusCode,
    content_type: &'static str,
    body: &str,
    additional_headers: &[(&str, &str)],
) -> Result<PacketPayload, HttpResponseBuildError> {
    let mut writer = GeneratedPacketWriter::new(body.len(), DEFAULT_PACKET_HEADROOM)
        .ok_or(HttpResponseBuildError::AllocationFailed)?;
    writer
        .write_generated_bytes(body.as_bytes())
        .ok_or(HttpResponseBuildError::AllocationFailed)?;
    build_payload_response(
        status,
        content_type,
        writer
            .finish()
            .ok_or(HttpResponseBuildError::AllocationFailed)?,
        additional_headers,
    )
}

fn build_custom_response(
    status: HttpStatusCode,
    content_type: &'static str,
    body: &str,
) -> Result<PacketPayload, HttpResponseBuildError> {
    build_custom_response_with_headers(status, content_type, body, &[])
}

// Host fixtures exercise the actual parser and authorization path without
// allocating from the kernel's DMA-backed packet pool.
#[cfg(all(test, any(feature = "std", target_os = "linux")))]
mod tests {
    use super::*;
    use crate::net::l4::test_support::packet_fixture_with_data;
    use crate::net::services::http::parser::HttpParser;
    use crate::security::capability::{CAP_NET_ADMIN, CapabilitySet};

    fn request(method: &str, path: &str) -> HttpInboundRequest {
        let wire = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        let mut parser = HttpParser::new();
        parser
            .push_payload(
                PacketPayload::try_single(packet_fixture_with_data(wire.as_bytes())).unwrap(),
            )
            .unwrap();
        parser.try_parse_request().unwrap().unwrap()
    }

    #[test]
    fn restricted_routes_require_both_shell_and_task_authority() {
        let full = CapabilitySet::full();
        let net = CapabilitySet::with_permitted(CAP_NET_ADMIN);
        for (path, granted, expected) in [
            ("/stats", CAP_SYS_PTRACE, Route::Stats),
            ("/executors", CAP_SYS_PTRACE, Route::Executors),
            ("/info", CAP_SYS_PTRACE, Route::Info),
            ("/memory", CAP_SYS_PTRACE, Route::Memory),
            ("/logs", CAP_SYS_ADMIN, Route::Logs),
        ] {
            let request = request("GET", path);
            for (shell, task) in [(&full, &net), (&net, &full)] {
                assert!(
                    matches!(
                        Route::authorized(&request, LocalAuthority::new(shell, task).unwrap()),
                        Err(HttpClientError::LocalAccessDenied(_))
                    ),
                    "{path}"
                );
            }
            let allowed = CapabilitySet::with_permitted(CAP_NET_ADMIN | granted);
            assert_eq!(
                Route::authorized(&request, LocalAuthority::new(&allowed, &allowed).unwrap())
                    .unwrap(),
                expected
            );
        }
    }

    #[test]
    fn ordinary_network_diagnostics_and_unknown_targets_keep_their_routes() {
        let net = CapabilitySet::with_permitted(CAP_NET_ADMIN);
        for (method, target, expected) in [
            ("GET", "/", Route::Index),
            ("GET", "/health", Route::Health),
            ("POST", "/echo", Route::Echo),
            ("POST", "/logs", Route::NotFound),
            ("GET", "/logs?other", Route::NotFound),
        ] {
            let request = request(method, target);
            assert_eq!(
                Route::authorized(&request, LocalAuthority::new(&net, &net).unwrap()).unwrap(),
                expected
            );
        }
    }
}
