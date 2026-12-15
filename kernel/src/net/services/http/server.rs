//! Kernel-local HTTP diagnostics for ExoShell. This runtime has no TCP loopback
//! device: binding a socket to 127.0.0.1 would not make it locally reachable.
//! Reserve the literal URL in ExoShell instead. No listener, DNS result, Host
//! header, or forwarded connection can grant access to the router.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use super::client::HttpClientError;
use super::types::{HttpInboundResponse, HttpRequest, HttpRequestUri, HttpScheme};
use crate::net::runtime::NetRuntimeHandle;
use crate::security::capability::{CAP_NET_ADMIN, CapabilitySet};

mod connection;
mod index_html;
mod router;

pub(crate) struct HttpRuntimeState {
    started: AtomicBool,
    active_connections: AtomicU32,
    total_requests: AtomicU64,
    bytes_rx: AtomicU64,
    bytes_tx: AtomicU64,
}

impl HttpRuntimeState {
    pub(crate) const fn new() -> Self {
        Self {
            started: AtomicBool::new(false),
            active_connections: AtomicU32::new(0),
            total_requests: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
            bytes_tx: AtomicU64::new(0),
        }
    }
}

/// Local exchanges in progress and HTTP message bytes, not TCP traffic.
#[derive(Debug, Clone, Copy)]
pub struct HttpServiceStats {
    pub running: bool,
    pub active_connections: u32,
    pub total_requests: u64,
    pub bytes_rx: u64,
    pub bytes_tx: u64,
}

pub fn stats_in(runtime: NetRuntimeHandle) -> HttpServiceStats {
    let state = http_runtime_in(runtime);
    HttpServiceStats {
        running: state.started.load(Ordering::Acquire),
        active_connections: state.active_connections.load(Ordering::Acquire),
        total_requests: state.total_requests.load(Ordering::Relaxed),
        bytes_rx: state.bytes_rx.load(Ordering::Relaxed),
        bytes_tx: state.bytes_tx.load(Ordering::Relaxed),
    }
}

fn http_runtime_in(runtime: NetRuntimeHandle) -> &'static HttpRuntimeState {
    &runtime.context().http
}

const MAX_CONCURRENT_CONNECTIONS: u32 = 16;
pub(crate) const MAX_LOCAL_BODY_BYTES: usize = 64 * 1024;

/// The shell checks both CAP_NET_ADMIN and CAP_NET_BIND before enabling
/// diagnostics. Enabling them never delegates read access to another caller.
pub(crate) fn start_once(runtime: NetRuntimeHandle) {
    http_runtime_in(runtime)
        .started
        .store(true, Ordering::Release);
}

pub(crate) fn is_local_uri(uri: &HttpRequestUri) -> bool {
    matches!(
        uri,
        HttpRequestUri::Absolute { scheme: HttpScheme::Http, host, port, .. }
            if host.as_str() == "127.0.0.1" && port.as_u16() == 80
    )
}

/// Called only by ExoShell for an explicit local URL, never by HttpClient.
/// Local errors must be returned directly, without a network retry.
pub(crate) fn local_exchange(
    runtime: NetRuntimeHandle,
    request: HttpRequest,
    shell: &CapabilitySet,
) -> Result<HttpInboundResponse, HttpClientError> {
    if !is_local_uri(&request.uri) {
        return Err(HttpClientError::InvalidUrl);
    }

    // Do not inherit bootstrap kernel privileges if no task is installed.
    let task = crate::cpu::CurrentCpu::acquire()
        .and_then(|cpu| cpu.execution())
        .ok_or(HttpClientError::LocalAccessDenied("a running task"))?;
    let authority = LocalAuthority::for_domain(shell, &task.caps, task.domain)?;
    let _slot = ExchangeSlot::acquire(http_runtime_in(runtime))?;
    connection::exchange(runtime, request, authority)
}

/// Neither an elevated task nor an unrestricted shell is sufficient alone.
struct LocalAuthority(CapabilitySet);

impl LocalAuthority {
    fn for_domain(
        shell: &CapabilitySet,
        task: &CapabilitySet,
        domain: crate::domain::DomainId,
    ) -> Result<Self, HttpClientError> {
        // A task keeps its admission snapshot even after a domain revocation.
        // Check the same registry used by Subject::for_task on every exchange.
        let live = crate::domain::domain_security_handle(domain)
            .map_err(|_| HttpClientError::LocalAccessDenied("a live domain"))?;
        let current = CapabilitySet::with_permitted(task.effective & live.caps.effective);
        Self::new(shell, &current)
    }

    fn new(shell: &CapabilitySet, task: &CapabilitySet) -> Result<Self, HttpClientError> {
        let caps = CapabilitySet::with_permitted(shell.effective & task.effective);
        if !caps.has_capability(CAP_NET_ADMIN) {
            return Err(HttpClientError::LocalAccessDenied("CAP_NET_ADMIN"));
        }
        Ok(Self(caps))
    }
}

struct ExchangeSlot<'a>(&'a AtomicU32);

impl<'a> ExchangeSlot<'a> {
    fn acquire(state: &'a HttpRuntimeState) -> Result<Self, HttpClientError> {
        if !state.started.load(Ordering::Acquire) {
            return Err(HttpClientError::LocalServiceDisabled);
        }
        let active = &state.active_connections;
        active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_CONCURRENT_CONNECTIONS).then(|| n + 1)
            })
            .map_err(|_| HttpClientError::LocalServiceBusy)?;
        Ok(Self(active))
    }
}

impl Drop for ExchangeSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_uri_requires_explicit_http_loopback_authority() {
        for uri in ["http://127.0.0.1/", "HTTP://127.0.0.1:80/logs"] {
            assert!(is_local_uri(&HttpRequestUri::parse(uri).unwrap()));
        }
        for uri in [
            "/logs",
            "https://127.0.0.1:80/logs",
            "http://127.0.0.1:8080/",
            "http://localhost/",
            "http://127.0.0.1.example/",
            "http://127.0.0.1@example/",
            "http://[::1]/",
            "http://0.0.0.0/",
        ] {
            assert!(!is_local_uri(&HttpRequestUri::parse(uri).unwrap()), "{uri}");
        }
    }

    #[test]
    fn local_authority_requires_both_effective_permissions() {
        let full = CapabilitySet::full();
        let mut restricted = full;
        restricted.drop(CAP_NET_ADMIN);
        assert!(LocalAuthority::new(&full, &restricted).is_err());
        assert!(LocalAuthority::new(&restricted, &full).is_err());
        assert!(LocalAuthority::new(&full, &full).is_ok());
    }

    #[cfg(any(feature = "std", target_os = "linux"))]
    #[test]
    fn local_access_rechecks_live_domain_after_admission() {
        use crate::domain::{self, DomainId};
        use crate::security::capability::CAP_SYS_ADMIN;

        domain::init().unwrap();
        let full = CapabilitySet::full();
        let check = |owner| LocalAuthority::for_domain(&full, &full, owner);
        assert!(check(DomainId::KERNEL).is_ok());
        assert!(matches!(
            check(DomainId::new(u64::MAX)),
            Err(HttpClientError::LocalAccessDenied("a live domain"))
        ));
        let owner = domain::create_domain("http_diagnostics_owner".into()).unwrap();
        domain::set_domain_capabilities(owner, full).unwrap();
        assert!(check(owner).unwrap().0.has_capability(CAP_SYS_ADMIN));
        domain::set_domain_capabilities(owner, CapabilitySet::with_permitted(CAP_NET_ADMIN))
            .unwrap();
        assert!(!check(owner).unwrap().0.has_capability(CAP_SYS_ADMIN));
        domain::set_domain_capabilities(owner, CapabilitySet::empty()).unwrap();
        assert!(matches!(
            check(owner),
            Err(HttpClientError::LocalAccessDenied("CAP_NET_ADMIN"))
        ));
        domain::terminate_domain(owner).unwrap();
        assert!(matches!(
            check(owner),
            Err(HttpClientError::LocalAccessDenied("a live domain"))
        ));
    }

    #[test]
    fn local_start_is_per_runtime_and_rejects_excess_work_until_release() {
        use crate::net::runtime::context::tests::runtime_fixture;

        let runtime = runtime_fixture();
        let other = runtime_fixture();
        let state = http_runtime_in(runtime);
        assert!(matches!(
            ExchangeSlot::acquire(state),
            Err(HttpClientError::LocalServiceDisabled)
        ));
        start_once(runtime);
        assert!(stats_in(runtime).running);
        assert!(!stats_in(other).running);

        let slots: alloc::vec::Vec<_> = (0..MAX_CONCURRENT_CONNECTIONS)
            .map(|_| ExchangeSlot::acquire(state).unwrap())
            .collect();
        start_once(runtime);
        assert!(matches!(
            ExchangeSlot::acquire(state),
            Err(HttpClientError::LocalServiceBusy)
        ));
        drop(slots);
        assert_eq!(stats_in(runtime).active_connections, 0);
        assert!(ExchangeSlot::acquire(state).is_ok());
    }

    #[cfg(not(target_os = "none"))]
    #[test]
    fn missing_execution_does_not_inherit_bootstrap_access() {
        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        start_once(runtime);
        let request = HttpRequest::get("http://127.0.0.1/logs").unwrap();
        assert!(matches!(
            local_exchange(runtime, request, &CapabilitySet::full()),
            Err(HttpClientError::LocalAccessDenied(_))
        ));
        assert_eq!(stats_in(runtime).total_requests, 0);
        assert_eq!(stats_in(runtime).active_connections, 0);
    }
}
