// ============================================================================
// kernel/src/net/api/dhcp.rs - DHCP操作（v4/v6）
// ============================================================================
//! DHCPv4/v6クライアントの初期化、discover/request/release/renew、状態取得。

use alloc::string::String;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::command::{CommandFuture, CommandReplyTicket, new_command_channel_in};
use crate::net::runtime::manager::{self, NetIfId};
use crate::net::services::dhcp;

extern crate alloc;

/// DHCP runtime state snapshot for v4/v6 clients.
#[derive(Debug, PartialEq, Eq)]
pub struct DhcpRuntimeState {
    pub v4_state: String,
    pub v4_assigned_ip: Option<[u8; 4]>,
    pub v4_lease_remaining: Option<u32>,
    pub v4_last_declined: Option<[u8; 4]>,
    pub v4_last_released: Option<[u8; 4]>,
    pub v6_state: String,
    pub v6_assigned_ip: Option<[u8; 16]>,
    pub v6_preferred_remaining: Option<u32>,
    pub v6_valid_remaining: Option<u32>,
}

/// DHCP offer info exposed for shell/API consumers.
#[derive(Debug)]
pub struct DhcpOfferInfo {
    pub server_ip: [u8; 4],
    pub offered_ip: [u8; 4],
}

/// DHCP snapshot tagged with the owning interface.
#[derive(Debug, PartialEq, Eq)]
pub struct InterfaceDhcpState {
    pub if_id: u16,
    pub state: DhcpRuntimeState,
}

pub fn dhcp_v4_state_name(state: dhcp::DhcpState) -> &'static str {
    match state {
        dhcp::DhcpState::Init => "Init",
        dhcp::DhcpState::Selecting => "Selecting",
        dhcp::DhcpState::Requesting => "Requesting",
        dhcp::DhcpState::Bound => "Bound",
        dhcp::DhcpState::Informing => "Informing",
        dhcp::DhcpState::Renewing => "Renewing",
        dhcp::DhcpState::Rebinding => "Rebinding",
    }
}

pub fn dhcp_v6_state_name(state: dhcp::DhcpV6State) -> &'static str {
    match state {
        dhcp::DhcpV6State::Init => "Init",
        dhcp::DhcpV6State::SolicitSent => "SolicitSent",
        dhcp::DhcpV6State::Requesting => "Requesting",
        dhcp::DhcpV6State::Bound => "Bound",
        dhcp::DhcpV6State::Renewing => "Renewing",
        dhcp::DhcpV6State::Rebinding => "Rebinding",
        dhcp::DhcpV6State::Declining => "Declining",
    }
}

pub fn lease_remaining_secs(total: u32, obtained_at: u64, now: u64, tick_rate: u64) -> u32 {
    // RFC 2131 §3.3 and RFC 9915 §7.7 reserve all ones for infinity.
    if total == u32::MAX {
        return u32::MAX;
    }
    let elapsed = (now.saturating_sub(obtained_at)) / tick_rate;
    total.saturating_sub(core::cmp::min(elapsed, u32::MAX as u64) as u32)
}

fn snapshot_for_interface_in(runtime: NetRuntimeHandle, if_id: NetIfId) -> DhcpRuntimeState {
    let now = crate::task::current_tick();
    let tick_rate = 1000u64;
    let mut out = unconfigured_snapshot();

    if let Some(client) = dhcp::interface_v4_client_in(runtime, if_id) {
        out.v4_state = String::from(dhcp_v4_state_name(client.state()));
        if let Some(lease) = client.lease() {
            out.v4_assigned_ip = Some(*lease.ip_address.as_bytes());
            out.v4_lease_remaining = Some(lease_remaining_secs(
                lease.lease_time,
                lease.obtained_at,
                now,
                tick_rate,
            ));
        }
        out.v4_last_declined = client.last_declined_ip().map(|ip| *ip.as_bytes());
        out.v4_last_released = client.last_released_ip().map(|ip| *ip.as_bytes());
    }

    if let Some(client6) = dhcp::interface_v6_client_in(runtime, if_id) {
        let (state, lease) = client6.snapshot();
        out.v6_state = String::from(dhcp_v6_state_name(state));
        if let Some(lease6) = lease {
            out.v6_assigned_ip = Some(*lease6.addr.as_bytes());
            out.v6_preferred_remaining = Some(lease_remaining_secs(
                lease6.preferred_lifetime,
                lease6.obtained_at,
                now,
                tick_rate,
            ));
            out.v6_valid_remaining = Some(lease_remaining_secs(
                lease6.valid_lifetime,
                lease6.obtained_at,
                now,
                tick_rate,
            ));
        }
    }

    out
}

pub(crate) fn get_dhcp_state_snapshot_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
) -> DhcpRuntimeState {
    snapshot_for_interface_in(runtime, if_id)
}

pub(crate) fn list_dhcp_states_snapshot_in(
    runtime: NetRuntimeHandle,
) -> alloc::vec::Vec<InterfaceDhcpState> {
    manager::list_interfaces_in(runtime)
        .unwrap_or_default()
        .into_iter()
        .map(|iface| InterfaceDhcpState {
            if_id: iface.if_id.0,
            state: snapshot_for_interface_in(runtime, iface.if_id),
        })
        .collect()
}

pub(crate) fn dhcp_state_snapshot_in(runtime: NetRuntimeHandle) -> DhcpRuntimeState {
    manager::primary_interface_in(runtime).map_or_else(unconfigured_snapshot, |if_id| {
        snapshot_for_interface_in(runtime, if_id)
    })
}

fn unconfigured_snapshot() -> DhcpRuntimeState {
    DhcpRuntimeState {
        v4_state: String::from("Init"),
        v4_assigned_ip: None,
        v4_lease_remaining: None,
        v4_last_declined: None,
        v4_last_released: None,
        v6_state: String::from("Init"),
        v6_assigned_ip: None,
        v6_preferred_remaining: None,
        v6_valid_remaining: None,
    }
}

/// Best-effort interface status. If submission fails, read the same runtime
/// snapshot as the worker. An admitted query always waits for its own reply.
pub async fn get_dhcp_state_in(runtime: NetRuntimeHandle, if_id: NetIfId) -> DhcpRuntimeState {
    try_get_dhcp_state_in(runtime, if_id)
        .await
        .unwrap_or_else(|_| get_dhcp_state_snapshot_in(runtime, if_id))
}

/// Distinguish dispatch failure from a successfully queried, unconfigured interface.
pub(crate) async fn try_get_dhcp_state_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
) -> Result<DhcpRuntimeState, &'static str> {
    let (reply, command_future) = new_command_channel_in::<DhcpRuntimeState>(runtime);
    let event = crate::net::runtime::command::RuntimeCommand::Control(
        crate::net::runtime::command::ControlCommand::GetDhcpState {
            if_id: Some(if_id.0),
            reply,
        },
    );
    crate::net::runtime::command::send_command_in(runtime, event)
        .await
        .map_err(|_| "network event dispatch failed")?;
    Ok(command_future.await)
}

/// Read the worker's list snapshot locally only if submission fails. In
/// particular, a worker that is still starting keeps this query pending.
pub async fn list_dhcp_states_in(runtime: NetRuntimeHandle) -> alloc::vec::Vec<InterfaceDhcpState> {
    let (reply, command_future) =
        new_command_channel_in::<alloc::vec::Vec<InterfaceDhcpState>>(runtime);
    let event = crate::net::runtime::command::RuntimeCommand::Control(
        crate::net::runtime::command::ControlCommand::ListDhcpStates { reply },
    );
    match crate::net::runtime::command::send_command_in(runtime, event).await {
        Ok(()) => command_future.await,
        Err(_) => list_dhcp_states_snapshot_in(runtime),
    }
}

/// Best-effort primary status, using the same selection as the worker if
/// submission fails. An admitted query always waits for its own reply.
pub async fn dhcp_state_in(runtime: NetRuntimeHandle) -> DhcpRuntimeState {
    let (reply, command_future) = new_command_channel_in::<DhcpRuntimeState>(runtime);
    let event = crate::net::runtime::command::RuntimeCommand::Control(
        crate::net::runtime::command::ControlCommand::GetDhcpState { if_id: None, reply },
    );
    match crate::net::runtime::command::send_command_in(runtime, event).await {
        Ok(()) => command_future.await,
        Err(_) => dhcp_state_snapshot_in(runtime),
    }
}

/// 非同期DHCPリニューFuture
pub struct DhcpRenewFuture {
    runtime: NetRuntimeHandle,
    reply: CommandReplyTicket<Result<(), String>>,
    command_future: CommandFuture<Result<(), String>>,
    sent: bool,
}

impl DhcpRenewFuture {
    fn new(runtime: NetRuntimeHandle) -> Self {
        let (reply, command_future) = new_command_channel_in(runtime);
        Self {
            runtime,
            reply,
            command_future,
            sent: false,
        }
    }
}

impl Future for DhcpRenewFuture {
    type Output = Result<(), String>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        if !this.sent {
            let mut enqueue = crate::net::runtime::command::send_command_in(
                this.runtime,
                crate::net::runtime::command::RuntimeCommand::Control(
                    crate::net::runtime::command::ControlCommand::DhcpRenew { reply: this.reply },
                ),
            );
            match core::future::Future::poll(core::pin::Pin::new(&mut enqueue), cx) {
                Poll::Ready(Ok(())) => this.sent = true,
                Poll::Ready(Err(_)) => {
                    return Poll::Ready(Err(String::from("network event dispatch failed")));
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        Pin::new(&mut this.command_future).poll(cx)
    }
}

pub fn dhcp_renew_in(runtime: NetRuntimeHandle) -> DhcpRenewFuture {
    DhcpRenewFuture::new(runtime)
}

/// 非同期DHCPリリースFuture
pub struct DhcpReleaseFuture {
    runtime: NetRuntimeHandle,
    reply: CommandReplyTicket<bool>,
    command_future: CommandFuture<bool>,
    sent: bool,
}

impl DhcpReleaseFuture {
    fn new(runtime: NetRuntimeHandle) -> Self {
        let (reply, command_future) = new_command_channel_in(runtime);
        Self {
            runtime,
            reply,
            command_future,
            sent: false,
        }
    }

    /// The worker reports whether it found a primary client, not release success.
    pub(crate) async fn checked(mut self) -> Result<bool, &'static str> {
        let found = (&mut self).await;
        self.sent
            .then_some(found)
            .ok_or("network event dispatch failed")
    }
}

impl Future for DhcpReleaseFuture {
    type Output = bool;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        if !this.sent {
            let mut enqueue = crate::net::runtime::command::send_command_in(
                this.runtime,
                crate::net::runtime::command::RuntimeCommand::Control(
                    crate::net::runtime::command::ControlCommand::DhcpRelease { reply: this.reply },
                ),
            );
            match core::future::Future::poll(core::pin::Pin::new(&mut enqueue), cx) {
                Poll::Ready(Ok(())) => this.sent = true,
                Poll::Ready(Err(_)) => return Poll::Ready(false),
                Poll::Pending => return Poll::Pending,
            }
        }

        Pin::new(&mut this.command_future).poll(cx)
    }
}

pub fn dhcp_release_in(runtime: NetRuntimeHandle) -> DhcpReleaseFuture {
    DhcpReleaseFuture::new(runtime)
}

/// 非同期DHCPディスカバーFuture
pub struct DhcpDiscoverFuture {
    runtime: NetRuntimeHandle,
    reply: CommandReplyTicket<Option<DhcpOfferInfo>>,
    command_future: CommandFuture<Option<DhcpOfferInfo>>,
    sent: bool,
}

impl DhcpDiscoverFuture {
    fn new(runtime: NetRuntimeHandle) -> Self {
        let (reply, command_future) = new_command_channel_in(runtime);
        Self {
            runtime,
            reply,
            command_future,
            sent: false,
        }
    }
}

impl Future for DhcpDiscoverFuture {
    type Output = Option<DhcpOfferInfo>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        if !this.sent {
            let mut enqueue = crate::net::runtime::command::send_command_in(
                this.runtime,
                crate::net::runtime::command::RuntimeCommand::Control(
                    crate::net::runtime::command::ControlCommand::DhcpDiscover {
                        reply: this.reply,
                    },
                ),
            );
            match core::future::Future::poll(core::pin::Pin::new(&mut enqueue), cx) {
                Poll::Ready(Ok(())) => this.sent = true,
                Poll::Ready(Err(_)) => return Poll::Ready(None),
                Poll::Pending => return Poll::Pending,
            }
        }

        Pin::new(&mut this.command_future).poll(cx)
    }
}

/// Request one early retransmit from the primary DHCPv4 worker while it is
/// waiting for an offer. Repeated requests for the same transaction and link
/// coalesce. A live lease is never restarted by this operation.
///
/// Returns the current uncommitted offer, not a send receipt. `None` can
/// also mean there is no active worker. This does not wait for a new reply.
pub fn dhcp_discover_in(runtime: NetRuntimeHandle) -> DhcpDiscoverFuture {
    DhcpDiscoverFuture::new(runtime)
}

/// 非同期DHCP INFORM Future
pub struct DhcpInformFuture {
    runtime: NetRuntimeHandle,
    reply: CommandReplyTicket<Result<(), String>>,
    command_future: CommandFuture<Result<(), String>>,
    sent: bool,
}

impl DhcpInformFuture {
    fn new(runtime: NetRuntimeHandle) -> Self {
        let (reply, command_future) = new_command_channel_in(runtime);
        Self {
            runtime,
            reply,
            command_future,
            sent: false,
        }
    }
}

impl Future for DhcpInformFuture {
    type Output = Result<(), String>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        if !this.sent {
            let mut enqueue = crate::net::runtime::command::send_command_in(
                this.runtime,
                crate::net::runtime::command::RuntimeCommand::Control(
                    crate::net::runtime::command::ControlCommand::DhcpInform { reply: this.reply },
                ),
            );
            match core::future::Future::poll(core::pin::Pin::new(&mut enqueue), cx) {
                Poll::Ready(Ok(())) => this.sent = true,
                Poll::Ready(Err(_)) => {
                    return Poll::Ready(Err(String::from("network event dispatch failed")));
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        Pin::new(&mut this.command_future).poll(cx)
    }
}

pub fn dhcp_inform_in(runtime: NetRuntimeHandle) -> DhcpInformFuture {
    DhcpInformFuture::new(runtime)
}

// Legacy history futures return None both on dispatch failure and when the
// worker has no recorded address. Only the latter is a successful query.
fn checked_history_ip(sent: bool, ip: Option<[u8; 4]>) -> Result<Option<[u8; 4]>, &'static str> {
    sent.then_some(ip).ok_or("network event dispatch failed")
}

/// 非同期DHCP最終拒否IP取得Future
pub struct DhcpLastDeclinedFuture {
    runtime: NetRuntimeHandle,
    reply: CommandReplyTicket<Option<[u8; 4]>>,
    command_future: CommandFuture<Option<[u8; 4]>>,
    sent: bool,
}

impl DhcpLastDeclinedFuture {
    fn new(runtime: NetRuntimeHandle) -> Self {
        let (reply, command_future) = new_command_channel_in(runtime);
        Self {
            runtime,
            reply,
            command_future,
            sent: false,
        }
    }

    pub(crate) async fn checked(mut self) -> Result<Option<[u8; 4]>, &'static str> {
        let ip = (&mut self).await;
        checked_history_ip(self.sent, ip)
    }
}

impl Future for DhcpLastDeclinedFuture {
    type Output = Option<[u8; 4]>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        if !this.sent {
            let mut enqueue = crate::net::runtime::command::send_command_in(
                this.runtime,
                crate::net::runtime::command::RuntimeCommand::Control(
                    crate::net::runtime::command::ControlCommand::DhcpLastDeclined {
                        reply: this.reply,
                    },
                ),
            );
            match core::future::Future::poll(core::pin::Pin::new(&mut enqueue), cx) {
                Poll::Ready(Ok(())) => this.sent = true,
                Poll::Ready(Err(_)) => return Poll::Ready(None),
                Poll::Pending => return Poll::Pending,
            }
        }

        Pin::new(&mut this.command_future).poll(cx)
    }
}

pub fn dhcp_last_declined_in(runtime: NetRuntimeHandle) -> DhcpLastDeclinedFuture {
    DhcpLastDeclinedFuture::new(runtime)
}

/// 非同期DHCP最終解放IP取得Future
pub struct DhcpLastReleasedFuture {
    runtime: NetRuntimeHandle,
    reply: CommandReplyTicket<Option<[u8; 4]>>,
    command_future: CommandFuture<Option<[u8; 4]>>,
    sent: bool,
}

impl DhcpLastReleasedFuture {
    fn new(runtime: NetRuntimeHandle) -> Self {
        let (reply, command_future) = new_command_channel_in(runtime);
        Self {
            runtime,
            reply,
            command_future,
            sent: false,
        }
    }

    pub(crate) async fn checked(mut self) -> Result<Option<[u8; 4]>, &'static str> {
        let ip = (&mut self).await;
        checked_history_ip(self.sent, ip)
    }
}

impl Future for DhcpLastReleasedFuture {
    type Output = Option<[u8; 4]>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        if !this.sent {
            let mut enqueue = crate::net::runtime::command::send_command_in(
                this.runtime,
                crate::net::runtime::command::RuntimeCommand::Control(
                    crate::net::runtime::command::ControlCommand::DhcpLastReleased {
                        reply: this.reply,
                    },
                ),
            );
            match core::future::Future::poll(core::pin::Pin::new(&mut enqueue), cx) {
                Poll::Ready(Ok(())) => this.sent = true,
                Poll::Ready(Err(_)) => return Poll::Ready(None),
                Poll::Pending => return Poll::Pending,
            }
        }

        Pin::new(&mut this.command_future).poll(cx)
    }
}

pub fn dhcp_last_released_in(runtime: NetRuntimeHandle) -> DhcpLastReleasedFuture {
    DhcpLastReleasedFuture::new(runtime)
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn checked_dhcp_release_distinguishes_dispatch_failure_from_client_presence() {
    use crate::net::runtime::command::complete_command;
    use core::pin::pin;
    use core::task::Waker;

    assert!(crate::cpu::try_runtime().is_none());
    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    let mut cx = Context::from_waker(Waker::noop());
    let mut rejected = pin!(dhcp_release_in(runtime).checked());
    assert_eq!(
        rejected.as_mut().poll(&mut cx),
        Poll::Ready(Err("network event dispatch failed"))
    );
    assert_eq!(
        pin!(dhcp_release_in(runtime)).poll(&mut cx),
        Poll::Ready(false)
    );

    // Supply worker replies on isolated tickets without running a release.
    for found in [false, true] {
        let mut request = dhcp_release_in(runtime);
        request.sent = true;
        let ticket = request.reply;
        let mut checked = pin!(request.checked());
        assert!(checked.as_mut().poll(&mut cx).is_pending());
        complete_command(ticket, found);
        assert_eq!(checked.as_mut().poll(&mut cx), Poll::Ready(Ok(found)));
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn checked_dhcp_history_distinguishes_dispatch_failure_from_worker_replies() {
    use crate::net::runtime::command::complete_command;
    use core::pin::pin;
    use core::task::Waker;

    fn rejected(
        checked: impl Future<Output = Result<Option<[u8; 4]>, &'static str>>,
        legacy: impl Future<Output = Option<[u8; 4]>>,
    ) {
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(
            pin!(checked).poll(&mut cx),
            Poll::Ready(Err("network event dispatch failed"))
        );
        assert_eq!(pin!(legacy).poll(&mut cx), Poll::Ready(None));
    }

    fn admitted(
        checked: impl Future<Output = Result<Option<[u8; 4]>, &'static str>>,
        reply: CommandReplyTicket<Option<[u8; 4]>>,
        ip: Option<[u8; 4]>,
    ) {
        let mut cx = Context::from_waker(Waker::noop());
        let mut checked = pin!(checked);
        assert!(checked.as_mut().poll(&mut cx).is_pending());
        complete_command(reply, ip);
        assert_eq!(checked.as_mut().poll(&mut cx), Poll::Ready(Ok(ip)));
    }

    assert!(crate::cpu::try_runtime().is_none());
    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    rejected(
        dhcp_last_declined_in(runtime).checked(),
        dhcp_last_declined_in(runtime),
    );
    rejected(
        dhcp_last_released_in(runtime).checked(),
        dhcp_last_released_in(runtime),
    );

    // Complete isolated tickets at the admitted phase without a DHCP client.
    for ip in [None, Some([192, 0, 2, 7])] {
        let mut declined = dhcp_last_declined_in(runtime);
        declined.sent = true;
        let reply = declined.reply;
        admitted(declined.checked(), reply, ip);
        let mut released = dhcp_last_released_in(runtime);
        released.sent = true;
        let reply = released.reply;
        admitted(released.checked(), reply, ip);
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn remaining_seconds_preserve_infinity_and_count_down_finite_leases() {
    let remaining = |total, now| lease_remaining_secs(total, 1_200, now, 1_000);
    assert_eq!(remaining(u32::MAX, 2_200), u32::MAX);
    assert_eq!(remaining(u32::MAX, u64::MAX), u32::MAX);
    assert_eq!(remaining(u32::MAX - 1, 2_200), u32::MAX - 2);
    assert_eq!(remaining(2, 2_199), 2);
    assert_eq!(remaining(2, 2_200), 1);
    assert_eq!(remaining(2, 3_200), 0);
}
