// ============================================================================
// kernel/src/net/api/connections.rs - TCP/UDP接続情報・ARP操作
// ============================================================================
//! TCP接続一覧、UDPソケット一覧、ARPキャッシュの取得・操作。

use alloc::string::String;
use alloc::vec::Vec;

use crate::net::l2::ethernet::MacAddress;
use crate::net::l3::ipv4::Ipv4Address;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::manager::NetIfId;

extern crate alloc;

/// TCP connection info for netstat.
#[derive(Debug)]
pub struct TcpConnectionInfo {
    pub local_addr: String,
    pub remote_addr: String,
    pub state: String,
}

/// UDP socket info for netstat.
#[derive(Debug)]
pub struct UdpEndpointInfo {
    pub local_addr: String,
    pub remote_addr: String,
}

/// ARP cache entry.
#[derive(Debug)]
pub struct ArpCacheEntry {
    pub ip: [u8; 4],
    pub mac: [u8; 6],
    pub complete: bool,
}

pub(crate) fn udp_endpoint_infos_from_runtime_in(
    runtime: NetRuntimeHandle,
) -> Vec<UdpEndpointInfo> {
    let mut result = Vec::new();
    crate::net::l4::socket::for_each_socket_in(runtime, |endpoint| {
        if !endpoint.is_udp() {
            return;
        }
        let Some(local_addr) = endpoint.with_inner(|inner| inner.local_addr).flatten() else {
            return;
        };
        result.push(UdpEndpointInfo {
            local_addr: alloc::format!("*:{}", local_addr.port()),
            remote_addr: String::from("*:*"),
        });
    });
    result
}

// ============================================================================
// 非同期API（推奨）
// ============================================================================

use crate::net::runtime::command::{
    self, CommandFuture, CommandReplyTicket, new_command_channel_in,
};
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

/// 非同期ARPキャッシュ取得Future
pub struct GetArpCacheFuture {
    runtime: NetRuntimeHandle,
    reply: CommandReplyTicket<Vec<ArpCacheEntry>>,
    command_future: CommandFuture<Vec<ArpCacheEntry>>,
    sent: bool,
}

impl GetArpCacheFuture {
    fn new(runtime: NetRuntimeHandle) -> Self {
        let (reply, command_future) = new_command_channel_in(runtime);
        Self {
            runtime,
            reply,
            command_future,
            sent: false,
        }
    }

    pub(crate) async fn checked(mut self) -> Result<Vec<ArpCacheEntry>, &'static str> {
        let rows = (&mut self).await;
        checked_connection_rows(self.sent, rows)
    }
}

impl Future for GetArpCacheFuture {
    type Output = Vec<ArpCacheEntry>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        if !this.sent {
            let mut enqueue = crate::net::runtime::command::send_command_in(
                this.runtime,
                crate::net::runtime::command::RuntimeCommand::Control(
                    crate::net::runtime::command::ControlCommand::GetArpCache { reply: this.reply },
                ),
            );
            match core::future::Future::poll(core::pin::Pin::new(&mut enqueue), cx) {
                Poll::Ready(Ok(())) => this.sent = true,
                Poll::Ready(Err(_)) => return Poll::Ready(Vec::new()),
                Poll::Pending => return Poll::Pending,
            }
        }

        Pin::new(&mut this.command_future).poll(cx)
    }
}

pub fn get_arp_cache_in(runtime: NetRuntimeHandle) -> GetArpCacheFuture {
    GetArpCacheFuture::new(runtime)
}

/// Best-effort compatibility entry point; does not wait for the cache update.
pub fn enqueue_arp_cache_insert_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    ip: Ipv4Address,
    mac: MacAddress,
) {
    let _ = try_enqueue_arp_cache_insert_in(runtime, if_id, ip, mac);
}

/// Reports queue admission only, not whether the worker updated the cache.
pub(crate) fn try_enqueue_arp_cache_insert_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    ip: Ipv4Address,
    mac: MacAddress,
) -> bool {
    enqueue_arp_cache_insert(if_id, ip, mac, |request| {
        command::try_enqueue_command_in(runtime, request).is_ok()
    })
}

fn enqueue_arp_cache_insert(
    if_id: NetIfId,
    ip: Ipv4Address,
    mac: MacAddress,
    enqueue: impl FnOnce(command::RuntimeCommand) -> bool,
) -> bool {
    enqueue(command::RuntimeCommand::Control(
        command::ControlCommand::ArpInsert {
            if_id,
            ip: *ip.as_bytes(),
            mac: *mac.as_bytes(),
        },
    ))
}

// Legacy futures return an empty list on dispatch failure. Only a completed
// future with a successfully submitted command carries a worker's list.
fn checked_connection_rows<T>(sent: bool, rows: Vec<T>) -> Result<Vec<T>, &'static str> {
    sent.then_some(rows).ok_or("network event dispatch failed")
}

/// 非同期UDPエンドポイント一覧取得Future
pub struct GetUdpEndpointsFuture {
    runtime: NetRuntimeHandle,
    reply: CommandReplyTicket<Vec<UdpEndpointInfo>>,
    command_future: CommandFuture<Vec<UdpEndpointInfo>>,
    sent: bool,
}

impl GetUdpEndpointsFuture {
    fn new(runtime: NetRuntimeHandle) -> Self {
        let (reply, command_future) = new_command_channel_in(runtime);
        Self {
            runtime,
            reply,
            command_future,
            sent: false,
        }
    }

    pub(crate) async fn checked(mut self) -> Result<Vec<UdpEndpointInfo>, &'static str> {
        let rows = (&mut self).await;
        checked_connection_rows(self.sent, rows)
    }
}

impl Future for GetUdpEndpointsFuture {
    type Output = Vec<UdpEndpointInfo>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        if !this.sent {
            let mut enqueue = crate::net::runtime::command::send_command_in(
                this.runtime,
                crate::net::runtime::command::RuntimeCommand::Control(
                    crate::net::runtime::command::ControlCommand::GetUdpEndpoints {
                        reply: this.reply,
                    },
                ),
            );
            match core::future::Future::poll(core::pin::Pin::new(&mut enqueue), cx) {
                Poll::Ready(Ok(())) => this.sent = true,
                Poll::Ready(Err(_)) => return Poll::Ready(Vec::new()),
                Poll::Pending => return Poll::Pending,
            }
        }

        Pin::new(&mut this.command_future).poll(cx)
    }
}

pub fn get_udp_endpoints_in(runtime: NetRuntimeHandle) -> GetUdpEndpointsFuture {
    GetUdpEndpointsFuture::new(runtime)
}

/// 非同期TCP接続一覧取得Future
pub struct GetTcpConnectionsFuture {
    runtime: NetRuntimeHandle,
    reply: CommandReplyTicket<Vec<TcpConnectionInfo>>,
    command_future: CommandFuture<Vec<TcpConnectionInfo>>,
    sent: bool,
}

impl GetTcpConnectionsFuture {
    fn new(runtime: NetRuntimeHandle) -> Self {
        let (reply, command_future) = new_command_channel_in(runtime);
        Self {
            runtime,
            reply,
            command_future,
            sent: false,
        }
    }

    pub(crate) async fn checked(mut self) -> Result<Vec<TcpConnectionInfo>, &'static str> {
        let rows = (&mut self).await;
        checked_connection_rows(self.sent, rows)
    }
}

impl Future for GetTcpConnectionsFuture {
    type Output = Vec<TcpConnectionInfo>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        if !this.sent {
            let mut enqueue = crate::net::runtime::command::send_command_in(
                this.runtime,
                crate::net::runtime::command::RuntimeCommand::Control(
                    crate::net::runtime::command::ControlCommand::GetTcpConnections {
                        reply: this.reply,
                    },
                ),
            );
            match core::future::Future::poll(core::pin::Pin::new(&mut enqueue), cx) {
                Poll::Ready(Ok(())) => this.sent = true,
                Poll::Ready(Err(_)) => return Poll::Ready(Vec::new()),
                Poll::Pending => return Poll::Pending,
            }
        }

        Pin::new(&mut this.command_future).poll(cx)
    }
}

pub fn get_tcp_connections_in(runtime: NetRuntimeHandle) -> GetTcpConnectionsFuture {
    GetTcpConnectionsFuture::new(runtime)
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn checked_connection_lists_distinguish_dispatch_failure_from_empty_replies() {
    use core::pin::pin;
    use core::task::Waker;

    fn rejected<T>(
        checked: impl Future<Output = Result<Vec<T>, &'static str>>,
        legacy: impl Future<Output = Vec<T>>,
    ) {
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            pin!(checked).poll(&mut cx),
            Poll::Ready(Err("network event dispatch failed"))
        ));
        assert!(matches!(pin!(legacy).poll(&mut cx), Poll::Ready(rows) if rows.is_empty()));
    }

    fn empty_reply<T>(
        checked: impl Future<Output = Result<Vec<T>, &'static str>>,
        ticket: CommandReplyTicket<Vec<T>>,
    ) where
        Vec<T>: command::CommandReplyPayload,
    {
        let mut cx = Context::from_waker(Waker::noop());
        let mut checked = pin!(checked);
        assert!(checked.as_mut().poll(&mut cx).is_pending());
        command::complete_command(ticket, Vec::new());
        assert!(matches!(checked.as_mut().poll(&mut cx), Poll::Ready(Ok(rows)) if rows.is_empty()));
    }

    assert!(crate::cpu::try_runtime().is_none());
    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    rejected(
        get_arp_cache_in(runtime).checked(),
        get_arp_cache_in(runtime),
    );
    rejected(
        get_tcp_connections_in(runtime).checked(),
        get_tcp_connections_in(runtime),
    );
    rejected(
        get_udp_endpoints_in(runtime).checked(),
        get_udp_endpoints_in(runtime),
    );

    // Start at the admitted phase and complete the real tickets directly.
    // No ARP cache, connection table or endpoint registry is consulted.
    let mut arp = get_arp_cache_in(runtime);
    arp.sent = true;
    let arp_ticket = arp.reply;
    empty_reply(arp.checked(), arp_ticket);
    let mut tcp = get_tcp_connections_in(runtime);
    tcp.sent = true;
    let tcp_ticket = tcp.reply;
    empty_reply(tcp.checked(), tcp_ticket);
    let mut udp = get_udp_endpoints_in(runtime);
    udp.sent = true;
    let udp_ticket = udp.reply;
    empty_reply(udp.checked(), udp_ticket);
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn arp_insert_reports_queue_admission_without_updating_the_cache() {
    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    let cpu = runtime
        .context()
        .cpu_resources(crate::cpu::CpuId::BOOTSTRAP)
        .unwrap();
    let queue = &cpu.command_queue;
    let if_id = NetIfId(7);
    let ip = Ipv4Address::new([192, 0, 2, 17]);
    let mac = MacAddress::new([2, 0, 0, 0, 0, 17]);

    // No host CPU is installed. Exercise that refusal, then select the
    // isolated queue directly to observe admission and drain without a worker.
    assert!(crate::cpu::try_runtime().is_none());
    assert!(!try_enqueue_arp_cache_insert_in(runtime, if_id, ip, mac));
    assert!(queue.is_quiescent());
    let enqueue = || enqueue_arp_cache_insert(if_id, ip, mac, |request| queue.send(request));
    assert!(enqueue());
    queue.begin_drain();
    assert!(!enqueue());
    assert!(matches!(
        queue.recv(),
        Some(command::RuntimeCommand::Control(
            command::ControlCommand::ArpInsert {
                if_id: NetIfId(7),
                ip: [192, 0, 2, 17],
                mac: [2, 0, 0, 0, 0, 17],
            }
        ))
    ));
    assert!(queue.is_quiescent());
}
