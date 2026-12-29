// ============================================================================
// kernel/src/net/runtime/command.rs - Runtime command bus
// ============================================================================
//! # Runtime command bus
//!
//! RuntimeCommand, RuntimeCommandQueue, CommandWaitFuture

use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::context::{NetCpuResourceError, NetCpuResources};
use crate::sync::atomic_waker::AtomicWaker;
use crate::sync::lockfree::MpscTryPushError;
use crate::sync::{MpscRingBuffer, PoisonLock, WakerQueue};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::marker::PhantomData;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

use crate::net::datapath::mempool::PacketRef;
use crate::net::l4::types::{EndpointAddr, EndpointError, SocketId};
use crate::net::l4::udp::UdpPorts;
use crate::net::runtime::device::TxBody;
use crate::net::runtime::manager::NetIfId;
use crate::net::types::InterfaceScope;
use kernel_api::resource::net::PacketPayload;
use kernel_api::service::netdev::RxSubmitError;

#[derive(Debug)]
pub(crate) enum RuntimeCommand {
    Ingress(IngressCommand),
    Transport(TransportCommand),
    Control(ControlCommand),
}

impl RuntimeCommand {
    /// Aggregate statistics lock peer stacks. Send/close use the socket and
    /// TCB tables directly and may notify application tasks synchronously.
    pub(super) fn dispatch_without_stack_guard(&self) -> bool {
        matches!(
            self,
            Self::Control(
                ControlCommand::GetInterfaceStats { .. }
                    | ControlCommand::ListInterfaceStats { .. }
            ) | Self::Transport(
                TransportCommand::TcpDataReady { .. } | TransportCommand::CloseSocket { .. }
            )
        )
    }
}

#[derive(Debug)]
pub(crate) enum IngressCommand {
    Packet {
        if_id: NetIfId,
        packet: PacketRef,
    },
    ReassembledIpv6 {
        if_id: NetIfId,
        link_epoch: u64,
        payload: PacketPayload,
    },
}

#[derive(Debug)]
pub(crate) enum TransportCommand {
    TcpDataReady {
        socket_id: SocketId,
    },
    CloseSocket {
        socket_id: SocketId,
    },
    UdpSendTo {
        socket_id: SocketId,
        reply: CommandReplyTicket<Result<usize, crate::net::types::NetworkError>>,
        payload: crate::net::l4::udp::UdpPayload,
        remote: EndpointAddr,
    },
    RawSend(RawSendCommand),
    TcpDial {
        local: EndpointAddr,
        remote: EndpointAddr,
        scope: InterfaceScope,
        reply: CommandReplyTicket<
            Result<crate::net::l4::tcp::TcpConnection, crate::net::l4::tcp::TcpError>,
        >,
    },
    TcpBind {
        local: EndpointAddr,
        scope: InterfaceScope,
        backlog: u32,
        reply: CommandReplyTicket<
            Result<crate::net::l4::tcp::TcpAcceptor, crate::net::l4::tcp::TcpError>,
        >,
    },
}

/// A transport datagram whose IP header the network stack generates.
#[derive(Debug)]
pub(crate) enum RawSendCommand {
    Ipv4 {
        scope: InterfaceScope,
        dst: [u8; 4],
        transport: RawIpv4Transport,
    },
    Ipv6 {
        scope: InterfaceScope,
        dst: [u8; 16],
        transport: RawIpv6Transport,
    },
}

#[derive(Debug)]
pub(crate) enum RawIpv4Transport {
    /// UDP payload; the stack prepends the UDP header and checksum.
    Udp {
        src: [u8; 4],
        ports: UdpPorts,
        ttl: u8,
        payload: PacketPayload,
    },
    /// Complete TCP segment, header and checksum included.
    Tcp { src: [u8; 4], segment: TxBody },
}

#[derive(Debug)]
pub(crate) enum RawIpv6Transport {
    /// UDP payload; the stack prepends the UDP header and checksum.
    Udp {
        link_epoch: u64,
        src: [u8; 16],
        ports: UdpPorts,
        ttl: u8,
        payload: PacketPayload,
    },
    /// Complete TCP segment, header and checksum included.
    Tcp { src: [u8; 16], segment: TxBody },
}

/// Transfer a datagram to the command worker, which owns reporting delivery failures.
///
/// # Errors
/// Returns the original datagram if command admission fails.
///
/// # Panics
/// Panics if the queue returns a different command variant on rejection.
pub(crate) fn enqueue_raw_send_in(
    runtime: NetRuntimeHandle,
    command: RawSendCommand,
) -> Result<(), RawSendCommand> {
    match try_enqueue_command_in(
        runtime,
        RuntimeCommand::Transport(TransportCommand::RawSend(command)),
    ) {
        Ok(()) => Ok(()),
        Err(RuntimeCommand::Transport(TransportCommand::RawSend(command))) => Err(command),
        Err(_) => unreachable!("command rejection returns the original datagram"),
    }
}

pub(crate) fn enqueue_udp_v6_on_link_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    link_epoch: u64,
    src_ip: crate::net::l3::ipv6::Ipv6Address,
    dst_ip: crate::net::l3::ipv6::Ipv6Address,
    ports: UdpPorts,
    payload: PacketPayload,
    ttl: u8,
) -> bool {
    enqueue_raw_send_in(
        runtime,
        RawSendCommand::Ipv6 {
            scope: InterfaceScope::Pinned(if_id),
            dst: dst_ip.octets(),
            transport: RawIpv6Transport::Udp {
                link_epoch,
                src: src_ip.octets(),
                ports,
                ttl,
                payload,
            },
        },
    )
    .is_ok()
}

pub(crate) fn enqueue_udp_send_on_with_src_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    src_ip: crate::net::l3::ipv4::Ipv4Address,
    dst_ip: crate::net::l3::ipv4::Ipv4Address,
    ports: UdpPorts,
    payload: PacketPayload,
    ttl: u8,
) -> bool {
    enqueue_raw_send_in(
        runtime,
        RawSendCommand::Ipv4 {
            scope: InterfaceScope::Pinned(if_id),
            dst: *dst_ip.as_bytes(),
            transport: RawIpv4Transport::Udp {
                src: *src_ip.as_bytes(),
                ports,
                ttl,
                payload,
            },
        },
    )
    .is_ok()
}

#[derive(Debug)]
pub(crate) enum ControlCommand {
    IcmpEchoRequest {
        target: [u8; 4],
        sequence: u16,
        owner: Option<crate::net::runtime::icmp::EchoOwner>,
    },
    ArpResolveRequest {
        if_id: NetIfId,
        target_ip: [u8; 4],
    },
    NdpResolveRequest {
        if_id: NetIfId,
        target_ip: [u8; 16],
    },
    MulticastJoin {
        owner: SocketId,
        if_id: NetIfId,
        group: [u8; 4],
        reply: CommandReplyTicket<bool>,
    },
    MulticastLeave {
        owner: SocketId,
        group: [u8; 4],
        reply: CommandReplyTicket<bool>,
    },
    ProcessLocalTimeouts,
    ProcessGlobalTimeouts,
    InterfaceTopologyDirty {
        revision: crate::net::runtime::manager::InterfaceTopologyRevision,
    },
    ArpProbe {
        if_id: NetIfId,
        target_ip: [u8; 4],
        reply: CommandReplyTicket<bool>,
    },
    CheckArpConflict {
        if_id: NetIfId,
        target_ip: [u8; 4],
        reply: CommandReplyTicket<Option<bool>>,
    },
    NeighborResolvedV4 {
        if_id: NetIfId,
        link_epoch: u64,
        ip: [u8; 4],
        mac: [u8; 6],
    },
    NeighborCacheV6 {
        if_id: NetIfId,
        link_epoch: u64,
        ip: crate::net::l3::ipv6::Ipv6Address,
        update: crate::net::l3::ndp::NeighborUpdate,
        observed_at: u64,
    },
    GetPrimaryInterfaceConfig {
        reply: CommandReplyTicket<Option<crate::net::api::config::InterfaceConfigSnapshot>>,
    },
    GetInterfaceConfig {
        if_id: u16,
        reply: CommandReplyTicket<Option<crate::net::api::config::InterfaceConfigSnapshot>>,
    },
    ListInterfaceConfigs {
        reply: CommandReplyTicket<Vec<crate::net::api::config::InterfaceConfigSnapshot>>,
    },
    GetInterfaceStats {
        if_id: u16,
        reply: CommandReplyTicket<Option<crate::net::api::config::InterfaceStatsSnapshot>>,
    },
    ListInterfaceStats {
        reply: CommandReplyTicket<Vec<crate::net::api::config::InterfaceStatsSnapshot>>,
    },
    ListInterfaces {
        reply: CommandReplyTicket<Vec<crate::net::api::config::InterfaceSnapshot>>,
    },
    GetNetworkSnapshot {
        reply: CommandReplyTicket<crate::net::obs::NetSnapshot>,
    },
    GetNetworkRecentEvents {
        limit: usize,
        reply: CommandReplyTicket<Vec<crate::net::obs::NetTraceEvent>>,
    },
    GetArpCache {
        reply: CommandReplyTicket<Vec<crate::net::api::connections::ArpCacheEntry>>,
    },
    ArpInsert {
        if_id: NetIfId,
        ip: [u8; 4],
        mac: [u8; 6],
    },
    GetUdpEndpoints {
        reply: CommandReplyTicket<Vec<crate::net::api::connections::UdpEndpointInfo>>,
    },
    GetDhcpState {
        if_id: Option<u16>,
        reply: CommandReplyTicket<crate::net::api::dhcp::DhcpRuntimeState>,
    },
    ListDhcpStates {
        reply: CommandReplyTicket<Vec<crate::net::api::dhcp::InterfaceDhcpState>>,
    },
    DhcpRenew {
        reply: CommandReplyTicket<Result<(), alloc::string::String>>,
    },
    DhcpRelease {
        reply: CommandReplyTicket<bool>,
    },
    DhcpDiscover {
        reply: CommandReplyTicket<Option<crate::net::api::dhcp::DhcpOfferInfo>>,
    },
    DhcpInform {
        reply: CommandReplyTicket<Result<(), alloc::string::String>>,
    },
    DhcpLastDeclined {
        reply: CommandReplyTicket<Option<[u8; 4]>>,
    },
    DhcpLastReleased {
        reply: CommandReplyTicket<Option<[u8; 4]>>,
    },
    GetTcpConnections {
        reply: CommandReplyTicket<Vec<crate::net::api::connections::TcpConnectionInfo>>,
    },
    FirewallEnable {
        reply: CommandReplyTicket<Result<(), &'static str>>,
    },
    FirewallDisable {
        reply: CommandReplyTicket<Result<(), &'static str>>,
    },
    FirewallStatus {
        reply: CommandReplyTicket<alloc::string::String>,
    },
    FirewallListRules {
        reply: CommandReplyTicket<alloc::string::String>,
    },
    FirewallStats {
        reply: CommandReplyTicket<alloc::string::String>,
    },
    FirewallAddRule {
        rule: crate::net::security::firewall::FirewallRule,
        reply: CommandReplyTicket<Result<u64, alloc::string::String>>,
    },
    FirewallRemoveRule {
        id: u64,
        reply: CommandReplyTicket<Result<bool, alloc::string::String>>,
    },
    FirewallClearRules {
        reply: CommandReplyTicket<Result<(), alloc::string::String>>,
    },
    FirewallSetDefaultPolicy {
        direction: crate::net::security::firewall::FirewallDirection,
        action: crate::net::security::firewall::FirewallAction,
        reply: CommandReplyTicket<Result<(), alloc::string::String>>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CommandReplyTicket<T> {
    runtime: NetRuntimeHandle,
    id: u64,
    _marker: PhantomData<fn() -> T>,
}

impl<T> Copy for CommandReplyTicket<T> {}

impl<T> Clone for CommandReplyTicket<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> CommandReplyTicket<T> {
    const fn new(runtime: NetRuntimeHandle, id: u64) -> Self {
        Self {
            runtime,
            id,
            _marker: PhantomData,
        }
    }
}

pub(crate) enum CommandReplyValue {
    UdpSend(Result<usize, crate::net::types::NetworkError>),
    TcpConnection(Result<crate::net::l4::tcp::TcpConnection, crate::net::l4::tcp::TcpError>),
    TcpAcceptor(Result<crate::net::l4::tcp::TcpAcceptor, crate::net::l4::tcp::TcpError>),
    Bool(bool),
    IcmpEcho(Result<u64, ()>),
    OptionBool(Option<bool>),
    OptionIpv6(Option<[u8; 16]>),
    OptionInterfaceConfig(Option<crate::net::api::config::InterfaceConfigSnapshot>),
    InterfaceConfigs(Vec<crate::net::api::config::InterfaceConfigSnapshot>),
    OptionInterfaceStats(Option<crate::net::api::config::InterfaceStatsSnapshot>),
    InterfaceStats(Vec<crate::net::api::config::InterfaceStatsSnapshot>),
    Interfaces(Vec<crate::net::api::config::InterfaceSnapshot>),
    NetworkSnapshot(crate::net::obs::NetSnapshot),
    NetworkRecentEvents(Vec<crate::net::obs::NetTraceEvent>),
    ArpCache(Vec<crate::net::api::connections::ArpCacheEntry>),
    UdpEndpoints(Vec<crate::net::api::connections::UdpEndpointInfo>),
    DhcpState(crate::net::api::dhcp::DhcpRuntimeState),
    DhcpStates(Vec<crate::net::api::dhcp::InterfaceDhcpState>),
    StringUnit(Result<(), alloc::string::String>),
    DhcpOffer(Option<crate::net::api::dhcp::DhcpOfferInfo>),
    OptionIpv4(Option<[u8; 4]>),
    TcpConnections(Vec<crate::net::api::connections::TcpConnectionInfo>),
    StaticStrUnit(Result<(), &'static str>),
    Text(alloc::string::String),
    StringU64(Result<u64, alloc::string::String>),
    StringBool(Result<bool, alloc::string::String>),
}

impl CommandReplyValue {
    fn kind(&self) -> &'static str {
        match self {
            Self::TcpConnection(_) => "TcpConnection",
            Self::TcpAcceptor(_) => "TcpAcceptor",
            Self::UdpSend(_) => "UdpSend",
            Self::Bool(_) => "Bool",
            Self::IcmpEcho(_) => "IcmpEcho",
            Self::OptionBool(_) => "OptionBool",
            Self::OptionIpv6(_) => "OptionIpv6",
            Self::OptionInterfaceConfig(_) => "OptionInterfaceConfig",
            Self::InterfaceConfigs(_) => "InterfaceConfigs",
            Self::OptionInterfaceStats(_) => "OptionInterfaceStats",
            Self::InterfaceStats(_) => "InterfaceStats",
            Self::Interfaces(_) => "Interfaces",
            Self::NetworkSnapshot(_) => "NetworkSnapshot",
            Self::NetworkRecentEvents(_) => "NetworkRecentEvents",
            Self::ArpCache(_) => "ArpCache",
            Self::UdpEndpoints(_) => "UdpEndpoints",
            Self::DhcpState(_) => "DhcpState",
            Self::DhcpStates(_) => "DhcpStates",
            Self::StringUnit(_) => "StringUnit",
            Self::DhcpOffer(_) => "DhcpOffer",
            Self::OptionIpv4(_) => "OptionIpv4",
            Self::TcpConnections(_) => "TcpConnections",
            Self::StaticStrUnit(_) => "StaticStrUnit",
            Self::Text(_) => "Text",
            Self::StringU64(_) => "StringU64",
            Self::StringBool(_) => "StringBool",
        }
    }
}

pub(crate) trait CommandReplyPayload: Sized {
    fn into_reply_value(self) -> CommandReplyValue;
    fn take_reply_value(value: CommandReplyValue) -> Option<Self>;

    fn reply_type_name() -> &'static str {
        core::any::type_name::<Self>()
    }
}

macro_rules! command_reply_payload {
    ($ty:ty, $variant:ident) => {
        impl CommandReplyPayload for $ty {
            fn into_reply_value(self) -> CommandReplyValue {
                CommandReplyValue::$variant(self)
            }

            fn take_reply_value(value: CommandReplyValue) -> Option<Self> {
                match value {
                    CommandReplyValue::$variant(value) => Some(value),
                    _ => None,
                }
            }
        }
    };
}

command_reply_payload!(
    Result<crate::net::l4::tcp::TcpConnection, crate::net::l4::tcp::TcpError>,
    TcpConnection
);
command_reply_payload!(
    Result<crate::net::l4::tcp::TcpAcceptor, crate::net::l4::tcp::TcpError>,
    TcpAcceptor
);
command_reply_payload!(Result<usize, crate::net::types::NetworkError>, UdpSend);
command_reply_payload!(bool, Bool);
command_reply_payload!(Result<u64, ()>, IcmpEcho);
command_reply_payload!(Option<bool>, OptionBool);
command_reply_payload!(Option<[u8; 16]>, OptionIpv6);
command_reply_payload!(
    Option<crate::net::api::config::InterfaceConfigSnapshot>,
    OptionInterfaceConfig
);
command_reply_payload!(
    Vec<crate::net::api::config::InterfaceConfigSnapshot>,
    InterfaceConfigs
);
command_reply_payload!(
    Option<crate::net::api::config::InterfaceStatsSnapshot>,
    OptionInterfaceStats
);
command_reply_payload!(
    Vec<crate::net::api::config::InterfaceStatsSnapshot>,
    InterfaceStats
);
command_reply_payload!(Vec<crate::net::api::config::InterfaceSnapshot>, Interfaces);
command_reply_payload!(crate::net::obs::NetSnapshot, NetworkSnapshot);
command_reply_payload!(Vec<crate::net::obs::NetTraceEvent>, NetworkRecentEvents);
command_reply_payload!(Vec<crate::net::api::connections::ArpCacheEntry>, ArpCache);
command_reply_payload!(
    Vec<crate::net::api::connections::UdpEndpointInfo>,
    UdpEndpoints
);
command_reply_payload!(crate::net::api::dhcp::DhcpRuntimeState, DhcpState);
command_reply_payload!(Vec<crate::net::api::dhcp::InterfaceDhcpState>, DhcpStates);
command_reply_payload!(Result<(), alloc::string::String>, StringUnit);
command_reply_payload!(Option<crate::net::api::dhcp::DhcpOfferInfo>, DhcpOffer);
command_reply_payload!(Option<[u8; 4]>, OptionIpv4);
command_reply_payload!(
    Vec<crate::net::api::connections::TcpConnectionInfo>,
    TcpConnections
);
command_reply_payload!(Result<(), &'static str>, StaticStrUnit);
command_reply_payload!(alloc::string::String, Text);
command_reply_payload!(Result<u64, alloc::string::String>, StringU64);
command_reply_payload!(Result<bool, alloc::string::String>, StringBool);

struct CommandReplyEntry {
    value: Option<CommandReplyValue>,
    waker: Option<Waker>,
}

impl CommandReplyEntry {
    const fn new() -> Self {
        Self {
            value: None,
            waker: None,
        }
    }
}

pub(crate) struct CommandReplyRegistry {
    next_id: AtomicU64,
    entries: PoisonLock<BTreeMap<u64, CommandReplyEntry>>,
}

impl CommandReplyRegistry {
    pub(crate) fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            entries: PoisonLock::new(BTreeMap::new()),
        }
    }

    fn reserve<T: CommandReplyPayload>(&self, runtime: NetRuntimeHandle) -> CommandReplyTicket<T> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(id, CommandReplyEntry::new());
        CommandReplyTicket::new(runtime, id)
    }

    fn poll<T: CommandReplyPayload>(
        &self,
        ticket: CommandReplyTicket<T>,
        cx: &mut Context<'_>,
    ) -> Poll<T> {
        // Readiness and registration share one lock. RawWaker clone/drop
        // callbacks, like wake, may synchronously re-enter this registry.
        let mut replacement = Some(cx.waker().clone());
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = entries.get_mut(&ticket.id) else {
            return Poll::Pending;
        };
        let Some(value) = entry.value.take() else {
            core::mem::swap(&mut entry.waker, &mut replacement);
            return Poll::Pending;
        };
        let retired = entries.remove(&ticket.id);
        drop(entries);
        drop(retired);
        Poll::Ready(take_reply_or_type_mismatch::<T>(value))
    }

    fn complete(&self, id: u64, value: CommandReplyValue) {
        let (retired, waker) = {
            let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = entries.get_mut(&id) else {
                return;
            };
            (entry.value.replace(value), entry.waker.take())
        };
        drop(retired);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn unregister<T>(&self, ticket: CommandReplyTicket<T>) {
        // A cancelled reply can own a connection whose destructor calls
        // back into the network stack. Retire the whole entry after unlock.
        let retired = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&ticket.id);
        drop(retired);
    }
}

fn take_reply_or_type_mismatch<T: CommandReplyPayload>(value: CommandReplyValue) -> T {
    let received = value.kind();
    if let Some(value) = T::take_reply_value(value) {
        return value;
    }

    log::error!(
        target: "net::command",
        "[NET] command reply type mismatch: expected={} received={}",
        T::reply_type_name(),
        received
    );
    panic!(
        "command reply type mismatch: expected={} received={}",
        T::reply_type_name(),
        received
    );
}

pub(crate) struct CommandFuture<T> {
    ticket: CommandReplyTicket<T>,
}

impl<T: CommandReplyPayload> Future for CommandFuture<T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let ticket = self.get_mut().ticket;
        ticket.runtime.context().command_replies.poll(ticket, cx)
    }
}

impl<T> Drop for CommandFuture<T> {
    fn drop(&mut self) {
        self.ticket
            .runtime
            .context()
            .command_replies
            .unregister(self.ticket);
    }
}

/// Keep ticket and payload paired until the dispatcher's stack guard is gone.
/// Even a cancelled reply can run arbitrary cleanup (e.g. TCP handle drop).
#[must_use]
pub(crate) struct PendingReply {
    runtime: NetRuntimeHandle,
    id: u64,
    value: CommandReplyValue,
}

impl PendingReply {
    pub(super) fn new<T: CommandReplyPayload>(ticket: CommandReplyTicket<T>, value: T) -> Self {
        Self {
            runtime: ticket.runtime,
            id: ticket.id,
            value: value.into_reply_value(),
        }
    }

    pub(super) fn publish(self) {
        self.runtime
            .context()
            .command_replies
            .complete(self.id, self.value);
    }
}

impl core::fmt::Debug for PendingReply {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PendingReply")
            .field("id", &self.id)
            .field("kind", &self.value.kind())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
pub(crate) fn complete_command<T: CommandReplyPayload>(ticket: CommandReplyTicket<T>, value: T) {
    PendingReply::new(ticket, value).publish();
}

pub(crate) fn new_command_channel_in<T: CommandReplyPayload>(
    runtime: NetRuntimeHandle,
) -> (CommandReplyTicket<T>, CommandFuture<T>) {
    let ticket = runtime.context().command_replies.reserve(runtime);
    let future = CommandFuture { ticket };
    (ticket, future)
}

// ============================================================================
// ロックフリー有界 MPSC イベントキュー
// ============================================================================

pub(crate) const NETWORK_EVENT_QUEUE_CAPACITY: usize = 256;
const NETWORK_EVENT_QUEUE_BACKING_CAPACITY: usize = NETWORK_EVENT_QUEUE_CAPACITY + 1;

/// ロックフリー有界 MPSC イベントキュー
///
/// 複数のプロデューサー（ISR, ドライバ, プロトコル層）から
/// 単一のコンシューマー（runtime_command_task）への
/// イベント配信をロックフリーで実現する。
///
/// ## 設計
///
/// - 固定サイズリングバッファ（実効容量 256）
/// - shared `MpscRingBuffer` による順序保証付き配信
/// - `AtomicWaker` による ISR-safe タスク起床
pub(crate) struct RuntimeCommandQueue {
    queue: MpscRingBuffer<RuntimeCommand, NETWORK_EVENT_QUEUE_BACKING_CAPACITY>,
    producer_state: AtomicUsize,
    /// The service host admits one consumer per runtime and CPU.
    consumer: AtomicWaker,
    /// タスクコンテキストのプロデューサー向け空き待ち通知
    space_waiters: WakerQueue,
}

const PRODUCER_ADMISSION_CLOSED: usize = 1usize << (usize::BITS - 1);
const ACTIVE_PRODUCER_MASK: usize = !PRODUCER_ADMISSION_CLOSED;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommandAdmissionState {
    Open,
    Draining,
}

enum CommandSendRejection {
    Closed,
    Full,
}

struct ProducerAdmission<'a> {
    queue: &'a RuntimeCommandQueue,
}

impl Drop for ProducerAdmission<'_> {
    fn drop(&mut self) {
        let previous = self.queue.producer_state.fetch_sub(1, Ordering::AcqRel);
        assert_ne!(
            previous & ACTIVE_PRODUCER_MASK,
            0,
            "network command producer admission underflow"
        );
        if previous == (PRODUCER_ADMISSION_CLOSED | 1) {
            if crate::cpu::CurrentCpu::acquire().is_some_and(|cpu| cpu.in_interrupt()) {
                self.queue.consumer.wake_from_isr();
            } else {
                self.queue.consumer.wake();
            }
        }
    }
}

impl RuntimeCommandQueue {
    /// 新規作成
    pub const fn new(admission: CommandAdmissionState) -> Self {
        Self {
            queue: MpscRingBuffer::new(),
            producer_state: AtomicUsize::new(match admission {
                CommandAdmissionState::Open => 0,
                CommandAdmissionState::Draining => PRODUCER_ADMISSION_CLOSED,
            }),
            consumer: AtomicWaker::new(),
            space_waiters: WakerQueue::new(),
        }
    }

    fn admit_producer(&self) -> Option<ProducerAdmission<'_>> {
        let mut state = self.producer_state.load(Ordering::Acquire);
        // LOOP_PROOF: mode=event; reason=Admission returns on a successful atomic reservation or observes closed producer admission;
        loop {
            if state & PRODUCER_ADMISSION_CLOSED != 0 {
                return None;
            }
            assert_ne!(
                state & ACTIVE_PRODUCER_MASK,
                ACTIVE_PRODUCER_MASK,
                "network command producer admission count exhausted"
            );
            match self.producer_state.compare_exchange_weak(
                state,
                state + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(ProducerAdmission { queue: self });
                }
                Err(observed) => state = observed,
            }
        }
    }

    fn try_admit_producer(&self) -> Result<ProducerAdmission<'_>, RxSubmitError> {
        let state = self.producer_state.load(Ordering::Acquire);
        if state & PRODUCER_ADMISSION_CLOSED != 0 {
            return Err(RxSubmitError::QueueClosed);
        }
        if state & ACTIVE_PRODUCER_MASK == ACTIVE_PRODUCER_MASK {
            return Err(RxSubmitError::QueueContended);
        }
        self.producer_state
            .compare_exchange(state, state + 1, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ProducerAdmission { queue: self })
            .map_err(|observed| {
                if observed & PRODUCER_ADMISSION_CLOSED != 0 {
                    RxSubmitError::QueueClosed
                } else {
                    RxSubmitError::QueueContended
                }
            })
    }

    pub(crate) fn begin_drain(&self) {
        self.producer_state
            .fetch_or(PRODUCER_ADMISSION_CLOSED, Ordering::AcqRel);
        self.space_waiters.wake_all();
        self.consumer.wake();
    }

    pub(crate) fn publish_online(&self) {
        self.producer_state
            .fetch_and(ACTIVE_PRODUCER_MASK, Ordering::AcqRel);
        self.space_waiters.wake_all();
    }

    pub(crate) fn is_accepting(&self) -> bool {
        self.producer_state.load(Ordering::Acquire) & PRODUCER_ADMISSION_CLOSED == 0
    }

    pub(crate) fn is_quiescent(&self) -> bool {
        let producer_state = self.producer_state.load(Ordering::Acquire);
        producer_state & ACTIVE_PRODUCER_MASK == 0 && self.queue.is_empty()
    }

    /// イベント送信（所有権を保持したまま失敗を返す版）
    fn send_owned(&self, command: RuntimeCommand) -> Result<(), RuntimeCommand> {
        self.send_classified(command)
            .map_err(|(_, command)| command)
    }

    fn send_classified(
        &self,
        command: RuntimeCommand,
    ) -> Result<(), (CommandSendRejection, RuntimeCommand)> {
        let Some(_admission) = self.admit_producer() else {
            return Err((CommandSendRejection::Closed, command));
        };
        self.queue
            .push(command)
            .map_err(|command| (CommandSendRejection::Full, command))?;
        self.consumer.wake();
        Ok(())
    }

    /// A failed ingress admission drops the completed packet. An interrupt
    /// may have preempted another producer, so this path cannot wait for it.
    fn try_send_ingress(&self, command: RuntimeCommand) -> Result<(), RxSubmitError> {
        let _admission = self.try_admit_producer()?;
        self.queue
            .try_push(command)
            .map_err(|(cause, _)| match cause {
                MpscTryPushError::Full => RxSubmitError::QueueFull,
                MpscTryPushError::Contended => RxSubmitError::QueueContended,
            })?;
        if crate::cpu::CurrentCpu::acquire().is_none_or(|cpu| cpu.in_interrupt()) {
            self.consumer.wake_from_isr();
        } else {
            self.consumer.wake();
        }
        Ok(())
    }

    /// イベント送信（プロデューサー側 — 通常コンテキストから安全に呼び出し可能）
    ///
    /// CAS ベースでスロットを確保し、ロック取得なしでイベントを書き込む。
    /// キュー満杯時は `false` を返す（バックプレッシャー）。
    pub(crate) fn send(&self, command: RuntimeCommand) -> bool {
        self.send_owned(command).is_ok()
    }

    /// Remove the next command. The queue's sole consumer owns this operation.
    pub(crate) fn recv(&self) -> Option<RuntimeCommand> {
        let command = self.queue.pop()?;
        self.space_waiters.wake_all();
        Some(command)
    }

    /// イベント待ち（非同期）
    pub(crate) fn wait_for_events(&self) -> CommandWaitFuture<'_> {
        CommandWaitFuture { queue: self }
    }
}

/// イベント待ちFuture
pub(crate) struct CommandWaitFuture<'a> {
    queue: &'a RuntimeCommandQueue,
}

impl<'a> Future for CommandWaitFuture<'a> {
    type Output = Option<RuntimeCommand>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // まずイベントがあるかチェック
        if let Some(command) = self.queue.recv() {
            return Poll::Ready(Some(command));
        }

        self.queue.consumer.register(cx.waker());

        // 再度チェック（Waker 登録中にイベントが来た可能性）
        if let Some(command) = self.queue.recv() {
            Poll::Ready(Some(command))
        } else if !self.queue.is_accepting() && self.queue.is_quiescent() {
            Poll::Ready(None)
        } else {
            Poll::Pending
        }
    }
}

fn runtime_context_for(
    runtime: NetRuntimeHandle,
) -> &'static crate::net::runtime::NetRuntimeContext {
    runtime.context()
}

pub(crate) fn command_resources_for_cpu_in(
    runtime: NetRuntimeHandle,
    cpu_id: crate::cpu::CpuId,
) -> Result<Arc<NetCpuResources>, NetCpuResourceError> {
    runtime_context_for(runtime).cpu_resources(cpu_id)
}

// Keep DHCP probes, replies and conflict queries on the same stack even
// when the DHCP task migrates. IGMP uses the fixed IPv4 protocol field,
// present even on non-initial fragments. Ingress still validates each frame.
fn uses_bootstrap_stack(command: &RuntimeCommand) -> bool {
    use crate::net::l2::ethernet::{EtherType, EthernetFrame};
    use crate::net::l3::ipv4::{IpProtocol, Ipv4Header};

    match command {
        RuntimeCommand::Control(
            ControlCommand::MulticastJoin { .. }
            | ControlCommand::MulticastLeave { .. }
            | ControlCommand::ArpProbe { .. }
            | ControlCommand::CheckArpConflict { .. }
            | ControlCommand::ProcessGlobalTimeouts,
        ) => true,
        RuntimeCommand::Ingress(IngressCommand::Packet { packet, .. }) => {
            let Some(frame) = EthernetFrame::parse(packet.data()) else {
                return false;
            };
            match frame.network_payload() {
                Some((EtherType::Arp, _)) => true,
                Some((EtherType::Ipv4, ip)) => crate::util::get_ref::<Ipv4Header>(ip, 0)
                    .is_some_and(|header| {
                        header.version() == 4 && header.protocol() == IpProtocol::Igmp
                    }),
                _ => false,
            }
        }
        _ => false,
    }
}

pub(super) fn command_target(command: &RuntimeCommand) -> Option<crate::cpu::CpuId> {
    let cpu_runtime = crate::cpu::try_runtime()?;
    let snapshot = cpu_runtime.snapshot();
    if uses_bootstrap_stack(command) {
        let owner = crate::cpu::CpuId::BOOTSTRAP;
        return snapshot.online().contains(owner).then_some(owner);
    }
    match command {
        RuntimeCommand::Ingress(IngressCommand::Packet { packet, .. }) => {
            snapshot.online().select(u64::from(packet.meta().flow_hash))
        }
        _ => crate::cpu::CurrentCpu::acquire()
            .map(|current| current.id())
            .filter(|cpu_id| snapshot.online().contains(*cpu_id)),
    }
}

#[inline]
pub(crate) fn try_enqueue_command_in(
    runtime: NetRuntimeHandle,
    command: RuntimeCommand,
) -> Result<(), RuntimeCommand> {
    let Some(target_cpu) = command_target(&command) else {
        return Err(command);
    };
    let Ok(resources) = command_resources_for_cpu_in(runtime, target_cpu) else {
        return Err(command);
    };
    resources.command_queue.send_owned(command)
}

#[inline]
pub(super) fn try_enqueue_ingress_packet_in(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    packet: PacketRef,
) -> Result<(), RxSubmitError> {
    let command = RuntimeCommand::Ingress(IngressCommand::Packet { if_id, packet });
    let target = command_target(&command).ok_or(RxSubmitError::QueueUnavailable)?;
    let resources = command_resources_for_cpu_in(runtime, target)
        .map_err(|_| RxSubmitError::QueueUnavailable)?;
    resources.command_queue.try_send_ingress(command)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct CommandBroadcastReport {
    pub(crate) targets: usize,
    pub(crate) enqueued: usize,
    pub(crate) unavailable: usize,
    pub(crate) saturated: usize,
}

pub(crate) fn broadcast_command_in(
    runtime: NetRuntimeHandle,
    command_factory: impl Fn() -> RuntimeCommand,
) -> CommandBroadcastReport {
    let mut report = CommandBroadcastReport::default();
    let Some(cpu_runtime) = crate::cpu::try_runtime() else {
        return report;
    };
    let snapshot = cpu_runtime.snapshot();
    for cpu_id in snapshot.online() {
        report.targets += 1;
        let Ok(resources) = command_resources_for_cpu_in(runtime, cpu_id) else {
            report.unavailable += 1;
            continue;
        };
        match resources
            .command_queue
            .send_classified(command_factory())
            .map_err(|(cause, _)| cause)
        {
            Ok(()) => report.enqueued += 1,
            Err(CommandSendRejection::Closed) => report.unavailable += 1,
            Err(CommandSendRejection::Full) => report.saturated += 1,
        }
    }
    report
}

pub(crate) fn mark_command_task_running(resources: &NetCpuResources) {
    let was_running = resources.command_task_running.swap(true, Ordering::AcqRel);
    if !was_running {
        resources.command_task_ready_waiters.wake_all();
    }
}

pub(crate) fn command_task_running(resources: &NetCpuResources) -> bool {
    resources.command_task_running.load(Ordering::Acquire)
}

pub(crate) fn mark_command_task_stopped(resources: &NetCpuResources) {
    resources
        .command_task_running
        .store(false, Ordering::Release);
    resources.command_task_ready_waiters.wake_all();
}

/// タスクコンテキスト向け非同期イベント送信Future
pub(crate) struct SendCommandFuture {
    runtime: NetRuntimeHandle,
    command: Option<RuntimeCommand>,
    target: Option<crate::cpu::CpuId>,
}

impl SendCommandFuture {
    pub(crate) fn new(runtime: NetRuntimeHandle, command: RuntimeCommand) -> Self {
        Self {
            runtime,
            command: Some(command),
            target: None,
        }
    }
}

impl Future for SendCommandFuture {
    type Output = Result<(), EndpointError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let runtime = this.runtime;
        if this.target.is_some_and(|target| {
            !crate::cpu::snapshot().online().contains(target)
                || command_resources_for_cpu_in(runtime, target)
                    .is_ok_and(|resources| !resources.command_queue.is_accepting())
        }) {
            this.target = None;
        }
        let target = match this.target {
            Some(target) => target,
            None => {
                let Some(command) = this.command.as_ref() else {
                    return Poll::Ready(Err(EndpointError::Internal));
                };
                let Some(target) = command_target(command) else {
                    return Poll::Ready(Err(EndpointError::NetworkUnreachable));
                };
                this.target = Some(target);
                target
            }
        };
        let Ok(resources) = command_resources_for_cpu_in(runtime, target) else {
            return Poll::Ready(Err(EndpointError::Internal));
        };

        if !command_task_running(&resources) {
            resources.command_task_ready_waiters.register(cx.waker());
            if !command_task_running(&resources) {
                return Poll::Pending;
            }
        }

        let command = this
            .command
            .take()
            .expect("send command future polled after completion");
        match resources.command_queue.send_owned(command) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(command) => {
                this.command = Some(command);
                if !resources.command_queue.is_accepting() {
                    this.target = None;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                resources.command_queue.space_waiters.register(cx.waker());

                let retry = this
                    .command
                    .take()
                    .expect("send command future lost pending command");
                match resources.command_queue.send_owned(retry) {
                    Ok(()) => Poll::Ready(Ok(())),
                    Err(command) => {
                        this.command = Some(command);
                        if !resources.command_queue.is_accepting() {
                            this.target = None;
                            cx.waker().wake_by_ref();
                        }
                        Poll::Pending
                    }
                }
            }
        }
    }
}

pub(crate) fn send_command_in(
    runtime: NetRuntimeHandle,
    command: RuntimeCommand,
) -> SendCommandFuture {
    SendCommandFuture::new(runtime, command)
}

/// カスタムFuture向けの遅延ディスパッチ状態
pub(crate) struct CommandDispatch {
    runtime: NetRuntimeHandle,
    enqueue: Option<SendCommandFuture>,
}

impl CommandDispatch {
    pub(crate) const fn new_in(runtime: NetRuntimeHandle) -> Self {
        Self {
            runtime,
            enqueue: None,
        }
    }

    pub(crate) fn poll<F>(
        &mut self,
        cx: &mut Context<'_>,
        command_fn: F,
    ) -> Poll<Result<(), EndpointError>>
    where
        F: FnOnce() -> RuntimeCommand,
    {
        if self.enqueue.is_none() {
            self.enqueue = Some(send_command_in(self.runtime, command_fn()));
        }

        let enqueue = self
            .enqueue
            .as_mut()
            .expect("async event dispatch missing enqueue future");
        match Pin::new(enqueue).poll(cx) {
            Poll::Ready(result) => {
                self.enqueue = None;
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_waker_can_poll_the_same_ticket_after_publication() {
        struct Reenter(CommandReplyTicket<bool>, AtomicUsize);

        impl alloc::task::Wake for Reenter {
            fn wake(self: Arc<Self>) {
                let replies = &self.0.runtime.context().command_replies;
                // Detect the regression without hanging on a recursive lock.
                assert!(replies.entries.try_lock().is_ok());
                let mut cx = Context::from_waker(Waker::noop());
                assert_eq!(replies.poll(self.0, &mut cx), Poll::Ready(true));
                self.1.fetch_add(1, Ordering::Relaxed);
            }
        }

        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        let (ticket, mut reply) = new_command_channel_in::<bool>(runtime);
        let observer = Arc::new(Reenter(ticket, AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&observer));
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut reply).poll(&mut cx).is_pending());
        complete_command(ticket, true);
        assert_eq!(observer.1.load(Ordering::Relaxed), 1);
        drop(reply);
        complete_command(ticket, false);
        assert_eq!(observer.1.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn reply_replacement_and_cancellation_release_wakers_after_unlock() {
        struct Observer(NetRuntimeHandle, Arc<AtomicUsize>);

        impl alloc::task::Wake for Observer {
            fn wake(self: Arc<Self>) {
                panic!("cancelled reply must not wake");
            }
        }

        impl Drop for Observer {
            fn drop(&mut self) {
                assert!(self.0.context().command_replies.entries.try_lock().is_ok());
                self.1.fetch_add(1, Ordering::Relaxed);
            }
        }

        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        let (ticket, mut reply) = new_command_channel_in::<bool>(runtime);
        let drops = Arc::new(AtomicUsize::new(0));
        for _ in 0..2 {
            let waker = Waker::from(Arc::new(Observer(runtime, Arc::clone(&drops))));
            let mut cx = Context::from_waker(&waker);
            assert!(Pin::new(&mut reply).poll(&mut cx).is_pending());
        }
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        drop(reply);
        complete_command(ticket, true);
        assert_eq!(drops.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn dhcp_probe_and_query_share_the_arp_ingress_stack() {
        use crate::net::l4::test_support::packet_fixture_with_data;
        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        let if_id = NetIfId(2);
        let target_ip = [10, 0, 0, 8];
        let (reply, _result) = new_command_channel_in(runtime);
        let (probe, _admission) = new_command_channel_in(runtime);
        for command in [
            ControlCommand::ArpProbe {
                if_id,
                target_ip,
                reply: probe,
            },
            ControlCommand::CheckArpConflict {
                if_id,
                target_ip,
                reply,
            },
        ] {
            assert!(uses_bootstrap_stack(&RuntimeCommand::Control(command)));
        }
        for tagged in [false, true] {
            let mut frame = [0u8; 60];
            if tagged {
                frame[12..18].copy_from_slice(&[0x81, 0, 0, 7, 8, 6]);
            } else {
                frame[12..14].copy_from_slice(&[8, 6]);
            }
            let packet = packet_fixture_with_data(&frame);
            let command = RuntimeCommand::Ingress(IngressCommand::Packet { if_id, packet });
            assert!(uses_bootstrap_stack(&command));
        }
    }

    #[test]
    fn igmp_membership_fragments_and_timer_share_one_stack() {
        use crate::net::l4::test_support::packet_fixture_with_data;
        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        let owner = SocketId::from_raw(42);
        let if_id = NetIfId(1);
        let group = [224, 1, 2, 3];
        let (join, _joined) = new_command_channel_in(runtime);
        let (leave, _left) = new_command_channel_in(runtime);
        for control in [
            ControlCommand::MulticastJoin {
                owner,
                if_id,
                group,
                reply: join,
            },
            ControlCommand::MulticastLeave {
                owner,
                group,
                reply: leave,
            },
            ControlCommand::ProcessGlobalTimeouts,
        ] {
            assert!(uses_bootstrap_stack(&RuntimeCommand::Control(control)));
        }
        assert!(!uses_bootstrap_stack(&RuntimeCommand::Control(
            ControlCommand::ProcessLocalTimeouts
        )));
        for tagged in [false, true] {
            let mut frame = [0u8; 60];
            let offset = if tagged {
                frame[12..18].copy_from_slice(&[0x81, 0, 0, 1, 8, 0]);
                18
            } else {
                frame[12..14].copy_from_slice(&[8, 0]);
                14
            };
            frame[offset] = 0x45;
            for fragment in [0u16, 0x2000, 1] {
                frame[offset + 6..offset + 8].copy_from_slice(&fragment.to_be_bytes());
                for protocol in [2, 6, 17] {
                    frame[offset + 9] = protocol;
                    let packet = packet_fixture_with_data(&frame);
                    let command = RuntimeCommand::Ingress(IngressCommand::Packet { if_id, packet });
                    assert_eq!(uses_bootstrap_stack(&command), protocol == 2);
                }
            }
        }
    }

    #[test]
    fn completed_frames_distinguish_saturation_and_closed_admission() {
        let queue = RuntimeCommandQueue::new(CommandAdmissionState::Open);
        let timeout = || RuntimeCommand::Control(ControlCommand::ProcessLocalTimeouts);
        for _ in 0..NETWORK_EVENT_QUEUE_CAPACITY {
            assert_eq!(queue.try_send_ingress(timeout()), Ok(()));
        }
        assert_eq!(
            queue.try_send_ingress(timeout()),
            Err(RxSubmitError::QueueFull)
        );
        queue.begin_drain();
        assert!(queue.recv().is_some());
        assert_eq!(
            queue.try_send_ingress(timeout()),
            Err(RxSubmitError::QueueClosed)
        );
    }

    #[test]
    fn rejected_raw_datagrams_return_their_payload_without_retaining_replies()
    -> Result<(), &'static str> {
        use crate::net::l4::test_support::packet_fixture_with_data;
        use crate::net::runtime::context::tests::runtime_fixture;

        let runtime = runtime_fixture();
        let registry = &runtime.context().command_replies;
        let (ticket, response) = new_command_channel_in::<bool>(runtime);
        for _ in 0..NETWORK_EVENT_QUEUE_CAPACITY {
            let payload = PacketPayload::try_single(packet_fixture_with_data(&[0x5a]))
                .expect("test datagram is nonempty");
            let original = payload.segments()[0].data().as_ptr();
            // The host fixture has no bound current CPU for command admission.
            let Err(RawSendCommand::Ipv4 {
                transport: RawIpv4Transport::Udp { payload, .. },
                ..
            }) = enqueue_raw_send_in(
                runtime,
                RawSendCommand::Ipv4 {
                    scope: InterfaceScope::Any,
                    dst: [127, 0, 0, 1],
                    transport: RawIpv4Transport::Udp {
                        src: [127, 0, 0, 1],
                        ports: UdpPorts::new(1000, 1001),
                        ttl: 64,
                        payload,
                    },
                },
            )
            else {
                panic!("CPU-less command admission must return the datagram");
            };
            assert_eq!(payload.segments()[0].data().as_ptr(), original);
        }
        let entries = registry
            .entries
            .lock()
            .map_err(|_| "reply registry poisoned")?;
        assert_eq!(entries.len(), 1);
        assert!(entries.contains_key(&ticket.id));
        drop(entries);
        drop(response);
        let entries = registry
            .entries
            .lock()
            .map_err(|_| "reply registry poisoned")?;
        assert!(entries.is_empty());
        Ok(())
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn runtime_command_queue_returns_the_unsent_command_at_capacity() {
        let queue = RuntimeCommandQueue::new(CommandAdmissionState::Open);
        for _ in 0..NETWORK_EVENT_QUEUE_CAPACITY {
            assert!(
                queue
                    .send_owned(RuntimeCommand::Control(
                        ControlCommand::ProcessLocalTimeouts
                    ))
                    .is_ok()
            );
        }

        let rejected = queue
            .send_owned(RuntimeCommand::Control(
                ControlCommand::ProcessGlobalTimeouts,
            ))
            .expect_err("bounded queue must reject one command beyond capacity");
        assert!(matches!(
            queue.send_classified(rejected),
            Err((
                CommandSendRejection::Full,
                RuntimeCommand::Control(ControlCommand::ProcessGlobalTimeouts)
            ))
        ));
        for _ in 0..NETWORK_EVENT_QUEUE_CAPACITY {
            assert!(queue.recv().is_some());
        }
        assert!(queue.recv().is_none());
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn draining_command_queue_rejects_new_producers_until_reopened() {
        let queue = RuntimeCommandQueue::new(CommandAdmissionState::Open);
        let active_producer = queue.admit_producer().expect("open producer admission");
        queue.begin_drain();
        let command = RuntimeCommand::Control(ControlCommand::ProcessLocalTimeouts);
        let rejected = queue
            .send_owned(command)
            .expect_err("draining queue must reject new producers");
        assert!(matches!(
            queue.send_classified(rejected),
            Err((
                CommandSendRejection::Closed,
                RuntimeCommand::Control(ControlCommand::ProcessLocalTimeouts)
            ))
        ));
        assert!(!queue.is_quiescent());
        drop(active_producer);
        assert!(queue.is_quiescent());

        queue.publish_online();
        assert!(queue.send(RuntimeCommand::Control(
            ControlCommand::ProcessLocalTimeouts
        )));
        assert!(queue.recv().is_some());
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn closed_consumer_drains_commands_and_waits_for_admitted_producers() {
        let queue = RuntimeCommandQueue::new(CommandAdmissionState::Open);
        let producer = queue.admit_producer().expect("open admission");
        assert!(queue.send(RuntimeCommand::Control(
            ControlCommand::ProcessLocalTimeouts
        )));
        queue.begin_drain();
        let mut wait = queue.wait_for_events();
        let mut context = Context::from_waker(core::task::Waker::noop());
        assert!(matches!(
            Pin::new(&mut wait).poll(&mut context),
            Poll::Ready(Some(_))
        ));
        assert!(Pin::new(&mut wait).poll(&mut context).is_pending());
        drop(producer);
        assert!(matches!(
            Pin::new(&mut wait).poll(&mut context),
            Poll::Ready(None)
        ));
    }
}
