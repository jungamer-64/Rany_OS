// ============================================================================
// kernel/src/net/services/mdns/mod.rs - サービス / mDNS モジュール
// ============================================================================
//! mDNS (Multicast DNS) プロトコル実装 (RFC 6762)
//!
//! ローカルネットワーク上でDNSサーバーなしにホスト名を解決する
//! マルチキャストDNSプロトコルの実装。
//!
//! ## 機能
//! - mDNSクエリの送受信
//! - mDNS応答の送受信
//! - ホスト名キャッシュ管理
//! - DNSワイヤーフォーマットのエンコード/デコード
//! - ラベル圧縮対応の名前解析

// Building block: mDNS implementation

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::net::l3::ipv4::Ipv4Address;
use crate::net::l4::udp::UdpAddr;
use crate::net::payload::{GeneratedPacketWriter, PacketPayloadView, PayloadRange};
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::manager::NetIfId;
use crate::net::runtime::manager::dns_revision_in;
use crate::net::services::dns::{DnsNameOwned, DnsNameView, DnsNormalizedName};
use crate::net::types::InterfaceScope;
use crate::sync::PoisonLock;
use kernel_api::resource::net::{DEFAULT_PACKET_HEADROOM, PacketPayload};

extern crate alloc;

// ============================================================================
// Constants
// ============================================================================

/// mDNSポート (RFC 6762)
pub const MDNS_PORT: u16 = 5353;

/// mDNSマルチキャストグループアドレス (224.0.0.251)
pub const MDNS_MULTICAST_GROUP: Ipv4Address = Ipv4Address::new([224, 0, 0, 251]);

/// mDNSレコードのデフォルトTTL (秒)
pub const MDNS_DEFAULT_TTL: u32 = 120;

/// DNSヘッダサイズ (バイト)
const DNS_HEADER_SIZE: usize = 12;

/// Aレコードタイプ
const DNS_TYPE_A: u16 = 1;

/// INクラス
const DNS_CLASS_IN: u16 = 1;

/// mDNSキャッシュフラッシュビット (クラスフィールドのビット15)
const MDNS_CACHE_FLUSH_BIT: u16 = 0x8000;

/// mDNS応答フラグ (QR=1, AA=1)
const MDNS_RESPONSE_FLAGS: u16 = 0x8400;

/// mDNSクエリフラグ (QR=0, 標準クエリ)
const MDNS_QUERY_FLAGS: u16 = 0x0000;

/// DNSラベルの最大長
const DNS_LABEL_MAX_LEN: usize = 63;

/// DNS名の最大全体長
const DNS_NAME_MAX_LEN: usize = 255;

/// DNS名前圧縮ポインターマスク
const DNS_COMPRESSION_MASK: u8 = 0xC0;

/// mDNS最大キャッシュエントリ数
const MDNS_MAX_CACHE_ENTRIES: usize = 64;

// Budget one cache's worth of unsent names per runtime. The sole responder
// may additionally own one in-flight send; it no longer shares a deadline
// with a later request, even for the same name and link.
const MDNS_MAX_PENDING_QUERIES: usize = MDNS_MAX_CACHE_ENTRIES;

// Do not wait on a reply send for longer than one idle receive turn.
const MDNS_RESPONDER_TURN_MS: u64 = 100;

// ============================================================================
// Types and Enums
// ============================================================================

/// mDNS処理結果
#[derive(Debug)]
pub enum MdnsResult {
    /// 応答送信が必要
    SendResponse {
        /// 送信する packet-backed DNS response
        payload: PacketPayload,
    },
    /// キャッシュが更新された
    CacheUpdated,
    /// パケットを無視
    Ignored,
    /// 無効なパケット
    InvalidPacket,
}

enum MessageKind {
    Query,
    Response,
}

// RFC 6762 §§6 and 6.7: legacy questions may use an ephemeral port.
// Only responses are required to originate from the mDNS port.
fn message_kind(flags: u16, source_port: u16) -> Option<MessageKind> {
    if flags & 0x8000 == 0 {
        Some(MessageKind::Query)
    } else {
        (source_port == MDNS_PORT).then_some(MessageKind::Response)
    }
}

// ============================================================================
// Structs
// ============================================================================

/// Address learned for a `.local` host from an mDNS answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MdnsResolvedHost {
    pub ip: Ipv4Address,
    /// 有効期限 (秒単位の uptime)
    pub expiry_time: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PrimaryBinding {
    if_id: NetIfId,
    address: Ipv4Address,
    link_epoch: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponderBinding {
    Primary(PrimaryBinding),
    Explicit(Ipv4Address),
}

impl ResponderBinding {
    fn scope(self) -> InterfaceScope {
        match self {
            Self::Primary(link) => InterfaceScope::Pinned(link.if_id),
            Self::Explicit(_) => InterfaceScope::Any,
        }
    }
}

type CacheOrigin = (PrimaryBinding, u64);

fn primary_binding(runtime: NetRuntimeHandle) -> Option<PrimaryBinding> {
    let link =
        crate::net::runtime::manager::primary_services_in(runtime, crate::task::current_tick())?;
    (!link.ipv4.address.is_any()).then_some(PrimaryBinding {
        if_id: link.if_id,
        address: link.ipv4.address,
        link_epoch: link.link_epoch,
    })
}

// The responder owns one socket at a time. Keep a single bounded table,
// tagged with the link that actually supplied its answers. Explicitly
// configured (non-primary) responders retain their runtime-local view.
struct HostTable {
    binding: Option<CacheOrigin>,
    entries: BTreeMap<DnsNormalizedName, MdnsResolvedHost>,
}

impl HostTable {
    fn visible_on(&self, current: Option<CacheOrigin>) -> bool {
        self.binding.is_none() || self.binding == current
    }
}

// A primary can leave and return with the same address before the worker
// polls again. DNS policy changes conservatively age the cache too, without
// changing socket identity or forcing an IGMP leave/join.
fn current_origin(runtime: NetRuntimeHandle) -> Option<CacheOrigin> {
    let revision = dns_revision_in(runtime)?;
    let link = primary_binding(runtime)?;
    (dns_revision_in(runtime) == Some(revision)).then_some((link, revision))
}

/// mDNSサービス
///
/// ローカルネットワーク上でホスト名の解決と公開を行う。
pub struct MdnsService {
    runtime: NetRuntimeHandle,
    /// 自ホスト名 (例: "myhost")
    hostname: String,
    /// 自ホストのIPアドレス
    local_ip: Ipv4Address,
    follow_primary: bool,
}

struct PendingQuery {
    name: DnsNormalizedName,
    primary: Option<PrimaryBinding>,
    deadline_ms: u64,
}

impl PendingQuery {
    fn active_on(&self, binding: ResponderBinding, now_ms: u64) -> bool {
        now_ms < self.deadline_ms
            && match binding {
                ResponderBinding::Primary(link) => self.primary == Some(link),
                // Explicit responders are not selected through the primary.
                ResponderBinding::Explicit(_) => true,
            }
    }
}

#[cfg(any(test, feature = "qemu-test-export"))]
enum MdnsCommand {
    SetLocalIp(Ipv4Address),
}

// ============================================================================
// MdnsService Implementation
// ============================================================================

impl MdnsService {
    /// 新しいmDNSサービスを作成
    ///
    /// # Arguments
    /// - `hostname` - 自ホスト名 (".local" 接尾辞なし)
    /// - `local_ip` - 自ホストのIPアドレス
    pub fn new_in(runtime: NetRuntimeHandle, hostname: String, local_ip: Ipv4Address) -> Self {
        Self {
            runtime,
            hostname,
            local_ip,
            follow_primary: false,
        }
    }

    /// mDNSサービスのメインループ（非同期）
    pub async fn run(&mut self) -> Result<(), &'static str> {
        let cpu = crate::cpu::CurrentCpu::acquire()
            .map(|current| current.id())
            .ok_or("mDNS service requires a CPU-local execution context")?;
        log::info!("[NET][boot] mDNS task entered run loop on CPU {}", cpu);
        // LOOP_PROOF: mode=event; reason=Each iteration waits for configuration or serves a joined socket until its link changes or an operation fails.;
        loop {
            self.drain_runtime_commands();
            let Some(binding) = self.binding() else {
                crate::task::sleep_ms(100)
                    .await
                    .map_err(|_| "mDNS configuration timer failed")?;
                continue;
            };
            let socket = match crate::net::l4::udp::UdpEndpoint::bind_in(
                self.runtime,
                binding.scope(),
                MDNS_PORT,
                None,
            ) {
                Ok(socket) => socket,
                Err(_) if self.binding() != Some(binding) => {
                    crate::task::yield_now().await;
                    continue;
                }
                Err(_) => return Err("Failed to bind mDNS socket"),
            };
            // RFC 6762 Section 11: send mDNS packets with TTL 255.
            socket.set_ttl(255);
            if !socket.join_multicast_group(MDNS_MULTICAST_GROUP).await {
                if self.binding() != Some(binding) {
                    continue;
                }
                return Err("Failed to join mDNS multicast group");
            }
            let result = self.serve(&socket, binding).await;
            // The socket owns the original join even when the route changed.
            if !socket.leave_multicast_group(MDNS_MULTICAST_GROUP).await
                && !matches!(binding.scope(), InterfaceScope::Pinned(id) if matches!(
                    crate::net::runtime::manager::get_interface_in(self.runtime, id), Ok(None)
                ))
            {
                log::warn!("[NET] mDNS: multicast leave was not delivered");
            }
            result?;
        }
    }

    fn binding(&mut self) -> Option<ResponderBinding> {
        if self.follow_primary {
            self.local_ip = Ipv4Address::ANY;
            let link = primary_binding(self.runtime)?;
            self.local_ip = link.address;
            Some(ResponderBinding::Primary(link))
        } else {
            (!self.local_ip.is_any()).then_some(ResponderBinding::Explicit(self.local_ip))
        }
    }

    /// Responder loop over the joined socket; returns when the socket or the
    /// receive timer can no longer provide service.
    async fn serve(
        &mut self,
        socket: &crate::net::l4::udp::UdpEndpoint,
        binding: ResponderBinding,
    ) -> Result<(), &'static str> {
        // LOOP_PROOF: mode=event; reason=The retained responder awaits datagrams with a timer and returns when the socket or timer can no longer provide service.;
        loop {
            let batch = self.drain_runtime_commands();
            if self.binding() != Some(binding) {
                return Ok(());
            }
            // Bound this turn to the initial queue depth so arrivals cannot
            // indefinitely postpone receiving an answer.
            for _ in 0..batch {
                if self.binding() != Some(binding) {
                    return Ok(());
                }
                let Some(query) = self.next_query_on(binding, crate::task::current_tick()) else {
                    break;
                };
                self.send_query(socket, binding, query).await;
            }
            // Queued packets belong to the link that owned the socket, even
            // after a down/up cycle with the same interface ID and address.
            let origin = match binding {
                ResponderBinding::Primary(link) => {
                    dns_revision_in(self.runtime).map(|revision| (link, revision))
                }
                ResponderBinding::Explicit(_) => None,
            };
            match crate::task::with_timeout(socket.recv(), MDNS_RESPONDER_TURN_MS).await {
                crate::task::TimeoutResult::Completed(Ok((if_id, src, ttl, packet))) => {
                    if self.binding() != Some(binding) {
                        return Ok(());
                    }
                    if !binding.scope().matches_if(if_id) {
                        continue;
                    }
                    let crate::net::l4::udp::UdpPayload::Data(packet) = packet else {
                        continue;
                    };
                    let received_ms = crate::task::current_tick();

                    // SECURITY: RFC 6762 Section 11 に従い、IP TTL / Hop Limit が
                    // 255 以外の Multicast DNS query を破棄する。
                    let is_loopback = match src {
                        UdpAddr::V4 { ip, .. } => ip.is_loopback(),
                        UdpAddr::V6 { ip, .. } => ip.is_loopback(),
                    };

                    if ttl != 255 && !is_loopback {
                        log::warn!(
                            "[NET] mDNS: Ignoring packet with TTL {} (RFC 6762 Section 11 mandate)",
                            ttl
                        );
                        continue;
                    }

                    // 受信パケットを処理
                    if let MdnsResult::SendResponse { payload } =
                        self.process_packet_on(packet, src.port(), origin, received_ms / 1000)
                    {
                        // The answer contains the address of this particular binding.
                        let deadline = received_ms.saturating_add(MDNS_RESPONDER_TURN_MS);
                        self.send_multicast(socket, binding, payload, deadline)
                            .await;
                    }
                }
                crate::task::TimeoutResult::Completed(Err(
                    crate::net::types::NetworkError::ResourceExhausted,
                )) => {
                    return Err("mDNS receive resources exhausted");
                }
                crate::task::TimeoutResult::Completed(Err(_)) => {
                    if self.binding() != Some(binding) {
                        return Ok(());
                    }
                    return Err("mDNS socket closed");
                }
                crate::task::TimeoutResult::TimerFailed(cause) => {
                    log::error!("mDNS receive timer failed: {cause}");
                    return Err("mDNS receive timer failed");
                }
                crate::task::TimeoutResult::TimedOut => {}
            }

            // 定期的なキャッシュクリーンアップ
            let now = crate::task::current_tick() / 1000;
            if let Ok(mut hosts) = runtime_state_for(self.runtime).hosts.lock() {
                hosts.entries.retain(|_, host| now < host.expiry_time);
            }
        }
    }

    fn next_query_on(&self, binding: ResponderBinding, now_ms: u64) -> Option<PendingQuery> {
        let mut queries = runtime_state_for(self.runtime)
            .pending_queries
            .lock()
            .ok()?;
        // A new primary may enqueue while the old socket is retiring.
        let index = queries
            .iter()
            .position(|query| query.active_on(binding, now_ms))?;
        queries.remove(index)
    }

    async fn send_query(
        &mut self,
        socket: &crate::net::l4::udp::UdpEndpoint,
        binding: ResponderBinding,
        query: PendingQuery,
    ) {
        if !query.active_on(binding, crate::task::current_tick()) {
            return;
        }
        let Some(payload) = DnsNameOwned::parse_ascii(query.name.as_str())
            .ok()
            .and_then(|name| Self::build_query_payload(&name))
        else {
            return;
        };
        self.send_multicast(socket, binding, payload, query.deadline_ms)
            .await;
    }

    async fn send_multicast(
        &mut self,
        socket: &crate::net::l4::udp::UdpEndpoint,
        binding: ResponderBinding,
        payload: PacketPayload,
        deadline_ms: u64,
    ) {
        let remaining = deadline_ms.saturating_sub(crate::task::current_tick());
        if remaining == 0 {
            return;
        }
        let dst = UdpAddr::new(MDNS_MULTICAST_GROUP, MDNS_PORT);
        let send = socket.send(crate::net::l4::udp::UdpPayload::Data(payload), dst);
        let guarded = self.send_while_bound(binding, deadline_ms, send);
        let _ = crate::task::with_timeout(guarded, remaining).await;
    }

    async fn send_while_bound(
        &mut self,
        binding: ResponderBinding,
        deadline_ms: u64,
        send: impl core::future::Future,
    ) {
        let mut send = core::pin::pin!(send);
        // with_timeout polls its inner future first. Recheck before every
        // admission attempt, including when UDP wakes after queue backpressure.
        // Dropping an already admitted send abandons only its reply.
        core::future::poll_fn(|cx| {
            if self.binding() != Some(binding) || crate::task::current_tick() >= deadline_ms {
                return core::task::Poll::Ready(());
            }
            send.as_mut().poll(cx).map(|_| ())
        })
        .await;
    }

    /// ローカルIPを設定
    #[cfg(any(test, feature = "qemu-test-export"))]
    pub fn set_local_ip(&mut self, ip: Ipv4Address) {
        self.follow_primary = false;
        self.local_ip = ip;
    }

    fn drain_runtime_commands(&mut self) -> usize {
        let state = runtime_state_for(self.runtime);
        #[cfg(any(test, feature = "qemu-test-export"))]
        if let Ok(mut commands) = state.commands.lock() {
            for MdnsCommand::SetLocalIp(ip) in commands.drain(..) {
                self.set_local_ip(ip);
            }
        }
        // A disconnected service may not enter serve(), but still ages requests.
        let Ok(mut queries) = state.pending_queries.lock() else {
            return 0;
        };
        let now = crate::task::current_tick();
        queries.retain(|query| now < query.deadline_ms);
        queries.len()
    }

    fn parse_a_record_view(
        view: &PacketPayloadView<'_>,
        offset: &mut usize,
    ) -> Result<Option<(DnsNameView, Ipv4Address, u32)>, ()> {
        let record = match parse_dns_answer_record_view(view, *offset) {
            Some(r) => r,
            None => return Err(()),
        };
        *offset = record.3;
        if !is_inet_a_record(record.0, record.1, record.2) {
            return Ok(None);
        }
        let rdata = view.read_array::<4>(record.4).ok_or(())?;
        let ip = Ipv4Address::new(rdata);
        let name = record.5;
        Ok(Some((name, ip, record.6)))
    }

    /// Aレコードを host table に追加・更新する。TTL=0 の goodbye は削除。
    /// 正常に更新された場合 true を返す。
    fn cache_a_record_view(
        &self,
        response: &PacketPayload,
        name: &DnsNameView,
        ip: Ipv4Address,
        ttl: u32,
        current_time: u64,
        binding: Option<CacheOrigin>,
    ) -> bool {
        let Some(key) = DnsNormalizedName::from_labels(response, name.labels()) else {
            return false;
        };
        if !key.as_str().ends_with(".local") {
            return false;
        }
        let Ok(mut table) = runtime_state_for(self.runtime).hosts.lock() else {
            return false;
        };
        if table.binding != binding {
            table.entries.clear();
            table.binding = binding;
        }
        let hosts = &mut table.entries;
        if ttl == 0 {
            // A goodbye retires that address, not a replacement learned
            // under the same name earlier in this response.
            if hosts.get(&key).is_some_and(|host| host.ip == ip) {
                hosts.remove(&key);
            }
            return false;
        }
        if !hosts.contains_key(&key) && hosts.len() >= MDNS_MAX_CACHE_ENTRIES {
            let soonest = hosts
                .iter()
                .min_by_key(|(_, host)| host.expiry_time)
                .map(|(key, _)| key.clone());
            if let Some(soonest) = soonest {
                hosts.remove(&soonest);
            }
        }
        hosts.insert(
            key,
            MdnsResolvedHost {
                ip,
                expiry_time: current_time.saturating_add(u64::from(ttl)),
            },
        );
        true
    }

    pub fn build_query_payload(
        name: &DnsNameOwned,
    ) -> Option<kernel_api::resource::net::PacketPayload> {
        let name_len = dns_name_wire_len(name)?;
        let mut writer =
            GeneratedPacketWriter::new(DNS_HEADER_SIZE + name_len + 4, DEFAULT_PACKET_HEADROOM)?;
        writer.write_u16_be(0)?;
        writer.write_u16_be(MDNS_QUERY_FLAGS)?;
        writer.write_u16_be(1)?;
        writer.write_u16_be(0)?;
        writer.write_u16_be(0)?;
        writer.write_u16_be(0)?;
        write_dns_name_payload(&mut writer, name)?;
        writer.write_u16_be(DNS_TYPE_A)?;
        writer.write_u16_be(DNS_CLASS_IN)?;
        writer.finish()
    }

    pub fn build_response_payload(
        name: &DnsNameOwned,
        ip: Ipv4Address,
        ttl: u32,
    ) -> Option<kernel_api::resource::net::PacketPayload> {
        let name_len = dns_name_wire_len(name)?;
        let mut writer = GeneratedPacketWriter::new(
            DNS_HEADER_SIZE + name_len + 2 + 2 + 4 + 2 + 4,
            DEFAULT_PACKET_HEADROOM,
        )?;
        writer.write_u16_be(0)?;
        writer.write_u16_be(MDNS_RESPONSE_FLAGS)?;
        writer.write_u16_be(0)?;
        writer.write_u16_be(1)?;
        writer.write_u16_be(0)?;
        writer.write_u16_be(0)?;
        write_dns_name_payload(&mut writer, name)?;
        writer.write_u16_be(DNS_TYPE_A)?;
        writer.write_u16_be(DNS_CLASS_IN | MDNS_CACHE_FLUSH_BIT)?;
        writer.write_u32_be(ttl)?;
        writer.write_u16_be(4)?;
        writer.write_generated_bytes(ip.as_bytes())?;
        writer.finish()
    }

    /// Process a single mDNS payload in DNS wire format.
    ///
    /// TTL=255 validation is enforced by the caller (`run`) before this method
    /// is invoked, so this function focuses on DNS-layer parsing and state updates.
    #[cfg(any(test, feature = "qemu-test-export"))]
    pub fn process_packet_payload(
        &mut self,
        packet: PacketPayload,
        _src_ip: Ipv4Address,
        _ttl: u8,
        current_time: u64,
    ) -> MdnsResult {
        self.process_packet_on(packet, MDNS_PORT, None, current_time)
    }

    fn process_packet_on(
        &mut self,
        packet: PacketPayload,
        source_port: u16,
        ingress: Option<CacheOrigin>,
        current_time: u64,
    ) -> MdnsResult {
        let view = PacketPayloadView::new(&packet);
        let (mut offset, ancount) = {
            if view.total_len() < DNS_HEADER_SIZE {
                return MdnsResult::InvalidPacket;
            }

            let flags = match view.read_array::<2>(2) {
                Some(bytes) => u16::from_be_bytes(bytes),
                None => return MdnsResult::InvalidPacket,
            };
            let Some(kind) = message_kind(flags, source_port) else {
                return MdnsResult::Ignored;
            };
            let qdcount = match view.read_array::<2>(4) {
                Some(bytes) => u16::from_be_bytes(bytes) as usize,
                None => return MdnsResult::InvalidPacket,
            };
            let ancount = match view.read_array::<2>(6) {
                Some(bytes) => u16::from_be_bytes(bytes) as usize,
                None => return MdnsResult::InvalidPacket,
            };

            let mut offset = DNS_HEADER_SIZE;
            if matches!(kind, MessageKind::Query) {
                // Query path: answer A/ANY IN questions targeting `<hostname>.local`.
                for _ in 0..qdcount {
                    let Some((name, next_offset)) = decode_dns_name_range_view(&view, offset)
                    else {
                        return MdnsResult::InvalidPacket;
                    };
                    let Some(qtype) = view.read_array::<2>(next_offset).map(u16::from_be_bytes)
                    else {
                        return MdnsResult::InvalidPacket;
                    };
                    let Some(qclass) = view
                        .read_array::<2>(next_offset + 2)
                        .map(u16::from_be_bytes)
                    else {
                        return MdnsResult::InvalidPacket;
                    };
                    offset = next_offset + 4;
                    if (qtype == DNS_TYPE_A || qtype == 255)
                        && (qclass & 0x7FFF) == DNS_CLASS_IN
                        && self.matches_local_name_view(&name, &packet)
                    {
                        let Some(local_name) = self.local_dns_name() else {
                            return MdnsResult::InvalidPacket;
                        };
                        let Some(payload) = Self::build_response_payload(
                            &local_name,
                            self.local_ip,
                            MDNS_DEFAULT_TTL,
                        ) else {
                            return MdnsResult::InvalidPacket;
                        };
                        return MdnsResult::SendResponse { payload };
                    }
                }
                return MdnsResult::Ignored;
            }

            // Response path: skip the question section.
            for _ in 0..qdcount {
                let Some((_, next_offset)) = decode_dns_name_range_view(&view, offset) else {
                    return MdnsResult::InvalidPacket;
                };
                if next_offset + 4 > view.total_len() {
                    return MdnsResult::InvalidPacket;
                }
                offset = next_offset + 4;
            }
            (offset, ancount)
        };

        // RFC 6762 §6.4 allows multiple answers in one response. Validate the
        // entire section before publishing any entry, then replay the immutable
        // bytes in wire order without staging an ANCOUNT-sized batch.
        let mut end = offset;
        let mut has_a = false;
        for _ in 0..ancount {
            match Self::parse_a_record_view(&view, &mut end) {
                Ok(record) => has_a |= record.is_some(),
                Err(()) => return MdnsResult::InvalidPacket,
            }
        }
        if !has_a {
            return MdnsResult::Ignored;
        }
        // One link epoch per datagram. Never hold the host table's spinlock
        // while decoding a name or consulting the interface manager.
        let binding = if self.follow_primary {
            let Some(received_on) = ingress else {
                return MdnsResult::Ignored;
            };
            if current_origin(self.runtime) != Some(received_on) {
                return MdnsResult::Ignored;
            }
            Some(received_on)
        } else {
            None
        };
        let mut updated = false;
        for _ in 0..ancount {
            match Self::parse_a_record_view(&view, &mut offset) {
                Ok(Some((name, ip, ttl))) => {
                    updated |=
                        self.cache_a_record_view(&packet, &name, ip, ttl, current_time, binding);
                }
                Ok(None) => {}
                Err(()) => return MdnsResult::InvalidPacket,
            }
        }
        if updated {
            MdnsResult::CacheUpdated
        } else {
            MdnsResult::Ignored
        }
    }

    /// Case-insensitive check for `<hostname>.local`.
    fn matches_local_name_view(&self, name: &DnsNameView, packet: &PacketPayload) -> bool {
        let labels = name.labels();
        if labels.len() != 2 {
            return false;
        }
        let Some(hostname) = labels[0].span(packet) else {
            return false;
        };
        let Some(local) = labels[1].span(packet) else {
            return false;
        };
        hostname.eq_ignore_ascii_case(self.hostname.as_bytes())
            && local.eq_ignore_ascii_case(b"local")
    }

    fn local_dns_name(&self) -> Option<DnsNameOwned> {
        let mut name = String::new();
        name.push_str(&self.hostname);
        name.push_str(".local");
        DnsNameOwned::parse_ascii(&name).ok()
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

fn dns_name_wire_len(name: &DnsNameOwned) -> Option<usize> {
    let mut total = 1usize;
    for label in name.labels() {
        let len = label.total_len();
        if len > DNS_LABEL_MAX_LEN {
            return None;
        }
        total = total.checked_add(1)?.checked_add(len)?;
    }
    (total <= DNS_NAME_MAX_LEN).then_some(total)
}

fn write_dns_name_payload(writer: &mut GeneratedPacketWriter, name: &DnsNameOwned) -> Option<()> {
    for label in name.labels() {
        let len = label.total_len();
        if len > DNS_LABEL_MAX_LEN {
            return None;
        }
        writer.write_u8(len as u8)?;
        let span = label.span(name.payload())?;
        let mut wrote = true;
        span.for_each_chunk(|chunk| {
            if wrote && writer.write_generated_bytes(chunk).is_none() {
                wrote = false;
            }
        });
        if !wrote {
            return None;
        }
    }
    writer.write_u8(0)
}

/// DNS名をデコード (ラベル圧縮対応)
///
/// DNSワイヤーフォーマットの名前をデコードし、ドット区切りの文字列に変換する。
/// RFC 1035のラベル圧縮ポインター (0xC0プレフィックス) にも対応。
///
/// Handle a DNS compression pointer. Returns `Some(new_current)` on success,
/// or `None` if the pointer is invalid or jump limit exceeded.
/// Updates `final_offset` and `jumped` on the first jump.
#[inline]
fn handle_compression_pointer_view(
    view: &PacketPayloadView<'_>,
    current: usize,
    final_offset: &mut usize,
    jumped: &mut bool,
    jump_count: &mut usize,
    max_jumps: usize,
) -> Option<usize> {
    let first = view.read_array::<1>(current).map(|bytes| bytes[0])?;
    let second = view.read_array::<1>(current + 1).map(|bytes| bytes[0])?;
    if !*jumped {
        *final_offset = current + 2;
    }
    let pointer = ((first as usize & 0x3F) << 8) | second as usize;
    if pointer >= view.total_len() {
        return None;
    }
    *jump_count += 1;
    if *jump_count > max_jumps {
        return None;
    }
    *jumped = true;
    Some(pointer)
}

pub fn decode_dns_name_range_view(
    view: &PacketPayloadView<'_>,
    offset: usize,
) -> Option<(DnsNameView, usize)> {
    let mut labels = Vec::new();
    let mut text_len = 0usize;
    let mut current = offset;
    let mut jumped = false;
    let mut final_offset = offset;
    let mut jump_count = 0;
    let max_jumps = 128;

    // LOOP_PROOF: mode=event; reason=Labels advance within the finite packet and compression pointers consume the jump budget, with termination or invalid encoding returning.;
    loop {
        if current >= view.total_len() {
            return None;
        }

        let len_byte = view.read_array::<1>(current).map(|bytes| bytes[0])?;

        if len_byte == 0 {
            if !jumped {
                final_offset = current + 1;
            }
            break;
        }

        if len_byte & DNS_COMPRESSION_MASK == DNS_COMPRESSION_MASK {
            current = handle_compression_pointer_view(
                view,
                current,
                &mut final_offset,
                &mut jumped,
                &mut jump_count,
                max_jumps,
            )?;
            continue;
        }

        let label_len = len_byte as usize;
        if label_len > DNS_LABEL_MAX_LEN {
            return None;
        }
        current += 1;

        if current + label_len > view.total_len() {
            return None;
        }

        let label_range = PayloadRange::checked(view.payload(), current, label_len)?;
        if !labels.is_empty() {
            text_len = text_len.checked_add(1)?;
        }
        text_len = text_len.checked_add(label_len)?;
        if text_len > DNS_NAME_MAX_LEN {
            return None;
        }
        labels.push(label_range);
        current += label_len;
    }

    Some((
        DnsNameView::from_parsed_labels(labels, text_len),
        final_offset,
    ))
}

/// DNS応答レコードをパースする
/// 返り値: (rtype, rclass_masked, rdlength, next_offset, rdata_start, name, ttl)
fn parse_dns_answer_record_view(
    view: &PacketPayloadView<'_>,
    offset: usize,
) -> Option<(u16, u16, usize, usize, usize, DnsNameView, u32)> {
    let (name, new_offset) = decode_dns_name_range_view(view, offset)?;
    let mut offset = new_offset;

    if offset + 10 > view.total_len() {
        return None;
    }

    let rtype = u16::from_be_bytes(view.read_array::<2>(offset)?);
    let rclass = u16::from_be_bytes(view.read_array::<2>(offset + 2)?);
    let ttl = u32::from_be_bytes(view.read_array::<4>(offset + 4)?);
    let rdlength = u16::from_be_bytes(view.read_array::<2>(offset + 8)?) as usize;
    offset += 10;

    if offset + rdlength > view.total_len() {
        return None;
    }

    let rdata_start = offset;
    let rclass_masked = rclass & 0x7FFF;

    Some((
        rtype,
        rclass_masked,
        rdlength,
        offset + rdlength,
        rdata_start,
        name,
        ttl,
    ))
}

/// Aレコード（INクラス、4バイト）かどうか判定
fn is_inet_a_record(rtype: u16, rclass_masked: u16, rdlength: usize) -> bool {
    rtype == DNS_TYPE_A && rclass_masked == DNS_CLASS_IN && rdlength == 4
}

pub(crate) struct MdnsRuntimeState {
    service: PoisonLock<Option<MdnsService>>,
    background_started: AtomicBool,
    pending_queries: PoisonLock<VecDeque<PendingQuery>>,
    #[cfg(any(test, feature = "qemu-test-export"))]
    commands: PoisonLock<Vec<MdnsCommand>>,
    /// Authoritative `.local` host table; written by the service task only.
    hosts: PoisonLock<HostTable>,
}

impl MdnsRuntimeState {
    pub const fn new() -> Self {
        Self {
            service: PoisonLock::new(None),
            background_started: AtomicBool::new(false),
            pending_queries: PoisonLock::new(VecDeque::new()),
            #[cfg(any(test, feature = "qemu-test-export"))]
            commands: PoisonLock::new(Vec::new()),
            hosts: PoisonLock::new(HostTable {
                binding: None,
                entries: BTreeMap::new(),
            }),
        }
    }
}

pub(crate) fn runtime_state_for(runtime: NetRuntimeHandle) -> &'static MdnsRuntimeState {
    &runtime.context().mdns
}

pub(super) fn init_primary_in(runtime: NetRuntimeHandle, hostname: String) {
    let mut service = MdnsService::new_in(runtime, hostname, Ipv4Address::ANY);
    service.follow_primary = true;
    if let Ok(mut guard) = runtime_state_for(runtime).service.lock() {
        *guard = Some(service);
    }
}

#[cfg(any(test, feature = "qemu-test-export"))]
pub fn init_in(runtime: NetRuntimeHandle, hostname: String, local_ip: Ipv4Address) {
    let service = MdnsService::new_in(runtime, hostname, local_ip);
    if let Ok(mut guard) = runtime_state_for(runtime).service.lock() {
        *guard = Some(service);
    }
}

pub(crate) fn start_background_task(
    runtime: NetRuntimeHandle,
) -> Result<(), crate::task::SpawnError> {
    let state = runtime_state_for(runtime);
    if state.background_started.load(Ordering::Acquire)
        || !state.service.lock().ok().is_some_and(|slot| slot.is_some())
        || state
            .background_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return Ok(());
    }

    // Move the configured service only after the executor has admitted its task.
    let result = crate::task::spawn(
        async move {
            let Some(mut service) = take_service_for_task_in(runtime) else {
                state.background_started.store(false, Ordering::Release);
                return;
            };
            // LOOP_PROOF: mode=event; reason=The service awaits network events and restart requires an admitted timer.;
            loop {
                if let Err(error) = service.run().await {
                    log::warn!("[mDNS] service stopped: {error}");
                }
                if let Err(error) = crate::task::sleep_ms(1_000).await {
                    log::error!("[mDNS] service retry timer failed: {error}");
                    break;
                }
            }
            if let Ok(mut slot) = state.service.lock()
                && slot.is_none()
            {
                *slot = Some(service);
            }
            state.background_started.store(false, Ordering::Release);
        },
        crate::task::TaskOptions::pinned(crate::cpu::CpuId::BOOTSTRAP),
    );
    if result.is_err() {
        state.background_started.store(false, Ordering::Release);
    }
    result.map(|_| ())
}

pub(crate) fn take_service_for_task_in(runtime: NetRuntimeHandle) -> Option<MdnsService> {
    runtime_state_for(runtime)
        .service
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
}

fn try_queue_query_in(
    runtime: NetRuntimeHandle,
    name: &DnsNormalizedName,
    primary: Option<PrimaryBinding>,
    now_ms: u64,
    deadline_ms: u64,
) -> bool {
    let Ok(mut queries) = runtime_state_for(runtime).pending_queries.lock() else {
        return false;
    };
    // Admission must stay bounded even while the service cannot start or join.
    queries.retain(|query| now_ms < query.deadline_ms);
    if deadline_ms <= now_ms {
        return false;
    }
    if let Some(query) = queries
        .iter_mut()
        .find(|q| q.primary == primary && q.name == *name)
    {
        query.deadline_ms = query.deadline_ms.max(deadline_ms);
        return true;
    }
    if queries.len() >= MDNS_MAX_PENDING_QUERIES || queries.try_reserve(1).is_err() {
        return false;
    }
    // The normalized ASCII constructor reserves the owned key fallibly.
    let Some(name) = DnsNormalizedName::parse_ascii(name.as_str()) else {
        return false;
    };
    queries.push_back(PendingQuery {
        name,
        primary,
        deadline_ms,
    });
    true
}

#[cfg(any(test, feature = "qemu-test-export"))]
pub(crate) fn set_local_ip_in(runtime: NetRuntimeHandle, ip: Ipv4Address) {
    if let Ok(mut guard) = runtime_state_for(runtime).commands.lock() {
        guard.push(MdnsCommand::SetLocalIp(ip));
    }
}

/// How long a one-shot `.local` query waits for an answer (RFC 6762 Section 5.1).
const MDNS_RESOLVE_TIMEOUT_MS: u64 = 1_000;
const MDNS_RESOLVE_POLL_MS: u64 = 100;

#[cfg(test)]
fn lookup_host_in(runtime: NetRuntimeHandle, name: &DnsNormalizedName) -> Option<Ipv4Address> {
    // Check the manager even before the background task notices a failover.
    lookup_host_at(runtime, name, current_origin(runtime))
}

fn lookup_reply_in(
    runtime: NetRuntimeHandle,
    name: &DnsNormalizedName,
    primary: Option<PrimaryBinding>,
) -> Option<Ipv4Address> {
    // An answer on a replacement primary belongs to a different lookup.
    let current = current_origin(runtime).filter(|(link, _)| Some(*link) == primary);
    lookup_host_at(runtime, name, current)
}

fn lookup_host_at(
    runtime: NetRuntimeHandle,
    name: &DnsNormalizedName,
    current: Option<CacheOrigin>,
) -> Option<Ipv4Address> {
    let now = crate::task::current_tick() / 1000;
    let table = runtime_state_for(runtime).hosts.lock().ok()?;
    if !table.visible_on(current) {
        return None;
    }
    table
        .entries
        .get(name)
        .filter(|host| now < host.expiry_time)
        .map(|host| host.ip)
}

/// Resolve from the host table or request a one-shot multicast query.
/// If the request cannot be queued, return immediately without polling.
pub async fn resolve_ipv4_in(
    runtime: NetRuntimeHandle,
    name: &DnsNormalizedName,
) -> Option<Ipv4Address> {
    let start = crate::task::current_tick();
    let origin = current_origin(runtime);
    if let Some(ip) = lookup_host_at(runtime, name, origin) {
        return Some(ip);
    }
    let primary = origin.map(|(link, _)| link);
    let deadline_ms = start.saturating_add(MDNS_RESOLVE_TIMEOUT_MS);
    if !try_queue_query_in(
        runtime,
        name,
        primary,
        crate::task::current_tick(),
        deadline_ms,
    ) {
        return None;
    }
    for _ in 0..MDNS_RESOLVE_TIMEOUT_MS.div_ceil(MDNS_RESOLVE_POLL_MS) {
        let remaining = deadline_ms.saturating_sub(crate::task::current_tick());
        if remaining == 0 {
            break;
        }
        crate::task::sleep_ms(remaining.min(MDNS_RESOLVE_POLL_MS))
            .await
            .ok()?;
        if crate::task::current_tick() > deadline_ms {
            break;
        }
        if let Some(ip) = lookup_reply_in(runtime, name, primary) {
            return Some(ip);
        }
    }
    None
}

/// Live `.local` hosts with their remaining TTL in seconds.
pub fn hosts_in(runtime: NetRuntimeHandle) -> Vec<(DnsNormalizedName, Ipv4Address, u64)> {
    let now = crate::task::current_tick() / 1000;
    let current = current_origin(runtime);
    let Ok(table) = runtime_state_for(runtime).hosts.lock() else {
        return Vec::new();
    };
    if !table.visible_on(current) {
        return Vec::new();
    }
    table
        .entries
        .iter()
        .filter(|(_, host)| now < host.expiry_time)
        .map(|(name, host)| (name.clone(), host.ip, host.expiry_time - now))
        .collect()
}

#[cfg(test)]
#[test]
fn rejected_task_admission_keeps_the_configured_mdns_owner() {
    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    init_in(runtime, String::from("fixture"), Ipv4Address::ANY);
    assert!(start_background_task(runtime).is_err());
    assert!(start_background_task(runtime).is_err());
    assert!(take_service_for_task_in(runtime).is_some());
    assert!(take_service_for_task_in(runtime).is_none());
}

#[cfg(test)]
fn aggregate_fixture(answers: &[(u8, u32, &[u8])], complete: bool) -> PacketPayload {
    use crate::net::l4::test_support::packet_fixture_with_data;

    // A and AAAA answers may share a message and compressed suffixes.
    let mut bytes = Vec::from(*b"\0\0\x84\0\0\0\0\0\0\0\0\0");
    bytes[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
    for (index, &(host, ttl, address)) in answers.iter().enumerate() {
        bytes.extend_from_slice(&[1, host]);
        if index == 0 {
            bytes.extend_from_slice(b"\x05local\0");
        } else {
            bytes.extend_from_slice(b"\xc0\x0e");
        }
        let rtype = if address.len() == 16 { 28 } else { DNS_TYPE_A };
        bytes.extend_from_slice(&rtype.to_be_bytes());
        bytes.extend_from_slice(&(DNS_CLASS_IN | MDNS_CACHE_FLUSH_BIT).to_be_bytes());
        bytes.extend_from_slice(&ttl.to_be_bytes());
        bytes.extend_from_slice(&(address.len() as u16).to_be_bytes());
        bytes.extend_from_slice(address);
    }
    if !complete {
        bytes.pop();
    }
    PacketPayload::try_single(packet_fixture_with_data(&bytes)).unwrap()
}

#[cfg(test)]
#[test]
fn response_port_rule_preserves_legacy_questions() {
    for port in [MDNS_PORT, 49152] {
        assert!(matches!(
            message_kind(MDNS_QUERY_FLAGS, port),
            Some(MessageKind::Query)
        ));
    }

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    let mut service = MdnsService::new_in(runtime, "fixture".into(), Ipv4Address::ANY);
    let now = crate::task::current_tick() / 1000;
    let address = [192, 0, 2, 1];
    let name = DnsNormalizedName::parse_ascii("x.local").unwrap();
    let answer = || aggregate_fixture(&[(b'x', 120, &address)], true);
    assert!(matches!(
        service.process_packet_on(answer(), 53, None, now),
        MdnsResult::Ignored
    ));
    assert_eq!(lookup_host_in(runtime, &name), None);
    assert!(matches!(
        service.process_packet_on(answer(), MDNS_PORT, None, now),
        MdnsResult::CacheUpdated
    ));
    assert_eq!(
        lookup_host_in(runtime, &name),
        Some(Ipv4Address::new(address))
    );
}

#[cfg(test)]
#[test]
fn aggregate_answers_apply_all_hosts_only_after_validation() {
    let aggregate = |ttl: u32, complete: bool| {
        aggregate_fixture(
            &[
                (b'x', ttl, &[192, 0, 2, 1]),
                (b'v', ttl, &[0; 16]),
                (b'y', ttl, &[192, 0, 2, 2]),
            ],
            complete,
        )
    };
    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    let mut service = MdnsService::new_in(runtime, "fixture".into(), Ipv4Address::ANY);
    let now = crate::task::current_tick() / 1000;
    let name = |text| DnsNormalizedName::parse_ascii(text).unwrap();
    let x = name("x.local");
    let y = name("y.local");
    let first = Ipv4Address::new([192, 0, 2, 1]);
    let second = Ipv4Address::new([192, 0, 2, 2]);
    assert!(matches!(
        service.process_packet_on(aggregate(120, true), MDNS_PORT, None, now),
        MdnsResult::CacheUpdated
    ));
    assert_eq!(lookup_host_in(runtime, &x), Some(first));
    assert_eq!(lookup_host_in(runtime, &y), Some(second));
    assert_eq!(lookup_host_in(runtime, &name("v.local")), None);
    assert!(matches!(
        service.process_packet_on(aggregate(0, false), MDNS_PORT, None, now),
        MdnsResult::InvalidPacket
    ));
    assert_eq!(lookup_host_in(runtime, &x), Some(first));
    assert_eq!(lookup_host_in(runtime, &y), Some(second));
    let _ = service.process_packet_on(aggregate(0, true), MDNS_PORT, None, now);
    assert!(hosts_in(runtime).is_empty());
}

#[cfg(test)]
#[test]
fn goodbye_retires_only_its_address_in_either_order() {
    let old = [192, 0, 2, 1];
    let replacement = [192, 0, 2, 2];
    let goodbye = (b'x', 0, old.as_slice());
    let update = (b'x', 120, replacement.as_slice());
    let name = DnsNormalizedName::parse_ascii("x.local").unwrap();
    for answers in [[goodbye, update], [update, goodbye]] {
        let runtime = crate::net::runtime::context::tests::runtime_fixture();
        let mut service = MdnsService::new_in(runtime, "fixture".into(), Ipv4Address::ANY);
        let now = crate::task::current_tick() / 1000;
        let initial = aggregate_fixture(&[(b'x', 120, &old)], true);
        let _ = service.process_packet_on(initial, MDNS_PORT, None, now);
        assert_eq!(lookup_host_in(runtime, &name), Some(Ipv4Address::new(old)));
        let result =
            service.process_packet_on(aggregate_fixture(&answers, true), MDNS_PORT, None, now);
        assert!(matches!(result, MdnsResult::CacheUpdated));
        assert_eq!(
            lookup_host_in(runtime, &name),
            Some(Ipv4Address::new(replacement))
        );
    }
}

#[cfg(test)]
#[test]
fn query_budget_merges_waiting_requests_but_not_an_active_send() {
    use core::future::Future;
    use core::task::{Context, Poll, Waker};

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    init_in(runtime, "fixture".into(), Ipv4Address::ANY);
    let mut service = take_service_for_task_in(runtime).unwrap();
    let name = |i| DnsNormalizedName::parse_ascii(&alloc::format!("host{i}.local")).unwrap();
    // A synthetic expiry well beyond the live clock keeps the public
    // admission check independent of scheduler timing.
    let expiry = u64::MAX / 2;
    let start = expiry - MDNS_RESOLVE_TIMEOUT_MS;
    for i in 0..MDNS_MAX_PENDING_QUERIES {
        assert!(try_queue_query_in(runtime, &name(i), None, start, expiry));
    }
    let extra = name(MDNS_MAX_PENDING_QUERIES);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        core::pin::pin!(resolve_ipv4_in(runtime, &extra))
            .as_mut()
            .poll(&mut cx),
        Poll::Ready(None)
    ));
    let first = name(0);
    let ip = Ipv4Address::new([192, 0, 2, 7]);
    let other_link = PrimaryBinding {
        if_id: NetIfId(1),
        address: ip,
        link_epoch: 1,
    };
    assert!(!try_queue_query_in(
        runtime,
        &first,
        Some(other_link),
        start,
        expiry
    ));
    assert!(try_queue_query_in(
        runtime,
        &first,
        None,
        start + 10,
        expiry + 10
    ));
    // An earlier request arriving later must not shorten the merged deadline.
    assert!(try_queue_query_in(
        runtime,
        &first,
        None,
        start + 11,
        expiry
    ));
    set_local_ip_in(runtime, ip);
    service.drain_runtime_commands();
    let binding = service.binding().unwrap();
    assert_eq!(binding, ResponderBinding::Explicit(ip));

    let active = service.next_query_on(binding, start + 12).unwrap();
    assert_eq!(active.name, first);
    assert!(try_queue_query_in(
        runtime,
        &first,
        None,
        start + 20,
        expiry + 20
    ));
    assert!(!try_queue_query_in(
        runtime,
        &extra,
        None,
        expiry - 1,
        expiry + 30
    ));
    // At the boundary, the expired names release capacity before admission.
    assert!(try_queue_query_in(
        runtime,
        &extra,
        None,
        expiry,
        expiry + 30
    ));
    let renewed = service.next_query_on(binding, expiry).unwrap();
    assert_eq!(renewed.name, first);
    assert!(!active.active_on(binding, expiry + 10));
    assert!(renewed.active_on(binding, expiry + 10));
    assert_eq!(service.next_query_on(binding, expiry).unwrap().name, extra);
    assert!(service.next_query_on(binding, expiry).is_none());
}

#[cfg(test)]
#[test]
fn one_shot_queries_expire_and_stay_on_the_requesting_link() {
    use crate::net::runtime::{manager as m, stack::NetworkConfig};
    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    m::init_network_manager_in(runtime);
    init_primary_in(runtime, "fixture".into());
    let mut service = take_service_for_task_in(runtime).unwrap();
    let name = DnsNormalizedName::parse_ascii("x.local").unwrap();
    let deadline = MDNS_RESOLVE_TIMEOUT_MS;
    let request = |at| {
        assert!(try_queue_query_in(
            runtime,
            &name,
            primary_binding(runtime),
            at,
            at + deadline
        ))
    };
    request(0);

    let id = m::register_interface_in(runtime, "first", m::PrimaryPreference::Auto).unwrap();
    let mut config = NetworkConfig::default();
    config.ipv4.address = Ipv4Address::new([192, 0, 2, 8]);
    m::set_interface_config_in(runtime, id, config).unwrap();
    m::set_interface_link_state_in(runtime, id, m::LinkState::Up).unwrap();
    let first = service.binding().unwrap();
    // A request issued offline cannot move to the first network found.
    assert!(service.next_query_on(first, 1).is_none());
    request(1);
    assert!(service.next_query_on(first, deadline + 1).is_none());

    request(deadline + 2);
    request(deadline + 10);
    config.ipv4.dns = Some(Ipv4Address::new([192, 0, 2, 53]));
    m::set_interface_config_in(runtime, id, config).unwrap();
    let same = service.binding().unwrap();
    let query = service.next_query_on(same, 2 * deadline + 9).unwrap();
    assert_eq!(query.name, name);
    assert!(!query.active_on(first, 2 * deadline + 10));
    assert!(service.next_query_on(first, 2 * deadline + 10).is_none());

    let next = deadline * 3;
    request(next);
    m::set_interface_link_state_in(runtime, id, m::LinkState::Down).unwrap();
    m::set_interface_link_state_in(runtime, id, m::LinkState::Up).unwrap();
    let fresh = service.binding().unwrap();
    assert!(service.next_query_on(fresh, next + 1).is_none());
    request(next + 2);
    let fresh_query = service.next_query_on(fresh, next + 3).unwrap();
    assert_eq!(fresh_query.name, name);
    let reply = aggregate_fixture(&[(b'x', 120, &[192, 0, 2, 1])], true);
    let now = crate::task::current_tick() / 1000;
    let _ = service.process_packet_on(reply, MDNS_PORT, current_origin(runtime), now);
    assert_eq!(lookup_reply_in(runtime, &name, query.primary), None);
    assert_eq!(
        lookup_reply_in(runtime, &name, fresh_query.primary),
        Some(Ipv4Address::new([192, 0, 2, 1]))
    );

    // Manually configured responders do not require a manager-owned link.
    m::set_interface_link_state_in(runtime, id, m::LinkState::Down).unwrap();
    service.set_local_ip(config.ipv4.address);
    let manual = service.binding().unwrap();
    let later = next + deadline + 30;
    request(later);
    assert!(service.next_query_on(manual, later + 1).is_some());
    request(later + 2);
    assert!(
        service
            .next_query_on(manual, later + 2 + deadline)
            .is_none()
    );
}

#[cfg(test)]
#[test]
fn pending_multicast_send_rechecks_the_address_and_link_but_not_dns() {
    use crate::net::runtime::{manager as m, stack::NetworkConfig};
    use core::cell::Cell;
    use core::future::{Future, poll_fn};
    use core::task::{Context, Poll, Waker};

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    m::init_network_manager_in(runtime);
    let id = m::register_interface_in(runtime, "first", m::PrimaryPreference::Auto).unwrap();
    let mut config = NetworkConfig::default();
    config.ipv4.address = Ipv4Address::new([192, 0, 2, 8]);
    m::set_interface_config_in(runtime, id, config).unwrap();
    m::set_interface_link_state_in(runtime, id, m::LinkState::Up).unwrap();
    init_primary_in(runtime, "fixture".into());
    let mut service = take_service_for_task_in(runtime).unwrap();
    let mut cx = Context::from_waker(Waker::noop());

    // Model a UDP sender waiting for command admission. An obsolete answer
    // must never reach the inner sender's second poll.
    let mut attempts = |change: &mut dyn FnMut()| {
        let binding = service.binding().unwrap();
        let polls = Cell::new(0);
        let send = poll_fn(|_| {
            polls.set(polls.get() + 1);
            if polls.get() == 1 {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        });
        let mut guarded = core::pin::pin!(service.send_while_bound(binding, u64::MAX, send));
        assert!(guarded.as_mut().poll(&mut cx).is_pending());
        change();
        assert!(guarded.as_mut().poll(&mut cx).is_ready());
        polls.get()
    };
    let dns_only = attempts(&mut || {
        config.ipv4.dns = Some(Ipv4Address::new([192, 0, 2, 53]));
        m::set_interface_config_in(runtime, id, config).unwrap();
    });
    assert_eq!(dns_only, 2);
    let renumbered = attempts(&mut || {
        config.ipv4.address = Ipv4Address::new([192, 0, 2, 9]);
        m::set_interface_config_in(runtime, id, config).unwrap();
    });
    assert_eq!(renumbered, 1);
    let reconnected = attempts(&mut || {
        m::set_interface_link_state_in(runtime, id, m::LinkState::Down).unwrap();
        m::set_interface_link_state_in(runtime, id, m::LinkState::Up).unwrap();
    });
    assert_eq!(reconnected, 1);

    // An expired deadline wins even if the timeout wrapper polls us first.
    let binding = service.binding().unwrap();
    let expired = service.send_while_bound(binding, 0, core::future::pending::<()>());
    assert!(core::pin::pin!(expired).as_mut().poll(&mut cx).is_ready());
}

#[cfg(test)]
#[test]
fn primary_socket_retires_queued_replies_on_link_epoch_not_dns_change() {
    use crate::net::l4::socket::find_udp_by_port_in;
    use crate::net::l4::types::EndpointAddr;
    use crate::net::l4::udp::{UdpEndpoint, UdpPayload};
    use crate::net::runtime::{
        manager as m,
        stack::{NetworkConfig, NetworkStack},
    };
    use core::future::Future;
    use core::task::{Context, Poll, Waker};
    use kernel_api::resource::net::PacketByteCount;

    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    m::init_network_manager_in(runtime);
    let id = m::register_interface_in(runtime, "first", m::PrimaryPreference::Auto).unwrap();
    let mut config = NetworkConfig::default();
    config.ipv4.address = Ipv4Address::new([192, 0, 2, 8]);
    m::set_interface_config_in(runtime, id, config).unwrap();
    m::set_interface_link_state_in(runtime, id, m::LinkState::Up).unwrap();
    init_primary_in(runtime, "fixture".into());
    let mut service = take_service_for_task_in(runtime).unwrap();
    let old = service.binding().unwrap();
    let endpoint = UdpEndpoint::bind_in(runtime, old.scope(), MDNS_PORT, None).unwrap();
    let socket = find_udp_by_port_in(runtime, MDNS_PORT, id).unwrap();
    let mut stack = NetworkStack::new_in(runtime);
    stack.refresh_interface_topology();
    assert!(stack.join_multicast_group_on(socket.socket_id(), id, MDNS_MULTICAST_GROUP, 1));

    // Resolver policy ages the cache, but leaves this socket and join intact.
    let answer = |host| aggregate_fixture(&[(host, 120, &[192, 0, 2, 42])], true);
    let now = crate::task::current_tick() / 1000;
    let _ = service.process_packet_on(answer(b'z'), MDNS_PORT, current_origin(runtime), now);
    assert_eq!(hosts_in(runtime).len(), 1);
    config.ipv4.dns = Some(Ipv4Address::new([192, 0, 2, 53]));
    m::set_interface_config_in(runtime, id, config).unwrap();
    assert_eq!(service.binding(), Some(old));
    assert!(hosts_in(runtime).is_empty());

    let peer = EndpointAddr::new([192, 0, 2, 42], MDNS_PORT);
    let backing = [b'x', b'y'].map(|host| {
        let packet = answer(host);
        let lease = packet.segments()[0]
            .dma_region(0, PacketByteCount::new(1).unwrap())
            .unwrap()
            .backing_lease();
        socket
            .deliver_udp_payload(
                id,
                Some(MDNS_MULTICAST_GROUP),
                peer,
                255,
                UdpPayload::Data(packet),
            )
            .unwrap();
        lease
    });
    m::set_interface_link_state_in(runtime, id, m::LinkState::Down).unwrap();
    m::set_interface_link_state_in(runtime, id, m::LinkState::Up).unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        core::pin::pin!(service.serve(&endpoint, old))
            .as_mut()
            .poll(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert!(hosts_in(runtime).is_empty());
    assert!(backing.iter().all(|lease| !lease.is_sole_retention()));
    assert!(stack.leave_multicast_group(socket.socket_id(), MDNS_MULTICAST_GROUP));
    drop(endpoint);
    assert!(backing.iter().all(|lease| lease.is_sole_retention()));
    assert!(find_udp_by_port_in(runtime, MDNS_PORT, id).is_none());

    let fresh = service.binding().unwrap();
    assert_eq!(fresh.scope(), old.scope());
    assert_ne!(fresh, old);
    let replacement = UdpEndpoint::bind_in(runtime, fresh.scope(), MDNS_PORT, None).unwrap();
    assert!(replacement.try_recv().is_none());
}

#[cfg(test)]
#[test]
fn primary_responder_rebinds_on_failover_and_stops_without_an_address() {
    use crate::net::l4::test_support::packet_fixture_with_data;
    use crate::net::runtime::{manager as m, stack::NetworkConfig};

    let answer = |ttl: u32| {
        // One IN A record for x.local, without consulting the default runtime pool.
        let mut bytes = *b"\0\0\x84\0\0\0\0\x01\0\0\0\0\x01x\x05local\0\0\x01\x80\x01\0\0\0\0\0\x04\xc0\0\x02\x2a";
        bytes[25..29].copy_from_slice(&ttl.to_be_bytes());
        PacketPayload::try_single(packet_fixture_with_data(&bytes)).unwrap()
    };
    let name = DnsNormalizedName::parse_ascii("x.local").unwrap();
    let peer = Ipv4Address::new([192, 0, 2, 42]);
    let now = crate::task::current_tick() / 1000;
    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    m::init_network_manager_in(runtime);
    let ip = Ipv4Address::new([192, 0, 2, 8]);
    let add = |name| {
        let id = m::register_interface_in(runtime, name, m::PrimaryPreference::Auto).unwrap();
        let mut config = NetworkConfig::default();
        config.ipv4.address = ip;
        m::set_interface_config_in(runtime, id, config).unwrap();
        m::set_interface_link_state_in(runtime, id, m::LinkState::Up).unwrap();
        id
    };
    let a = add("first");
    let b = add("second");
    crate::net::services::initialize_for_runtime(runtime);
    let mut service = take_service_for_task_in(runtime).unwrap();
    assert_eq!(
        service.binding().unwrap().scope(),
        InterfaceScope::Pinned(a)
    );
    assert_eq!(service.local_ip, ip);
    let first = current_origin(runtime);
    assert!(matches!(
        service.process_packet_on(answer(120), MDNS_PORT, first, now),
        MdnsResult::CacheUpdated
    ));
    assert_eq!(lookup_host_in(runtime, &name), Some(peer));
    assert_eq!(hosts_in(runtime).len(), 1);
    m::set_interface_link_state_in(runtime, a, m::LinkState::Down).unwrap();
    // The two links even share an address. Do not wait for the responder to rebind.
    assert_eq!(lookup_host_in(runtime, &name), None);
    assert!(hosts_in(runtime).is_empty());
    assert_eq!(
        service.binding().unwrap().scope(),
        InterfaceScope::Pinned(b)
    );
    assert_eq!(service.local_ip, ip);
    let second = current_origin(runtime);
    assert!(matches!(
        service.process_packet_on(answer(120), MDNS_PORT, second, now),
        MdnsResult::CacheUpdated
    ));
    let _ = service.process_packet_on(answer(0), MDNS_PORT, first, now);
    assert_eq!(lookup_host_in(runtime, &name), Some(peer));
    m::set_interface_link_state_in(runtime, b, m::LinkState::Down).unwrap();
    m::set_interface_link_state_in(runtime, b, m::LinkState::Up).unwrap();
    assert_eq!(
        service.binding().unwrap().scope(),
        InterfaceScope::Pinned(b)
    );
    assert_eq!(service.local_ip, ip);
    assert_eq!(lookup_host_in(runtime, &name), None);
    let _ = service.process_packet_on(answer(120), MDNS_PORT, second, now);
    assert_eq!(lookup_host_in(runtime, &name), None);
    let _ = service.process_packet_on(answer(120), MDNS_PORT, current_origin(runtime), now);
    assert_eq!(lookup_host_in(runtime, &name), Some(peer));
    m::set_interface_config_in(runtime, b, NetworkConfig::default()).unwrap();
    assert_eq!(lookup_host_in(runtime, &name), None);
    assert!(hosts_in(runtime).is_empty());
    assert_eq!(service.binding(), None);
    m::unregister_interface_in(runtime, b).unwrap();
    assert_eq!(service.binding(), None);
    set_local_ip_in(runtime, ip);
    service.drain_runtime_commands();
    assert_eq!(service.binding(), Some(ResponderBinding::Explicit(ip)));
    let _ = service.process_packet_payload(answer(120), peer, 255, now);
    assert_eq!(lookup_host_in(runtime, &name), Some(peer));
    let _ = service.process_packet_payload(answer(0), peer, 255, now);
    assert_eq!(lookup_host_in(runtime, &name), None);
}
