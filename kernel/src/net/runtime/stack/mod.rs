// ============================================================================
// kernel/src/net/runtime/stack/mod.rs - ランタイム / スタック モジュール
// ============================================================================
//! Network Stack Integration for ExoRust
//!
//! This module integrates all network protocol layers into
//! a unified zero-copy network stack as specified in Section 6.2.

use crate::net::l2::arp::{ArpProcessor, ArpResult};
use crate::net::l2::ethernet::{
    EtherType, EthernetFrameMut, EthernetHeader, EthernetProcessor, MacAddress,
};
use crate::net::l3::icmp::{
    DestUnreachCode, IcmpEchoBuilder, IcmpProcessor, IcmpResult, RedirectCode,
};
use crate::net::l3::icmpv6::{Icmpv6Builder, Icmpv6Processor, Icmpv6Result, Icmpv6Type};
use crate::net::l3::igmp::{IgmpProcessor, IgmpResult, multicast_ip_to_mac};
use crate::net::l3::ipv4::{
    IpProtocol, Ipv4Address, Ipv4Config, Ipv4PacketMut, Ipv4ProcessResult, Ipv4Processor,
};
use crate::net::l3::ipv6::{
    IPV6_HEADER_SIZE, Ipv6Address, Ipv6Config, Ipv6PacketMut, Ipv6PmtuCache, Ipv6ProcessResult,
    Ipv6Processor,
};
use crate::net::l3::ndp::{NdpProcessor, NdpResult};
use crate::net::l4::udp::{UdpProcessor, UdpResult};
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::manager::NetIfId;

use crate::sync::PoisonLock;
use alloc::collections::BTreeMap;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_api::resource::net::PacketPayload;
use kernel_api::service::netdev::NetTxMeta;
mod core_impl;
pub(crate) use core_impl::*;

extern crate alloc;

/// Ethernet MTU
pub const MTU: usize = 1500;

/// Network interface configuration
///
/// 全フィールドが Copy 型のため、Copy を実装。
/// clone() 呼び出しが単純なビットコピーに最適化される。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkConfig {
    /// MAC address
    pub mac: MacAddress,
    /// IPv4 configuration
    pub ipv4: Ipv4Config,
    /// IPv6 configuration (optional)
    pub ipv6: Option<Ipv6Config>,
    /// Enable ICMP echo responses
    pub icmp_echo_enabled: bool,
    /// Enable ICMPv4 Redirect handling (Security: default false)
    pub icmp_redirect_enabled: bool,
    /// Enable ICMPv6/NDP Redirect handling (Security: default false)
    pub icmpv6_redirect_enabled: bool,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        NetworkConfig {
            mac: MacAddress::from_octets(0x02, 0x00, 0x00, 0x00, 0x00, 0x01),
            ipv4: Ipv4Config::default(),
            ipv6: None,
            icmp_echo_enabled: true,
            icmp_redirect_enabled: false,
            icmpv6_redirect_enabled: false,
        }
    }
}

/// Network stack statistics
#[derive(Debug, Default)]
pub struct NetworkStats {
    /// Packets received
    pub rx_packets: AtomicU64,
    /// Packets transmitted  
    pub tx_packets: AtomicU64,
    /// Bytes received
    pub rx_bytes: AtomicU64,
    /// Bytes transmitted
    pub tx_bytes: AtomicU64,
    /// Receive errors
    pub rx_errors: AtomicU64,
    /// Transmit errors
    pub tx_errors: AtomicU64,
    /// Packets dropped
    pub rx_dropped: AtomicU64,
}

impl NetworkStats {
    /// Record received packet
    pub fn record_rx(&self, len: usize) {
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
        self.rx_bytes.fetch_add(len as u64, Ordering::Relaxed);
    }

    /// Record transmitted packet
    pub fn record_tx(&self, len: usize) {
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(len as u64, Ordering::Relaxed);
    }

    /// Record receive error
    pub fn record_rx_error(&self) {
        self.rx_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Record transmit error
    pub fn record_tx_error(&self) {
        self.tx_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Record dropped packet
    pub fn record_dropped(&self) {
        self.rx_dropped.fetch_add(1, Ordering::Relaxed);
    }
}

/// Device boundary used by every core-local stack to send an Ethernet frame.
///
/// The `NetIfId` parameter identifies the exact logical interface selected by
/// routing before the frame crosses the device boundary. Success means the
/// port admitted the frame; a rejected frame is returned with its cause.
pub(crate) type TransmitFn = fn(
    NetRuntimeHandle,
    NetIfId,
    crate::resource_registry::tx::TxFrame,
    NetTxMeta,
) -> Result<(), crate::resource_registry::tx::TxAdmissionError>;

// ICMP Redirect Cache Entry
#[derive(Debug)]
pub(crate) struct RedirectCacheEntry {
    destination: Ipv4Address,
    gateway: Ipv4Address,
    timestamp: u64,
    next: Option<usize>,
}

const REDIRECT_CACHE_SIZE: usize = 32;
const REDIRECT_CACHE_BUCKETS: usize = 32;
const REDIRECT_CACHE_TTL: u64 = 600_000;

#[derive(Debug)]
pub struct RedirectCache {
    buckets: [Option<usize>; REDIRECT_CACHE_BUCKETS],
    entries: Vec<RedirectCacheEntry>,
    current_time: u64,
}

impl RedirectCache {
    fn new() -> Self {
        Self {
            buckets: [None; REDIRECT_CACHE_BUCKETS],
            entries: Vec::new(),
            current_time: 0,
        }
    }

    fn bucket_for(destination: Ipv4Address) -> usize {
        let mut hash = u32::from_be_bytes(destination.octets());
        hash ^= hash >> 16;
        hash = hash.wrapping_mul(0x7FEB_352D);
        hash ^= hash >> 15;
        hash = hash.wrapping_mul(0x846C_A68B);
        ((hash ^ (hash >> 16)) as usize) & (REDIRECT_CACHE_BUCKETS - 1)
    }

    fn find_index(&self, destination: Ipv4Address) -> Option<usize> {
        let mut index = self.buckets[Self::bucket_for(destination)];
        // LOOP_PROOF: mode=condition; reason=rebuild_index links each entry once to an earlier entry in its bucket, so traversal visits at most entries.len nodes before None.;
        while let Some(current) = index {
            let entry = &self.entries[current];
            if entry.destination == destination {
                return Some(current);
            }
            index = entry.next;
        }
        None
    }

    fn rebuild_index(&mut self) {
        self.buckets = [None; REDIRECT_CACHE_BUCKETS];
        for index in 0..self.entries.len() {
            let bucket = Self::bucket_for(self.entries[index].destination);
            self.entries[index].next = self.buckets[bucket];
            self.buckets[bucket] = Some(index);
        }
    }

    fn retain_fresh(&mut self) {
        self.entries
            .retain(|e| self.current_time.saturating_sub(e.timestamp) <= REDIRECT_CACHE_TTL);
        self.rebuild_index();
    }

    fn set_time(&mut self, time: u64) {
        self.current_time = time;
        self.retain_fresh();
    }

    fn insert(&mut self, destination: Ipv4Address, gateway: Ipv4Address) {
        self.retain_fresh();

        if let Some(index) = self.find_index(destination) {
            let e = &mut self.entries[index];
            e.gateway = gateway;
            e.timestamp = self.current_time;
            return;
        }

        if self.entries.len() >= REDIRECT_CACHE_SIZE
            && let Some(oldest) = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.timestamp)
                .map(|(index, _)| index)
        {
            self.entries.swap_remove(oldest);
            self.rebuild_index();
        }

        let bucket = Self::bucket_for(destination);
        let next = self.buckets[bucket];
        self.entries.push(RedirectCacheEntry {
            destination,
            gateway,
            timestamp: self.current_time,
            next,
        });
        self.buckets[bucket] = Some(self.entries.len() - 1);
    }

    fn get(&self, destination: Ipv4Address) -> Option<Ipv4Address> {
        let index = self.find_index(destination)?;
        let e = &self.entries[index];
        if e.destination == destination {
            if self.current_time.saturating_sub(e.timestamp) <= REDIRECT_CACHE_TTL {
                return Some(e.gateway);
            } else {
                return None;
            }
        }
        None
    }
}

/// Integrated network stack
pub struct NetworkStack {
    /// Runtime that owns this stack instance.
    runtime: NetRuntimeHandle,
    /// Per-core protocol state derived from the manager-owned configurations.
    interfaces: BTreeMap<NetIfId, InterfaceStackState>,
    // Bootstrap-only reverse index of socket-owned receive permissions.
    multicast: Vec<MulticastMembership>,
    multicast_retirements_seen: u64,
    /// Manager topology revision fully reconciled into this core-local replica.
    applied_topology_revision: crate::net::runtime::manager::InterfaceTopologyRevision,
    /// Primary interface copied only as part of an atomic topology reconciliation.
    /// Manager revision fully applied to this per-core stack.
    /// Canonical device transmit boundary shared by every core-local stack.
    transmit_fn: TransmitFn,
    /// Current timestamp (ticks)
    current_time: AtomicU64,
}

struct MulticastMembership {
    if_id: NetIfId,
    group: Ipv4Address,
    owners: Vec<crate::net::l4::types::SocketId>,
}

/// Per-interface stack state used by multi-interface APIs.
pub struct InterfaceStackState {
    ipv6_fragments: &'static crate::net::payload::RxSlotBudget,
    config: NetworkConfig,
    ethernet: EthernetProcessor,
    ipv4: Ipv4Processor,
    ipv6: Option<Ipv6Processor>,
    arp: ArpProcessor,
    icmp: IcmpProcessor,
    icmpv6: Option<Icmpv6Processor>,
    igmp: IgmpProcessor,
    link_epoch: u64,
    ndp: Option<NdpProcessor>,
    stats: NetworkStats,
    redirect_cache: RedirectCache,
    arp_pending_queue: ArpPendingQueue,
    ndp_pending_queue: NdpPendingQueue,
    ipv6_pmtu_cache: Ipv6PmtuCache,
}

impl InterfaceStackState {
    fn new(
        config: NetworkConfig,
        ipv4_fragments: &'static crate::net::payload::RxSlotBudget,
        ipv6_fragments: &'static crate::net::payload::RxSlotBudget,
    ) -> Self {
        let mac = config.mac;
        let ip = config.ipv4.address;
        let (ipv6_proc, icmpv6_proc, ndp_proc) = if let Some(ref ipv6_config) = config.ipv6 {
            let ndp = NdpProcessor::new(*mac.as_bytes(), ipv6_config.addresses);
            (
                Some(Ipv6Processor::new(*ipv6_config, ipv6_fragments)),
                Some(Icmpv6Processor::new(config.icmp_echo_enabled)),
                Some(ndp),
            )
        } else {
            (None, None, None)
        };

        Self {
            ethernet: EthernetProcessor::new(mac),
            ipv6_fragments,
            ipv4: Ipv4Processor::new(config.ipv4, ipv4_fragments),
            ipv6: ipv6_proc,
            arp: ArpProcessor::new(mac, ip),
            icmp: IcmpProcessor::new(ip),
            icmpv6: icmpv6_proc,
            igmp: IgmpProcessor::new(ip),
            link_epoch: 0,
            ndp: ndp_proc,
            stats: NetworkStats::default(),
            config,
            redirect_cache: RedirectCache::new(),
            arp_pending_queue: ArpPendingQueue::new(),
            ndp_pending_queue: NdpPendingQueue::new(),
            ipv6_pmtu_cache: Ipv6PmtuCache::new(Ipv6PmtuCache::DEFAULT_MAX_ENTRIES),
        }
    }

    pub fn set_config(&mut self, config: NetworkConfig) {
        self.ethernet.set_local_mac(config.mac);
        self.ipv4.set_config(config.ipv4);
        self.arp.set_local(config.mac, config.ipv4.address);
        self.igmp.set_local_ip(config.ipv4.address);
        if let Some(ref ipv6_config) = config.ipv6 {
            if let Some(ipv6) = &mut self.ipv6 {
                ipv6.set_config(*ipv6_config);
            } else {
                self.ipv6 = Some(Ipv6Processor::new(*ipv6_config, self.ipv6_fragments));
            }
            if self.icmpv6.is_none() || self.config.icmp_echo_enabled != config.icmp_echo_enabled {
                self.icmpv6 = Some(Icmpv6Processor::new(config.icmp_echo_enabled));
            }
            if self.ndp.is_none() || self.config.mac != config.mac {
                self.ndp = Some(NdpProcessor::new(
                    *config.mac.as_bytes(),
                    ipv6_config.addresses,
                ));
            }
            if let Some(ndp) = &mut self.ndp {
                ndp.set_addresses(ipv6_config.addresses);
            }
        } else {
            self.ipv6 = None;
            self.icmpv6 = None;
            self.ndp = None;
        }
        self.config = config;
    }

    pub(crate) fn has_ipv6(&self) -> bool {
        self.ipv6.is_some()
    }

    pub(crate) fn process_ethernet(
        &mut self,
        packet: kernel_api::resource::net::PacketRef,
    ) -> crate::net::l2::ethernet::EthernetIngress {
        self.ethernet.process_packet(packet)
    }

    pub(crate) fn process_ipv4_ingress(
        &mut self,
        packet: crate::net::l3::ipv4::Ipv4IngressPacket,
        current_time: u64,
    ) -> Ipv4ProcessResult {
        self.ipv4.process_ingress(packet, current_time)
    }

    /// Run this interface's IPv4 and IPv6 reassembly timers.
    pub(crate) fn expire_fragment_reassembly(
        &mut self,
        current_time: u64,
    ) -> (
        alloc::vec::Vec<crate::net::l3::ipv4::ExpiredDatagram>,
        alloc::vec::Vec<crate::net::l3::ipv6::fragment::ExpiredIpv6Datagram>,
    ) {
        let expired_v4 = self.ipv4.expire_reassembly(current_time);
        let expired_v6 = self
            .ipv6
            .as_mut()
            .map(|ipv6| ipv6.expire_reassembly(current_time))
            .unwrap_or_default();
        (expired_v4, expired_v6)
    }
}

/// NDP解決待ちパケットキュー
///
/// IPv6パケット送信時にNDP解決が未完了の場合、パケットをキューに
/// 保管し、NA受信時に自動的に送信を再試行する。
const NDP_PENDING_QUEUE_SIZE: usize = 16;
const NDP_PENDING_TIMEOUT_MS: u64 = 3000; // 3秒タイムアウト

/// NDP解決待ちパケット
pub(crate) enum PendingIpv6Payload {
    Icmpv6(PacketPayload),
    Udp {
        src_port: u16,
        dst_port: u16,
        hop_limit: u8,
        data: crate::net::l4::udp::UdpPayload,
    },
    Tcp {
        segment: crate::resource_registry::tx::TxBody,
    },
}

/// NDP解決待ちパケット
pub(crate) struct PendingIpv6Packet {
    /// 送信先IPv6アドレス
    dst: Ipv6Address,
    next_hop: Ipv6Address,
    /// 送信元IPv6アドレス
    src: Ipv6Address,
    /// 保留中の上位レイヤーペイロード
    payload: PendingIpv6Payload,
    /// キューイング時刻
    queued_at: u64,
}

impl PendingIpv6Packet {
    fn is_live(&self, current_time: u64) -> bool {
        current_time.saturating_sub(self.queued_at) < NDP_PENDING_TIMEOUT_MS
    }
}

/// NDP解決待ちキュー
pub struct NdpPendingQueue {
    packets: VecDeque<PendingIpv6Packet>,
}

impl NdpPendingQueue {
    fn new() -> Self {
        Self {
            packets: VecDeque::new(),
        }
    }

    fn try_enqueue(
        &mut self,
        next_hop: Ipv6Address,
        src: Ipv6Address,
        dst: Ipv6Address,
        payload: PendingIpv6Payload,
        current_time: u64,
    ) -> Result<(), crate::net::types::NetworkError> {
        if self.packets.len() >= NDP_PENDING_QUEUE_SIZE || self.packets.try_reserve(1).is_err() {
            return Err(crate::net::types::NetworkError::ResourceExhausted);
        }
        self.packets.push_back(PendingIpv6Packet {
            dst,
            next_hop,
            src,
            payload,
            queued_at: current_time,
        });
        Ok(())
    }

    /// 指定アドレス宛のパケットを取り出し、定期処理の合間に期限切れになったものは破棄する。
    fn drain_for(&mut self, next_hop: &Ipv6Address, current_time: u64) -> Vec<PendingIpv6Packet> {
        let mut matched = Vec::new();
        let mut i = 0;
        // LOOP_PROOF: mode=bounded; reason=Each iteration removes one matching pending IPv6 packet or advances the index, exhausting the exclusively borrowed finite deque.;
        while i < self.packets.len() {
            if self.packets[i].next_hop == *next_hop {
                if let Some(pkt) = self.packets.remove(i)
                    && pkt.is_live(current_time)
                {
                    matched.push(pkt);
                }
            } else {
                i += 1;
            }
        }
        matched
    }

    /// タイムアウトしたパケットを削除
    fn expire(&mut self, current_time: u64) {
        self.packets.retain(|pkt| pkt.is_live(current_time));
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn ndp_drain_preserves_live_fifo_and_only_removes_the_resolved_next_hop() {
    let src = Ipv6Address::parse_text("fe80::1").unwrap();
    let peer = Ipv6Address::parse_text("fe80::2").unwrap();
    let other = Ipv6Address::parse_text("fe80::3").unwrap();
    let mut queue = NdpPendingQueue::new();
    for (hop, queued_at) in [(peer, 0), (other, 0), (peer, 1), (other, 1), (peer, 2)] {
        let payload = PendingIpv6Payload::Udp {
            src_port: 5000,
            dst_port: 5001,
            hop_limit: 64,
            data: crate::net::l4::udp::UdpPayload::Empty,
        };
        queue
            .try_enqueue(hop, src, hop, payload, queued_at)
            .unwrap();
    }

    // No periodic expiration has run. Age 2999 is live; age 3000 is not.
    let ready = queue.drain_for(&peer, 3000);
    assert_eq!(ready.len(), 2);
    assert_eq!((ready[0].queued_at, ready[1].queued_at), (1, 2));
    assert!(ready.iter().all(|pkt| pkt.next_hop == peer));
    assert_eq!(queue.packets.len(), 2);
    assert!(queue.packets.iter().all(|pkt| pkt.next_hop == other));
    queue.expire(3000);
    assert_eq!(queue.packets.len(), 1);
    assert_eq!(queue.packets.front().unwrap().queued_at, 1);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IpSendOutcome {
    WaitingForNeighbor,
    PortAccepted,
}

/// ARP解決待ちパケットキュー
///
/// IPv4パケット送信時にARP解決が未完了の場合、パケットをキューに
/// 保管し、ARP Reply受信時に自動的に送信を再試行する。
const ARP_PENDING_QUEUE_SIZE: usize = 16;
const ARP_PENDING_TIMEOUT_MS: u64 = 3000; // 3秒タイムアウト

/// ARP解決待ちペイロード
pub(crate) enum PendingIpv4Payload {
    Udp {
        src_port: u16,
        dst_port: u16,
        ttl: u8,
        data: crate::net::l4::udp::UdpPayload,
    },
    Tcp {
        ttl: u8,
        segment: crate::resource_registry::tx::TxBody,
    },
    Raw(PacketPayload),
}

/// ARP解決待ちパケット
pub(crate) struct PendingIpv4Packet {
    next_hop: Ipv4Address,
    /// 送信先IPv4アドレス
    dst: Ipv4Address,
    /// 送信元IPv4アドレス
    src: Ipv4Address,
    /// 保留中の上位レイヤーペイロード
    payload: PendingIpv4Payload,
    /// キューイング時刻
    queued_at: u64,
}

impl PendingIpv4Packet {
    fn is_live(&self, current_time: u64) -> bool {
        current_time.saturating_sub(self.queued_at) < ARP_PENDING_TIMEOUT_MS
    }
}

/// ARP解決待ちキュー
struct ArpPendingQueue {
    packets: VecDeque<PendingIpv4Packet>,
}

impl ArpPendingQueue {
    fn new() -> Self {
        Self {
            packets: VecDeque::new(),
        }
    }

    fn try_enqueue(&mut self, pending: PendingIpv4Packet) -> Result<(), PendingIpv4Packet> {
        if self.packets.len() >= ARP_PENDING_QUEUE_SIZE || self.packets.try_reserve(1).is_err() {
            return Err(pending);
        }
        self.packets.push_back(pending);
        Ok(())
    }

    /// 指定アドレス宛のパケットを取り出し、定期処理の合間に期限切れになったものは破棄する。
    pub(crate) fn drain_for(
        &mut self,
        next_hop: &Ipv4Address,
        current_time: u64,
    ) -> Vec<PendingIpv4Packet> {
        let mut matched = Vec::new();
        let mut i = 0;
        // LOOP_PROOF: mode=bounded; reason=Each iteration removes one matching pending IPv4 packet or advances the index, exhausting the exclusively borrowed finite deque.;
        while i < self.packets.len() {
            if self.packets[i].next_hop == *next_hop {
                if let Some(pkt) = self.packets.remove(i)
                    && pkt.is_live(current_time)
                {
                    matched.push(pkt);
                }
            } else {
                i += 1;
            }
        }
        matched
    }

    /// タイムアウトしたパケットを削除
    pub(crate) fn expire(&mut self, current_time: u64) {
        self.packets.retain(|pkt| pkt.is_live(current_time));
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn arp_drain_preserves_live_fifo_and_only_removes_the_resolved_next_hop() {
    let gateway = Ipv4Address::new([192, 0, 2, 1]);
    let other = Ipv4Address::new([192, 0, 2, 3]);
    let first = Ipv4Address::new([198, 51, 100, 1]);
    let second = Ipv4Address::new([198, 51, 100, 2]);
    let mut queue = ArpPendingQueue::new();
    for (next_hop, dst, queued_at) in [
        (gateway, first, 100),
        (other, other, 100),
        (gateway, first, 101),
        (other, other, 101),
        (gateway, second, 102),
    ] {
        let pending = PendingIpv4Packet {
            next_hop,
            src: Ipv4Address::new([192, 0, 2, 2]),
            dst,
            payload: PendingIpv4Payload::Udp {
                src_port: 5000,
                dst_port: 5001,
                ttl: 64,
                data: crate::net::l4::udp::UdpPayload::Empty,
            },
            queued_at,
        };
        assert!(queue.try_enqueue(pending).is_ok());
    }

    // Resolve the gateway before the periodic sweep. Age 2999 is still live.
    let ready = queue.drain_for(&gateway, 3100);
    assert_eq!(ready.len(), 2);
    assert_eq!((ready[0].dst, ready[1].dst), (first, second));
    assert_eq!((ready[0].queued_at, ready[1].queued_at), (101, 102));
    assert_eq!(queue.packets.len(), 2);
    assert!(queue.packets.iter().all(|pkt| pkt.next_hop == other));
    queue.expire(3100);
    assert_eq!(queue.packets.len(), 1);
    assert_eq!(queue.packets.front().unwrap().queued_at, 101);
}
