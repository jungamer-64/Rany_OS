// ============================================================================
// kernel/src/net/l3/ipv4/processor_impl.rs - L3 / IPv4 / プロセッサ実装
// ============================================================================

use super::*;
use crate::net::l3::delivery::IpDelivery;
use kernel_api::resource::net::PacketPayload;

/// IPv4 packet processor
pub struct Ipv4Processor {
    /// Configuration
    pub(super) config: Ipv4Config,
    /// Statistics
    pub(super) stats: Ipv4Stats,
    /// Internal ID counter
    pub(super) next_id: u16,
    /// ID generation secret (per-boot, 32-bit for better scrambling)
    pub(super) id_secret: u32,
    /// Fragment reassembler
    pub(super) reassembler: FragmentReassembler,
    /// Path MTU Discovery cache
    pub(super) pmtu_cache: PmtuCache,
}

/// IPv4 statistics
#[derive(Debug, Default)]
pub struct Ipv4Stats {
    /// Packets received
    pub rx_packets: u64,
    /// Invalid packets
    pub rx_errors: u64,
    /// Dropped packets (not for us)
    pub rx_dropped: u64,
    /// Checksum errors
    pub checksum_errors: u64,
}

/// Result of IPv4 packet processing
pub(crate) enum Ipv4ProcessResult {
    Deliver(IpDelivery<Ipv4Address>),
    /// Reassembled packet backed by the fragment ownership chain
    Reassembled(PacketPayload),
    /// Fragment received, reassembly in progress
    FragmentPending,
    /// Unknown protocol (RFC 792 Protocol Unreachable).
    UnknownProtocol(u8, Ipv4Address, PacketPayload),
    /// Dropped
    Dropped,
    /// Error
    Error,
}
