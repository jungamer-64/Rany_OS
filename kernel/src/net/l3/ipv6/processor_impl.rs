// ============================================================================
// kernel/src/net/l3/ipv6/processor_impl.rs - L3 / IPv6 / プロセッサ実装
// ============================================================================

use super::*;
use crate::net::datapath::mempool::PacketRef;
use crate::net::l3::delivery::IpDelivery;
use crate::net::payload::{GeneratedPacketWriter, OwnedPayloadBounds};
use kernel_api::resource::net::PacketPayload;

pub(crate) struct Ipv6IngressPacket {
    packet: PacketRef,
    header: Ipv6Header,
    headers: Ipv6HeaderChain,
}

impl Ipv6IngressPacket {
    pub(crate) fn parse(packet: PacketRef) -> Option<Self> {
        let data = packet.data();
        let header = *Ipv6Packet::parse(data)?.header();
        let headers = Ipv6HeaderChain::parse(Ipv6PacketBytes::Contiguous(data));
        Some(Self {
            packet,
            header,
            headers,
        })
    }

    pub(crate) fn header(&self) -> &Ipv6Header {
        &self.header
    }

    pub(crate) fn headers(&self) -> &Ipv6HeaderChain {
        &self.headers
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        self.packet.data()
    }

    pub(crate) fn into_packet(self) -> PacketRef {
        self.packet
    }
}

fn generated_ipv6_header_payload(header: &[u8]) -> Option<PacketPayload> {
    let mut writer = GeneratedPacketWriter::new(
        header.len(),
        kernel_api::resource::net::DEFAULT_PACKET_HEADROOM,
    )?;
    writer.write_generated_bytes(header)?;
    writer.finish()
}

impl Ipv6Processor {
    /// Create a new IPv6 processor
    pub(crate) fn new(
        config: Ipv6Config,
        slots: &'static crate::net::payload::RxSlotBudget,
    ) -> Self {
        Ipv6Processor {
            config,
            stats: Ipv6Stats::default(),
            reassembler: Ipv6FragmentReassembler::new(
                Ipv6FragmentReassembler::DEFAULT_MAX_BUFFERS,
                slots,
            ),
        }
    }

    /// Get config reference
    #[inline]
    pub fn config(&self) -> &Ipv6Config {
        &self.config
    }

    pub(crate) fn set_config(&mut self, config: Ipv6Config) {
        self.config = config;
    }

    pub(crate) fn process_ingress(
        &mut self,
        ingress: Ipv6IngressPacket,
        current_time: u64,
    ) -> Ipv6ProcessResult {
        let Ipv6IngressPacket {
            packet: packet_ref,
            header: packet,
            headers,
        } = ingress;
        let src = packet.source();
        let dst = packet.destination();
        let hop_limit = packet.hop_limit();

        let (protocol, offset, len, next_header_pointer) = {
            self.stats.record_rx();

            // SECURITY: Martian packet を破棄する。
            // 1. Source IP cannot be multicast (RFC 4291 Section 2.7)
            // 2. Source IP cannot be the loopback address unless it's truly a loopback packet
            if src.is_multicast()
                || (src.is_loopback()
                    && !self
                        .config
                        .addresses
                        .assigned()
                        .any(|addr| addr.is_loopback()))
            {
                self.stats.record_dropped();
                log::warn!("[NET-IPV6] Dropping Martian packet with source {}", src);
                return Ipv6ProcessResult::Dropped;
            }

            // Check if the packet is for us
            if !self.is_for_us(&dst) {
                self.stats.record_dropped();
                return Ipv6ProcessResult::Dropped;
            }

            // RFC 8200 §3: the destination does not decrement or expire the
            // Hop Limit. Preserve it for upper-layer checks such as NDP.
            match headers {
                Ipv6HeaderChain::UpperLayer {
                    protocol,
                    offset,
                    len,
                    next_header_pointer,
                } => (protocol, offset, len, next_header_pointer),
                Ipv6HeaderChain::Fragment {
                    header,
                    header_offset,
                    payload_len,
                } => {
                    return self.process_fragment_owned_packet(
                        packet_ref,
                        (src, dst),
                        header,
                        header_offset,
                        payload_len,
                        current_time,
                    );
                }
                Ipv6HeaderChain::Discard => {
                    self.stats.record_dropped();
                    return Ipv6ProcessResult::Dropped;
                }
                Ipv6HeaderChain::ParameterProblem {
                    code,
                    pointer,
                    allow_multicast_dst,
                } => {
                    if !allow_multicast_dst && dst.is_multicast() {
                        self.stats.record_dropped();
                        return Ipv6ProcessResult::Dropped;
                    }
                    let Ok(payload) = PacketPayload::try_single(packet_ref) else {
                        self.stats.record_header_error();
                        return Ipv6ProcessResult::Error;
                    };
                    return Ipv6ProcessResult::ParameterProblem(code, pointer, src, dst, payload);
                }
            }
        };

        if protocol == NO_NEXT_HEADER {
            return Ipv6ProcessResult::NoNextHeader;
        }
        let Ok(original) = PacketPayload::try_single(packet_ref) else {
            self.stats.record_header_error();
            return Ipv6ProcessResult::Error;
        };
        if !matches!(
            protocol,
            IpProtocol::Icmpv6 | IpProtocol::Tcp | IpProtocol::Udp
        ) {
            return Ipv6ProcessResult::UnknownNextHeader(
                protocol.into(),
                next_header_pointer,
                src,
                dst,
                original,
            );
        }
        let Some(delivery) =
            IpDelivery::new((src, dst), hop_limit, protocol, original, offset, len)
        else {
            self.stats.record_header_error();
            return Ipv6ProcessResult::Error;
        };
        Ipv6ProcessResult::Deliver(delivery)
    }

    fn process_fragment_owned_packet(
        &mut self,
        packet_ref: PacketRef,
        (src, dst): (Ipv6Address, Ipv6Address),
        frag_header: Ipv6FragmentHeader,
        header_offset: usize,
        frag_payload_len: usize,
        current_time: u64,
    ) -> Ipv6ProcessResult {
        let unfragmentable_bytes = &packet_ref.data()[..header_offset];
        let Some(quoted_unfragmentable) = generated_ipv6_header_payload(unfragmentable_bytes)
        else {
            self.stats.record_header_error();
            return Ipv6ProcessResult::Error;
        };
        let unfragmentable_payload = if frag_header.fragment_offset == 0 {
            let Some(header) = generated_ipv6_header_payload(unfragmentable_bytes) else {
                self.stats.record_header_error();
                return Ipv6ProcessResult::Error;
            };
            Some(header)
        } else {
            None
        };
        let Ok(original) = PacketPayload::try_single(packet_ref) else {
            self.stats.record_header_error();
            return Ipv6ProcessResult::Error;
        };
        let frag_payload_offset = header_offset + Ipv6FragmentHeader::SIZE;
        let Some(bounds) =
            OwnedPayloadBounds::checked(&original, frag_payload_offset, frag_payload_len)
        else {
            self.stats.record_header_error();
            return Ipv6ProcessResult::Error;
        };
        let Some(frag_payload_packet) = bounds
            .take_from(original)
            .and_then(|window| window.into_payload().ok())
        else {
            self.stats.record_header_error();
            return Ipv6ProcessResult::Error;
        };

        let result = self.reassembler.process_fragment(
            src,
            dst,
            unfragmentable_payload,
            &frag_header,
            frag_payload_packet,
            current_time,
        );

        match result {
            Ok(Some(payload)) => Ipv6ProcessResult::Reassembled(payload),
            Ok(None) => Ipv6ProcessResult::FragmentPending,
            Err(error) => {
                let quoted = quoted_unfragmentable;
                let Some(frag_header_payload) =
                    generated_ipv6_header_payload(&frag_header.to_bytes())
                else {
                    self.stats.record_header_error();
                    return Ipv6ProcessResult::Error;
                };
                let Ok(quoted) = quoted.try_append(frag_header_payload) else {
                    self.stats.record_header_error();
                    return Ipv6ProcessResult::Error;
                };
                Ipv6ProcessResult::ReassemblyError(error, src, dst, quoted)
            }
        }
    }

    /// Run the reassembly timer: discard expired datagrams and return the
    /// ICMPv6 Time Exceeded quotes for those whose first fragment arrived.
    pub(crate) fn expire_reassembly(
        &mut self,
        current_time: u64,
    ) -> alloc::vec::Vec<super::fragment::ExpiredIpv6Datagram> {
        self.reassembler.expire(current_time)
    }

    /// Check if a destination address is for this interface
    pub(crate) fn is_for_us(&self, addr: &Ipv6Address) -> bool {
        // Direct matches: link-local, all-nodes multicast, solicited-node
        if *addr == Ipv6Address::ALL_NODES_LINK_LOCAL {
            return true;
        }

        // SECURITY: RFC 4291 に従い、loopback address (::1) の受理範囲を制限する。
        // if the interface itself is the loopback interface.
        if addr.is_loopback() {
            return self
                .config
                .addresses
                .assigned()
                .any(|addr| addr.is_loopback());
        }

        self.config.addresses.for_destination(*addr)
    }
}

// =====================================================
// IPv6 Pseudo-Header Checksum (RFC 8200 Section 8.1)
// =====================================================

/// Calculate IPv6 pseudo-header checksum for ICMPv6/TCP/UDP
///
/// Pseudo-header layout:
/// - Source Address (16 bytes)
/// - Destination Address (16 bytes)
/// - Upper-Layer Packet Length (4 bytes, big-endian)
/// - Next Header (4 bytes: 3 zero bytes + 1 byte)
///
/// Returns the accumulated 32-bit sum (caller should fold and complement)
pub fn ipv6_pseudo_header_checksum(
    src: &Ipv6Address,
    dst: &Ipv6Address,
    next_header: IpProtocol,
    payload_len: u32,
) -> u32 {
    let mut sum: u32 = 0;

    // Source address (16 bytes, 8 u16 words)
    let s = src.as_bytes();
    for i in (0..16).step_by(2) {
        sum += u16::from_be_bytes([s[i], s[i + 1]]) as u32;
    }

    // Destination address (16 bytes, 8 u16 words)
    let d = dst.as_bytes();
    for i in (0..16).step_by(2) {
        sum += u16::from_be_bytes([d[i], d[i + 1]]) as u32;
    }

    // Upper-layer packet length (32-bit, big-endian)
    let len_bytes = payload_len.to_be_bytes();
    sum += u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as u32;
    sum += u16::from_be_bytes([len_bytes[2], len_bytes[3]]) as u32;

    // Next Header (padded to 32 bits)
    sum += u8::from(next_header) as u32;

    sum
}

#[cfg(test)]
#[test]
fn no_next_header_ends_local_ipv6_without_a_protocol_error() {
    use super::address_state::{LocalAddressState, LocalIpv6Address};
    use crate::net::l4::test_support::packet_fixture_with_data;
    use crate::net::payload::RxSlotBudget;

    static SLOTS: RxSlotBudget = RxSlotBudget::new(1);
    let local = Ipv6Address::from_eui64(&[2, 0, 0, 0, 0, 1]);
    let mut config = Ipv6Config::default();
    config.addresses.entries[0] = Some(LocalIpv6Address {
        address: local,
        state: LocalAddressState::Preferred,
    });
    let mut processor = Ipv6Processor::new(config, &SLOTS);
    let ingress = |next: u8, payload: &[u8]| {
        let mut bytes = [0; IPV6_HEADER_SIZE + 12];
        let mut packet = Ipv6PacketMut::new(&mut bytes).unwrap();
        packet.init_header();
        packet.set_source(&Ipv6Address::from_eui64(&[2, 0, 0, 0, 0, 2]));
        packet.set_destination(&local);
        packet.set_next_header(next.into());
        packet.payload_mut()[..payload.len()].copy_from_slice(payload);
        packet.finalize(payload.len());
        let packet = packet_fixture_with_data(&bytes[..IPV6_HEADER_SIZE + payload.len()]);
        Ipv6IngressPacket::parse(packet).unwrap()
    };
    let cases: [(u8, &[u8]); 4] = [
        (59, &[]),
        (59, b"tail"),
        (60, &[59, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4]), // Destination Options
        (44, &[59, 0, 0, 0, 0, 0, 0, 1]),             // atomic fragment
    ];
    for (next, payload) in cases {
        assert!(matches!(
            processor.process_ingress(ingress(next, payload), 0),
            Ipv6ProcessResult::NoNextHeader
        ));
    }
    // An unrecognized experimental protocol still identifies the exact field.
    assert!(matches!(
        processor.process_ingress(ingress(60, &[253, 0, 0, 0, 0, 0, 0, 0]), 0),
        Ipv6ProcessResult::UnknownNextHeader(253, 40, ..)
    ));
}
