// ============================================================================
// kernel/src/net/l4/udp/types.rs - L4 / UDP / 型定義
// ============================================================================

use super::*;
use crate::net::l4::socket::find_udp_by_port_in;
use crate::net::payload::{PayloadSpanRef, alloc_packet_with_headroom_in};
use crate::net::runtime::NetRuntimeHandle;

/// Validates received UDP datagrams and transfers their payload to a socket.
pub struct UdpProcessor;

/// Result of UDP processing
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum UdpResult {
    /// No socket for this port
    NoEndpoint,
    /// Checksum error
    ChecksumError,
    /// Invalid packet
    Invalid,
}

fn datagram_checksum(span: PayloadSpanRef<'_>, initial: u32) -> u16 {
    let mut sum = initial;
    let mut trailing = None;

    span.for_each_chunk(|chunk| {
        let mut index = 0usize;
        if let Some(prev) = trailing.take() {
            if let Some((&first, rest)) = chunk.split_first() {
                sum = sum.saturating_add(u16::from_be_bytes([prev, first]) as u32);
                index = 1;
                if rest.is_empty() {
                    return;
                }
            } else {
                trailing = Some(prev);
                return;
            }
        }

        // LOOP_PROOF: mode=bounded; reason=index advances by two through the finite UDP payload chunk and leaves at most one trailing byte.;
        while index + 1 < chunk.len() {
            sum = sum.saturating_add(u16::from_be_bytes([chunk[index], chunk[index + 1]]) as u32);
            index += 2;
        }
        if index < chunk.len() {
            trailing = Some(chunk[index]);
        }
    });

    if let Some(last) = trailing {
        sum = sum.saturating_add(u16::from_be_bytes([last, 0]) as u32);
    }

    // LOOP_PROOF: mode=condition; reason=Carry folding reduces the high half of this 32-bit checksum until the accumulator fits in 16 bits.;
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub(crate) fn datagram_length(data_len: usize) -> Result<u16, NetworkError> {
    data_len
        .checked_add(UdpHeader::SIZE)
        .and_then(|length| u16::try_from(length).ok())
        .ok_or(NetworkError::BufferTooSmall)
}

pub(crate) fn build_datagram(
    runtime: NetRuntimeHandle,
    ports: UdpPorts,
    length: u16,
    data: PacketPayload,
    pseudo_header_checksum: u32,
) -> Result<PacketPayload, NetworkError> {
    let mut packet = alloc_packet_with_headroom_in(
        runtime,
        UdpHeader::SIZE,
        kernel_api::resource::net::DEFAULT_PACKET_HEADROOM,
    )
    .ok_or(NetworkError::ResourceExhausted)?;
    packet
        .try_resize(UdpHeader::SIZE)
        .map_err(|_| NetworkError::BufferTooSmall)?;
    let header = crate::util::get_mut_ref::<UdpHeader>(packet.data_mut(), 0)
        .ok_or(NetworkError::BufferTooSmall)?;
    header.set_src_port(ports.source());
    header.set_dst_port(ports.destination());
    header.set_length(length);
    header.set_checksum(0);

    let mut datagram = PacketPayload::try_single(packet)
        .map_err(|_| NetworkError::BufferTooSmall)?
        .try_append(data)
        .map_err(|_| NetworkError::ResourceExhausted)?;
    let checksum = datagram_checksum(
        PayloadSpanRef::from_payload(&datagram),
        pseudo_header_checksum,
    );
    let encoded = if checksum == 0 { u16::MAX } else { checksum };
    if let Some(first) = datagram.chunks_mut().next() {
        first[6..8].copy_from_slice(&encoded.to_be_bytes());
    }
    Ok(datagram)
}

impl UdpProcessor {
    pub fn process_window_on(
        runtime: NetRuntimeHandle,
        if_id: NetIfId,
        packet: OwnedPayloadWindow,
        src_ip: Ipv4Address,
        dst_ip: Ipv4Address,
        ttl: u8,
    ) -> Result<(), (UdpResult, PacketPayload)> {
        Self::process_window(
            runtime,
            if_id,
            packet,
            ttl,
            |port| EndpointAddr::new(src_ip.octets(), port),
            |segment, length, checksum| {
                checksum == 0
                    || datagram_checksum(
                        segment,
                        pseudo_header_checksum(src_ip, dst_ip, IpProtocol::Udp, length),
                    ) == 0
            },
        )
    }

    pub fn process_window_v6_on(
        runtime: NetRuntimeHandle,
        if_id: NetIfId,
        packet: OwnedPayloadWindow,
        src_ip: Ipv6Address,
        dst_ip: Ipv6Address,
        hop_limit: u8,
    ) -> Result<(), (UdpResult, PacketPayload)> {
        Self::process_window(
            runtime,
            if_id,
            packet,
            hop_limit,
            |port| EndpointAddr::new_v6(src_ip.octets(), port),
            |segment, length, checksum| {
                checksum != 0
                    && datagram_checksum(
                        segment,
                        ipv6_pseudo_header_checksum(
                            &src_ip,
                            &dst_ip,
                            IpProtocol::Udp,
                            u32::from(length),
                        ),
                    ) == 0
            },
        )
    }

    #[expect(
        clippy::result_large_err,
        reason = "ICMP and rejection handling receive the packet owner without an allocation"
    )]
    fn process_window(
        runtime: NetRuntimeHandle,
        if_id: NetIfId,
        packet: OwnedPayloadWindow,
        ttl: u8,
        source_endpoint: impl FnOnce(u16) -> EndpointAddr,
        checksum_valid: impl FnOnce(PayloadSpanRef<'_>, u16, u16) -> bool,
    ) -> Result<(), (UdpResult, PacketPayload)> {
        let segment = packet.span();
        let Some(header) = segment.read_array::<{ UdpHeader::SIZE }>(0) else {
            return Err((UdpResult::Invalid, packet.into_original_payload()));
        };
        let length = u16::from_be_bytes([header[4], header[5]]);
        // Reading the complete header already established the minimum span length.
        if usize::from(length) != segment.total_len() {
            return Err((UdpResult::Invalid, packet.into_original_payload()));
        }

        let checksum = u16::from_be_bytes([header[6], header[7]]);
        if !checksum_valid(segment, length, checksum) {
            return Err((UdpResult::ChecksumError, packet.into_original_payload()));
        }

        let dst_port = u16::from_be_bytes([header[2], header[3]]);
        let Some(endpoint) = find_udp_by_port_in(runtime, dst_port, if_id) else {
            return Err((UdpResult::NoEndpoint, packet.into_original_payload()));
        };

        let data_len = usize::from(length) - UdpHeader::SIZE;
        let data = packet
            .try_into_subpayload(UdpHeader::SIZE, data_len)
            .map_err(|error| (UdpResult::Invalid, error.into_owner()))?;
        let source_port = u16::from_be_bytes([header[0], header[1]]);
        endpoint
            .deliver_udp_payload(if_id, source_endpoint(source_port), ttl, data)
            .map_err(|(_, payload)| (UdpResult::Invalid, payload))
    }
}
