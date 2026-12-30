// ============================================================================
// kernel/src/net/l4/udp/types.rs - L4 / UDP / 型定義
// ============================================================================

use super::*;
use crate::net::l4::socket::find_udp_by_port_in;
use crate::net::l4::transport_checksum;
use crate::net::payload::{PayloadSpanRef, alloc_packet_with_headroom_in};
use crate::net::runtime::NetRuntimeHandle;
use zerocopy::FromBytes as _;

/// Validates received UDP datagrams and transfers their payload to a socket.
pub struct UdpProcessor;

/// Host-level multicast reception (including all-nodes) is not a per-port
/// subscription. Keep the address family all the way to socket admission.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UdpMulticastGroup {
    V4(Ipv4Address),
    V6(Ipv6Address),
}

impl From<Ipv4Address> for UdpMulticastGroup {
    fn from(group: Ipv4Address) -> Self {
        Self::V4(group)
    }
}

impl From<Ipv6Address> for UdpMulticastGroup {
    fn from(group: Ipv6Address) -> Self {
        Self::V6(group)
    }
}

/// Result of UDP processing
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum UdpResult {
    /// No socket for this port
    NoEndpoint,
    /// A valid datagram matched a socket but local admission failed.
    /// The returned owner may contain only the data, not an ICMP quote.
    DeliveryRejected,
    /// Checksum error
    ChecksumError,
    /// Invalid packet
    Invalid,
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
    data: UdpPayload,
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
    let header =
        UdpHeader::mut_from_bytes(packet.data_mut()).map_err(|_| NetworkError::BufferTooSmall)?;
    header.set_src_port(ports.source());
    header.set_dst_port(ports.destination());
    header.set_length(length);
    header.set_checksum(0);

    let header = PacketPayload::try_single(packet).map_err(|_| NetworkError::BufferTooSmall)?;
    let mut datagram = match data {
        UdpPayload::Empty => header,
        UdpPayload::Data(data) => header
            .try_append(data)
            .map_err(|_| NetworkError::ResourceExhausted)?,
    };
    let checksum = transport_checksum(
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
            dst_ip.is_multicast().then_some(dst_ip.into()),
            |port| EndpointAddr::new(src_ip.octets(), port),
            |segment, length, checksum| {
                checksum == 0
                    || transport_checksum(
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
            dst_ip.is_multicast().then_some(dst_ip.into()),
            |port| EndpointAddr::new_v6(src_ip.octets(), port),
            |segment, length, checksum| {
                checksum != 0
                    && transport_checksum(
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
        group: Option<UdpMulticastGroup>,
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
        let source = source_endpoint(u16::from_be_bytes([header[0], header[1]]));
        if data_len == 0 {
            return endpoint
                .deliver_udp_payload(if_id, group, source, ttl, UdpPayload::Empty)
                .map_err(|_| (UdpResult::DeliveryRejected, packet.into_original_payload()));
        }
        let data = packet
            .try_into_subpayload(UdpHeader::SIZE, data_len)
            .map_err(|error| (UdpResult::Invalid, error.into_owner()))?;
        endpoint
            .deliver_udp_payload(if_id, group, source, ttl, UdpPayload::Data(data))
            .map_err(|(_, payload)| match payload {
                UdpPayload::Data(owner) => (UdpResult::DeliveryRejected, owner),
                UdpPayload::Empty => unreachable!("rejection returns the original data owner"),
            })
    }
}
