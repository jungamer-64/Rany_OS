// ============================================================================
// kernel/src/net/l3/icmp/processor_build_impl.rs - L3 / ICMP / 構築処理
// ============================================================================

use super::*;
use crate::net::payload::PacketPayloadView;
use crate::net::runtime::NetRuntimeHandle;
use kernel_api::resource::net::PacketPayload;

fn packet_payload_checksum(view: &PacketPayloadView<'_>, initial: u32) -> u16 {
    let mut sum = initial;
    let mut trailing = None;

    view.for_each_chunk(|chunk| {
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

        // LOOP_PROOF: mode=bounded; reason=Each checksum word advances index by two bytes toward the fixed chunk length;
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

    // LOOP_PROOF: mode=condition; reason=Folding the upper 16 bits reduces a u32 sum to at most 0x1fffe then clears its final carry;
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

impl IcmpProcessor {
    fn build_error_payload(
        runtime: NetRuntimeHandle,
        icmp_type: IcmpType,
        code: u8,
        rest_of_header: [u8; 4],
        original_packet: PacketPayload,
    ) -> Option<PacketPayload> {
        let quote_len = original_packet.total_len().min(544);
        let mut packet = crate::net::payload::alloc_packet_with_headroom_in(
            runtime,
            IcmpHeader::SIZE + 4,
            kernel_api::resource::net::DEFAULT_PACKET_HEADROOM,
        )?;
        let data = packet.data_mut();
        data[0] = u8::from(icmp_type);
        data[1] = code;
        data[2] = 0;
        data[3] = 0;
        data[4..8].copy_from_slice(&rest_of_header);
        if packet.try_resize(IcmpHeader::SIZE + 4).is_err() {
            return None;
        }

        let mut message = PacketPayload::try_single(packet).ok()?;
        if quote_len != 0 {
            let bounds =
                crate::net::payload::OwnedPayloadBounds::checked(&original_packet, 0, quote_len)?;
            let quoted = bounds.take_from(original_packet)?.into_payload().ok()?;
            message = message.try_append(quoted).ok()?;
        }

        let checksum = packet_payload_checksum(&PacketPayloadView::new(&message), 0);
        if let Some(first) = message.chunks_mut().next() {
            first[2..4].copy_from_slice(&checksum.to_be_bytes());
        }
        Some(message)
    }

    /// Build a destination unreachable payload (RFC 792 / RFC 1191).
    pub fn build_dest_unreachable_payload(
        runtime: NetRuntimeHandle,
        code: DestUnreachCode,
        next_hop_mtu: Option<u16>,
        original_packet: PacketPayload,
    ) -> Option<PacketPayload> {
        let mut rest = [0u8; 4];
        if code == DestUnreachCode::FragmentationNeeded
            && let Some(mtu) = next_hop_mtu
        {
            rest[2..4].copy_from_slice(&mtu.to_be_bytes());
        }
        Self::build_error_payload(
            runtime,
            IcmpType::DestinationUnreachable,
            code as u8,
            rest,
            original_packet,
        )
    }

    /// Build a time exceeded payload.
    pub fn build_time_exceeded_payload(
        runtime: NetRuntimeHandle,
        code: TimeExceededCode,
        original_packet: PacketPayload,
    ) -> Option<PacketPayload> {
        Self::build_error_payload(
            runtime,
            IcmpType::TimeExceeded,
            code as u8,
            [0; 4],
            original_packet,
        )
    }

    #[cfg(feature = "qemu-test-export")]
    pub(crate) fn verify_error_pool(runtime: NetRuntimeHandle) {
        use crate::net::datapath::mempool::header_pool_alloc_count_in;
        use crate::net::l3::ipv4::{IpProtocol, Ipv4PacketMut};
        use crate::net::payload::GeneratedPacketWriter;

        let mut original = [0; 28];
        let mut ip = Ipv4PacketMut::new(&mut original).expect("IPv4 quote");
        ip.init_header()
            .set_source(Ipv4Address::new([192, 0, 2, 1]))
            .set_destination(Ipv4Address::new([192, 0, 2, 2]))
            .set_protocol(IpProtocol::Udp)
            .set_ttl(1);
        ip.payload_mut()
            .copy_from_slice(&[0x9c, 0x40, 0x9c, 0x41, 0, 8, 0, 0]);
        ip.finalize(8);

        for time_exceeded in [false, true] {
            let mut writer = GeneratedPacketWriter::new_in(runtime, original.len(), 0).unwrap();
            writer.write_generated_bytes(&original).unwrap();
            let quote = writer.finish().unwrap();
            // Count only the ICMP prefix, not the already allocated quote.
            let before = header_pool_alloc_count_in(runtime).expect("isolated ICMP header pool");
            let (message, expected) = if time_exceeded {
                (
                    Self::build_time_exceeded_payload(
                        runtime,
                        TimeExceededCode::TtlExceeded,
                        quote,
                    ),
                    [11, 0],
                )
            } else {
                (
                    Self::build_dest_unreachable_payload(
                        runtime,
                        DestUnreachCode::PortUnreachable,
                        None,
                        quote,
                    ),
                    [3, 3],
                )
            };
            let message = message.expect("ICMP error");
            assert_eq!(header_pool_alloc_count_in(runtime), Some(before + 1));
            let [header, body] = message.segments() else {
                panic!("expected a separate ICMP prefix and original quote");
            };
            assert_eq!(
                header.headroom(),
                kernel_api::resource::net::DEFAULT_PACKET_HEADROOM
            );
            assert_eq!(header.data().len(), 8);
            assert_eq!(&header.data()[..2], &expected);
            assert_eq!(body.data(), &original);
            let bytes = PacketPayloadView::new(&message)
                .read_array::<36>(0)
                .unwrap();
            assert_eq!(data_checksum(&bytes, 0), 0);
        }
    }
}
