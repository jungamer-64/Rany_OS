// ============================================================================
// kernel/src/net/l3/icmpv6/builder_impl.rs - L3 / ICMPv6 / ビルダー実装
// ============================================================================

use super::*;
use crate::net::payload::alloc_packet_with_headroom_in;
use crate::net::runtime::NetRuntimeHandle;

impl Icmpv6Builder {
    /// Build an ICMPv6 Echo Reply
    ///
    /// Returns the complete ICMPv6 message with correct checksum
    pub fn build_echo_reply(
        runtime: NetRuntimeHandle,
        src: &Ipv6Address,
        dst: &Ipv6Address,
        identifier: u16,
        sequence: u16,
        payload: EchoData,
    ) -> Option<PacketPayload> {
        Self::build_echo(
            runtime,
            src,
            dst,
            Icmpv6Type::EchoReply,
            identifier,
            sequence,
            payload,
        )
    }

    /// Build ICMPv6 Echo message (shared by Request and Reply)
    fn build_echo(
        runtime: NetRuntimeHandle,
        src: &Ipv6Address,
        dst: &Ipv6Address,
        msg_type: Icmpv6Type,
        identifier: u16,
        sequence: u16,
        payload: EchoData,
    ) -> Option<PacketPayload> {
        let payload_len = payload.total_len();
        let total_len = ICMPV6_ECHO_HEADER_SIZE + payload_len;
        let mut packet = alloc_packet_with_headroom_in(runtime, ICMPV6_ECHO_HEADER_SIZE, 0)?;
        let message = &mut packet.data_mut()[..ICMPV6_ECHO_HEADER_SIZE];

        message[0] = u8::from(msg_type);
        message[1] = 0;
        message[2] = 0;
        message[3] = 0;
        message[4..6].copy_from_slice(&identifier.to_be_bytes());
        message[6..8].copy_from_slice(&sequence.to_be_bytes());
        if packet.try_resize(ICMPV6_ECHO_HEADER_SIZE).is_err() {
            return None;
        }

        let mut message_payload = payload.append_to(PacketPayload::try_single(packet).ok()?)?;

        let pseudo = ipv6_pseudo_header_checksum(src, dst, IpProtocol::Icmpv6, total_len as u32);
        let cksum = payload_checksum(&PacketPayloadView::new(&message_payload), pseudo);
        if let Some(first) = message_payload.chunks_mut().next() {
            first[2..4].copy_from_slice(&cksum.to_be_bytes());
        }

        Some(message_payload)
    }

    /// Build a Destination Unreachable message
    pub fn build_dest_unreachable(
        runtime: NetRuntimeHandle,
        src: &Ipv6Address,
        dst: &Ipv6Address,
        code: u8,
        trigger_packet: PacketPayload,
    ) -> Option<PacketPayload> {
        Self::build_error(
            runtime,
            src,
            dst,
            Icmpv6Type::DestinationUnreachable,
            code,
            0,
            trigger_packet,
        )
    }

    /// Build a Time Exceeded message
    pub fn build_time_exceeded(
        runtime: NetRuntimeHandle,
        src: &Ipv6Address,
        dst: &Ipv6Address,
        code: u8,
        trigger_packet: PacketPayload,
    ) -> Option<PacketPayload> {
        Self::build_error(
            runtime,
            src,
            dst,
            Icmpv6Type::TimeExceeded,
            code,
            0,
            trigger_packet,
        )
    }

    /// Build a Parameter Problem message
    pub fn build_parameter_problem(
        runtime: NetRuntimeHandle,
        src: &Ipv6Address,
        dst: &Ipv6Address,
        code: u8,
        pointer: u32,
        trigger_packet: PacketPayload,
    ) -> Option<PacketPayload> {
        Self::build_error(
            runtime,
            src,
            dst,
            Icmpv6Type::ParameterProblem,
            code,
            pointer,
            trigger_packet,
        )
    }

    /// Internal helper to build ICMPv6 error messages
    fn build_error(
        runtime: NetRuntimeHandle,
        src: &Ipv6Address,
        dst: &Ipv6Address,
        msg_type: Icmpv6Type,
        code: u8,
        arg: u32,
        trigger_packet: PacketPayload,
    ) -> Option<PacketPayload> {
        // ICMPv6 header (4) + arg/unused (4) + as much of trigger as fits
        // stay under minimum MTU of 1280 (RFC 4443)
        let max_trigger = 1232.min(trigger_packet.total_len());
        let total_len = 8 + max_trigger;
        let mut packet = alloc_packet_with_headroom_in(runtime, 8, 0)?;
        let message = &mut packet.data_mut()[..8];

        message[0] = u8::from(msg_type);
        message[1] = code;
        // Checksum placeholder
        // Bytes 4-7 = argument (e.g. pointer for parameter problem)
        let arg_bytes = arg.to_be_bytes();
        message[4..8].copy_from_slice(&arg_bytes);

        if packet.try_resize(8).is_err() {
            return None;
        }

        let mut message_payload = PacketPayload::try_single(packet).ok()?;
        if max_trigger > 0 {
            let bounds =
                crate::net::payload::OwnedPayloadBounds::checked(&trigger_packet, 0, max_trigger)?;
            let trigger_payload = bounds.take_from(trigger_packet)?.into_payload().ok()?;
            message_payload = message_payload.try_append(trigger_payload).ok()?;
        }

        // Compute checksum
        let pseudo = ipv6_pseudo_header_checksum(src, dst, IpProtocol::Icmpv6, total_len as u32);
        let cksum = payload_checksum(&PacketPayloadView::new(&message_payload), pseudo);
        if let Some(first) = message_payload.chunks_mut().next() {
            let cksum_bytes = cksum.to_be_bytes();
            first[2] = cksum_bytes[0];
            first[3] = cksum_bytes[1];
        }

        Some(message_payload)
    }

    #[cfg(feature = "qemu-test-export")]
    pub(crate) fn verify_message_pool(runtime: NetRuntimeHandle) {
        use crate::net::datapath::mempool::header_pool_alloc_count_in;
        use crate::net::l3::ipv6::Ipv6PacketMut;
        use crate::net::payload::GeneratedPacketWriter;

        // Match the IPv6 gateway fixture's addresses and UDP quote. The
        // expected wire bytes include independent pseudo-header checksums.
        let src = Ipv6Address::parse_text("2001:db8:1::4").unwrap();
        let dst = Ipv6Address::parse_text("2001:db8:2::5").unwrap();
        let before = header_pool_alloc_count_in(runtime).expect("isolated ICMPv6 header pool");
        let echo = Self::build_echo_reply(runtime, &src, &dst, 0x1234, 7, EchoData::Empty).unwrap();
        assert_eq!(header_pool_alloc_count_in(runtime), Some(before + 1));
        let [header] = echo.segments() else {
            panic!("expected a header-only ICMPv6 Echo Reply");
        };
        assert_eq!(header.headroom(), 0);
        assert_eq!(header.data(), &[129, 0, 0x11, 0x04, 0x12, 0x34, 0, 7]);

        let mut original = [0; 48];
        let mut ip = Ipv6PacketMut::new(&mut original).unwrap();
        ip.init_header();
        ip.set_source(&dst);
        ip.set_destination(&src);
        ip.set_next_header(IpProtocol::Udp);
        ip.payload_mut()
            .copy_from_slice(b"\x13\x8a\x13\x8b\x00\x08\x7d\x4b");
        ip.finalize(8);
        let mut writer = GeneratedPacketWriter::new_in(runtime, original.len(), 0).unwrap();
        writer.write_generated_bytes(&original).unwrap();
        let quote = writer.finish().unwrap();
        let before = header_pool_alloc_count_in(runtime).unwrap();
        let error = Self::build_dest_unreachable(runtime, &src, &dst, 4, quote).unwrap();
        assert_eq!(header_pool_alloc_count_in(runtime), Some(before + 1));
        let [header, body] = error.segments() else {
            panic!("expected an ICMPv6 error prefix and the original datagram");
        };
        assert_eq!(header.headroom(), 0);
        assert_eq!(header.data(), &[1, 4, 0x31, 0xdc, 0, 0, 0, 0]);
        assert_eq!(body.data(), &original);
    }
}
