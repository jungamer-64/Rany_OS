// ============================================================================
// kernel/src/net/l3/ipv4/processor_packet_path_impl.rs - L3 / IPv4 / パケット経路処理
// ============================================================================

use super::*;
use crate::net::datapath::mempool::PacketRef;
use crate::net::payload::GeneratedPacketWriter;
use kernel_api::resource::net::{DEFAULT_PACKET_HEADROOM, PacketPayload};

impl Ipv4Processor {
    pub(super) fn process_fragment(
        &mut self,
        packet_ref: PacketRef,
        header: Ipv4Header,
        current_time: u64,
    ) -> Ipv4ProcessResult {
        let total_len = usize::from(header.total_length());
        let header_len = header.header_len();
        let protocol = header.protocol();
        let Ok(original) = PacketPayload::try_single(packet_ref) else {
            self.stats.rx_errors += 1;
            return Ipv4ProcessResult::Error;
        };
        if protocol == IpProtocol::Tcp || protocol == IpProtocol::Udp {
            let fragment_offset = header.fragment_offset();
            let payload_len = total_len.saturating_sub(header_len);
            let min_len = if protocol == IpProtocol::Tcp { 20 } else { 8 };

            if fragment_offset == 0 && payload_len < min_len {
                log::warn!(
                    "[NET-IPV4] Dropping tiny fragment (FO=0, protocol={:?}, len={}) - RFC 1858 violation",
                    protocol,
                    payload_len
                );
                self.stats.rx_errors += 1;
                return Ipv4ProcessResult::Dropped;
            }

            if fragment_offset == 1 && protocol == IpProtocol::Tcp {
                log::warn!("[NET-IPV4] Dropping suspicious fragment (FO=1) - RFC 1858 violation");
                self.stats.rx_errors += 1;
                return Ipv4ProcessResult::Dropped;
            }
        }

        let Some(mut header_writer) =
            GeneratedPacketWriter::new(header_len, DEFAULT_PACKET_HEADROOM)
        else {
            self.stats.rx_errors += 1;
            return Ipv4ProcessResult::Error;
        };
        let Some(header_bytes) = crate::net::payload::PayloadSpanRef::from_payload(&original)
            .read_fixed_bytes::<60>(header_len)
        else {
            self.stats.rx_errors += 1;
            return Ipv4ProcessResult::Error;
        };
        if header_writer
            .write_generated_bytes(header_bytes.as_slice())
            .is_none()
        {
            self.stats.rx_errors += 1;
            return Ipv4ProcessResult::Error;
        }
        let Some(header_packet) = header_writer.finish() else {
            self.stats.rx_errors += 1;
            return Ipv4ProcessResult::Error;
        };
        let Some(bounds) = crate::net::payload::OwnedPayloadBounds::checked(
            &original,
            header_len,
            total_len.saturating_sub(header_len),
        ) else {
            self.stats.rx_errors += 1;
            return Ipv4ProcessResult::Error;
        };
        let Some(payload_packet) = bounds
            .take_from(original)
            .and_then(|window| window.into_payload().ok())
        else {
            self.stats.rx_errors += 1;
            return Ipv4ProcessResult::Error;
        };

        match self.reassembler.process_fragment(
            &header,
            header_packet,
            payload_packet,
            current_time,
        ) {
            Some(data) => Ipv4ProcessResult::Reassembled(data),
            None => Ipv4ProcessResult::FragmentPending,
        }
    }

    /// Run the reassembly timer: discard expired datagrams and return the
    /// ICMP Time Exceeded quotes for those whose first fragment arrived.
    pub(crate) fn expire_reassembly(&mut self, current_time: u64) -> Vec<ExpiredDatagram> {
        self.reassembler.expire(current_time)
    }
}
