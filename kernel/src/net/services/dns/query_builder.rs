// ============================================================================
// kernel/src/net/services/dns/query_builder.rs - サービス / DNS / query builder
// ============================================================================

use super::*;

impl DnsClient {
    pub(crate) fn query_name(&self, text: &str) -> Result<DnsNameOwned, DnsNameError> {
        DnsNameOwned::parse_ascii_in(self.runtime, text)
    }

    pub(super) fn next_query_id(&self) -> Result<u16, &'static str> {
        let random_bytes = crate::net::security::tls::crypto::generate_random()
            .map_err(|_| "Secure DNS query ID entropy unavailable")?;
        Ok(u16::from_le_bytes([random_bytes[0], random_bytes[1]]))
    }

    fn dns_name_wire_len(name: &DnsNameOwned) -> Option<usize> {
        let mut len = 1usize;
        for label in name.labels() {
            if label.total_len() > 63 {
                return None;
            }
            len = len.checked_add(1)?.checked_add(label.total_len())?;
        }
        Some(len)
    }

    fn write_dns_name_payload(
        writer: &mut GeneratedPacketWriter,
        name: &DnsNameOwned,
    ) -> Result<(), &'static str> {
        for label in name.labels() {
            let len = label.total_len();
            if len > 63 {
                return Err("Label too long");
            }
            writer
                .write_u8(len as u8)
                .ok_or("Failed to allocate DNS label")?;
            let span = label
                .span(name.payload())
                .ok_or("Invalid DNS label payload range")?;
            let mut pushed = true;
            span.for_each_chunk(|chunk| {
                if pushed && writer.write_generated_bytes(chunk).is_none() {
                    pushed = false;
                }
            });
            if !pushed {
                return Err("Failed to allocate DNS label payload");
            }
        }
        writer
            .write_u8(0)
            .ok_or("Failed to allocate DNS terminator")?;
        Ok(())
    }

    pub fn build_query_payload_for_name_with_id(
        &self,
        name: &DnsNameOwned,
        qtype: DnsQueryType,
        id: u16,
    ) -> Result<kernel_api::resource::net::PacketPayload, &'static str> {
        let name_len = Self::dns_name_wire_len(name).ok_or("Invalid DNS name")?;
        let packet_len = DnsHeader::SIZE
            .checked_add(name_len)
            .and_then(|len| len.checked_add(4))
            .and_then(|len| len.checked_add(11))
            .ok_or("DNS query too large")?;
        let mut writer =
            GeneratedPacketWriter::new_in(self.runtime, packet_len, DEFAULT_PACKET_HEADROOM)
                .ok_or("Failed to allocate DNS query")?;
        writer
            .write_u16_be(id)
            .ok_or("Failed to write DNS header")?;
        writer
            .write_u16_be(0x0100)
            .ok_or("Failed to write DNS header")?;
        writer.write_u16_be(1).ok_or("Failed to write DNS header")?;
        writer.write_u16_be(0).ok_or("Failed to write DNS header")?;
        writer.write_u16_be(0).ok_or("Failed to write DNS header")?;
        writer.write_u16_be(1).ok_or("Failed to write DNS header")?;

        Self::write_dns_name_payload(&mut writer, name)?;
        writer
            .write_u16_be(qtype as u16)
            .ok_or("Failed to write DNS qtype")?;
        writer
            .write_u16_be(DnsQueryClass::IN as u16)
            .ok_or("Failed to write DNS qclass")?;
        writer
            .write_u8(0)
            .ok_or("Failed to write EDNS0 root name")?;
        writer
            .write_u16_be(DnsQueryType::OPT as u16)
            .ok_or("Failed to write EDNS0 type")?;
        writer
            .write_u16_be(4096)
            .ok_or("Failed to write EDNS0 payload size")?;
        writer
            .write_u32_be(0)
            .ok_or("Failed to write EDNS0 flags")?;
        writer
            .write_u16_be(0)
            .ok_or("Failed to write EDNS0 rdlength")?;

        self.stats.queries_sent.fetch_add(1, Ordering::Relaxed);

        writer.finish().ok_or("Incomplete DNS query")
    }

    pub fn build_tcp_query_payload_for_name_with_id(
        &self,
        name: &DnsNameOwned,
        qtype: DnsQueryType,
        id: u16,
    ) -> Result<kernel_api::resource::net::PacketPayload, &'static str> {
        let message = self.build_query_payload_for_name_with_id(name, qtype, id)?;
        let mut prefix = GeneratedPacketWriter::new_in(self.runtime, 2, DEFAULT_PACKET_HEADROOM)
            .ok_or("Buffer too small for TCP length prefix")?;
        prefix
            .write_u16_be(message.total_len() as u16)
            .ok_or("Buffer too small for TCP length prefix")?;
        prefix
            .finish()
            .ok_or("Incomplete DNS TCP prefix")?
            .try_append(message)
            .map_err(|_| "DNS TCP payload allocation failed")
    }
}
