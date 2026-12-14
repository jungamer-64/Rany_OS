// ============================================================================
// kernel/src/net/services/dns/parser.rs - サービス / DNS / パーサ
// ============================================================================

use super::*;
use crate::net::payload::{PacketPayloadView, PayloadRange};
use kernel_api::resource::net::PacketPayload;

struct DnsSectionCounts {
    acount: usize,
    nscount: usize,
    arcount: usize,
}

pub(crate) struct ParsedDnsName {
    pub(crate) name: DnsNameView,
    pub(crate) next_offset: usize,
}

struct DnsNamePointerInfo {
    pointer: usize,
    pointer_end: usize,
    jump_count: usize,
}

struct DnsRecordHeader {
    name: DnsNameView,
    rtype: u16,
    rclass: u16,
    ttl: u32,
    rdlength: usize,
    rdata_offset: usize,
}

pub(super) struct DnsQuestion<'a> {
    pub(super) id: u16,
    pub(super) name: &'a DnsNameOwned,
    pub(super) kind: DnsQueryType,
    pub(super) policy: &'a ResolverPolicy,
}

pub(super) enum DnsReply {
    Unrelated,
    Truncated,
    Answer(Result<DnsResponseView, DnsResponseCode>),
}

struct MatchedReply {
    flags: u16,
    answer_offset: usize,
}

impl MatchedReply {
    fn matches(payload: &PacketPayload, question: &DnsQuestion<'_>) -> Option<Self> {
        let view = PacketPayloadView::new(payload);
        let flags = view.read_array::<2>(2).map(u16::from_be_bytes)?;
        // QR must indicate a response and OPCODE must match standard QUERY.
        if flags & 0xf800 != 0x8000 || view.read_array::<2>(0) != Some(question.id.to_be_bytes()) {
            return None;
        }
        let answer_offset = DnsClient::match_question(payload, &view, question).ok()?;
        Some(Self {
            flags,
            answer_offset,
        })
    }

    fn is_truncated(&self) -> bool {
        self.flags & 0x0200 != 0
    }
}

impl DnsClient {
    pub(super) fn parse_reply(
        &self,
        payload: PacketPayload,
        question: &DnsQuestion<'_>,
    ) -> DnsReply {
        let Some(reply) = MatchedReply::matches(&payload, question) else {
            return DnsReply::Unrelated;
        };
        if reply.is_truncated() {
            return DnsReply::Truncated;
        }
        DnsReply::Answer(self.parse_matched_response(
            payload,
            crate::task::current_tick(),
            question,
            reply.flags,
            reply.answer_offset,
        ))
    }

    fn handle_response_code_payload(
        &self,
        rcode: DnsResponseCode,
        question: &DnsQuestion<'_>,
        current_tick: u64,
        negative_ttl: Option<u32>,
    ) -> Result<(), DnsResponseCode> {
        if let Some(ttl) = negative_ttl {
            self.cache_negative_response_for_name(question, rcode, ttl, current_tick);
        }
        if rcode == DnsResponseCode::NoError {
            return Ok(());
        }

        self.stats.errors.fetch_add(1, Ordering::Relaxed);
        Err(rcode)
    }

    /// RFC 2308 §§3,5: only the enclosing zone's SOA bounds this denial.
    /// Unusable SOA data prevents caching, not delivery of the response.
    fn negative_ttl(
        payload: &PacketPayload,
        view: &PacketPayloadView<'_>,
        query: &DnsNameOwned,
        soa: &DnsRecordHeader,
    ) -> Option<u32> {
        let owner = soa.name.labels();
        let suffix = query.labels().len().checked_sub(owner.len())?;
        if compare_dns_name_ranges(payload, owner, query.payload(), &query.labels()[suffix..])
            .is_ne()
        {
            return None;
        }
        // MNAME and RNAME (possibly compressed), followed by exactly five u32s.
        let end = soa.rdata_offset.checked_add(soa.rdlength)?;
        let fields = end.checked_sub(20)?;
        if fields <= soa.rdata_offset {
            return None;
        }
        let rname = Self::parse_name_payload(payload, view, soa.rdata_offset)
            .ok()?
            .next_offset;
        if rname >= fields
            || Self::parse_name_payload(payload, view, rname)
                .ok()?
                .next_offset
                != fields
        {
            return None;
        }
        let minimum = u32::from_be_bytes(view.read_array::<4>(end - 4)?);
        let ttl = soa.ttl.min(minimum).min(DNS_NEGATIVE_CACHE_TTL_SECS);
        (ttl > 0).then_some(ttl)
    }

    fn parse_section_counts_payload(
        &self,
        view: &crate::net::payload::PacketPayloadView<'_>,
    ) -> Result<DnsSectionCounts, DnsResponseCode> {
        let acount = view
            .read_array::<2>(6)
            .map(u16::from_be_bytes)
            .ok_or(DnsResponseCode::FormatError)? as usize;
        let nscount = view
            .read_array::<2>(8)
            .map(u16::from_be_bytes)
            .ok_or(DnsResponseCode::FormatError)? as usize;
        let arcount = view
            .read_array::<2>(10)
            .map(u16::from_be_bytes)
            .ok_or(DnsResponseCode::FormatError)? as usize;

        if acount > 1024 || nscount > 1024 || arcount > 1024 {
            log::warn!(
                "[NET] DNS: Response with excessive record counts (A: {}, NS: {}, AR: {}), dropping",
                acount,
                nscount,
                arcount
            );
            return Err(DnsResponseCode::FormatError);
        }

        Ok(DnsSectionCounts {
            acount,
            nscount,
            arcount,
        })
    }

    fn match_question(
        payload: &PacketPayload,
        view: &PacketPayloadView<'_>,
        expected: &DnsQuestion<'_>,
    ) -> Result<usize, DnsResponseCode> {
        if view.read_array::<2>(4) != Some(1u16.to_be_bytes()) {
            return Err(DnsResponseCode::FormatError);
        }
        let parsed = Self::parse_name_payload(payload, view, DnsHeader::SIZE)?;
        let kind = view
            .read_array::<2>(parsed.next_offset)
            .map(u16::from_be_bytes);
        let class = view
            .read_array::<2>(parsed.next_offset + 2)
            .map(u16::from_be_bytes);
        if compare_dns_name_view_to_owned(payload, &parsed.name, expected.name).is_ne()
            || kind != Some(expected.kind as u16)
            || class != Some(DnsQueryClass::IN as u16)
        {
            return Err(DnsResponseCode::FormatError);
        }
        Ok(parsed.next_offset + 4)
    }

    fn parse_matched_response(
        &self,
        payload: PacketPayload,
        current_tick: u64,
        question: &DnsQuestion<'_>,
        flags: u16,
        mut offset: usize,
    ) -> Result<DnsResponseView, DnsResponseCode> {
        let view = PacketPayloadView::new(&payload);
        let counts = self.parse_section_counts_payload(&view)?;
        let mut records = Vec::new();
        for _ in 0..counts.acount {
            let header = self.parse_record_header_payload(&payload, &view, &mut offset)?;
            if records.len() < DNS_MAX_ANSWER_COUNT {
                records.push(self.build_record_meta_payload(&payload, &view, header));
            }
        }
        // No alias inference: require an empty answer and one IN SOA in
        // authority. Finish validating every declared section before admission.
        const SOA: u16 = 6;
        let mut soa = None;
        let mut ambiguous = counts.acount != 0;
        for _ in 0..counts.nscount {
            let header = self.parse_record_header_payload(&payload, &view, &mut offset)?;
            if !ambiguous && header.rtype == SOA && header.rclass == DnsQueryClass::IN as u16 {
                ambiguous = soa.replace(header).is_some();
            }
        }
        let mut rcode = DnsResponseCode::from_u8((flags & 0x0F) as u8);
        for _ in 0..counts.arcount {
            let header = self.parse_record_header_payload(&payload, &view, &mut offset)?;
            // RFC 6891 §6.1.3: only the top byte extends RCODE. A nonzero
            // value puts it outside our enum; use the usual unknown-code error.
            if header.rtype == DnsQueryType::OPT as u16 && header.ttl >> 24 != 0 {
                rcode = DnsResponseCode::ServerFailure;
                ambiguous = true;
            }
        }
        let negative_ttl = soa
            .filter(|_| !ambiguous)
            .and_then(|record| Self::negative_ttl(&payload, &view, question.name, &record));
        self.handle_response_code_payload(rcode, question, current_tick, negative_ttl)?;
        self.stats
            .responses_received
            .fetch_add(1, Ordering::Relaxed);
        Ok(DnsResponseView { payload, records })
    }

    fn parse_name_pointer_payload(
        view: &crate::net::payload::PacketPayloadView<'_>,
        offset: usize,
        len: u8,
        jump_count: usize,
    ) -> Result<DnsNamePointerInfo, DnsResponseCode> {
        let second = view
            .read_array::<1>(offset + 1)
            .map(|bytes| bytes[0])
            .ok_or(DnsResponseCode::FormatError)?;
        let pointer = ((len as usize & 0x3F) << 8) | second as usize;
        let new_jump_count = jump_count + 1;
        if new_jump_count > 128 || pointer >= view.total_len() {
            return Err(DnsResponseCode::FormatError);
        }

        Ok(DnsNamePointerInfo {
            pointer,
            pointer_end: offset + 2,
            jump_count: new_jump_count,
        })
    }

    fn parse_name_label_span_payload(
        payload: &kernel_api::resource::net::PacketPayload,
        offset: usize,
        len: u8,
    ) -> Result<PayloadRange, DnsResponseCode> {
        if len > 63 {
            return Err(DnsResponseCode::FormatError);
        }

        PayloadRange::checked(payload, offset + 1, len as usize).ok_or(DnsResponseCode::FormatError)
    }

    pub(crate) fn parse_name_payload(
        payload: &kernel_api::resource::net::PacketPayload,
        view: &crate::net::payload::PacketPayloadView<'_>,
        offset: usize,
    ) -> Result<ParsedDnsName, DnsResponseCode> {
        let mut labels = Vec::new();
        let mut text_len = 0usize;
        let mut current = offset;
        let mut pointer_end = None;
        let mut jump_count = 0usize;

        // LOOP_PROOF: mode=event; reason=Each label advances the packet cursor and label count, each pointer consumes the independent 128-jump budget, and end or budget or malformed input returns.;
        loop {
            let len = view
                .read_array::<1>(current)
                .map(|bytes| bytes[0])
                .ok_or(DnsResponseCode::FormatError)?;
            if len == 0 {
                let next_offset = pointer_end.unwrap_or(current + 1);
                return Ok(ParsedDnsName {
                    name: DnsNameView::from_parsed_labels(labels, text_len),
                    next_offset,
                });
            }

            if len & 0xC0 == 0xC0 {
                let info = Self::parse_name_pointer_payload(view, current, len, jump_count)?;
                if pointer_end.is_none() {
                    pointer_end = Some(info.pointer_end);
                }
                current = info.pointer;
                jump_count = info.jump_count;
                continue;
            }

            let span = Self::parse_name_label_span_payload(payload, current, len)?;
            if !labels.is_empty() {
                text_len = text_len.saturating_add(1);
            }
            text_len = text_len.saturating_add(span.total_len());
            labels.push(span);
            current = current.saturating_add(1 + len as usize);
            if labels.len() > 128 {
                return Err(DnsResponseCode::FormatError);
            }
        }
    }

    pub(crate) fn parse_txt_record_payload(
        &self,
        payload: &kernel_api::resource::net::PacketPayload,
        view: &crate::net::payload::PacketPayloadView<'_>,
        rdata_offset: usize,
        rdlength: usize,
    ) -> DnsRecordData {
        let mut spans = Vec::new();
        let mut offset = rdata_offset;
        let end = rdata_offset.saturating_add(rdlength);
        let mut text_len = 0usize;

        // LOOP_PROOF: mode=bounded; reason=Each TXT string consumes its length byte and checked value within the finite RDATA range, while malformed input returns the raw owner.;
        while offset < end {
            let Some(len) = view.read_u8(offset).map(usize::from) else {
                return DnsRecordData::Raw;
            };
            offset = offset.saturating_add(1);
            if offset.saturating_add(len) > end {
                return DnsRecordData::Raw;
            }
            let Some(span) = PayloadRange::checked(payload, offset, len) else {
                return DnsRecordData::Raw;
            };
            text_len = text_len.saturating_add(len);
            spans.push(span);
            offset = offset.saturating_add(len);
        }

        DnsRecordData::TXT(DnsTxtView::from_ranges(spans, text_len))
    }

    fn parse_record_header_payload(
        &self,
        payload: &kernel_api::resource::net::PacketPayload,
        view: &crate::net::payload::PacketPayloadView<'_>,
        offset: &mut usize,
    ) -> Result<DnsRecordHeader, DnsResponseCode> {
        let parsed_name = Self::parse_name_payload(payload, view, *offset)?;
        *offset = parsed_name.next_offset;
        if *offset + 10 > view.total_len() {
            return Err(DnsResponseCode::FormatError);
        }

        let rtype = view
            .read_array::<2>(*offset)
            .map(u16::from_be_bytes)
            .ok_or(DnsResponseCode::FormatError)?;
        let rclass = view
            .read_array::<2>(*offset + 2)
            .map(u16::from_be_bytes)
            .ok_or(DnsResponseCode::FormatError)?;
        let wire_ttl = view
            .read_array::<4>(*offset + 4)
            .map(u32::from_be_bytes)
            .ok_or(DnsResponseCode::FormatError)?;
        // RFC 2181 §8: a set high bit means zero, not a masked TTL.
        // OPT uses all four octets for EDNS metadata (RFC 6891 §6.1.3).
        let ttl = if rtype != DnsQueryType::OPT as u16 && wire_ttl > i32::MAX as u32 {
            0
        } else {
            wire_ttl
        };
        let rdlength = view
            .read_array::<2>(*offset + 8)
            .map(u16::from_be_bytes)
            .ok_or(DnsResponseCode::FormatError)? as usize;

        *offset += 10;
        if *offset + rdlength > view.total_len() {
            return Err(DnsResponseCode::FormatError);
        }

        let header = DnsRecordHeader {
            name: parsed_name.name,
            rtype,
            rclass,
            ttl,
            rdlength,
            rdata_offset: *offset,
        };
        *offset += rdlength;
        Ok(header)
    }

    fn build_record_meta_payload(
        &self,
        payload: &kernel_api::resource::net::PacketPayload,
        view: &crate::net::payload::PacketPayloadView<'_>,
        header: DnsRecordHeader,
    ) -> DnsRecordMeta {
        let record_data = self.parse_record_data_payload(
            payload,
            view,
            header.rtype,
            header.rdlength,
            header.rdata_offset,
        );

        DnsRecordMeta {
            name: header.name,
            rtype: DnsRecordType::from_u16(header.rtype),
            rclass: DnsRecordClass::from_u16(header.rclass),
            ttl: header.ttl,
            data: record_data,
        }
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
mod tests {
    use super::*;
    use crate::net::l4::test_support::packet_fixture_with_data;

    fn payload(bytes: &[u8]) -> PacketPayload {
        PacketPayload::try_single(packet_fixture_with_data(bytes)).expect("fixture payload")
    }

    #[test]
    fn dns_reply_requires_complete_declared_sections_before_cache_admission() {
        let client = DnsClient::new(crate::net::runtime::context::tests::runtime_fixture(), 1000);
        let policy = client.resolver_policy().unwrap();
        let name_data = payload(b"host");
        let name = DnsNameOwned {
            labels: alloc::vec![PayloadRange::checked(&name_data, 0, 4).expect("label")],
            payload: name_data,
        };
        let question = DnsQuestion {
            id: 0x0123,
            name: &name,
            kind: DnsQueryType::A,
            policy: &policy,
        };
        let base = &[
            1, 0x23, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 4, b'h', b'o', b's', b't', 0, 0, 1, 0, 1,
        ];
        let record = &[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1];

        for count_offset in [7, 9, 11] {
            for length in [0, 4, 15] {
                let mut message = base.to_vec();
                message[count_offset] = 1;
                message.extend_from_slice(&record[..length]);
                assert!(matches!(
                    client.parse_reply(payload(&message), &question),
                    DnsReply::Answer(Err(DnsResponseCode::FormatError))
                ));
                message[3] |= 3;
                assert!(matches!(
                    client.parse_reply(payload(&message), &question),
                    DnsReply::Answer(Err(DnsResponseCode::FormatError))
                ));
                assert_eq!(client.cache_len(), (0, 0));
            }

            let mut message = base.to_vec();
            message[count_offset] = 1;
            message.extend_from_slice(record);
            let DnsReply::Answer(Ok(response)) = client.parse_reply(payload(&message), &question)
            else {
                panic!("complete response");
            };
            assert_eq!(response.records.len(), usize::from(count_offset == 7));
        }
        let DnsReply::Answer(Ok(nodata)) = client.parse_reply(payload(base), &question) else {
            panic!("complete response with no records");
        };
        assert!(nodata.records.is_empty());
    }

    fn host_test() -> DnsNameOwned {
        let data = payload(b"hosttest");
        DnsNameOwned {
            labels: alloc::vec![
                PayloadRange::checked(&data, 0, 4).unwrap(),
                PayloadRange::checked(&data, 4, 4).unwrap(),
            ],
            payload: data,
        }
    }

    fn empty_reply(kind: DnsQueryType, code: DnsResponseCode) -> Vec<u8> {
        let mut reply = alloc::vec![1, 0x23, 0x81, 0x80 | code as u8, 0, 1, 0, 0, 0, 0, 0, 0];
        reply.extend_from_slice(b"\x04host\x04test\0");
        reply.extend_from_slice(&(kind as u16).to_be_bytes());
        reply.extend_from_slice(&1u16.to_be_bytes());
        reply
    }

    fn append_soa(reply: &mut Vec<u8>, owner: &[u8], ttl: u32, minimum: u32) {
        reply[9] += 1;
        reply.extend_from_slice(owner);
        reply.extend_from_slice(&[0, 6, 0, 1]);
        reply.extend_from_slice(&ttl.to_be_bytes());
        // ns.test, hostmaster.test, then the five fixed fields.
        let names = b"\x02ns\xc0\x11\x0ahostmaster\xc0\x11";
        reply.extend_from_slice(&((names.len() + 20) as u16).to_be_bytes());
        reply.extend_from_slice(names);
        for field in [1, 3600, 600, 86400, minimum] {
            reply.extend_from_slice(&field.to_be_bytes());
        }
    }

    #[test]
    fn negative_cache_uses_soa_ttl_minimum_and_family_scope() {
        use DnsQueryType::{A, AAAA};
        use DnsResponseCode::{NameError, NoError};
        let name = host_test();
        let key = DnsNormalizedName::from_name(&name).unwrap();
        for (kind, code, ttl, minimum, lifetime) in [
            (A, NameError, 5, 9, 5u64),
            // MINIMUM is a separate unsigned SOA RDATA field, not the RR TTL.
            (A, NameError, 7, 0x8000_0001, 7),
            (A, NoError, 12, 2, 2),
            (AAAA, NoError, 60, 90, 30),
        ] {
            let client =
                DnsClient::new(crate::net::runtime::context::tests::runtime_fixture(), 1000);
            let policy = client.resolver_policy().unwrap();
            let question = DnsQuestion {
                id: 0x0123,
                name: &name,
                kind,
                policy: &policy,
            };
            let mut bytes = empty_reply(kind, code);
            append_soa(&mut bytes, b"\x04TeSt\0", ttl, minimum);
            let packet = payload(&bytes);
            let matched = MatchedReply::matches(&packet, &question).unwrap();
            let result = client.parse_matched_response(
                packet,
                1000,
                &question,
                matched.flags,
                matched.answer_offset,
            );
            assert_eq!(result.err(), (code == NameError).then_some(NameError));
            let expires = 1000 + lifetime * 1000;
            let v4 = client.ipv4_cache.lock().ok().expect("IPv4 DNS cache");
            let v6 = client.ipv6_cache.lock().ok().expect("IPv6 DNS cache");
            assert_eq!(
                matches!(
                    v4.lookup(&policy, &key, expires - 1),
                    Some(DnsCachedAnswer::Negative)
                ),
                code == NameError || kind == A
            );
            assert_eq!(
                matches!(
                    v6.lookup(&policy, &key, expires - 1),
                    Some(DnsCachedAnswer::Negative)
                ),
                code == NameError || kind == AAAA
            );
            assert!(v4.lookup(&policy, &key, expires).is_none());
            assert!(v6.lookup(&policy, &key, expires).is_none());
        }
    }

    #[test]
    fn negative_cache_needs_one_covering_authority_soa_and_no_alias() {
        let client = DnsClient::new(crate::net::runtime::context::tests::runtime_fixture(), 1000);
        let policy = client.resolver_policy().unwrap();
        let name = host_test();
        let question = DnsQuestion {
            id: 0x0123,
            name: &name,
            kind: DnsQueryType::A,
            policy: &policy,
        };
        let base = empty_reply(question.kind, DnsResponseCode::NameError);
        let check = |bytes: &[u8]| {
            assert!(matches!(
                client.parse_reply(payload(bytes), &question),
                DnsReply::Answer(Err(DnsResponseCode::NameError))
            ));
            assert_eq!(client.cache_len(), (0, 0));
        };
        check(&base);
        for (owner, ttl, minimum) in [
            (&b"\x03est\0"[..], 60, 30),
            (b"\xc0\x11", 0, 30),
            (b"\xc0\x11", 0x8000_0001, 30),
            (b"\xc0\x11", 60, 0),
        ] {
            let mut reply = base.clone();
            append_soa(&mut reply, owner, ttl, minimum);
            check(&reply);
        }
        let mut alias = base.clone();
        alias[7] = 1;
        alias.extend_from_slice(b"\xc0\x0c\0\x05\0\x01\0\0\0\x3c\0\x08\x05other\xc0\x11");
        append_soa(&mut alias, b"\xc0\x11", 60, 30);
        check(&alias);
        let mut extra = base;
        append_soa(&mut extra, b"\xc0\x11", 60, 30);
        extra.swap(9, 11);
        check(&extra);
        extra.swap(9, 11);
        append_soa(&mut extra, b"\xc0\x11", 60, 30);
        check(&extra);
    }

    fn append_opt(reply: &mut Vec<u8>, metadata: [u8; 4]) {
        reply[11] += 1;
        // Root owner, OPT, payload size 4096, then RCODE/version/flags and no options.
        reply.extend_from_slice(&[0, 0, 41, 16, 0]);
        reply.extend_from_slice(&metadata);
        reply.extend_from_slice(&[0, 0]);
    }

    #[test]
    fn edns_badvers_is_distinct_from_the_version_and_flags() {
        let client = DnsClient::new(crate::net::runtime::context::tests::runtime_fixture(), 1000);
        let policy = client.resolver_policy().unwrap();
        let name = host_test();
        let question = DnsQuestion {
            id: 0x0123,
            name: &name,
            kind: DnsQueryType::A,
            policy: &policy,
        };
        let parse = |metadata| {
            let mut reply = empty_reply(question.kind, DnsResponseCode::NoError);
            append_opt(&mut reply, metadata);
            client.parse_reply(payload(&reply), &question)
        };
        // BADVERS = 16: the header's four low bits alone would signal success.
        assert!(matches!(
            parse([1, 0, 0, 0]),
            DnsReply::Answer(Err(DnsResponseCode::ServerFailure))
        ));
        assert!(matches!(parse([0, 1, 0x80, 0]), DnsReply::Answer(Ok(_))));
        assert_eq!(client.stats.errors.load(Ordering::Relaxed), 1);
        assert_eq!(client.stats.responses_received.load(Ordering::Relaxed), 1);
        assert_eq!(client.cache_len(), (0, 0));
    }

    #[test]
    fn opt_retains_the_extended_response_code_instead_of_ttl_normalization() {
        let client = DnsClient::new(crate::net::runtime::context::tests::runtime_fixture(), 1000);
        let policy = client.resolver_policy().unwrap();
        let name = host_test();
        let question = DnsQuestion {
            id: 0x0123,
            name: &name,
            kind: DnsQueryType::A,
            policy: &policy,
        };
        let mut reply = empty_reply(question.kind, DnsResponseCode::NoError);
        append_soa(&mut reply, b"\xc0\x11", 60, 30);
        append_opt(&mut reply, [128, 0, 0, 0]);
        assert!(matches!(
            client.parse_reply(payload(&reply), &question),
            DnsReply::Answer(Err(DnsResponseCode::ServerFailure))
        ));
        assert_eq!(client.cache_len(), (0, 0));
    }

    #[test]
    fn late_nxdomain_cannot_populate_either_family_after_dns_change() {
        let client = DnsClient::new(crate::net::runtime::context::tests::runtime_fixture(), 1000);
        let name = host_test();
        let old = client.resolver_policy().unwrap();
        let reply = |policy: &ResolverPolicy| {
            let question = DnsQuestion {
                id: 0x0123,
                name: &name,
                kind: DnsQueryType::A,
                policy,
            };
            let mut response = empty_reply(question.kind, DnsResponseCode::NameError);
            append_soa(&mut response, b"\xc0\x11", 60, 30);
            assert!(matches!(
                client.parse_reply(payload(&response), &question),
                DnsReply::Answer(Err(DnsResponseCode::NameError))
            ));
        };
        reply(&old);
        assert_eq!(client.cache_len(), (1, 1));
        client.add_ipv4_server(Ipv4Address::new([192, 0, 2, 53]));
        let current = client.resolver_policy().unwrap();
        assert_eq!(client.cache_len(), (0, 0));
        reply(&old);
        assert_eq!(client.cache_len(), (0, 0));
        reply(&current);
        assert_eq!(client.cache_len(), (1, 1));
    }

    #[test]
    fn dns_reply_requires_matching_transaction_and_question() {
        let client = DnsClient::new(crate::net::runtime::context::tests::runtime_fixture(), 1000);
        let policy = client.resolver_policy().unwrap();
        let name_data = payload(b"host");
        let labels = alloc::vec![PayloadRange::checked(&name_data, 0, 4).expect("label")];
        let name = DnsNameOwned {
            payload: name_data,
            labels,
        };
        let question = DnsQuestion {
            id: 0x0123,
            name: &name,
            kind: DnsQueryType::A,
            policy: &policy,
        };

        let response =
            b"\x01\x23\x81\x83\x00\x01\x00\x00\x00\x00\x00\x00\x04host\x00\x00\x01\x00\x01";
        let mut unrelated = *response;
        unrelated[1] = 0x24;
        assert!(MatchedReply::matches(&payload(&unrelated), &question).is_none());
        unrelated = *response;
        unrelated[13] = b'p';
        assert!(MatchedReply::matches(&payload(&unrelated), &question).is_none());
        unrelated = *response;
        unrelated[21] = 3;
        unrelated[2] |= 2;
        assert!(MatchedReply::matches(&payload(&unrelated), &question).is_none());

        let mut truncated = *response;
        truncated[2] |= 2;
        let matched =
            MatchedReply::matches(&payload(&truncated), &question).expect("matching partial reply");
        assert!(matched.is_truncated());
        let matched =
            MatchedReply::matches(&payload(response), &question).expect("matching negative reply");
        assert!(!matched.is_truncated());
        assert_eq!(matched.flags & 0xf, 3);
    }
}
