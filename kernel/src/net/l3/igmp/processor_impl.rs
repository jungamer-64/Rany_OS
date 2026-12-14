// ============================================================================
// kernel/src/net/l3/igmp/processor_impl.rs - L3 / IGMP / プロセッサ実装
// ============================================================================

use super::*;
use crate::net::payload::PayloadSpanRef;
use alloc::vec::Vec;

fn queue_report(pending: &mut Vec<PendingIgmpReportEntry>, report: PendingIgmpReportEntry) -> bool {
    if pending.contains(&report) {
        // One response can answer multiple queries, but an unsent join
        // must not consume the separate retransmission attempt.
        return report.kind == PendingIgmpReportKind::QueryResponseCurrentState;
    }
    if pending.len() >= MAX_PENDING_REPORTS || pending.try_reserve(1).is_err() {
        return false;
    }
    pending.push(report);
    true
}

impl PendingIgmpReportEntry {
    pub(crate) fn destination(self, version: IgmpReportVersion) -> Ipv4Address {
        match (version, self.kind) {
            (IgmpReportVersion::V3, _) => ALL_ROUTERS_V3_GROUP,
            (_, PendingIgmpReportKind::LeaveStateChange) => Ipv4Address::new([224, 0, 0, 2]),
            _ => self.group_addr,
        }
    }

    /// RFC 2236 §2 and RFC 9776 §4: the IPv4 Router Alert is part of
    /// the header checksum, never part of the IGMP message checksum.
    pub(crate) fn write_ipv4(
        self,
        version: IgmpReportVersion,
        source: Ipv4Address,
        buffer: &mut [u8],
    ) -> Option<usize> {
        use crate::net::l3::ipv4::{IpProtocol, Ipv4Header, Ipv4PacketMut};
        const ROUTER_ALERT: [u8; 4] = [0x94, 4, 0, 0];
        const HEADER_LEN: usize = Ipv4Header::MIN_SIZE + ROUTER_ALERT.len();
        let header = buffer.get_mut(..HEADER_LEN)?;
        header.fill(0);
        header[Ipv4Header::MIN_SIZE..].copy_from_slice(&ROUTER_ALERT);
        let mut packet = Ipv4PacketMut::new(buffer)?;
        packet
            .set_version(4)
            .set_ihl((HEADER_LEN / 4) as u8)
            .set_dscp(0xc0)
            .set_ttl(1)
            .set_protocol(IpProtocol::Igmp)
            .set_source(source)
            .set_destination(self.destination(version));
        let body = packet.payload_mut();
        let len = match version {
            IgmpReportVersion::V2 if self.kind == PendingIgmpReportKind::LeaveStateChange => {
                IgmpProcessor::build_leave(self.group_addr, body)?
            }
            IgmpReportVersion::V2 => IgmpProcessor::build_report(self.group_addr, body)?,
            IgmpReportVersion::V3 => {
                let record = match self.kind {
                    PendingIgmpReportKind::QueryResponseCurrentState => {
                        IgmpV3GroupRecordType::ModeIsExclude
                    }
                    PendingIgmpReportKind::UnsolicitedJoinStateChange => {
                        IgmpV3GroupRecordType::ChangeToExcludeMode
                    }
                    PendingIgmpReportKind::LeaveStateChange => {
                        IgmpV3GroupRecordType::ChangeToIncludeMode
                    }
                };
                IgmpProcessor::build_v3_single_record_report(record, self.group_addr, &[], body)?
            }
        };
        let total = HEADER_LEN + len;
        packet
            .set_total_length(u16::try_from(total).ok()?)
            .update_checksum();
        Some(total)
    }
}

impl IgmpProcessor {
    /// Create a new IGMP processor
    pub fn new(local_ip: Ipv4Address) -> Self {
        Self {
            local_ip,
            groups: Vec::new(),
            current_time: 0,
            pending_reports: Vec::new(),
            report_version: IgmpReportVersion::V3,
            robustness: 2,
            query_interval: DEFAULT_QUERY_RESPONSE_INTERVAL as u32,
        }
    }

    /// Update local IP address
    pub fn set_local_ip(&mut self, ip: Ipv4Address) {
        self.local_ip = ip;
    }

    /// Update current time
    pub fn update_time(&mut self, time_ms: u64) {
        let elapsed = time_ms.saturating_sub(self.current_time);
        self.current_time = time_ms;

        // Process timers
        for group in &mut self.groups {
            if group.timer > 0 {
                group.timer = group.timer.saturating_sub(elapsed);
                if group.timer == 0 && group.state == GroupState::DelayingMember {
                    // Timer expired - need to send report
                    if queue_report(
                        &mut self.pending_reports,
                        PendingIgmpReportEntry::new(
                            group.address,
                            PendingIgmpReportKind::QueryResponseCurrentState,
                        ),
                    ) {
                        group.state = GroupState::IdleMember;
                    } else {
                        group.timer = 1; // Retry after the next drain.
                    }
                }
            }

            // Unsolicited report retransmission (IGMPv2 host behavior).
            // Join直後の初回Reportは join_group() でキュー済みのため、
            // ここでは残り回数分のみ一定間隔で追加送信をスケジュールする。
            if group.unsolicited_reports_remaining > 0
                && self.current_time.saturating_sub(group.last_report_time)
                    >= UNSOLICITED_REPORT_INTERVAL
            {
                if !queue_report(
                    &mut self.pending_reports,
                    PendingIgmpReportEntry::new(
                        group.address,
                        PendingIgmpReportKind::UnsolicitedJoinStateChange,
                    ),
                ) {
                    continue;
                }
                group.unsolicited_reports_remaining =
                    group.unsolicited_reports_remaining.saturating_sub(1);
                group.last_report_time = self.current_time;
            }
        }
    }

    /// Join a multicast group
    pub fn join_group(&mut self, group_addr: Ipv4Address) -> Result<(), IgmpError> {
        // Validate group address
        if !group_addr.is_multicast() {
            return Err(IgmpError::InvalidGroupAddress);
        }

        // Check if already a member
        if self.is_member(group_addr) {
            return Ok(()); // Already joined
        }

        // Check capacity
        if self.groups.len() >= MAX_MULTICAST_GROUPS {
            return Err(IgmpError::TooManyGroups);
        }

        self.groups
            .try_reserve(1)
            .map_err(|_| IgmpError::ResourceExhausted)?;
        // Reuse the slot of an unsent leave when rejoining. Removing that
        // entry guarantees spare capacity, so a failed admission is atomic.
        self.pending_reports
            .retain(|entry| entry.group_addr != group_addr);
        if !queue_report(
            &mut self.pending_reports,
            PendingIgmpReportEntry::new(
                group_addr,
                PendingIgmpReportKind::UnsolicitedJoinStateChange,
            ),
        ) {
            return Err(IgmpError::ResourceExhausted);
        }
        // Add new group
        let mut group = MulticastGroup::new(group_addr);
        // First unsolicited report is already queued.
        // Remaining reports are driven by update_time() interval handling.
        group.unsolicited_reports_remaining = UNSOLICITED_REPORT_COUNT.saturating_sub(1);
        group.last_report_time = self.current_time;
        self.groups.push(group);

        Ok(())
    }

    /// Leave a multicast group
    pub fn leave_group(&mut self, group_addr: Ipv4Address) -> Result<(), IgmpError> {
        if group_addr == ALL_HOSTS_GROUP {
            return Ok(()); // A socket may unsubscribe, but the interface cannot.
        }
        // Find and remove the group
        let pos = self.groups.iter().position(|g| g.address == group_addr);
        match pos {
            Some(idx) => {
                self.groups.remove(idx);
                // Neither a pending join nor a query reply describes this group now.
                self.pending_reports
                    .retain(|entry| entry.group_addr != group_addr);
                // Wire notification is best effort; local release must
                // not depend on allocating another report slot.
                let _ = queue_report(
                    &mut self.pending_reports,
                    PendingIgmpReportEntry::new(
                        group_addr,
                        PendingIgmpReportKind::LeaveStateChange,
                    ),
                );
                Ok(())
            }
            None => Err(IgmpError::NotMember),
        }
    }

    /// Check if we are a member of a group
    pub fn is_member(&self, group_addr: Ipv4Address) -> bool {
        // RFC 2236 §6 / RFC 9776 §5: all-systems membership is permanent.
        // Keep it out of the reportable groups and their query/retry timers.
        group_addr == ALL_HOSTS_GROUP || self.groups.iter().any(|g| g.address == group_addr)
    }

    pub fn report_version(&self) -> IgmpReportVersion {
        self.report_version
    }

    pub(crate) fn has_pending_reports(&self) -> bool {
        !self.pending_reports.is_empty()
    }

    pub fn take_pending_report_entries(&mut self) -> Vec<PendingIgmpReportEntry> {
        core::mem::take(&mut self.pending_reports)
    }

    pub fn process_payload(
        &mut self,
        payload: &kernel_api::resource::net::PacketPayload,
        src_ip: Ipv4Address,
    ) -> IgmpResult {
        let total_len = payload.total_len();
        if total_len < IGMP_HEADER_LEN {
            return IgmpResult::InvalidPacket;
        }

        let span = PayloadSpanRef::from_payload(payload);
        if Self::payload_checksum(span) != 0 {
            return IgmpResult::InvalidChecksum;
        }

        self.process_verified_message(span, src_ip)
    }

    fn payload_checksum(span: PayloadSpanRef<'_>) -> u16 {
        let mut sum = 0u32;
        let mut trailing = None;

        span.for_each_chunk(|chunk| {
            let mut index = 0usize;
            if let Some(prev) = trailing.take() {
                if let Some((&first, _)) = chunk.split_first() {
                    sum = sum.saturating_add(u16::from_be_bytes([prev, first]) as u32);
                    index = 1;
                } else {
                    trailing = Some(prev);
                    return;
                }
            }

            // LOOP_PROOF: mode=bounded; reason=Each checksum word advances index by two bytes toward the fixed chunk length;
            while index + 1 < chunk.len() {
                sum =
                    sum.saturating_add(u16::from_be_bytes([chunk[index], chunk[index + 1]]) as u32);
                index += 2;
            }

            if index < chunk.len() {
                trailing = Some(chunk[index]);
            }
        });

        if let Some(last) = trailing {
            sum = sum.saturating_add((last as u32) << 8);
        }

        // LOOP_PROOF: mode=condition; reason=Folding the upper 16 bits reduces a u32 sum to at most 0x1fffe then clears its final carry;
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }

        !sum as u16
    }

    fn process_verified_message(
        &mut self,
        data: PayloadSpanRef<'_>,
        src_ip: Ipv4Address,
    ) -> IgmpResult {
        let Some(msg_type) = data.byte_at(0) else {
            return IgmpResult::InvalidPacket;
        };
        let Some(group_bytes) = data.read_array::<4>(4) else {
            return IgmpResult::InvalidPacket;
        };
        let group_addr = Ipv4Address::new(group_bytes);

        match IgmpType::from_u8(msg_type) {
            Some(IgmpType::MembershipQuery) => self.handle_query(data, src_ip),
            Some(IgmpType::V1MembershipReport) | Some(IgmpType::V2MembershipReport) => {
                self.handle_report(group_addr, src_ip)
            }
            Some(IgmpType::LeaveGroup) => IgmpResult::Ignored,
            Some(IgmpType::V3MembershipReport) => {
                Self::parse_v3_membership_report(data).unwrap_or(IgmpResult::InvalidPacket)
            }
            None => IgmpResult::UnknownType(msg_type),
        }
    }

    fn decode_floating_code(raw: u8) -> u32 {
        if raw < 128 {
            raw as u32
        } else {
            let exp = ((raw & 0x70) >> 4) as u32;
            let mant = (raw & 0x0f) as u32;
            (mant | 0x10) << (exp + 3)
        }
    }

    fn decode_v3_max_resp_code_ms(max_resp_code: u8) -> u64 {
        (Self::decode_floating_code(max_resp_code) as u64) * 100
    }

    fn decode_qqic_seconds(qqic: u8) -> u32 {
        Self::decode_floating_code(qqic)
    }

    fn parse_membership_query(data: PayloadSpanRef<'_>) -> Option<ParsedIgmpQuery> {
        if data.total_len() == IGMP_HEADER_LEN {
            let group_addr = Ipv4Address::new(data.read_array::<4>(4)?);
            let max_resp = data.byte_at(1)?;
            // RFC 9776 §7.2.1: an eight-byte query uses linear tenths
            // across the entire v2 octet. Zero denotes the v1 default.
            let tenths = if max_resp == 0 {
                DEFAULT_QUERY_RESPONSE_INTERVAL
            } else {
                max_resp
            };
            return Some(ParsedIgmpQuery {
                group_addr,
                max_resp_code: max_resp,
                max_resp_delay_ms: u64::from(tenths) * 100,
                version: IgmpReportVersion::V2,
                num_sources: 0,
                qrv: None,
                qqic: None,
            });
        }

        if data.total_len() < 12 {
            return None;
        }

        let group_addr = Ipv4Address::new(data.read_array::<4>(4)?);
        let num_sources = data.read_u16_be(10)?;
        let source_bytes = (num_sources as usize).checked_mul(4)?;
        let expected_len = 12usize.checked_add(source_bytes)?;
        if expected_len != data.total_len() {
            return None;
        }

        // General Queryでは source list を持たない
        if group_addr == Ipv4Address::ANY && num_sources != 0 {
            return None;
        }

        let max_resp = data.byte_at(1)?;
        let qrv = data.byte_at(8)? & 0x07;
        let qqic = data.byte_at(9)?;

        Some(ParsedIgmpQuery {
            group_addr,
            max_resp_code: max_resp,
            max_resp_delay_ms: Self::decode_v3_max_resp_code_ms(max_resp),
            version: IgmpReportVersion::V3,
            num_sources,
            qrv: (qrv != 0).then_some(qrv),
            qqic: (qqic != 0).then_some(qqic),
        })
    }

    // RFC 9776 §5 and Appendix A.2: another member's v3 report must
    // not suppress this host's reply. Validate every record but retain
    // only the first group for the receive result, not a router's state.
    fn parse_v3_membership_report(data: PayloadSpanRef<'_>) -> Option<IgmpResult> {
        if data.total_len() < IGMP_HEADER_LEN {
            return None;
        }

        let group_records = data.read_u16_be(6)? as usize;
        let mut offset = IGMP_HEADER_LEN;
        let mut result = IgmpResult::Ignored;

        for index in 0..group_records {
            IgmpV3GroupRecordType::from_u8(data.byte_at(offset)?)?;
            let aux_words = data.byte_at(offset + 1)? as usize;
            let num_sources = data.read_u16_be(offset + 2)? as usize;
            if index == 0 {
                result = IgmpResult::ReportReceived {
                    group: Ipv4Address::new(data.read_array::<4>(offset + 4)?),
                };
            }
            let words = num_sources.checked_add(aux_words)?;
            offset = offset.checked_add(8)?.checked_add(words.checked_mul(4)?)?;
            if offset > data.total_len() {
                return None;
            }
        }

        (offset == data.total_len()).then_some(result)
    }

    /// Handle a Membership Query
    fn handle_query(&mut self, data: PayloadSpanRef<'_>, _src_ip: Ipv4Address) -> IgmpResult {
        let Some(query) = Self::parse_membership_query(data) else {
            return IgmpResult::InvalidPacket;
        };

        if let Some(qrv) = query.qrv {
            self.robustness = qrv;
        }
        if let Some(qqic) = query.qqic {
            let qqi = Self::decode_qqic_seconds(qqic);
            if qqi != 0 {
                self.query_interval = qqi;
            }
        }

        let max_delay_ms = query.max_resp_delay_ms;
        if query.group_addr == Ipv4Address::ANY {
            // RFC 9776 §7.2.1: a group-specific query can schedule a
            // response, but cannot switch the interface's report format.
            self.report_version = query.version;
            let current_time = self.current_time;
            for group in &mut self.groups {
                Self::set_response_timer(current_time, group, max_delay_ms);
            }
            return IgmpResult::GeneralQueryReceived {
                max_resp_time: query.max_resp_code,
            };
        }

        if let Some(group) = self
            .groups
            .iter_mut()
            .find(|g| g.address == query.group_addr)
        {
            let current_time = self.current_time;
            Self::set_response_timer(current_time, group, max_delay_ms);
            IgmpResult::GroupQueryReceived {
                group: query.group_addr,
                max_resp_time: query.max_resp_code,
            }
        } else {
            // source-specific queryも group membershipが無ければ無視
            let _ = query.num_sources;
            IgmpResult::Ignored
        }
    }

    /// Set response timer for a group
    fn set_response_timer(_current_time: u64, group: &mut MulticastGroup, max_delay_ms: u64) {
        if max_delay_ms == 0 {
            return;
        }

        // SECURITY: synchronized multicast storm を避けるため random delay を生成する。
        let random_bytes = match crate::net::security::tls::crypto::generate_random() {
            Ok(bytes) => bytes,
            Err(error) => panic!("[IGMP] secure delay entropy unavailable: {error:?}"),
        };
        let rand_val = u32::from_le_bytes([
            random_bytes[0],
            random_bytes[1],
            random_bytes[2],
            random_bytes[3],
        ]);
        let random_delay = (rand_val as u64 % max_delay_ms) + 1;

        // Only set timer if not already running or new delay is shorter
        if group.state == GroupState::IdleMember
            || (group.state == GroupState::DelayingMember && random_delay < group.timer)
        {
            group.timer = random_delay;
            group.state = GroupState::DelayingMember;
        }
    }

    fn suppress_query_response_for_group(&mut self, group_addr: Ipv4Address) {
        if let Some(group) = self.groups.iter_mut().find(|g| g.address == group_addr)
            && group.state == GroupState::DelayingMember
        {
            group.timer = 0;
            group.state = GroupState::IdleMember;
            self.pending_reports.retain(|entry| {
                !(entry.group_addr == group_addr
                    && entry.kind == PendingIgmpReportKind::QueryResponseCurrentState)
            });
        }
    }

    /// Suppress duplicate legacy reports only in v2 compatibility mode.
    fn handle_report(&mut self, group_addr: Ipv4Address, _src_ip: Ipv4Address) -> IgmpResult {
        if self.report_version == IgmpReportVersion::V2 {
            self.suppress_query_response_for_group(group_addr);
        }
        IgmpResult::ReportReceived { group: group_addr }
    }

    /// Build an IGMP message
    pub fn build_message(
        msg_type: IgmpType,
        max_resp_time: u8,
        group_addr: Ipv4Address,
        buffer: &mut [u8],
    ) -> Option<usize> {
        if buffer.len() < IGMP_HEADER_LEN {
            return None;
        }

        // Type
        buffer[0] = msg_type as u8;
        // Max Response Time (only meaningful for queries)
        buffer[1] = max_resp_time;
        // Checksum placeholder
        buffer[2] = 0;
        buffer[3] = 0;
        // Group Address
        let octets = group_addr.as_bytes();
        buffer[4] = octets[0];
        buffer[5] = octets[1];
        buffer[6] = octets[2];
        buffer[7] = octets[3];

        // Calculate and set checksum
        let checksum = compute_igmp_checksum(&buffer[..IGMP_HEADER_LEN]);
        buffer[2] = (checksum >> 8) as u8;
        buffer[3] = (checksum & 0xff) as u8;

        Some(IGMP_HEADER_LEN)
    }

    /// Build a Membership Report message
    pub fn build_report(group_addr: Ipv4Address, buffer: &mut [u8]) -> Option<usize> {
        Self::build_message(IgmpType::V2MembershipReport, 0, group_addr, buffer)
    }

    /// Build a Leave Group message
    pub fn build_leave(group_addr: Ipv4Address, buffer: &mut [u8]) -> Option<usize> {
        Self::build_message(IgmpType::LeaveGroup, 0, group_addr, buffer)
    }

    /// Build a one-record IGMPv3 Membership Report
    ///
    /// RFC 3376 report format:
    /// - Header (8 bytes)
    /// - Group Record (8 bytes + 4 * num_sources)
    pub fn build_v3_single_record_report(
        record_type: IgmpV3GroupRecordType,
        group_addr: Ipv4Address,
        sources: &[Ipv4Address],
        buffer: &mut [u8],
    ) -> Option<usize> {
        let source_count = sources.len();
        let source_bytes = source_count.checked_mul(4)?;
        let total_len = IGMP_HEADER_LEN.checked_add(8)?.checked_add(source_bytes)?;
        if buffer.len() < total_len || source_count > u16::MAX as usize {
            return None;
        }

        // report header
        buffer[0] = IgmpType::V3MembershipReport as u8;
        buffer[1] = 0;
        buffer[2] = 0;
        buffer[3] = 0;
        buffer[4] = 0;
        buffer[5] = 0;
        buffer[6] = 0;
        buffer[7] = 1; // one group record

        // first group record
        let record_offset = IGMP_HEADER_LEN;
        buffer[record_offset] = record_type as u8;
        buffer[record_offset + 1] = 0; // aux data len in 32-bit words
        let source_count_be = (source_count as u16).to_be_bytes();
        buffer[record_offset + 2] = source_count_be[0];
        buffer[record_offset + 3] = source_count_be[1];
        let group = group_addr.as_bytes();
        buffer[record_offset + 4] = group[0];
        buffer[record_offset + 5] = group[1];
        buffer[record_offset + 6] = group[2];
        buffer[record_offset + 7] = group[3];

        let mut src_offset = record_offset + 8;
        for src in sources {
            let octets = src.as_bytes();
            buffer[src_offset] = octets[0];
            buffer[src_offset + 1] = octets[1];
            buffer[src_offset + 2] = octets[2];
            buffer[src_offset + 3] = octets[3];
            src_offset += 4;
        }

        let checksum = compute_igmp_checksum(&buffer[..total_len]);
        buffer[2] = (checksum >> 8) as u8;
        buffer[3] = (checksum & 0xff) as u8;

        Some(total_len)
    }
}

#[cfg(test)]
mod query_tests {
    use super::*;
    use crate::net::l4::test_support::packet_fixture_with_data;
    use kernel_api::resource::net::PacketPayload;

    #[cfg_attr(any(feature = "std", target_os = "linux"), test)]
    #[cfg_attr(not(any(feature = "std", target_os = "linux")), test_case)]
    fn query_wire_version_selects_max_response_interval() {
        // Check the decoded window itself, before the host samples a delay.
        let window_ms = |len: usize, code| {
            let mut query = [0; 12];
            IgmpProcessor::build_message(
                IgmpType::MembershipQuery,
                code,
                Ipv4Address::ANY,
                &mut query,
            )
            .unwrap();
            let payload =
                PacketPayload::try_single(packet_fixture_with_data(&query[..len])).unwrap();
            IgmpProcessor::parse_membership_query(PayloadSpanRef::from_payload(&payload))
                .unwrap()
                .max_resp_delay_ms
        };
        assert_eq!(window_ms(8, 0), 10_000); // v1
        for (code, v2, v3) in [
            (0x01, 100, 100),
            (0x7f, 12_700, 12_700),
            (0x80, 12_800, 12_800),
            (0x81, 12_900, 13_600),
            (0xff, 25_500, 3_174_400),
        ] {
            assert_eq!(window_ms(8, code), v2);
            assert_eq!(window_ms(12, code), v3);
        }
    }
}
