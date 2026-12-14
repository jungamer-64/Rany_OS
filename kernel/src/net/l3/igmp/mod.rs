// ============================================================================
// kernel/src/net/l3/igmp/mod.rs - IGMP multicast group management
// ============================================================================
//! IGMP Protocol Implementation (RFC 2236 - IGMPv2, RFC 3376 - IGMPv3)
//!
//! This module implements IGMP for multicast group management.
//! It allows hosts to report their multicast group memberships to
//! neighboring multicast routers.
//!
//! # Supported Features
//! - IGMPv2 Membership Query (General and Group-Specific)
//! - IGMPv2 Membership Report
//! - IGMPv2 Leave Group
//! - Multicast group membership management
//! - Query response with random delay (to prevent report storms)
//!
//! # Protocol Numbers
//! - IP Protocol: 2 (IGMP)
//! - All Hosts Group: 224.0.0.1
//! - All Routers Group: 224.0.0.2

// Building block: IGMP processor fields retained for IGMPv3 support

use crate::net::l3::ipv4::Ipv4Address;
use alloc::vec::Vec;

extern crate alloc;

// ============================================================================
// Constants
// ============================================================================

/// All hosts multicast group (224.0.0.1)
pub const ALL_HOSTS_GROUP: Ipv4Address = Ipv4Address::new([224, 0, 0, 1]);

/// IGMPv3 all-routers multicast group (224.0.0.22)
pub const ALL_ROUTERS_V3_GROUP: Ipv4Address = Ipv4Address::new([224, 0, 0, 22]);

/// IGMP header length
pub const IGMP_HEADER_LEN: usize = 8;

/// Default query response interval (10 seconds in 1/10th second units)
pub const DEFAULT_QUERY_RESPONSE_INTERVAL: u8 = 100;

/// Unsolicited Report Interval (1 second in milliseconds)
pub const UNSOLICITED_REPORT_INTERVAL: u64 = 1000;

/// Number of unsolicited reports to send
pub const UNSOLICITED_REPORT_COUNT: u8 = 2;

// ============================================================================
// IGMP Message Types
// ============================================================================

/// IGMP message types (RFC 2236)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum IgmpType {
    /// Membership Query (0x11) - sent by routers
    MembershipQuery = 0x11,
    /// IGMPv1 Membership Report (0x12) - legacy
    V1MembershipReport = 0x12,
    /// IGMPv2 Membership Report (0x16) - sent by hosts
    V2MembershipReport = 0x16,
    /// Leave Group (0x17) - sent by hosts
    LeaveGroup = 0x17,
    /// IGMPv3 Membership Report (0x22)
    V3MembershipReport = 0x22,
}

impl IgmpType {
    /// Convert from raw byte value
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x11 => Some(IgmpType::MembershipQuery),
            0x12 => Some(IgmpType::V1MembershipReport),
            0x16 => Some(IgmpType::V2MembershipReport),
            0x17 => Some(IgmpType::LeaveGroup),
            0x22 => Some(IgmpType::V3MembershipReport),
            _ => None,
        }
    }
}

/// Outgoing report format version
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgmpReportVersion {
    V2,
    V3,
}

/// IGMPv3 group record type (RFC 3376)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum IgmpV3GroupRecordType {
    ModeIsInclude = 1,
    ModeIsExclude = 2,
    ChangeToIncludeMode = 3,
    ChangeToExcludeMode = 4,
    AllowNewSources = 5,
    BlockOldSources = 6,
}

impl IgmpV3GroupRecordType {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::ModeIsInclude),
            2 => Some(Self::ModeIsExclude),
            3 => Some(Self::ChangeToIncludeMode),
            4 => Some(Self::ChangeToExcludeMode),
            5 => Some(Self::AllowNewSources),
            6 => Some(Self::BlockOldSources),
            _ => None,
        }
    }
}

// ============================================================================
// Multicast Group Membership State
// ============================================================================

/// State of a multicast group membership (RFC 2236 Section 6)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupState {
    /// Delaying response to a query
    DelayingMember,
    /// Idle member (no pending timer)
    IdleMember,
}

/// Multicast group membership entry
#[derive(Debug)]
pub struct MulticastGroup {
    /// Group address
    pub address: Ipv4Address,
    /// Current state
    pub state: GroupState,
    /// Timer for delayed response (in milliseconds, 0 = no timer)
    pub timer: u64,
    /// Number of unsolicited reports remaining to send
    pub unsolicited_reports_remaining: u8,
    /// Last report time
    pub last_report_time: u64,
}

impl MulticastGroup {
    /// Create a new group membership
    pub fn new(address: Ipv4Address) -> Self {
        Self {
            address,
            state: GroupState::IdleMember,
            timer: 0,
            unsolicited_reports_remaining: UNSOLICITED_REPORT_COUNT,
            last_report_time: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingIgmpReportKind {
    /// Query応答で送る現在状態レポート
    QueryResponseCurrentState,
    /// join時の状態変化レポート
    UnsolicitedJoinStateChange,
    /// leave時の状態変化レポート
    LeaveStateChange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingIgmpReportEntry {
    pub group_addr: Ipv4Address,
    pub kind: PendingIgmpReportKind,
}

impl PendingIgmpReportEntry {
    const fn new(group_addr: Ipv4Address, kind: PendingIgmpReportKind) -> Self {
        Self { group_addr, kind }
    }
}

#[derive(Debug)]
struct ParsedIgmpQuery {
    group_addr: Ipv4Address,
    max_resp_code: u8,
    max_resp_delay_ms: u64,
    version: IgmpReportVersion,
    num_sources: u16,
    qrv: Option<u8>,
    qqic: Option<u8>,
}

// ============================================================================
// IGMP Processor
// ============================================================================

/// Maximum number of multicast groups a host can join
pub(crate) const MAX_MULTICAST_GROUPS: usize = 64;
// One join and one query reply per active group, plus bounded departures
// accumulated between drains even under rapid membership changes.
const MAX_PENDING_REPORTS: usize = 3 * MAX_MULTICAST_GROUPS;

/// IGMP message processor
#[derive(Debug)]
pub struct IgmpProcessor {
    /// Local IP address
    local_ip: Ipv4Address,
    /// Joined multicast groups
    groups: Vec<MulticastGroup>,
    /// Current time (for timers)
    current_time: u64,
    /// Pending reports to send (group addresses)
    pending_reports: Vec<PendingIgmpReportEntry>,
    /// Outgoing report version selected by the latest general query.
    report_version: IgmpReportVersion,
    /// Robustness variable (default 2)
    robustness: u8,
    /// Query interval from last query
    query_interval: u32,
}

mod processor_impl;

// ============================================================================
// IGMP Result Types
// ============================================================================

/// Result of IGMP message processing
#[derive(Debug, PartialEq, Eq)]
pub enum IgmpResult {
    /// General Query received - respond for all groups
    GeneralQueryReceived { max_resp_time: u8 },
    /// Group-Specific Query received
    GroupQueryReceived {
        group: Ipv4Address,
        max_resp_time: u8,
    },
    /// Membership Report received from another host
    ReportReceived { group: Ipv4Address },
    /// Message was ignored (not relevant to us)
    Ignored,
    /// Invalid packet (too short)
    InvalidPacket,
    /// Checksum verification failed
    InvalidChecksum,
    /// Unknown message type
    UnknownType(u8),
}

/// IGMP errors
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgmpError {
    /// Address is not a valid multicast address
    InvalidGroupAddress,
    /// Not a member of the specified group
    NotMember,
    /// Maximum number of groups reached
    TooManyGroups,
    /// Local membership or report storage is unavailable.
    ResourceExhausted,
}

// ============================================================================
// Checksum Calculation
// ============================================================================

/// Compute IGMP checksum (same algorithm as IP checksum)
pub fn compute_igmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;

    // Sum 16-bit words
    // LOOP_PROOF: mode=condition; reason=Loop termination is governed by the while condition and exits when it becomes false.;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }

    // Handle odd byte
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }

    // Fold 32-bit sum to 16 bits
    // LOOP_PROOF: mode=condition; reason=Loop termination is governed by the while condition and exits when it becomes false.;
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }

    !sum as u16
}

// ============================================================================
// Multicast MAC Address Conversion
// ============================================================================

use crate::net::l2::ethernet::MacAddress;

/// Convert IPv4 multicast address to Ethernet multicast MAC address
///
/// The mapping is: 01:00:5E:0X:XX:XX where the lower 23 bits of the
/// IP address are mapped to the lower 23 bits of the MAC address.
pub fn multicast_ip_to_mac(ip: Ipv4Address) -> MacAddress {
    let octets = ip.as_bytes();
    MacAddress::from_octets(
        0x01,
        0x00,
        0x5e,
        octets[1] & 0x7f, // Lower 7 bits
        octets[2],
        octets[3],
    )
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(any(test, feature = "qemu-test-export"))]
pub(crate) mod tests {
    use super::*;
    #[cfg(feature = "qemu-test-export")]
    use crate::net::payload::GeneratedPacketWriter;
    #[cfg(feature = "qemu-test-export")]
    use kernel_api::resource::net::DEFAULT_PACKET_HEADROOM;
    use kernel_api::resource::net::PacketPayload;

    #[cfg(not(feature = "qemu-test-export"))]
    fn test_payload(data: &[u8]) -> PacketPayload {
        use crate::net::l4::test_support::packet_fixture_with_data;
        PacketPayload::try_single(packet_fixture_with_data(data)).expect("nonempty IGMP fixture")
    }

    #[cfg(feature = "qemu-test-export")]
    fn test_payload(data: &[u8]) -> PacketPayload {
        let mut writer = GeneratedPacketWriter::new(data.len(), DEFAULT_PACKET_HEADROOM)
            .expect("IGMP test payload allocation");
        writer
            .write_generated_bytes(data)
            .expect("IGMP test payload write succeeds");
        writer.finish().expect("IGMP test payload is exact")
    }

    // A one-tenth-second query. The zero extension for v3 preserves the checksum.
    fn query_packet(version: IgmpReportVersion, group: Ipv4Address) -> PacketPayload {
        let mut query = [0; 12];
        IgmpProcessor::build_message(IgmpType::MembershipQuery, 1, group, &mut query).unwrap();
        match version {
            IgmpReportVersion::V2 => test_payload(&query[..IGMP_HEADER_LEN]),
            IgmpReportVersion::V3 => test_payload(&query),
        }
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_igmp_type_conversion() {
        assert_eq!(IgmpType::from_u8(0x11), Some(IgmpType::MembershipQuery));
        assert_eq!(IgmpType::from_u8(0x16), Some(IgmpType::V2MembershipReport));
        assert_eq!(IgmpType::from_u8(0x17), Some(IgmpType::LeaveGroup));
        assert_eq!(IgmpType::from_u8(0xFF), None);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_multicast_validation() {
        let multicast = Ipv4Address::new([224, 0, 0, 1]);
        let unicast = Ipv4Address::new([192, 168, 1, 1]);

        assert!(multicast.is_multicast());
        assert!(!unicast.is_multicast());
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_join_group() {
        let mut processor = IgmpProcessor::new(Ipv4Address::new([192, 168, 1, 100]));
        let group = Ipv4Address::new([224, 1, 2, 3]);

        // 224.0.0.1 is already joined. Explicit subscriptions, queries
        // and timer ticks must never generate IGMP traffic for this group.
        assert!(processor.is_member(ALL_HOSTS_GROUP));
        processor.join_group(ALL_HOSTS_GROUP).unwrap();
        assert!(processor.take_pending_report_entries().is_empty());
        let router = Ipv4Address::new([192, 168, 1, 1]);
        for target in [Ipv4Address::ANY, ALL_HOSTS_GROUP] {
            let result =
                processor.process_payload(&query_packet(IgmpReportVersion::V2, target), router);
            if target == Ipv4Address::ANY {
                assert_eq!(
                    result,
                    IgmpResult::GeneralQueryReceived { max_resp_time: 1 }
                );
            } else {
                assert_eq!(result, IgmpResult::Ignored);
            }
        }
        processor.update_time(UNSOLICITED_REPORT_INTERVAL);
        assert!(processor.take_pending_report_entries().is_empty());
        processor.leave_group(ALL_HOSTS_GROUP).unwrap();
        assert!(processor.is_member(ALL_HOSTS_GROUP));
        assert!(processor.take_pending_report_entries().is_empty());

        // Join should succeed
        assert!(processor.join_group(group).is_ok());
        assert!(processor.is_member(group));

        // Duplicate join should also succeed (idempotent)
        assert!(processor.join_group(group).is_ok());

        // Pending report should be queued
        let reports = processor.take_pending_report_entries();
        assert!(!reports.is_empty());
        assert_eq!(reports[0].group_addr, group);
        assert_eq!(
            reports[0].kind,
            PendingIgmpReportKind::UnsolicitedJoinStateChange
        );
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_join_invalid_address() {
        let mut processor = IgmpProcessor::new(Ipv4Address::new([192, 168, 1, 100]));
        let unicast = Ipv4Address::new([192, 168, 1, 1]);

        assert_eq!(
            processor.join_group(unicast),
            Err(IgmpError::InvalidGroupAddress)
        );
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_leave_group() {
        let mut processor = IgmpProcessor::new(Ipv4Address::new([192, 168, 1, 100]));
        let group = Ipv4Address::new([224, 1, 2, 3]);

        // Join first
        processor.join_group(group).unwrap();
        processor.take_pending_report_entries(); // Clear pending reports

        // Leave should succeed
        assert!(processor.leave_group(group).is_ok());
        assert!(!processor.is_member(group));

        // Leave message should be queued
        let reports = processor.take_pending_report_entries();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].group_addr, group);
        assert_eq!(reports[0].kind, PendingIgmpReportKind::LeaveStateChange);

        // Membership can change more than once between two report drains.
        let other = Ipv4Address::new([224, 1, 2, 4]);
        processor.join_group(other).unwrap();
        processor.join_group(group).unwrap();
        processor.groups[1].state = GroupState::DelayingMember;
        processor.groups[1].timer = 1;
        processor.update_time(1);
        processor.leave_group(group).unwrap();
        let reports = processor.take_pending_report_entries();
        assert_eq!(reports.len(), 2);
        assert_eq!(reports[0].group_addr, other);
        assert_eq!(reports[1].group_addr, group);
        assert_eq!(reports[1].kind, PendingIgmpReportKind::LeaveStateChange);

        processor.leave_group(other).unwrap();
        processor.join_group(other).unwrap();
        let reports = processor.take_pending_report_entries();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].group_addr, other);
        assert_eq!(
            reports[0].kind,
            PendingIgmpReportKind::UnsolicitedJoinStateChange
        );

        // Saturated departure backlog cannot publish a join without a report.
        for index in 0..MAX_PENDING_REPORTS {
            let retiring = Ipv4Address::new([239, 1, 0, index as u8]);
            processor.join_group(retiring).unwrap();
            processor.leave_group(retiring).unwrap();
        }
        assert_eq!(
            processor.join_group(group),
            Err(IgmpError::ResourceExhausted)
        );
        assert!(!processor.is_member(group));
        processor.leave_group(other).unwrap();
        assert!(!processor.is_member(other));
        assert_eq!(
            processor.take_pending_report_entries().len(),
            MAX_PENDING_REPORTS
        );
        processor.join_group(group).unwrap();
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_leave_nonmember() {
        let mut processor = IgmpProcessor::new(Ipv4Address::new([192, 168, 1, 100]));
        let group = Ipv4Address::new([224, 1, 2, 3]);

        assert_eq!(processor.leave_group(group), Err(IgmpError::NotMember));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_igmp_checksum() {
        // IGMP message: Query for all groups
        let message = [0x11, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let _checksum = compute_igmp_checksum(&message);

        // Checksum of valid packet should be 0
        let mut valid_message = message;
        let cs = compute_igmp_checksum(&message);
        valid_message[2] = (cs >> 8) as u8;
        valid_message[3] = (cs & 0xff) as u8;
        assert_eq!(compute_igmp_checksum(&valid_message), 0);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_build_report() {
        reports_carry_router_alert();
        let group = Ipv4Address::new([224, 1, 2, 3]);
        let mut buffer = [0u8; 8];

        let len = IgmpProcessor::build_report(group, &mut buffer);
        assert_eq!(len, Some(8));
        assert_eq!(buffer[0], IgmpType::V2MembershipReport as u8);
        assert_eq!(&buffer[4..8], group.as_bytes());

        // Verify checksum
        assert_eq!(compute_igmp_checksum(&buffer), 0);
    }

    fn reports_carry_router_alert() {
        use IgmpReportVersion::{V2, V3};
        use PendingIgmpReportKind::{
            LeaveStateChange as Leave, QueryResponseCurrentState as Query,
            UnsolicitedJoinStateChange as Join,
        };
        let source = Ipv4Address::new([192, 0, 2, 1]);
        let group = Ipv4Address::new([239, 1, 2, 3]);
        // Fixed wire checksums, independent of the production checksum functions.
        for (version, kind, dst, ip_sum, msg_type, msg_sum, record) in [
            (V2, Join, [239, 1, 2, 3], 0x7112u16, 0x16, 0xf8fau16, 0),
            (V2, Leave, [224, 0, 0, 2], 0x8214, 0x17, 0xf7fa, 0),
            (V3, Query, [224, 0, 0, 22], 0x81f8, 0x22, 0xeaf9, 2),
            (V3, Join, [224, 0, 0, 22], 0x81f8, 0x22, 0xe8f9, 4),
            (V3, Leave, [224, 0, 0, 22], 0x81f8, 0x22, 0xe9f9, 3),
        ] {
            let entry = PendingIgmpReportEntry::new(group, kind);
            let mut bytes = [0xa5; 46];
            let len = entry.write_ipv4(version, source, &mut bytes).unwrap();
            assert_eq!(len, if version == V2 { 32 } else { 40 });
            assert_eq!(&bytes[..10], &[0x46, 0xc0, 0, len as u8, 0, 0, 0, 0, 1, 2]);
            assert_eq!(bytes[10..12], ip_sum.to_be_bytes());
            assert_eq!(bytes[12..16], source.octets());
            assert_eq!(bytes[16..20], dst);
            assert_eq!(&bytes[20..26], &[0x94, 4, 0, 0, msg_type, 0]);
            assert_eq!(bytes[26..28], msg_sum.to_be_bytes());
            if version == V3 {
                assert_eq!(&bytes[28..36], &[0, 0, 0, 1, record, 0, 0, 0]);
            }
            assert_eq!(bytes[len - 4..len], group.octets());
            assert!(bytes[len..].iter().all(|&byte| byte == 0xa5));
        }
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_build_leave() {
        let group = Ipv4Address::new([224, 1, 2, 3]);
        let mut buffer = [0u8; 8];

        let len = IgmpProcessor::build_leave(group, &mut buffer);
        assert_eq!(len, Some(8));
        assert_eq!(buffer[0], IgmpType::LeaveGroup as u8);

        // Verify checksum
        assert_eq!(compute_igmp_checksum(&buffer), 0);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_multicast_ip_to_mac() {
        // 224.0.0.1 -> 01:00:5E:00:00:01
        let ip1 = Ipv4Address::new([224, 0, 0, 1]);
        let mac1 = multicast_ip_to_mac(ip1);
        assert_eq!(
            mac1,
            MacAddress::from_octets(0x01, 0x00, 0x5e, 0x00, 0x00, 0x01)
        );

        // 239.255.255.250 -> 01:00:5E:7F:FF:FA (note: bit 8 of second octet is masked)
        let ip2 = Ipv4Address::new([239, 255, 255, 250]);
        let mac2 = multicast_ip_to_mac(ip2);
        assert_eq!(
            mac2,
            MacAddress::from_octets(0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa)
        );
    }

    #[cfg(feature = "qemu-test-export")]
    pub fn test_process_general_query() {
        let mut processor = IgmpProcessor::new(Ipv4Address::new([192, 168, 1, 100]));
        let group = Ipv4Address::new([224, 1, 2, 3]);
        processor.join_group(group).unwrap();
        processor.take_pending_report_entries();

        // Build a general query
        let mut query = [0u8; 8];
        IgmpProcessor::build_message(
            IgmpType::MembershipQuery,
            100, // 10 seconds
            Ipv4Address::ANY,
            &mut query,
        );

        let result =
            processor.process_payload(&test_payload(&query), Ipv4Address::new([192, 168, 1, 1]));
        match result {
            IgmpResult::GeneralQueryReceived { max_resp_time } => {
                assert_eq!(max_resp_time, 100);
            }
            _ => panic!("Expected GeneralQueryReceived"),
        }

        // Group should be in DelayingMember state
        assert_eq!(processor.groups[0].state, GroupState::DelayingMember);
        test_v3_query_malformed_source_length_rejected();
        test_v3_query_with_source_list_sets_delaying_member();
        group_queries_keep_the_interface_report_format();
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn group_queries_keep_the_interface_report_format() {
        use IgmpReportVersion::{V2, V3};
        let local = Ipv4Address::new([192, 0, 2, 7]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let group = Ipv4Address::new([239, 1, 2, 3]);
        for (general, specific, report_type) in [(V2, V3, 0x16), (V3, V2, 0x22)] {
            let mut processor = IgmpProcessor::new(local);
            assert_eq!(
                processor.process_payload(&query_packet(general, Ipv4Address::ANY), router),
                IgmpResult::GeneralQueryReceived { max_resp_time: 1 }
            );
            assert_eq!(
                processor.process_payload(&query_packet(specific, group), router),
                IgmpResult::Ignored
            );
            assert_eq!(processor.report_version(), general);
            processor.join_group(group).unwrap();
            processor.take_pending_report_entries();
            assert_eq!(
                processor.process_payload(&query_packet(specific, group), router),
                IgmpResult::GroupQueryReceived {
                    group,
                    max_resp_time: 1
                }
            );
            processor.update_time(100);
            let reports = processor.take_pending_report_entries();
            assert_eq!(reports.len(), 1);
            let mut packet = [0; 40];
            let len = reports[0]
                .write_ipv4(processor.report_version(), local, &mut packet)
                .unwrap();
            assert_eq!(packet[24], report_type); // after IPv4 + Router Alert
            assert_eq!(packet[len - 4..len], group.octets());
        }
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_report_suppression() {
        use IgmpReportVersion::{V2, V3};
        let group = Ipv4Address::new([224, 1, 2, 3]);
        let router = Ipv4Address::new([192, 168, 1, 1]);
        let peer = Ipv4Address::new([192, 168, 1, 200]);
        // Only a legacy report in legacy mode suppresses the host's reply.
        for (mode, other, reply) in [
            (V2, V2, false),
            (V2, V3, true),
            (V3, V3, true),
            (V3, V2, true),
        ] {
            let mut processor = IgmpProcessor::new(Ipv4Address::new([192, 168, 1, 100]));
            processor.join_group(group).unwrap();
            processor.take_pending_report_entries();
            assert_eq!(
                processor.process_payload(&query_packet(mode, Ipv4Address::ANY), router),
                IgmpResult::GeneralQueryReceived { max_resp_time: 1 }
            );
            assert_eq!(processor.report_version(), mode);
            let mut report = [0; 16];
            let len = match other {
                V2 => IgmpProcessor::build_report(group, &mut report),
                V3 => IgmpProcessor::build_v3_single_record_report(
                    IgmpV3GroupRecordType::ModeIsExclude,
                    group,
                    &[],
                    &mut report,
                ),
            }
            .unwrap();
            assert_eq!(
                processor.process_payload(&test_payload(&report[..len]), peer),
                IgmpResult::ReportReceived { group }
            );
            // Past every possible random delay, before the unsolicited retry.
            processor.update_time(100);
            let reports = processor.take_pending_report_entries();
            if reply {
                assert_eq!(
                    reports,
                    [PendingIgmpReportEntry::new(
                        group,
                        PendingIgmpReportKind::QueryResponseCurrentState
                    )]
                );
            } else {
                assert!(reports.is_empty());
            }
        }
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_join_group_unsolicited_followup() {
        let mut processor = IgmpProcessor::new(Ipv4Address::new([192, 168, 1, 100]));
        let group = Ipv4Address::new([224, 10, 20, 30]);

        processor.join_group(group).unwrap();

        let first = processor.take_pending_report_entries();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].group_addr, group);
        assert_eq!(
            first[0].kind,
            PendingIgmpReportKind::UnsolicitedJoinStateChange
        );
        assert_eq!(
            processor.groups[0].unsolicited_reports_remaining,
            UNSOLICITED_REPORT_COUNT.saturating_sub(1)
        );

        processor.update_time(UNSOLICITED_REPORT_INTERVAL - 1);
        assert!(processor.take_pending_report_entries().is_empty());

        processor.update_time(UNSOLICITED_REPORT_INTERVAL);
        let followup = processor.take_pending_report_entries();
        assert_eq!(followup.len(), 1);
        assert_eq!(followup[0].group_addr, group);
        assert_eq!(
            followup[0].kind,
            PendingIgmpReportKind::UnsolicitedJoinStateChange
        );
        assert_eq!(processor.groups[0].unsolicited_reports_remaining, 0);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_v3_report_minimal_layout_accepted() {
        let mut processor = IgmpProcessor::new(Ipv4Address::new([192, 168, 1, 100]));
        let src = Ipv4Address::new([192, 168, 1, 1]);

        // Minimal IGMPv3 Membership Report with 0 group records.
        let mut report = [0u8; IGMP_HEADER_LEN];
        report[0] = IgmpType::V3MembershipReport as u8;
        // [1] reserved, [4..=5] reserved, [6..=7] num_group_records = 0

        let checksum = compute_igmp_checksum(&report);
        report[2] = (checksum >> 8) as u8;
        report[3] = (checksum & 0xff) as u8;

        assert_eq!(
            processor.process_payload(&test_payload(&report), src),
            IgmpResult::Ignored
        );
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_v3_report_invalid_layout_rejected() {
        let mut processor = IgmpProcessor::new(Ipv4Address::new([192, 168, 1, 100]));
        let src = Ipv4Address::new([192, 168, 1, 1]);

        // Header claims 1 group record but no record bytes follow.
        let mut report = [0u8; IGMP_HEADER_LEN];
        report[0] = IgmpType::V3MembershipReport as u8;
        report[6] = 0;
        report[7] = 1;

        let checksum = compute_igmp_checksum(&report);
        report[2] = (checksum >> 8) as u8;
        report[3] = (checksum & 0xff) as u8;

        assert_eq!(
            processor.process_payload(&test_payload(&report), src),
            IgmpResult::InvalidPacket
        );
        test_v3_report_unknown_record_type_rejected();

        // Walk past a source and an auxiliary word to validate the second
        // record, even though only the first group is returned to the stack.
        let mut report = [
            0x22, 0, 0, 0, 0, 0, 0, 2, 1, 1, 0, 1, 239, 1, 2, 3, 192, 0, 2, 1, 0, 0, 0, 0, 2, 0, 0,
            0, 239, 1, 2, 4,
        ];
        let checksum = compute_igmp_checksum(&report);
        report[2..4].copy_from_slice(&checksum.to_be_bytes());
        assert_eq!(
            processor.process_payload(&test_payload(&report), src),
            IgmpResult::ReportReceived {
                group: Ipv4Address::new([239, 1, 2, 3])
            }
        );
        report[27] = 1; // second record now promises one more source
        report[2..4].fill(0);
        let checksum = compute_igmp_checksum(&report);
        report[2..4].copy_from_slice(&checksum.to_be_bytes());
        assert_eq!(
            processor.process_payload(&test_payload(&report), src),
            IgmpResult::InvalidPacket
        );
    }

    #[cfg(feature = "qemu-test-export")]
    fn test_v3_query_malformed_source_length_rejected() {
        let mut processor = IgmpProcessor::new(Ipv4Address::new([192, 168, 1, 100]));

        // v3 Query header(12 bytes) claims 1 source, but source bytes are missing.
        let mut query = [0u8; 12];
        query[0] = IgmpType::MembershipQuery as u8;
        query[1] = 10;
        query[4] = 224;
        query[5] = 1;
        query[6] = 2;
        query[7] = 3;
        query[10] = 0;
        query[11] = 1;
        let checksum = compute_igmp_checksum(&query);
        query[2] = (checksum >> 8) as u8;
        query[3] = (checksum & 0xff) as u8;

        assert_eq!(
            processor.process_payload(&test_payload(&query), Ipv4Address::new([192, 168, 1, 1]),),
            IgmpResult::InvalidPacket
        );
    }

    #[cfg(feature = "qemu-test-export")]
    fn test_v3_query_with_source_list_sets_delaying_member() {
        let mut processor = IgmpProcessor::new(Ipv4Address::new([192, 168, 1, 100]));
        let group = Ipv4Address::new([224, 1, 2, 3]);

        processor.join_group(group).unwrap();
        processor.take_pending_report_entries();

        // v3 Query with one source => 12 + 4 bytes
        let mut query = [0u8; 16];
        query[0] = IgmpType::MembershipQuery as u8;
        query[1] = 10;
        query[4] = 224;
        query[5] = 1;
        query[6] = 2;
        query[7] = 3;
        query[10] = 0;
        query[11] = 1;
        query[12] = 10;
        query[13] = 0;
        query[14] = 0;
        query[15] = 1;
        let checksum = compute_igmp_checksum(&query);
        query[2] = (checksum >> 8) as u8;
        query[3] = (checksum & 0xff) as u8;

        let result =
            processor.process_payload(&test_payload(&query), Ipv4Address::new([192, 168, 1, 1]));
        assert!(matches!(
            result,
            IgmpResult::GroupQueryReceived {
                group: _,
                max_resp_time: _
            }
        ));
        assert_eq!(processor.groups[0].state, GroupState::DelayingMember);
        assert!(processor.groups[0].timer > 0);
    }

    #[cfg(test)]
    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    pub fn test_build_v3_single_record_report_checksum() {
        let mut report = [0u8; 64];
        let group = Ipv4Address::new([239, 1, 2, 3]);
        let sources = [Ipv4Address::new([10, 0, 0, 1])];

        let len = IgmpProcessor::build_v3_single_record_report(
            IgmpV3GroupRecordType::ModeIsExclude,
            group,
            &sources,
            &mut report,
        )
        .unwrap();

        assert_eq!(report[0], IgmpType::V3MembershipReport as u8);
        assert_eq!(report[6], 0);
        assert_eq!(report[7], 1);
        assert_eq!(
            report[IGMP_HEADER_LEN],
            IgmpV3GroupRecordType::ModeIsExclude as u8
        );
        assert_eq!(compute_igmp_checksum(&report[..len]), 0);
    }

    fn test_v3_report_unknown_record_type_rejected() {
        let mut processor = IgmpProcessor::new(Ipv4Address::new([192, 168, 1, 100]));
        let src = Ipv4Address::new([192, 168, 1, 1]);

        // Header + one group record, but unknown record type 0xff.
        let mut report = [0u8; 16];
        report[0] = IgmpType::V3MembershipReport as u8;
        report[6] = 0;
        report[7] = 1;
        report[8] = 0xff;
        report[9] = 0;
        report[10] = 0;
        report[11] = 0;
        report[12] = 224;
        report[13] = 1;
        report[14] = 2;
        report[15] = 3;

        let checksum = compute_igmp_checksum(&report);
        report[2] = (checksum >> 8) as u8;
        report[3] = (checksum & 0xff) as u8;

        assert_eq!(
            processor.process_payload(&test_payload(&report), src),
            IgmpResult::InvalidPacket
        );
    }
}
