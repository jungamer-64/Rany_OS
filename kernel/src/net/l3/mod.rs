// ============================================================================
// kernel/src/net/l3/mod.rs - L3 — ネットワーク層
// ============================================================================
//! # L3 — ネットワーク層
//!
//! IPv4/IPv6プロトコル処理、ICMP/ICMPv6、IGMP、NDP。

pub(crate) mod delivery;
pub mod icmp;
pub mod icmpv6;
pub mod igmp;
pub mod ipv4;
pub mod ipv6;
pub mod ndp;

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
mod fragment_quota_tests {
    use super::ipv4::{FragmentReassembler, Ipv4Header};
    use super::ipv6::{Ipv6Address, Ipv6FragmentHeader, Ipv6FragmentReassembler};
    use crate::net::l4::test_support::packet_fixture_with_data;
    use crate::net::runtime::context::tests::runtime_fixture;
    use kernel_api::resource::net::PacketPayload;

    fn payload(len: usize) -> PacketPayload {
        PacketPayload::try_single(packet_fixture_with_data(&[0; 20][..len])).unwrap()
    }

    // Two RX owners per fragment. Use only non-initial fragments, so the
    // transport header is unavailable and no flow decision can be made.
    fn split_payload() -> PacketPayload {
        payload(4).try_append(payload(4)).unwrap()
    }

    #[test]
    fn ipv4_fragment_quota_counts_owners_and_recovers_on_expiry() {
        let budget = &runtime_fixture().context().ipv4_fragments;
        let mut rx = FragmentReassembler::new(FragmentReassembler::DEFAULT_MAX_BUFFERS, budget);
        let initial = budget.remaining_for_test();
        let limit = FragmentReassembler::MAX_SLOTS_PER_SOURCE;
        let mut header = Ipv4Header {
            version_ihl: 0x45,
            dscp_ecn: 0,
            total_length: 28u16.to_be_bytes(),
            identification: [0, 0],
            flags_fragment: [0, 0],
            ttl: 64,
            protocol: 6,
            checksum: [0, 0],
            src_addr: [192, 0, 2, 1],
            dst_addr: [192, 0, 2, 2],
        };
        for i in 0..limit / 2 {
            header.set_identification((i % 2) as u16);
            header.set_fragmentation(false, true, 1 + (i / 2) as u16);
            assert!(
                rx.process_fragment(&header, payload(20), split_payload(), 0)
                    .is_none()
            );
        }
        assert_eq!(budget.remaining_for_test(), initial - limit);
        header.set_identification(3);
        assert!(
            rx.process_fragment(&header, payload(20), payload(8), 0)
                .is_none()
        );
        assert_eq!(rx.stats().dropped_limit, 1);
        assert_eq!(rx.active_buffers(), 2);
        header.src_addr[3] = 3;
        assert!(
            rx.process_fragment(&header, payload(20), payload(8), 0)
                .is_none()
        );
        assert_eq!(budget.remaining_for_test(), initial - limit - 1);
        assert!(rx.expire(60_001).is_empty());
        assert_eq!(budget.remaining_for_test(), initial);
        header.src_addr[3] = 1;
        assert!(
            rx.process_fragment(&header, payload(20), payload(8), 60_002)
                .is_none()
        );
        assert_eq!(rx.active_buffers(), 1);
    }

    #[test]
    fn ipv6_fragment_quota_releases_only_the_overflowing_datagram() {
        let budget = &runtime_fixture().context().ipv6_fragments;
        let mut rx =
            Ipv6FragmentReassembler::new(Ipv6FragmentReassembler::DEFAULT_MAX_BUFFERS, budget);
        let initial = budget.remaining_for_test();
        let limit = Ipv6FragmentReassembler::MAX_SLOTS_PER_SOURCE;
        let src = Ipv6Address::parse_text("fe80::5").unwrap();
        let dst = Ipv6Address::parse_text("fe80::6").unwrap();
        let mut header = Ipv6FragmentHeader {
            next_header: 6,
            fragment_offset: 1,
            more_fragments: true,
            identification: 0,
        };
        for i in 0..limit / 2 {
            header.identification = (i % 2) as u32;
            header.fragment_offset = 1 + (i / 2) as u16;
            assert!(
                rx.process_fragment(src, dst, None, &header, split_payload(), 0)
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(budget.remaining_for_test(), initial - limit);
        header.fragment_offset += 1;
        assert!(
            rx.process_fragment(src, dst, None, &header, payload(8), 0)
                .unwrap()
                .is_none()
        );
        assert_eq!(rx.stats().dropped_limit, 1);
        assert_eq!(rx.active_buffers(), 1);
        assert_eq!(budget.remaining_for_test(), initial - limit / 2);
        assert!(
            rx.process_fragment(src, dst, None, &header, payload(8), 0)
                .unwrap()
                .is_none()
        );
        assert_eq!(rx.active_buffers(), 2);
        drop(rx);
        assert_eq!(budget.remaining_for_test(), initial);
    }
}
