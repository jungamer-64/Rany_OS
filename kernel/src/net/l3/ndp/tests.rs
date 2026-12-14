// ============================================================================
// kernel/src/net/l3/ndp/tests.rs - L3 / NDP / テスト
// ============================================================================

use super::*;

#[cfg(test)]
use crate::net::payload::PacketPayloadView;

#[cfg(test)]
fn fixture_payload(bytes: &[u8]) -> kernel_api::resource::net::PacketPayload {
    use crate::net::l4::test_support::packet_fixture_with_data;
    kernel_api::resource::net::PacketPayload::try_single(packet_fixture_with_data(bytes))
        .expect("nonempty NDP fixture")
}

#[cfg(test)]
// RFC 4861 section 4.3: fe80::2 solicits fe80::5054:ff:fe12:3456 at
// ff02::1:ff12:3456. The checksum includes that IPv6 pseudo-header.
const RECEIVED_NS: [u8; 32] = [
    0x87, 0x00, 0x5d, 0xdd, 0x00, 0x00, 0x00, 0x00, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x50, 0x54, 0x00, 0xff, 0xfe, 0x12, 0x34, 0x56, 0x01, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

#[cfg(feature = "qemu-test-export")]
fn payload_bytes(payload: &kernel_api::resource::net::PacketPayload) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec![0u8; payload.total_len()];
    let view = crate::net::payload::PacketPayloadView::new(payload);
    let mut copied = 0usize;
    view.for_each_chunk(|chunk| {
        if copied == out.len() {
            return;
        }
        let take = chunk.len().min(out.len() - copied);
        out[copied..copied + take].copy_from_slice(&chunk[..take]);
        copied += take;
    });
    out.truncate(copied);
    out
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
#[cfg(test)]
fn test_neighbor_cache_basic() {
    let mut cache = NeighborCache::new();
    let ip = Ipv6Address::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

    assert!(cache.is_empty());

    cache.insert(NeighborEntry::new_reachable(ip, mac, 1000));
    assert_eq!(cache.len(), 1);

    let entry = cache.lookup(&ip).unwrap();
    assert_eq!(entry.mac, mac);
    assert_eq!(entry.state, NeighborState::Reachable);

    cache.remove(&ip);
    assert!(cache.is_empty());
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
#[cfg(test)]
fn test_neighbor_cache_update() {
    let mut cache = NeighborCache::new();
    let ip = Ipv6Address::LOOPBACK;

    // Insert incomplete
    cache.insert(NeighborEntry::new_incomplete(ip, 100));
    assert!(!cache.lookup(&ip).unwrap().has_mac());

    // Update to reachable
    let mac = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    cache.insert(NeighborEntry::new_reachable(ip, mac, 200));
    let entry = cache.lookup(&ip).unwrap();
    assert!(entry.has_mac());
    assert_eq!(entry.mac, mac);
    assert_eq!(entry.state, NeighborState::Reachable);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
#[cfg(test)]
fn test_neighbor_cache_expiry() {
    let mut cache = NeighborCache::new();
    let ip = Ipv6Address::LOOPBACK;
    let mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];

    cache.insert(NeighborEntry::new_reachable(ip, mac, 0));
    assert_eq!(cache.lookup(&ip).unwrap().state, NeighborState::Reachable);

    // Expire after reachable timeout
    cache.expire_reachable(REACHABLE_TIME_MS + 1);
    assert_eq!(cache.lookup(&ip).unwrap().state, NeighborState::Stale);

    // Expire after stale timeout
    cache.expire_old(STALE_TIMEOUT_MS + REACHABLE_TIME_MS + 2);
    assert!(cache.is_empty());
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
#[cfg(test)]
pub fn test_parse_slla_option() {
    // Source Link-Layer Address: type=1, len=1 (8 bytes), mac=52:54:00:12:34:56
    let data = [1, 1, 0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    let payload = fixture_payload(&data);
    let options =
        validation::router_options(&PacketPayloadView::new(&payload), 0).expect("complete options");
    assert_eq!(
        options.source_mac,
        Some([0x52, 0x54, 0x00, 0x12, 0x34, 0x56])
    );
    assert!(options.advertised.is_empty());
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
#[cfg(test)]
pub fn test_parse_prefix_info_option() {
    // Prefix Information: type=3, len=4 (32 bytes)
    let mut data = [0u8; 32];
    data[0] = 3; // type
    data[1] = 4; // length (4 * 8 = 32 bytes)
    data[2] = 64; // prefix length
    data[3] = 0xC0; // flags: on-link + autonomous
    data[4] = 0;
    data[5] = 0;
    data[6] = 0x0E;
    data[7] = 0x10; // valid lifetime = 3600
    data[8] = 0;
    data[9] = 0;
    data[10] = 0x07;
    data[11] = 0x08; // preferred lifetime = 1800
    // bytes 12-15: reserved
    // prefix: 2001:db8:: at bytes 16-31
    data[16] = 0x20;
    data[17] = 0x01;
    data[18] = 0x0d;
    data[19] = 0xb8;

    let payload = fixture_payload(&data);
    let options =
        validation::router_options(&PacketPayloadView::new(&payload), 0).expect("complete options");
    assert_eq!(options.advertised.len(), 1);
    match &options.advertised[0] {
        NdpOption::PrefixInfo {
            prefix_len,
            on_link,
            autonomous,
            valid_lifetime,
            preferred_lifetime,
            prefix,
        } => {
            assert_eq!(*prefix_len, 64);
            assert!(*on_link);
            assert!(*autonomous);
            assert_eq!(*valid_lifetime, 3600);
            assert_eq!(*preferred_lifetime, 1800);
            assert_eq!(prefix.as_bytes()[0], 0x20);
            assert_eq!(prefix.as_bytes()[1], 0x01);
        }
        _ => panic!("Expected PrefixInfo"),
    }
}

#[cfg(feature = "qemu-test-export")]
pub(crate) fn verify_message_pool(runtime: crate::net::runtime::NetRuntimeHandle) {
    use crate::net::datapath::mempool::header_pool_alloc_count_in;

    // Reuse the wire-format fixtures before any port workers share this pool.
    let before = header_pool_alloc_count_in(runtime).expect("isolated NDP header pool");
    test_build_ns(runtime);
    assert_eq!(header_pool_alloc_count_in(runtime), Some(before + 1));
    test_build_na(runtime);
    assert_eq!(header_pool_alloc_count_in(runtime), Some(before + 2));
}

#[cfg(feature = "qemu-test-export")]
pub fn test_build_ns(runtime: crate::net::runtime::NetRuntimeHandle) {
    let src = Ipv6Address::new([
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0x00, 0xff, 0xfe, 0x12, 0x34, 0x56,
    ]);
    let target = Ipv6Address::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let dst = target.solicited_node();
    let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

    let msg = NdpProcessor::build_ns(runtime, &src, &dst, &target, &mac).expect("ns");
    let msg = payload_bytes(&msg);
    assert_eq!(
        msg.as_slice(),
        &[
            0x87, 0x00, 0x72, 0x20, 0x00, 0x00, 0x00, 0x00, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01, 0x01, 0x52, 0x54,
            0x00, 0x12, 0x34, 0x56,
        ]
    );
    assert_eq!(msg.len(), 32);
    assert_eq!(msg[0], u8::from(Icmpv6Type::NeighborSolicitation));
    // Target at bytes 8-23
    assert_eq!(&msg[8..24], target.as_bytes());
    // SLLA option at bytes 24-31
    assert_eq!(msg[24], 1); // type
    assert_eq!(msg[25], 1); // length
    assert_eq!(&msg[26..32], &mac);

    // Verify checksum
    let pseudo = ipv6_pseudo_header_checksum(&src, &dst, IpProtocol::Icmpv6, msg.len() as u32);
    let cksum = data_checksum(&msg, pseudo);
    assert_eq!(cksum, 0);
}

#[cfg(feature = "qemu-test-export")]
pub fn test_build_na(runtime: crate::net::runtime::NetRuntimeHandle) {
    let src = Ipv6Address::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let dst = Ipv6Address::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let target = src;
    let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

    let msg = NdpProcessor::build_na(runtime, &src, &dst, &target, &mac, true).expect("na");
    let msg = payload_bytes(&msg);
    assert_eq!(
        msg.as_slice(),
        &[
            0x88, 0x00, 0x93, 0x60, 0x60, 0x00, 0x00, 0x00, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0x52, 0x54,
            0x00, 0x12, 0x34, 0x56,
        ]
    );
    assert_eq!(msg.len(), 32);
    assert_eq!(msg[0], u8::from(Icmpv6Type::NeighborAdvertisement));
    // Flags: Solicited + Override = 0x60
    assert_eq!(msg[4] & 0x60, 0x60);
    // Target at bytes 8-23
    assert_eq!(&msg[8..24], target.as_bytes());

    // Verify checksum
    let pseudo = ipv6_pseudo_header_checksum(&src, &dst, IpProtocol::Icmpv6, msg.len() as u32);
    let cksum = data_checksum(&msg, pseudo);
    assert_eq!(cksum, 0);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
#[cfg(test)]
fn test_multicast_mac() {
    let addr = Ipv6Address::ALL_NODES_LINK_LOCAL;
    let mac = addr.multicast_mac();
    assert_eq!(mac, [0x33, 0x33, 0x00, 0x00, 0x00, 0x01]);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
#[cfg(test)]
fn test_resolve_multicast() {
    let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    let mut processor = NdpProcessor::new(mac, local_addresses(Ipv6Address::LOOPBACK));

    let mcast = Ipv6Address::ALL_NODES_LINK_LOCAL;
    let runtime = crate::net::runtime::context::tests::runtime_fixture();
    let NeighborResolution::Resolved(resolved) =
        processor.resolve_for_send(runtime, mcast, 0).unwrap()
    else {
        panic!("multicast resolves without a solicitation");
    };
    assert_eq!(resolved, [0x33, 0x33, 0x00, 0x00, 0x00, 0x01]);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
#[cfg(test)]
pub fn test_ns_processing() {
    let our_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    let our_ip = Ipv6Address::new([
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0, 0xff, 0xfe, 0x12, 0x34, 0x56,
    ]);
    let mut processor = NdpProcessor::new(our_mac, local_addresses(our_ip));

    let sender_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let sender_ip = Ipv6Address::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let dst = our_ip.solicited_node();

    let message = ValidatedNdp::parse(
        Icmpv6Type::NeighborSolicitation,
        &fixture_payload(&RECEIVED_NS),
        sender_ip,
        dst,
        sender_mac,
        255,
    );
    let result = processor.process(message.expect("valid ND message"), 1000);

    match result {
        NdpResult::SendNeighborAdvertisement {
            dst,
            target,
            our_mac: na_mac,
            solicited,
        } => {
            assert_eq!(dst, sender_ip);
            assert_eq!(target, our_ip);
            assert_eq!(na_mac, our_mac);
            assert!(solicited);
        }
        _ => panic!("Expected SendNeighborAdvertisement"),
    }

    // Sender should be learned in our cache as STALE (RFC 4861)
    let entry = processor.cache().lookup(&sender_ip).unwrap();
    assert_eq!(entry.mac, sender_mac);
    assert_eq!(entry.state, NeighborState::Stale);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
#[cfg(test)]
pub fn test_ndp_spoofing_detection() {
    let our_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    let our_ip = Ipv6Address::new([
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0, 0xff, 0xfe, 0x12, 0x34, 0x56,
    ]);
    let processor = NdpProcessor::new(our_mac, local_addresses(our_ip));

    let sender_ip = Ipv6Address::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let dst = our_ip.solicited_node();

    // Attacker sends NS with SLLA option containing their MAC,
    // but the actual Ethernet source MAC is different (spoofed).
    let actual_eth_mac = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE];

    let message = ValidatedNdp::parse(
        Icmpv6Type::NeighborSolicitation,
        &fixture_payload(&RECEIVED_NS),
        sender_ip,
        dst,
        actual_eth_mac,
        255,
    );

    // Should return Error due to spoofing detection
    assert!(message.is_none());

    // Cache should NOT be updated
    assert!(processor.cache().lookup(&sender_ip).is_none());
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
#[cfg(test)]
pub fn test_na_multicast_target_rejection() {
    let our_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    let our_ip = Ipv6Address::new([
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0, 0xff, 0xfe, 0x12, 0x34, 0x56,
    ]);
    let processor = NdpProcessor::new(our_mac, local_addresses(our_ip));

    let sender_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let sender_ip = Ipv6Address::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);

    // RFC 4861 sections 4.4 and 7.1.2 forbid a multicast Target Address.
    let mcast_target = Ipv6Address::ALL_NODES_LINK_LOCAL;
    let na = [
        0x88, 0x00, 0x2f, 0x46, 0x60, 0x00, 0x00, 0x00, 0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0xaa, 0xbb, 0xcc, 0xdd,
        0xee, 0xff,
    ];

    let message = ValidatedNdp::parse(
        Icmpv6Type::NeighborAdvertisement,
        &fixture_payload(&na),
        sender_ip,
        our_ip,
        sender_mac,
        255,
    );

    // Should return Error
    assert!(message.is_none());

    // Cache should NOT be updated with multicast address
    assert!(processor.cache().lookup(&mcast_target).is_none());
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
#[cfg(test)]
pub fn test_na_discard_unknown_target() {
    let our_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    let our_ip = Ipv6Address::new([
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0, 0xff, 0xfe, 0x12, 0x34, 0x56,
    ]);
    let mut processor = NdpProcessor::new(our_mac, local_addresses(our_ip));

    let sender_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let sender_ip = Ipv6Address::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let target_ip = Ipv6Address::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);

    // RFC 4861 section 7.2.5 discards advertisements without a cache entry.
    let na = [
        0x88, 0x00, 0x2f, 0xc6, 0x60, 0x00, 0x00, 0x00, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0xaa, 0xbb, 0xcc, 0xdd,
        0xee, 0xff,
    ];

    let message = ValidatedNdp::parse(
        Icmpv6Type::NeighborAdvertisement,
        &fixture_payload(&na),
        sender_ip,
        our_ip,
        sender_mac,
        255,
    );
    let result = processor.process(message.expect("valid ND message"), 1000);

    // Should return None because it was discarded
    assert!(matches!(result, NdpResult::None));

    // Cache should NOT have the target
    assert!(processor.cache().lookup(&target_ip).is_none());
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
#[cfg(test)]
pub fn test_ra_processing() {
    let our_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    let our_ip = Ipv6Address::from_eui64(&our_mac);
    let mut processor = NdpProcessor::new(our_mac, local_addresses(our_ip));

    let router_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let router_ip = Ipv6Address::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);

    // Build a simple RA with SLLA option
    let mut ra = alloc::vec![0u8; 16];
    ra[0] = u8::from(Icmpv6Type::RouterAdvertisement);
    ra[4] = 64; // Hop limit
    ra[6..8].copy_from_slice(&1800u16.to_be_bytes());

    // Add SLLA option
    ra.push(1); // type=SourceLinkLayerAddress
    ra.push(1); // len=1
    ra.extend_from_slice(&router_mac);

    let message = ValidatedNdp::parse(
        Icmpv6Type::RouterAdvertisement,
        &fixture_payload(&ra),
        router_ip,
        our_ip,
        router_mac,
        255,
    );
    let result = processor.process(message.expect("valid ND message"), 1000);

    match result {
        NdpResult::RouterAdvertisement {
            router,
            router_lifetime_secs,
            ..
        } => {
            assert_eq!(router, router_ip);
            assert_eq!(router_lifetime_secs, 1800);
        }
        _ => panic!("Expected RouterAdvertisement result"),
    }

    // Router should be in cache as STALE
    let entry = processor
        .cache()
        .lookup(&router_ip)
        .expect("Router should be in cache");
    assert_eq!(entry.mac, router_mac);
    assert_eq!(entry.state, NeighborState::Stale);
}

fn local_addresses(address: Ipv6Address) -> crate::net::l3::ipv6::address_state::Ipv6AddressSet {
    use crate::net::l3::ipv6::address_state::{
        Ipv6AddressSet, LocalAddressState, LocalIpv6Address,
    };
    let mut set = Ipv6AddressSet::default();
    set.entries[0] = Some(LocalIpv6Address {
        address,
        state: LocalAddressState::Preferred,
    });
    set
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
#[cfg(test)]
fn invalid_nd_does_not_produce_an_observation() {
    let local = Ipv6Address::from_eui64(&[2, 0, 0, 0, 0, 1]);
    let mac = [2, 0, 0, 0, 0, 2];
    let peer = Ipv6Address::from_eui64(&mac);
    let parse = |kind, bytes: &[u8], source, destination| {
        ValidatedNdp::parse(kind, &fixture_payload(bytes), source, destination, mac, 255)
    };
    let mut ns = [0; 32];
    ns[0] = Icmpv6Type::NeighborSolicitation.into();
    ns[8..24].copy_from_slice(local.as_bytes());
    assert!(
        parse(
            Icmpv6Type::NeighborSolicitation,
            &ns[..24],
            Ipv6Address::UNSPECIFIED,
            local.solicited_node()
        )
        .is_some()
    );
    assert!(
        parse(
            Icmpv6Type::NeighborSolicitation,
            &ns[..24],
            Ipv6Address::UNSPECIFIED,
            local
        )
        .is_none()
    );
    ns[24..32].copy_from_slice(&[1, 1, 2, 0, 0, 0, 0, 2]);
    assert!(
        parse(
            Icmpv6Type::NeighborSolicitation,
            &ns,
            Ipv6Address::UNSPECIFIED,
            local.solicited_node()
        )
        .is_none()
    );
    ns[1] = 1;
    assert!(parse(Icmpv6Type::NeighborSolicitation, &ns, peer, local).is_none());

    let mut na = [0; 24];
    na[0] = Icmpv6Type::NeighborAdvertisement.into();
    na[4] = 0x40;
    na[8..24].copy_from_slice(peer.as_bytes());
    assert!(
        parse(
            Icmpv6Type::NeighborAdvertisement,
            &na,
            peer,
            Ipv6Address::ALL_NODES_LINK_LOCAL
        )
        .is_none()
    );

    let mut ra = [0; 32];
    ra[0] = Icmpv6Type::RouterAdvertisement.into();
    ra[16..24].copy_from_slice(&[1, 1, 2, 0, 0, 0, 0, 2]);
    let all_nodes = Ipv6Address::ALL_NODES_LINK_LOCAL;
    assert!(parse(Icmpv6Type::RouterAdvertisement, &ra[..24], peer, all_nodes).is_some());
    assert!(parse(Icmpv6Type::RouterAdvertisement, &ra[..25], peer, all_nodes).is_none());
    assert!(parse(Icmpv6Type::RouterAdvertisement, &ra, peer, all_nodes).is_none());
    ra[24..26].copy_from_slice(&[99, 2]);
    assert!(parse(Icmpv6Type::RouterAdvertisement, &ra, peer, all_nodes).is_none());
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
#[cfg(test)]
fn ndp_peer_updates_respect_accepted_mapping_and_reachability() {
    let mac = [2, 0, 0, 0, 0, 1];
    let next_mac = [2, 0, 0, 0, 0, 2];
    let ip = Ipv6Address::from_eui64(&mac);
    let mut ingress = NeighborCache::new();
    let mut peer = NeighborCache::new();
    ingress.insert(NeighborEntry::new_reachable(ip, mac, 0));
    peer.insert(NeighborEntry::new_reachable(ip, mac, 0));

    let demotion = ingress
        .observe_advertisement(&ip, Some(next_mac), true, false, 10)
        .expect("reachability change");
    assert!(demotion.learned_mac().is_none());
    assert!(!peer.apply_peer_update(&ip, demotion, 10));
    for cache in [&ingress, &peer] {
        let entry = cache.lookup(&ip).expect("retained entry");
        assert_eq!(entry.mac, mac);
        assert_eq!(entry.state, NeighborState::Stale);
    }
    assert!(
        ingress
            .observe_advertisement(&ip, Some(next_mac), false, false, 11)
            .is_none()
    );

    let change = ingress
        .observe_advertisement(&ip, Some(next_mac), false, true, 20)
        .expect("accepted replacement");
    assert_eq!(change.learned_mac(), Some(next_mac));
    assert!(peer.apply_peer_update(&ip, change, 20));
    assert_eq!(peer.lookup(&ip).unwrap().state, NeighborState::Stale);

    let confirmed = ingress
        .observe_advertisement(&ip, None, true, false, 30)
        .expect("confirmation without a new address");
    assert_eq!(confirmed.learned_mac(), Some(next_mac));
    assert!(peer.apply_peer_update(&ip, confirmed, 30));
    assert_eq!(peer.lookup(&ip).unwrap().state, NeighborState::Reachable);

    ingress.insert(NeighborEntry::new_incomplete(ip, 40));
    assert!(
        ingress
            .observe_advertisement(&ip, None, true, true, 41)
            .is_none()
    );
    let resolved = ingress
        .observe_advertisement(&ip, Some(mac), false, false, 42)
        .expect("incomplete entry accepts the address irrespective of Override");
    assert_eq!(resolved.learned_mac(), Some(mac));
    assert_eq!(ingress.lookup(&ip).unwrap().state, NeighborState::Stale);
    assert!(!peer.apply_peer_update(&ip, resolved, 42));
    assert_eq!(peer.lookup(&ip).unwrap().mac, next_mac);
    assert_eq!(peer.lookup(&ip).unwrap().state, NeighborState::Stale);
}
