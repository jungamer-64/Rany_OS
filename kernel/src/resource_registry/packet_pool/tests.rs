// ============================================================================
// kernel/src/net/datapath/mempool/tests.rs - データパス / メモリプール / テスト
// ============================================================================

use super::*;

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn rx_geometry_holds_headroom_driver_header_and_an_mtu_frame() {
    let geometry = PacketPoolGeometry::rx(1500, 8).expect("standard MTU geometry");
    assert!(
        geometry.slot_bytes()
            >= DEFAULT_PACKET_HEADROOM + RX_DEVICE_HEADER_ALLOWANCE + RX_LINK_HEADER_BYTES + 1500
    );
    assert_eq!(geometry.slot_bytes() % SLOT_ALIGN, 0);

    let jumbo = PacketPoolGeometry::rx(9000, 8).expect("jumbo MTU geometry");
    assert!(jumbo.slot_bytes() >= 9000);
    assert!(jumbo.slots_per_chunk() >= 1);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn rx_geometry_rejects_an_empty_pool() {
    assert_eq!(PacketPoolGeometry::rx(1500, 0), None);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn rx_chunk_requests_cover_only_the_declared_slots() {
    let rx = |slots| PacketPoolGeometry::rx(1500, slots).unwrap();
    assert!(rx(1).chunk_bytes().eq([1728]));
    assert!(rx(37).chunk_bytes().eq([37 * 1728]));
    assert!(rx(38).chunk_bytes().eq([37 * 1728, 1728]));

    let mut chunks = rx(2304).chunk_bytes();
    assert_eq!(chunks.len(), 63);
    assert!(chunks.by_ref().take(62).all(|bytes| bytes == 37 * 1728));
    assert_eq!(chunks.next(), Some(10 * 1728));
    assert_eq!(chunks.next(), None);

    let large = PacketPoolGeometry::rx(65_536, 2).unwrap();
    assert!(large.slot_bytes() > POOL_CHUNK_BYTES);
    assert!(large.chunk_bytes().eq([large.slot_bytes(); 2]));
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn header_slots_hold_every_generated_frame_header() {
    // Ethernet, IPv6 and its fragment header are the longest generated header.
    assert!(PacketPoolGeometry::HEADERS.slot_bytes() >= 14 + 40 + 8);
    assert!(PacketPoolGeometry::FRAMES.slot_bytes() > PacketPoolGeometry::HEADERS.slot_bytes());
}
