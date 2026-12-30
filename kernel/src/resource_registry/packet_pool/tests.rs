// ============================================================================
// kernel/src/resource_registry/packet_pool/tests.rs - データパス / メモリプール / テスト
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

#[cfg_attr(any(feature = "std", target_os = "linux"), test)]
#[cfg_attr(not(any(feature = "std", target_os = "linux")), test_case)]
fn last_window_returns_the_slot_even_after_owner_shutdown() {
    use kernel_api::resource::net::{PacketByteCount, PacketFront};
    let geometry = PacketPoolGeometry::rx(1500, 1).unwrap();
    let topology = topology();
    let pool = PacketPool::new(1, geometry, &topology).unwrap();
    assert_eq!(
        pool.alloc(geometry.slot_bytes() + 1).unwrap_err(),
        MempoolError::InvalidHeadroom
    );
    let mut packet = pool.alloc(0).unwrap();
    packet.try_resize(8).unwrap();
    packet.data_mut().copy_from_slice(b"retained");
    let PacketFront::Prefix { front, remainder } = packet
        .try_take_front(PacketByteCount::new(3).unwrap())
        .unwrap()
    else {
        panic!("split")
    };
    drop(front);
    assert_eq!(pool.alloc(0).unwrap_err(), MempoolError::OutOfBuffers);
    let region = remainder.into_dma_region().unwrap();
    assert_eq!(pool.alloc(0).unwrap_err(), MempoolError::OutOfBuffers);
    drop(region);
    let mut last = pool.alloc(0).unwrap();
    last.try_resize(1).unwrap();
    last.data_mut()[0] = 42;
    let owner = Arc::downgrade(&pool.shared);
    drop(pool);
    assert_eq!(last.data(), &[42]);
    assert!(owner.upgrade().is_some());
    drop(last);
    assert!(owner.upgrade().is_none());
}

fn topology() -> Arc<crate::cpu::CpuSnapshot> {
    crate::cpu::CpuRuntime::bootstrap(
        crate::cpu::LocatedCpu::resolve(
            crate::cpu::FirmwareCpuIdentity {
                uid: None,
                apic_id: crate::cpu::ApicId::new(0),
                proximity_domain: None,
                eject: crate::cpu::CpuEjectCapability::Fixed,
            },
            &crate::mm::numa::placement::NumaPlacement::try_new(&[], &[], |_, _| Some(10)).unwrap(),
        )
        .unwrap(),
        None,
    )
    .expect("bootstrap CPU topology")
    .snapshot()
}

#[cfg_attr(any(feature = "std", target_os = "linux"), test)]
#[cfg_attr(not(any(feature = "std", target_os = "linux")), test_case)]
fn full_tx_queue_returns_the_original_frame_for_retry() {
    use crate::resource_registry::tx::{
        NetPortTx, TX_LEASE_CAPACITY, TxAdmissionCause, TxFrame, TxObservation, TxReceipt,
        TxSubmissionOutcome,
    };
    use kernel_api::resource::net::PacketPayload;
    use kernel_api::service::netdev::NetTxMeta;

    let geometry = PacketPoolGeometry {
        slot_bytes: SLOT_ALIGN,
        slots: TX_LEASE_CAPACITY + 1,
    };
    let pool = PacketPool::new(1, geometry, &topology()).unwrap();
    let frame = |byte| {
        let mut packet = pool.alloc(0).unwrap();
        packet.try_resize(1).unwrap();
        packet.data_mut()[0] = byte;
        TxFrame::whole(PacketPayload::try_single(packet).unwrap())
    };
    let tx = NetPortTx::new(1, 1, None).unwrap();
    for _ in 0..TX_LEASE_CAPACITY {
        assert!(tx.admit(frame(1), NetTxMeta::default()).is_ok());
    }
    let (receipt, reporter) = TxReceipt::reserve().unwrap();
    let rejected = tx
        .admit(frame(2).observe_completion(reporter), NetTxMeta::default())
        .expect_err("every TX slot is leased");
    assert_eq!(rejected.cause(), TxAdmissionCause::QueueFull);
    assert_eq!(receipt.observe(), TxObservation::Pending);
    assert_eq!(pool.alloc(0).unwrap_err(), MempoolError::OutOfBuffers);

    let mut retried = false;
    let mut reject = |offer: kernel_api::service::netdev::TxPacketSubmission<'_>, _: NetTxMeta| {
        let bytes = offer.chunks().next().unwrap();
        if bytes == [2] {
            assert!(!retried);
            retried = true;
        } else {
            assert_eq!(bytes, &[1]);
        }
        TxSubmissionOutcome::Rejected
    };
    let first_batch = tx.submit_batch(0, &mut reject);
    assert!(first_batch > 0);
    assert!(pool.alloc(0).is_ok());
    assert!(
        tx.admit(rejected.into_frame(), NetTxMeta::default())
            .is_ok()
    );
    for _ in 0..TX_LEASE_CAPACITY {
        if tx.submit_batch(0, &mut reject) == 0 {
            break;
        }
    }
    assert!(retried);
    assert_eq!(receipt.observe(), TxObservation::Unconfirmed);
    assert_eq!(tx.stats().driver_rejected, (TX_LEASE_CAPACITY + 1) as u64);
}
