use crate::net::runtime::device::tx::{TxObservation, TxReceipt};
use crate::net::runtime::device::{
    TxAdmissionCause, TxBody, TxFrame, list_port_infos_in, port_max_tx_segments_in,
    transmit_frame_in,
};
use crate::net::runtime::manager::{NetIfId, is_interface_operational_in};
use crate::net::runtime::{NetRuntimeHandle, default_runtime};
use crate::task::{TimeoutResult, with_timeout};
use alloc::vec::Vec;
use kernel_api::resource::net::PacketPayload;
use kernel_api::service::netdev::{NetDeviceInfo, NetTxMeta};
use log::info;

#[path = "generated/network_case_table.rs"]
mod network_case_table;

use network_case_table::NETWORK_RUNTIME_CASES;

enum NetworkRuntimeCase {
    Sync(fn() -> bool),
    Async(
        fn() -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = bool> + Send>>,
    ),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkRuntimeSuiteSummary {
    pub passed: u32,
    pub failed: u32,
    pub blocked: u32,
}

impl NetworkRuntimeSuiteSummary {
    pub const fn new() -> Self {
        Self {
            passed: 0,
            failed: 0,
            blocked: 0,
        }
    }

    pub const fn is_success(&self) -> bool {
        self.failed == 0 && self.blocked == 0
    }

    // Never issue a hardware probe without isolation. This records the
    // unexecuted case separately from the mandatory net.iommu_active check.
    fn admit_virtio(&mut self, iommu_active: bool) -> bool {
        if !iommu_active {
            self.blocked += 1;
        }
        iommu_active
    }

    fn outcome(&self) -> &'static str {
        if self.is_success() {
            "pass"
        } else if self.failed != 0 {
            "fail"
        } else {
            "blocked"
        }
    }
}

#[cfg(test)]
#[test]
fn virtio_prerequisite_blocks_only_the_unexecuted_probe() {
    let mut summary = NetworkRuntimeSuiteSummary::new();
    assert!(summary.admit_virtio(true));
    assert_eq!(summary.outcome(), "pass");
    assert!(!summary.admit_virtio(false));
    assert_eq!((summary.passed, summary.failed, summary.blocked), (0, 0, 1));
    assert!(!summary.is_success());
    assert_eq!(summary.outcome(), "blocked");
    summary.failed += 1;
    assert_eq!(summary.outcome(), "fail");
}

#[inline]
fn str_eq(a: &str, b: &str) -> bool {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    if a_bytes.len() != b_bytes.len() {
        return false;
    }

    let mut i = 0usize;
    // LOOP_PROOF: mode=condition; reason=Loop termination is governed by the while condition and exits when it becomes false.;
    while i < a_bytes.len() {
        if a_bytes[i] != b_bytes[i] {
            return false;
        }
        i += 1;
    }

    true
}

const VIRTIO_DMA_ROUNDTRIP_CASE: &str = "net.runtime.virtio_dma_roundtrip";
const VIRTIO_TX_RECOVERY_CASE: &str = "net.runtime.virtio_tx_admission_recovery";

const ARP_FRAME_LEN: usize = 60;
const ARP_DATA_LEN: usize = 42;

fn virtio_arp_frame(mac: [u8; 6]) -> [u8; ARP_FRAME_LEN] {
    let mut frame = [0; ARP_FRAME_LEN];
    frame[0..6].fill(0xff);
    frame[6..12].copy_from_slice(&mac);
    frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    frame[14..16].copy_from_slice(&1u16.to_be_bytes());
    frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&1u16.to_be_bytes());
    frame[22..28].copy_from_slice(&mac);
    frame[28..32].copy_from_slice(&[10, 0, 2, 15]);
    frame[32..38].fill(0);
    frame[38..42].copy_from_slice(&[10, 0, 2, 2]);
    frame
}

fn build_virtio_arp_probe(frame: &[u8; ARP_FRAME_LEN], count: usize) -> Option<PacketPayload> {
    let pads = count.checked_sub(1)?;
    let first_len = frame.len().checked_sub(pads)?;
    if first_len < ARP_DATA_LEN {
        return None;
    }

    // Exactly the same valid Ethernet frame for every count. Only the
    // descriptor layout changes: split off one byte of existing padding
    // per additional segment.
    let mut segments = Vec::new();
    segments.try_reserve_exact(count).ok()?;
    for data in core::iter::once(&frame[..first_len]).chain(frame[first_len..].chunks(1)) {
        let mut packet = crate::net::datapath::mempool::alloc_packet()?;
        packet.try_resize(data.len()).ok()?;
        packet.data_mut().copy_from_slice(data);
        segments.push(packet);
    }
    PacketPayload::try_from_segments(segments).ok()
}

async fn discover_virtio_port(runtime: NetRuntimeHandle) -> Option<(NetDeviceInfo, NetIfId)> {
    let discovery = async {
        // LOOP_PROOF: mode=event; reason=Port discovery waits on a real timer between publication observations, under the enclosing startup deadline.;
        loop {
            if let Some(port) = list_port_infos_in(runtime).into_iter().find_map(|info| {
                let if_id = NetIfId(info.if_id?);
                (info.driver_name == "virtio-net" && is_interface_operational_in(runtime, if_id))
                    .then_some((info, if_id))
            }) {
                return Ok::<_, kernel_api::service::time::TimerError>(port);
            }
            crate::task::sleep_ms(10).await?;
        }
    };
    match with_timeout(discovery, 30_000).await {
        TimeoutResult::Completed(Ok(port)) => Some(port),
        cause => {
            info!("[kernel-test][net] VirtIO port discovery failed: {cause:?}");
            None
        }
    }
}

async fn run_virtio_dma_roundtrip() -> bool {
    let runtime = default_runtime();
    let Some((info, if_id)) = discover_virtio_port(runtime).await else {
        return false;
    };
    if info.max_tx_segments.get() <= 1 {
        info!("[kernel-test][net] VirtIO port has no scatter/gather admission");
        return false;
    }
    let Some(before) = crate::net::runtime::device::port_stats_in(runtime, info.port_id) else {
        return false;
    };
    let Some(payload) = build_virtio_arp_probe(&virtio_arp_frame(*info.mac.as_bytes()), 1) else {
        info!("[kernel-test][net] VirtIO probe packet allocation failed");
        return false;
    };
    let Some(tx_before) = crate::net::runtime::device::port_tx_stats_in(runtime, if_id) else {
        return false;
    };
    if transmit_frame_in(
        runtime,
        if_id,
        TxFrame::whole(payload),
        NetTxMeta::default(),
    )
    .is_err()
    {
        info!("[kernel-test][net] VirtIO probe TX admission rejected");
        return false;
    }
    // The port's lease is released only by the driver's completion of the
    // hardware used entry; its outcome is counted on the port.
    let completed = async {
        // LOOP_PROOF: mode=event; reason=The completion observation waits on a real timer until the port counts an outcome or the enclosing deadline ends the operation.;
        loop {
            let Some(stats) = crate::net::runtime::device::port_tx_stats_in(runtime, if_id) else {
                return Ok::<_, kernel_api::service::time::TimerError>(false);
            };
            if stats.transmitted > tx_before.transmitted {
                return Ok(true);
            }
            if stats.not_transmitted > tx_before.not_transmitted
                || stats.outcome_unknown > tx_before.outcome_unknown
                || stats.driver_rejected > tx_before.driver_rejected
            {
                return Ok(false);
            }
            crate::task::sleep_ms(10).await?;
        }
    };
    match with_timeout(completed, 10_000).await {
        TimeoutResult::Completed(Ok(true)) => {}
        cause => {
            info!(
                "[kernel-test][net] VirtIO TX completion failed: {cause:?}; before={before:?} after={:?}",
                crate::net::runtime::device::port_stats_in(runtime, info.port_id)
            );
            return false;
        }
    }
    let received = async {
        // LOOP_PROOF: mode=event; reason=The receive observation waits on a real timer until the selected port reports the response or the enclosing deadline ends the operation.;
        loop {
            let Some(after) = crate::net::runtime::device::port_stats_in(runtime, info.port_id)
            else {
                return Ok::<_, kernel_api::service::time::TimerError>(false);
            };
            if after.tx_packets > before.tx_packets && after.rx_packets > before.rx_packets {
                return Ok(true);
            }
            crate::task::sleep_ms(10).await?;
        }
    };
    match with_timeout(received, 10_000).await {
        TimeoutResult::Completed(Ok(true)) => true,
        cause => {
            info!("[kernel-test][net] VirtIO response failed: {cause:?}");
            false
        }
    }
}

fn check_virtio_rejected_tx(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    wire: &[u8; ARP_FRAME_LEN],
    limit: usize,
) -> Result<(), &'static str> {
    let over_limit = limit.checked_add(1).ok_or("invalid TX segment limit")?;
    let payload =
        build_virtio_arp_probe(wire, over_limit).ok_or("rejected TX packet allocation")?;
    // The original backing and window of every segment must be returned, not
    // merely copies of the bytes. No borrowed pointer is used for access.
    let mut original = Vec::new();
    original
        .try_reserve_exact(over_limit)
        .map_err(|_| "TX segment snapshot allocation")?;
    original.extend(
        payload
            .segments()
            .iter()
            .map(|packet| (packet.as_ptr(), packet.len())),
    );
    let (receipt, reporter) = TxReceipt::reserve().map_err(|_| "TX receipt allocation")?;
    let rejected = transmit_frame_in(
        runtime,
        if_id,
        TxFrame::whole(payload).observe_completion(reporter),
        NetTxMeta::default(),
    )
    .err()
    .ok_or("over-limit frame admitted")?;
    if rejected.cause() != TxAdmissionCause::TooManySegments
        || receipt.observe() != TxObservation::Pending
    {
        return Err("over-limit frame did not return a pending owned TX");
    }

    let (header, TxBody::Owned(returned)) = rejected.into_frame().into_parts() else {
        return Err("rejected TX did not preserve owned payload");
    };
    // Consuming the returned frame must release its reporter. The returned
    // payload itself still owns all of the original data.
    if header.is_some()
        || receipt.observe() != TxObservation::Unconfirmed
        || returned.total_len() != wire.len()
        || !returned
            .segments()
            .iter()
            .map(|packet| (packet.as_ptr(), packet.len()))
            .eq(original)
        || !returned
            .segments()
            .iter()
            .flat_map(|packet| packet.data())
            .eq(wire)
    {
        return Err("rejected TX changed its payload or did not cancel its receipt");
    }
    Ok(())
}

async fn run_virtio_tx_admission_recovery() -> bool {
    let runtime = default_runtime();
    let Some((info, if_id)) = discover_virtio_port(runtime).await else {
        return false;
    };
    let Some(limit) = port_max_tx_segments_in(runtime, if_id).filter(|limit| *limit > 1) else {
        info!("[kernel-test][net] VirtIO port has no scatter/gather admission");
        return false;
    };

    let wire = virtio_arp_frame(*info.mac.as_bytes());
    if let Err(cause) = check_virtio_rejected_tx(runtime, if_id, &wire, limit) {
        info!("[kernel-test][net] VirtIO TX admission check failed: {cause}");
        return false;
    }

    // Exercise two flow hashes; if QEMU negotiates only one hardware queue
    // both share it. Completion must come from each frame's own DMA receipt,
    // not a counter that background traffic can satisfy.
    let mut receipts = arrayvec::ArrayVec::<TxReceipt, 2>::new();
    for flow in [0, 1] {
        let Some(payload) = build_virtio_arp_probe(&wire, limit) else {
            info!("[kernel-test][net] VirtIO legal SG packet allocation failed");
            return false;
        };
        let Ok((receipt, reporter)) = TxReceipt::reserve() else {
            info!("[kernel-test][net] VirtIO legal SG receipt allocation failed");
            return false;
        };
        let frame = TxFrame::whole(payload)
            .in_flow(flow)
            .observe_completion(reporter);
        if let Err(error) = transmit_frame_in(runtime, if_id, frame, NetTxMeta::default()) {
            info!(
                "[kernel-test][net] VirtIO legal SG frame {flow} rejected: {:?}",
                error.cause()
            );
            return false;
        }
        receipts.push(receipt);
    }

    let completed = async {
        // LOOP_PROOF: mode=event; reason=Wait for both specific completions with a timer between observations until an outcome or the enclosing deadline.;
        loop {
            let outcomes = [receipts[0].observe(), receipts[1].observe()];
            if outcomes.contains(&TxObservation::Unconfirmed) {
                return Ok::<_, kernel_api::service::time::TimerError>(false);
            }
            if outcomes
                .iter()
                .all(|outcome| matches!(outcome, TxObservation::Transmitted { .. }))
            {
                return Ok(true);
            }
            crate::task::sleep_ms(10).await?;
        }
    };
    match with_timeout(completed, 10_000).await {
        TimeoutResult::Completed(Ok(true)) => true,
        cause => {
            info!(
                "[kernel-test][net] VirtIO legal SG TX completion failed: {cause:?}; outcomes={:?}",
                [receipts[0].observe(), receipts[1].observe()]
            );
            false
        }
    }
}

pub async fn run_network_runtime_suite(case_filter: Option<&str>) -> NetworkRuntimeSuiteSummary {
    info!(target: "init", "[kernel-test][net] start");
    crate::io::iommu::api::reset_map_unmap_counts();

    let mut summary = NetworkRuntimeSuiteSummary::new();
    let mut selected_any = false;

    for id in [VIRTIO_DMA_ROUNDTRIP_CASE, VIRTIO_TX_RECOVERY_CASE] {
        if case_filter.is_some_and(|filter| !str_eq(filter, id)) {
            continue;
        }
        selected_any = true;
        if !summary.admit_virtio(crate::io::iommu::api::is_iommu_enabled()) {
            info!(target: "init", "[kernel-test][net] case {id} blocked (IOMMU inactive)");
            continue;
        }
        let passed = match id {
            VIRTIO_DMA_ROUNDTRIP_CASE => run_virtio_dma_roundtrip().await,
            VIRTIO_TX_RECOVERY_CASE => run_virtio_tx_admission_recovery().await,
            _ => unreachable!(),
        };
        if passed {
            summary.passed += 1;
            info!(target: "init", "[kernel-test][net] case {id} ok");
        } else {
            summary.failed += 1;
            info!(target: "init", "[kernel-test][net] case {id} fail");
        }
    }

    for (id, run_case) in NETWORK_RUNTIME_CASES {
        if let Some(filter) = case_filter {
            if !str_eq(id, filter) {
                continue;
            }
        }

        selected_any = true;
        let passed = match run_case {
            NetworkRuntimeCase::Sync(run) => run(),
            NetworkRuntimeCase::Async(run) => run().await,
        };
        if passed {
            summary.passed += 1;
            info!(target: "init", "[kernel-test][net] case {id} ok");
        } else {
            summary.failed += 1;
            info!(target: "init", "[kernel-test][net] case {id} fail");
        }
    }

    if !selected_any {
        let not_found_id = case_filter.unwrap_or("network.case_selection");
        summary.failed = 1;
        info!(
            target: "init",
            "[kernel-test][net] case {not_found_id} fail (no matching case)"
        );
    }

    if selected_any && !crate::io::iommu::api::is_iommu_enabled() {
        summary.failed += 1;
        info!(
            target: "init",
            "[kernel-test][net] case net.iommu_active fail"
        );
    }

    info!(
        target: "init",
        "[kernel-test][net] summary pass={} fail={} blocked={}",
        summary.passed,
        summary.failed,
        summary.blocked
    );
    info!(
        target: "init",
        "[kernel-test][net] result {}",
        summary.outcome()
    );

    summary
}
