// ============================================================================
// src/test/benchmark.rs - Performance Benchmarks
// ============================================================================

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use arrayvec::ArrayVec;
use core::future::poll_fn;
use core::ops::Range;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Poll, Waker};
use kernel_api::resource::net::{PacketByteCount, PacketPayload};
use kernel_api::service::netdev::{
    MacAddress as PortMacAddress, NETDEV_FLAG_ADMIN_UP, NETDEV_FLAG_HEALTHY,
    NETDEV_FLAG_INTERRUPT_MODERATION, NETDEV_FLAG_LINK_UP, NetDeviceInfo, NetDevicePort,
    NetDriverEvent, NetPortId, NetPortRegistration, NetPortRuntimeHandle, NetPortStats,
    NetRxFrameLayout, NetRxMeta, NetTxMeta, PrimaryPortPolicy, ReceivedPacket, TxDeviceOutcome,
    TxPacketSubmission,
};

use crate::net::l3::ipv4::Ipv4Address;
use crate::net::l4::EndpointAddr;
use crate::net::l4::tcp::TcpConnection;
use crate::net::l4::tcp::segment::{TcpSegmentBuilder, send_tcp_segment_payload_in};
use crate::net::l4::udp::UdpEndpoint;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::manager::NetIfId;
use crate::net::types::InterfaceScope;
use crate::sync::PoisonLock;

const NETWORK_PATH_ITERATIONS: usize = 128;
const NETWORK_PATH_REPETITIONS: usize = 5;
const NETWORK_PATH_MAX_BURST: usize = 32;
const RX_SAMPLE_TIMEOUT_MS: u64 = 1000;
const TX_COMPLETION_TIMEOUT_MS: u64 = 5_000;
const ETHERNET_HEADER_LEN: usize = 14;
const IPV4_HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;

#[derive(Clone, Copy)]
struct NetworkPathCounters {
    pool: crate::resource_registry::packet_pool::MempoolStats,
    heap_allocations: u64,
    drops: u64,
}

impl NetworkPathCounters {
    fn snapshot(
        runtime: NetRuntimeHandle,
        pool: crate::resource_registry::packet_pool::MempoolStats,
    ) -> Self {
        Self {
            pool,
            heap_allocations: crate::profiler::profiler()
                .memory
                .stats()
                .kernel_heap_allocations,
            drops: crate::net::obs::observability_in(runtime)
                .counters()
                .drops
                .load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone, Copy)]
struct NetworkWorkload {
    payload_len: usize,
    burst: usize,
}

impl NetworkWorkload {
    fn report(
        self,
        path: &'static str,
        repetition: usize,
        mut cycles: ArrayVec<u64, NETWORK_PATH_ITERATIONS>,
        before: NetworkPathCounters,
        after: NetworkPathCounters,
        verified: bool,
    ) {
        let iterations = cycles.len() * self.burst;
        let total_cycles: u64 = cycles.iter().sum();
        let payload_bytes = self.payload_len * iterations;
        let bytes_per_million_cycles = (payload_bytes as u64 * 1_000_000)
            .checked_div(total_cycles)
            .unwrap_or(0);
        cycles.sort_unstable();
        let percentile = |p: usize| {
            let rank = (cycles.len() * p).div_ceil(100);
            rank.checked_sub(1).map_or(0, |index| cycles[index])
        };
        log::info!(
            "  Zero-copy path record: path={path} payload={} burst={} repetition={repetition} iterations={iterations} backing_identity_preserved={verified} pool_capacity_delta={} packet_pool_lease_delta={} kernel_heap_allocation_delta={} drops={} bytes={payload_bytes} cycles={total_cycles} average_cycles={} p50_batch_cycles={} p99_batch_cycles={} bytes_per_1000000_cycles={bytes_per_million_cycles}",
            self.payload_len,
            self.burst,
            after
                .pool
                .total_buffers
                .saturating_sub(before.pool.total_buffers),
            after
                .pool
                .alloc_count
                .saturating_sub(before.pool.alloc_count),
            after
                .heap_allocations
                .saturating_sub(before.heap_allocations),
            after.drops.saturating_sub(before.drops),
            total_cycles.checked_div(iterations as u64).unwrap_or(0),
            percentile(50),
            percentile(99),
        );
    }
}

struct BenchmarkPortState {
    runtime: PoisonLock<Option<NetPortRuntimeHandle>>,
    pending_rx: PoisonLock<Option<ReceivedPacket>>,
    interrupt_rx_packets: AtomicU64,
    measured_tx_packets: AtomicU64,
    measured_tx_bytes: AtomicU64,
    background_tx_packets: AtomicU64,
    expected_tx_payloads: PoisonLock<VecDeque<Range<u64>>>,
    tx_identity_mismatches: AtomicU64,
    tx_invalid_frames: AtomicU64,
    tx_completion: PoisonLock<Option<(u64, Waker)>>,
}

impl BenchmarkPortState {
    fn new() -> Self {
        Self {
            runtime: PoisonLock::new(None),
            pending_rx: PoisonLock::new(None),
            interrupt_rx_packets: AtomicU64::new(0),
            measured_tx_packets: AtomicU64::new(0),
            measured_tx_bytes: AtomicU64::new(0),
            background_tx_packets: AtomicU64::new(0),
            expected_tx_payloads: PoisonLock::new(VecDeque::with_capacity(NETWORK_PATH_MAX_BURST)),
            tx_identity_mismatches: AtomicU64::new(0),
            tx_invalid_frames: AtomicU64::new(0),
            tx_completion: PoisonLock::new(None),
        }
    }

    fn runtime(&self) -> Result<NetPortRuntimeHandle, &'static str> {
        self.runtime
            .lock()
            .map_err(|_| "benchmark port runtime lock poisoned")?
            .ok_or("benchmark port runtime is not installed")
    }

    fn prepare_rx_frame(
        &self,
        runtime: NetPortRuntimeHandle,
        frame: &[u8],
    ) -> Result<(u64, ReceivedPacket), &'static str> {
        let frame_len = PacketByteCount::new(frame.len()).ok_or("empty benchmark RX frame")?;
        let layout = NetRxFrameLayout::whole_payload(frame_len)
            .ok_or("invalid benchmark RX frame layout")?;
        let buffer = runtime
            .lease_rx_buffer()
            .ok_or("benchmark port could not lease an RX buffer")?;
        let region = buffer.writable_region();
        if frame.len() > region.len().get() {
            return Err("benchmark RX frame exceeds DMA region");
        }
        // SAFETY: the runtime lease grants this benchmark driver exclusive
        // write authority over the advertised region until completion.
        unsafe {
            core::ptr::copy_nonoverlapping(
                frame.as_ptr(),
                region.cpu_ptr().cast_mut(),
                frame.len(),
            );
        }
        let device_addr = region.physical_address().as_u64();
        // SAFETY: this CPU-only benchmark initialized exactly the validated
        // frame prefix above. No device was given the lease or can write it.
        let received = unsafe { buffer.complete(NetRxMeta::new(0, layout, 0)) }
            .map_err(|_| "benchmark RX completion layout is invalid")?;
        Ok((device_addr, received))
    }

    fn submit_rx_frame(&self, frame: &[u8]) -> Result<u64, &'static str> {
        let runtime = self.runtime()?;
        let (address, packet) = self.prepare_rx_frame(runtime, frame)?;
        runtime.submit_rx(packet).map_err(|cause| cause.as_str())?;
        Ok(address)
    }
}

struct BenchmarkPort {
    state: Arc<BenchmarkPortState>,
    info: NetDeviceInfo,
    measurement_peer: [u8; 6],
}

// SAFETY: this fixture performs no hardware access and holds no DMA authority after rejection or completion.
unsafe impl NetDevicePort for BenchmarkPort {
    fn info(&self) -> NetDeviceInfo {
        self.info
    }

    fn start(&self, runtime: NetPortRuntimeHandle) -> Result<(), &'static str> {
        *self
            .state
            .runtime
            .lock()
            .map_err(|_| "benchmark port runtime lock poisoned")? = Some(runtime);
        Ok(())
    }

    fn submit_tx_chain(
        &self,
        submission: TxPacketSubmission<'_>,
        _meta: NetTxMeta,
    ) -> Result<(), &'static str> {
        // Interface startup and address changes can queue control frames on
        // the same TX worker. Only the benchmark sends to this unicast peer.
        let measured = tx_frame_bytes(&submission)
            .take(self.measurement_peer.len())
            .eq(self.measurement_peer);
        if measured {
            let expected_payload = self
                .state
                .expected_tx_payloads
                .lock()
                .map_err(|_| "benchmark TX expectation lock poisoned")?
                .pop_front();
            if let Some(expected) = expected_payload {
                let payload_len = (expected.end - expected.start) as usize;
                if !valid_benchmark_tcp_frame(&submission, payload_len) {
                    self.state.tx_invalid_frames.fetch_add(1, Ordering::Relaxed);
                }
                let preserved = submission.regions().iter().any(|segment| {
                    let start = segment.physical_address().as_u64();
                    let end = start.saturating_add(segment.len().get() as u64);
                    start <= expected.start && expected.end <= end
                });
                if !preserved {
                    self.state
                        .tx_identity_mismatches
                        .fetch_add(1, Ordering::Relaxed);
                }
            } else {
                self.state.tx_invalid_frames.fetch_add(1, Ordering::Relaxed);
            }
        }
        let runtime = self
            .state
            .runtime
            .lock()
            .map_err(|_| "benchmark port runtime lock poisoned")?
            .ok_or("benchmark port runtime is not installed")?;
        runtime.complete_tx_lease(submission.lease_id(), TxDeviceOutcome::Transmitted)?;
        if !measured {
            self.state
                .background_tx_packets
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let frame_bytes = submission.regions().iter().fold(0u64, |total, segment| {
            total.saturating_add(segment.len().get() as u64)
        });
        self.state
            .measured_tx_bytes
            .fetch_add(frame_bytes, Ordering::Relaxed);
        let packets = self
            .state
            .measured_tx_packets
            .fetch_add(1, Ordering::Release)
            + 1;
        let waiter = {
            let mut waiting = self
                .state
                .tx_completion
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if waiting
                .as_ref()
                .is_some_and(|(target, _)| packets >= *target)
            {
                waiting.take()
            } else {
                None
            }
        };
        if let Some((_, waiter)) = waiter {
            waiter.wake();
        }
        Ok(())
    }

    fn handle_event(&self, _if_id: u16, event: NetDriverEvent) -> Result<(), &'static str> {
        if event == NetDriverEvent::Interrupt {
            let packet = self
                .state
                .pending_rx
                .lock()
                .map_err(|_| "benchmark RX event lock poisoned")?
                .take()
                .ok_or("benchmark RX event has no completed packet")?;
            self.state
                .runtime()?
                .submit_rx(packet)
                .map_err(|cause| cause.as_str())?;
            self.state
                .interrupt_rx_packets
                .fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    fn stats(&self) -> NetPortStats {
        NetPortStats {
            tx_packets: self.state.measured_tx_packets.load(Ordering::Acquire)
                + self.state.background_tx_packets.load(Ordering::Relaxed),
            rx_packets: self.state.interrupt_rx_packets.load(Ordering::Relaxed),
            initialized: true,
            ..NetPortStats::default()
        }
    }

    fn stop(&self) -> kernel_api::error::KapiResult<()> {
        self.state
            .pending_rx
            .lock()
            .map_err(|_| kernel_api::KapiError::Busy)?
            .take();
        *self
            .state
            .runtime
            .lock()
            .map_err(|_| kernel_api::KapiError::Busy)? = None;
        Ok(())
    }
}

/// Simple cycle counter for benchmarking
#[inline(always)]
fn rdtsc() -> u64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let lo: u32;
        let hi: u32;
        core::arch::asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nostack, preserves_flags)
        );
        ((hi as u64) << 32) | (lo as u64)
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        // Fallback for non-x86_64
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        COUNTER.fetch_add(1, Ordering::Relaxed)
    }
}

fn internet_checksum(mut bytes: impl Iterator<Item = u8>) -> u16 {
    let mut sum = 0u32;
    // LOOP_PROOF: mode=condition; reason=The descriptor-backed byte iterator is finite and each iteration consumes up to two bytes.;
    while let Some(high) = bytes.next() {
        let low = bytes.next().unwrap_or(0);
        sum += u32::from(u16::from_be_bytes([high, low]));
    }
    // LOOP_PROOF: mode=condition; reason=Folding the upper 16 bits into the lower half reduces a u32 sum until no carry remains.;
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn tx_frame_bytes<'a>(submission: &'a TxPacketSubmission<'_>) -> impl Iterator<Item = u8> + 'a {
    submission.regions().iter().flat_map(|segment| {
        // SAFETY: BenchmarkPort only reads these frozen regions before
        // completing the lease. The iterator stays within the submission.
        unsafe { core::slice::from_raw_parts(segment.cpu_ptr(), segment.len().get()) }
            .iter()
            .copied()
    })
}

/// Wire checks deliberately do not use the stack's parsers or checksum code.
fn valid_benchmark_tcp_frame(submission: &TxPacketSubmission<'_>, payload_len: usize) -> bool {
    let frame_len: usize = submission.regions().iter().map(|s| s.len().get()).sum();
    let mut header = [0u8; ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + 20];
    if frame_len != header.len() + payload_len {
        return false;
    }
    for (slot, byte) in header.iter_mut().zip(tx_frame_bytes(submission)) {
        *slot = byte;
    }
    let ip = &header[ETHERNET_HEADER_LEN..ETHERNET_HEADER_LEN + IPV4_HEADER_LEN];
    let ip_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let tcp = &header[ETHERNET_HEADER_LEN + IPV4_HEADER_LEN..];
    if header[12..14] != [0x08, 0x00]
        || ip[0] != 0x45
        || ip[9] != 6
        || ip_len + ETHERNET_HEADER_LEN != frame_len
        || internet_checksum(ip.iter().copied()) != 0
        || tcp[12] >> 4 != 5
    {
        return false;
    }
    let tcp_len = (ip_len - IPV4_HEADER_LEN) as u16;
    let mut pseudo = [0u8; 12];
    pseudo[..8].copy_from_slice(&ip[12..20]);
    pseudo[9] = 6;
    pseudo[10..12].copy_from_slice(&tcp_len.to_be_bytes());
    internet_checksum(
        pseudo
            .into_iter()
            .chain(tx_frame_bytes(submission).skip(ETHERNET_HEADER_LEN + IPV4_HEADER_LEN)),
    ) == 0
        && tx_frame_bytes(submission)
            .skip(header.len())
            .all(|byte| byte == 0xa5)
}

fn verify_tcp_segment_vectors(runtime: NetRuntimeHandle) -> Result<(), &'static str> {
    // RFC 9293 section 3.1: the pseudo-header length includes the TCP header,
    // options and odd-length data; final checksum padding is not transmitted.
    // Fixed vector: ports 12345/80, seq/ack 1/2, ACK, window 4096, MSS 1460,
    // data "abcde". These answers do not call production checksum helpers.
    for (local, remote, checksum) in [
        (
            EndpointAddr::new([192, 0, 2, 1], 12345),
            EndpointAddr::new([198, 51, 100, 2], 80),
            0x4189,
        ),
        (
            EndpointAddr::new_v6(crate::net::l3::ipv6::Ipv6Address::LOOPBACK.octets(), 12345),
            EndpointAddr::new_v6(crate::net::l3::ipv6::Ipv6Address::LOOPBACK.octets(), 80),
            0x2dbf,
        ),
    ] {
        for pieces in [&[5usize][..], &[2, 3][..], &[1, 2, 2][..]] {
            for has_headroom in [true, false] {
                let mut packets = Vec::new();
                let mut identities = Vec::new();
                let mut offset = 0;
                for &len in pieces {
                    let mut packet = crate::net::datapath::mempool::alloc_packet_in(runtime)
                        .ok_or("TCP vector packet allocation failed")?;
                    if !has_headroom && let Some(headroom) = PacketByteCount::new(packet.headroom())
                    {
                        packet
                            .try_retreat(headroom)
                            .map_err(|_| "TCP vector headroom")?;
                    }
                    packet
                        .try_resize(len)
                        .map_err(|_| "TCP vector packet resize")?;
                    packet
                        .data_mut()
                        .copy_from_slice(&b"abcde"[offset..offset + len]);
                    offset += len;
                    let start = packet.data().as_ptr().addr();
                    let end = start
                        .checked_add(len)
                        .ok_or("TCP vector CPU address overflow")?;
                    identities.push(start..end);
                    packets.push(packet);
                }
                let payload = PacketPayload::try_from_segments(packets)
                    .map_err(|_| "TCP vector payload construction")?;
                let segment = TcpSegmentBuilder::new(local.port(), remote.port())
                    .seq(1)
                    .ack(2)
                    .ack_flag()
                    .window(4096)
                    .mss(1460)
                    .payload_packet(payload)
                    .build_checked_packet(runtime, local, remote)
                    .map_err(|_| "TCP vector segment construction")?;
                let view = crate::net::payload::PacketPayloadView::new(&segment);
                if segment.total_len() != 29
                    || segment.segments().iter().map(|p| p.len()).sum::<usize>() != 29
                    || view.read_u16_be(16) != Some(checksum)
                    || view.read_array::<5>(24) != Some(*b"abcde")
                    || !identities.iter().all(|identity| {
                        segment.segments().iter().any(|packet| {
                            let start = packet.data().as_ptr().addr();
                            start <= identity.start
                                && start
                                    .checked_add(packet.len())
                                    .is_some_and(|end| identity.end <= end)
                        })
                    })
                {
                    return Err("TCP vector wire length, checksum or backing mismatch");
                }
            }
        }
    }
    log::info!("[BENCH] TCP IPv4/IPv6 wire vectors and backing identity passed");
    Ok(())
}

fn build_ipv4_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: Ipv4Address,
    dst_ip: Ipv4Address,
    protocol: u8,
    transport_len: usize,
) -> Result<Vec<u8>, &'static str> {
    let ip_len = IPV4_HEADER_LEN
        .checked_add(transport_len)
        .ok_or("benchmark IPv4 length overflow")?;
    let frame_len = ETHERNET_HEADER_LEN
        .checked_add(ip_len)
        .ok_or("benchmark Ethernet length overflow")?;
    let ip_len = u16::try_from(ip_len).map_err(|_| "benchmark IPv4 packet too large")?;
    let mut frame = alloc::vec![0u8; frame_len];

    frame[0..6].copy_from_slice(&dst_mac);
    frame[6..12].copy_from_slice(&src_mac);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

    let ip = &mut frame[ETHERNET_HEADER_LEN..ETHERNET_HEADER_LEN + IPV4_HEADER_LEN];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_len.to_be_bytes());
    ip[4..6].copy_from_slice(&0xb001u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = protocol;
    ip[12..16].copy_from_slice(src_ip.as_bytes());
    ip[16..20].copy_from_slice(dst_ip.as_bytes());
    let checksum = internet_checksum(ip.iter().copied());
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());

    Ok(frame)
}

fn build_udp_ipv4_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: Ipv4Address,
    dst_ip: Ipv4Address,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let udp_len = UDP_HEADER_LEN
        .checked_add(payload.len())
        .ok_or("benchmark UDP length overflow")?;
    let mut frame = build_ipv4_frame(dst_mac, src_mac, src_ip, dst_ip, 17, udp_len)?;
    let udp_len = u16::try_from(udp_len).map_err(|_| "benchmark UDP datagram too large")?;
    let udp_offset = ETHERNET_HEADER_LEN + IPV4_HEADER_LEN;
    let udp = &mut frame[udp_offset..];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    udp[6..8].copy_from_slice(&0u16.to_be_bytes());
    udp[UDP_HEADER_LEN..].copy_from_slice(payload);
    Ok(frame)
}

fn configure_benchmark_address(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    address: Ipv4Address,
) -> Result<(), &'static str> {
    let mut config = crate::net::runtime::manager::get_interface_in(runtime, if_id)
        .map_err(|_| "benchmark interface lookup failed")?
        .and_then(|interface| interface.config)
        .ok_or("benchmark interface has no configuration")?;
    config.ipv4.address = address;
    crate::net::runtime::manager::set_interface_config_in(runtime, if_id, config)
        .map_err(|_| "benchmark interface configuration failed")
}

fn drain_runtime_commands(
    runtime: NetRuntimeHandle,
    handler: &crate::net::runtime::command_handler::RuntimeCommandHandler,
    online: &crate::cpu::CpuSet,
) -> Result<usize, &'static str> {
    let mut total = 0usize;
    for _ in 0..8 {
        let mut processed = 0usize;
        for cpu_id in online {
            let resources =
                crate::net::runtime::command::command_resources_for_cpu_in(runtime, cpu_id)
                    .map_err(|_| "benchmark command resources unavailable")?;
            let mut stack_guard = resources
                .stack
                .lock()
                .map_err(|_| "benchmark stack lock poisoned")?;
            let core_stack = stack_guard
                .as_mut()
                .ok_or("benchmark stack is not initialized")?;
            // LOOP_PROOF: mode=condition; reason=This benchmark drain consumes each admitted command until the queue is empty, with handler failure returning immediately.;
            while let Some(command) = resources.command_queue.recv() {
                let result = handler.dispatch(runtime, command, Some(core_stack));
                if !matches!(
                    result,
                    crate::net::runtime::command_handler::EventHandleResult::Success
                ) {
                    return Err("benchmark runtime command failed");
                }
                processed = processed.saturating_add(1);
            }
        }
        total = total.saturating_add(processed);
        if processed == 0 {
            return Ok(total);
        }
    }
    Err("benchmark runtime command queue did not quiesce")
}

fn runtime_pool_stats(
    runtime: NetRuntimeHandle,
) -> Result<crate::resource_registry::packet_pool::MempoolStats, &'static str> {
    crate::net::datapath::mempool::net_mempool_in(runtime)
        .map(crate::resource_registry::packet_pool::PacketPool::stats)
        .ok_or("benchmark packet pool unavailable")
}

/// RX buffers come from the receiving port's own pool.
fn port_rx_pool_stats(
    runtime: NetRuntimeHandle,
    if_id: crate::net::runtime::manager::NetIfId,
) -> Result<crate::resource_registry::packet_pool::MempoolStats, &'static str> {
    crate::net::runtime::device::port_rx_pool_stats_in(runtime, if_id)
        .ok_or("benchmark port RX pool unavailable")
}

fn payload_matches(payload: &PacketPayload, expected: &[u8]) -> bool {
    let view = crate::net::payload::PacketPayloadView::new(payload);
    if view.total_len() != expected.len() {
        return false;
    }
    let mut offset = 0usize;
    let mut matches = true;
    view.for_each_chunk(|chunk| {
        let end = offset.saturating_add(chunk.len());
        if end > expected.len() || chunk != &expected[offset..end] {
            matches = false;
        }
        offset = end;
    });
    matches && offset == expected.len()
}

fn measure_rx_burst<'a>(
    state: &BenchmarkPortState,
    frames: impl ExactSizeIterator<Item = &'a [u8]> + Clone,
    payload_offset: usize,
    drain: impl FnOnce() -> Result<(), &'static str>,
    mut receive: impl FnMut() -> Option<PacketPayload>,
) -> Result<(u64, bool), &'static str> {
    let mut expected = ArrayVec::<_, NETWORK_PATH_MAX_BURST>::new();
    let mut received = ArrayVec::<_, NETWORK_PATH_MAX_BURST>::new();
    let start = rdtsc();
    for frame in frames.clone() {
        expected.push(
            state
                .submit_rx_frame(frame)?
                .checked_add(payload_offset as u64)
                .ok_or("network benchmark RX address overflow")?,
        );
    }
    drain()?;
    for _ in 0..frames.len() {
        if let Some(packet) = receive() {
            received.push(packet);
        }
    }
    let elapsed = rdtsc().saturating_sub(start);
    let verified = received.len() == expected.len()
        && received
            .iter()
            .zip(expected)
            .zip(frames)
            .all(|((packet, address), frame)| {
                packet.segments().len() == 1
                    && packet.segments()[0].phys_addr().as_u64() == address
                    && payload_matches(packet, &frame[payload_offset..])
            });
    Ok((elapsed, verified))
}

// ACKs for this peer must never be counted as measured TX data.
const TCP_RX_MAC: [u8; 6] = [0x02, 0, 0, 0, 0xb0, 3];
const TCP_RX_IP: [u8; 4] = [10, 176, 0, 3];
const TCP_RX_LOCAL_PORT: u16 = 40_178;
const TCP_RX_PEER_PORT: u16 = 42_178;
const TCP_RX_LOCAL_ISN: u32 = 1000;
const TCP_RX_HEADER: usize = ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + 20;

struct TcpRxPeer {
    local_mac: [u8; 6],
    local_ip: Ipv4Address,
    next_seq: u32,
}

enum PeerSegment {
    SynAck,
    Data(PacketByteCount),
}

impl TcpRxPeer {
    fn frame(&mut self, segment: PeerSegment) -> Result<Vec<u8>, &'static str> {
        let (flags, payload_len, seq_len) = match segment {
            PeerSegment::SynAck => (0x12, 0, 1),
            PeerSegment::Data(len) => (0x18, len.get(), len.get()),
        };
        let tcp_len = u16::try_from(payload_len)
            .ok()
            .and_then(|n| n.checked_add(20))
            .ok_or("benchmark TCP segment too large")?;
        let mut frame = build_ipv4_frame(
            self.local_mac,
            TCP_RX_MAC,
            Ipv4Address::new(TCP_RX_IP),
            self.local_ip,
            6,
            usize::from(tcp_len),
        )?;
        let tcp = &mut frame[ETHERNET_HEADER_LEN + IPV4_HEADER_LEN..];
        tcp[..2].copy_from_slice(&TCP_RX_PEER_PORT.to_be_bytes());
        tcp[2..4].copy_from_slice(&TCP_RX_LOCAL_PORT.to_be_bytes());
        tcp[4..8].copy_from_slice(&self.next_seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&(TCP_RX_LOCAL_ISN + 1).to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&u16::MAX.to_be_bytes());
        for (byte, tag) in tcp[20..]
            .iter_mut()
            .zip(self.next_seq.to_be_bytes().into_iter().cycle())
        {
            *byte = tag;
        }
        let checksum = internet_checksum(
            TCP_RX_IP
                .into_iter()
                .chain(self.local_ip.octets())
                .chain([0, 6])
                .chain(tcp_len.to_be_bytes())
                .chain(tcp.iter().copied()),
        );
        tcp[16..18].copy_from_slice(&checksum.to_be_bytes());
        self.next_seq = self.next_seq.wrapping_add(seq_len as u32);
        Ok(frame)
    }

    fn connect(
        &mut self,
        runtime: NetRuntimeHandle,
        if_id: NetIfId,
        state: &BenchmarkPortState,
        drain: impl FnOnce() -> Result<(), &'static str>,
    ) -> Result<TcpConnection, &'static str> {
        use crate::net::l4::socket::{Socket, TcpSocketState};
        use crate::net::l4::tcp::tcb::{TcpConnectionState, TcpControlBlock};
        use crate::net::runtime::transport::tcp_table_in;

        let local = EndpointAddr::new(self.local_ip.octets(), TCP_RX_LOCAL_PORT);
        let remote = EndpointAddr::new(TCP_RX_IP, TCP_RX_PEER_PORT);
        let socket = Socket::new_registered_tcp_in(runtime, TcpSocketState::Connecting);
        let connection = TcpConnection::from_socket(socket);
        socket
            .with_inner_mut(|inner| {
                inner.local_addr = Some(local);
                inner.remote_addr = Some(remote);
                inner.scope = InterfaceScope::Pinned(if_id);
            })
            .ok_or("benchmark TCP socket registration failed")?;
        let table = tcp_table_in(runtime);
        table.insert(TcpControlBlock::start_connect(
            socket.socket_id(),
            local,
            remote,
            TCP_RX_LOCAL_ISN,
            true,
            if_id,
        ))?;
        state.submit_rx_frame(&self.frame(PeerSegment::SynAck)?)?;
        drain()?;
        if table.read(if_id, local, remote, TcpControlBlock::state)
            != Some(TcpConnectionState::Established)
        {
            return Err("benchmark TCP SYN-ACK did not establish a connection");
        }
        Ok(connection)
    }
}

fn benchmark_tcp_rx(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    state: &BenchmarkPortState,
    mut peer: TcpRxPeer,
    drain: impl Fn() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let connection = peer.connect(runtime, if_id, state, &drain)?;
    let mut cx = core::task::Context::from_waker(Waker::noop());
    let mut receive =
        || match core::future::Future::poll(core::pin::pin!(connection.recv_payload()), &mut cx) {
            Poll::Ready(Ok(Some(payload))) => Some(payload),
            _ => None,
        };
    for payload_len in [32, 256] {
        for burst in [1, NETWORK_PATH_MAX_BURST] {
            let workload = NetworkWorkload { payload_len, burst };
            for repetition in 0..=NETWORK_PATH_REPETITIONS {
                let count = if repetition == 0 {
                    burst
                } else {
                    NETWORK_PATH_ITERATIONS
                };
                let len = PacketByteCount::new(payload_len).ok_or("empty benchmark TCP body")?;
                let frames = (0..count)
                    .map(|_| peer.frame(PeerSegment::Data(len)))
                    .collect::<Result<Vec<_>, _>>()?;
                let before =
                    NetworkPathCounters::snapshot(runtime, port_rx_pool_stats(runtime, if_id)?);
                let mut cycles = ArrayVec::new();
                let mut verified = true;
                for batch in frames.chunks(burst) {
                    let (elapsed, matches) = measure_rx_burst(
                        state,
                        batch.iter().map(Vec::as_slice),
                        TCP_RX_HEADER,
                        &drain,
                        &mut receive,
                    )?;
                    cycles.push(elapsed);
                    verified &= matches;
                }
                let after =
                    NetworkPathCounters::snapshot(runtime, port_rx_pool_stats(runtime, if_id)?);
                if repetition != 0 {
                    workload.report(
                        "rx_to_tcp_endpoint",
                        repetition,
                        cycles,
                        before,
                        after,
                        verified,
                    );
                }
                if !verified
                    || after.drops != before.drops
                    || after.pool.total_buffers != before.pool.total_buffers
                    || after.pool.alloc_count.checked_sub(before.pool.alloc_count)
                        != Some(count as u64)
                {
                    return Err("benchmark TCP RX changed delivery, backing or pool usage");
                }
            }
        }
    }
    drop(connection);
    drain()
}

async fn measure_interrupt_rx(
    state: &BenchmarkPortState,
    endpoint: &UdpEndpoint,
    frame: &[u8],
    payload: &[u8],
    if_id: NetIfId,
) -> Result<u64, &'static str> {
    crate::task::sleep_ms(1)
        .await
        .map_err(|_| "benchmark RX idle timer admission failed")?;
    let runtime = state.runtime()?;
    let (address, packet) = state.prepare_rx_frame(runtime, frame)?;
    let mut recv = core::pin::pin!(endpoint.recv());
    let mut start = None;
    let mut packet = Some(packet);
    let receive = poll_fn(|cx| {
        let ready = recv.as_mut().poll(cx);
        if let Some(start) = start {
            return ready.map(|received| Ok((start, crate::diag::rdtscp().0, received)));
        }
        if ready.is_ready() {
            return Poll::Ready(Err("benchmark receiver was not waiting on an empty queue"));
        }
        {
            let mut pending = state
                .pending_rx
                .lock()
                .map_err(|_| "benchmark RX event lock poisoned")?;
            if pending.is_some() {
                return Poll::Ready(Err("benchmark RX event already owns a packet"));
            }
            *pending = packet.take();
        }
        start = Some(crate::diag::rdtscp().0);
        runtime.schedule_event(NetDriverEvent::Interrupt)?;
        Poll::Pending
    });
    let (start, end, received) =
        match crate::task::with_timeout(receive, RX_SAMPLE_TIMEOUT_MS).await {
            crate::task::TimeoutResult::Completed(result) => result?,
            crate::task::TimeoutResult::TimerFailed(_) => {
                return Err("benchmark RX deadline unavailable");
            }
            crate::task::TimeoutResult::TimedOut => return Err("benchmark RX wake timed out"),
        };
    let (received_if_id, _, _, packet) = received.map_err(|error| match error {
        crate::net::types::NetworkError::ResourceExhausted => "benchmark UDP receiver exhausted",
        _ => "benchmark UDP receiver closed",
    })?;
    let crate::net::l4::udp::UdpPayload::Data(packet) = packet else {
        return Err("expected UDP benchmark bytes");
    };
    let payload_offset = (ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN) as u64;
    if received_if_id != if_id
        || packet.segments().len() != 1
        || address.checked_add(payload_offset) != Some(packet.segments()[0].phys_addr().as_u64())
        || !payload_matches(&packet, payload)
    {
        return Err("benchmark RX event changed the packet backing or contents");
    }
    end.checked_sub(start)
        .ok_or("benchmark RX TSC moved backwards")
}

async fn benchmark_interrupt_rx(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    online: &crate::cpu::CpuSet,
    state: &BenchmarkPortState,
    endpoint: &UdpEndpoint,
    mut frame_for: impl FnMut(&[u8]) -> Result<Vec<u8>, &'static str>,
) -> Result<(), &'static str> {
    use crate::net::runtime::command::command_resources_for_cpu_in;
    use crate::task::{TimeoutResult, sleep_ms, with_timeout};

    let mut consumers = Vec::new();
    let result = async {
        for cpu in online {
            let resources = command_resources_for_cpu_in(runtime, cpu)
                .map_err(|_| "benchmark RX command resources unavailable")?;
            crate::services::start_network_commands(runtime, cpu)
                .map_err(|_| "benchmark RX command consumer admission failed")?;
            consumers.push(resources);
        }
        let payload_bytes = [0x5a; 256];
        for payload_len in [32, 256] {
            let payload = &payload_bytes[..payload_len];
            let frame = frame_for(payload)?;
            let workload = NetworkWorkload {
                payload_len,
                burst: 1,
            };
            measure_interrupt_rx(state, endpoint, &frame, payload, if_id).await?;
            for repetition in 1..=NETWORK_PATH_REPETITIONS {
                let before =
                    NetworkPathCounters::snapshot(runtime, port_rx_pool_stats(runtime, if_id)?);
                let mut cycles = ArrayVec::new();
                for _ in 0..NETWORK_PATH_ITERATIONS {
                    cycles
                        .push(measure_interrupt_rx(state, endpoint, &frame, payload, if_id).await?);
                }
                let after =
                    NetworkPathCounters::snapshot(runtime, port_rx_pool_stats(runtime, if_id)?);
                workload.report(
                    "rx_event_to_udp_wake",
                    repetition,
                    cycles,
                    before,
                    after,
                    true,
                );
                if after.drops != before.drops {
                    return Err("benchmark RX event path dropped packets");
                }
            }
        }
        Ok(())
    }
    .await;

    for resources in &consumers {
        resources.command_queue.begin_drain();
    }
    let drained = with_timeout(
        async {
            // LOOP_PROOF: mode=condition; reason=The consumer receipts are returned after admission closes and the queued commands drain, with waits bounded by the owning deadline.;
            while consumers.iter().any(|resources| {
                !resources.command_queue.is_quiescent()
                    || crate::services::network_consumer_active(runtime.id(), resources.cpu_id)
            }) {
                sleep_ms(1)
                    .await
                    .map_err(|_| "benchmark consumer drain timer unavailable")?;
            }
            Ok(())
        },
        RX_SAMPLE_TIMEOUT_MS,
    )
    .await;
    match drained {
        TimeoutResult::Completed(drain_result) => drain_result?,
        _ => return Err("benchmark RX command consumers did not drain"),
    }
    result
}

async fn send_benchmark_tcp_burst(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    state: &BenchmarkPortState,
    local: EndpointAddr,
    remote: EndpointAddr,
    workload: NetworkWorkload,
    sequence: u32,
    drain: impl FnOnce() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let expected_packets =
        state.measured_tx_packets.load(Ordering::Acquire) + workload.burst as u64;
    let mut segments = ArrayVec::<_, NETWORK_PATH_MAX_BURST>::new();
    {
        let mut expected = state
            .expected_tx_payloads
            .lock()
            .map_err(|_| "benchmark TX expectation lock poisoned")?;
        for offset in 0..workload.burst {
            let mut packet = crate::net::datapath::mempool::alloc_packet_in(runtime)
                .ok_or("network benchmark TCP payload allocation failed")?;
            packet
                .try_resize(workload.payload_len)
                .map_err(|_| "network benchmark TCP payload resize failed")?;
            packet.data_mut().fill(0xa5);
            let start = packet.phys_addr().as_u64();
            let end = start
                .checked_add(workload.payload_len as u64)
                .ok_or("network benchmark TX address overflow")?;
            let payload = PacketPayload::try_single(packet)
                .map_err(|_| "network benchmark TCP payload construction failed")?;
            let segment = TcpSegmentBuilder::new(local.port(), remote.port())
                .seq(sequence + offset as u32)
                .ack(1)
                .ack_flag()
                .psh()
                .payload_packet(payload)
                .build_checked_packet(runtime, local, remote)
                .map_err(|_| "network benchmark TCP segment construction failed")?;
            expected.push_back(start..end);
            segments.push(segment);
        }
    }
    for segment in segments {
        send_tcp_segment_payload_in(
            runtime,
            if_id,
            local,
            remote,
            crate::net::runtime::device::TxBody::Owned(segment),
        )
        .map_err(|_| "network benchmark TCP send was not admitted")?;
    }
    drain()?;
    wait_for_tx_completion(state, expected_packets).await;
    if state.tx_invalid_frames.load(Ordering::Acquire) != 0
        || state.tx_identity_mismatches.load(Ordering::Acquire) != 0
    {
        return Err("network benchmark TX wire length, checksum, contents or backing mismatch");
    }
    Ok(())
}

async fn run_tx_measurement(
    state: &BenchmarkPortState,
    measurement: impl Future<Output = Result<(), &'static str>>,
) -> Result<(), &'static str> {
    let result = crate::task::with_timeout(measurement, TX_COMPLETION_TIMEOUT_MS).await;
    clear_tx_completion_waiter(state);
    match result {
        crate::task::TimeoutResult::Completed(result) => result,
        crate::task::TimeoutResult::TimerFailed(cause) => {
            log::error!("network benchmark deadline unavailable: {cause}");
            Err("network benchmark timer admission failed")
        }
        crate::task::TimeoutResult::TimedOut => {
            Err("network benchmark TX did not complete all leases")
        }
    }
}

async fn wait_for_tx_completion(state: &BenchmarkPortState, expected_packets: u64) {
    poll_fn(|cx| {
        let mut waiter = state
            .tx_completion
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if state.measured_tx_packets.load(Ordering::Acquire) >= expected_packets {
            Poll::Ready(())
        } else {
            *waiter = Some((expected_packets, cx.waker().clone()));
            Poll::Pending
        }
    })
    .await;
}

fn clear_tx_completion_waiter(state: &BenchmarkPortState) {
    *state
        .tx_completion
        .lock()
        .unwrap_or_else(|error| error.into_inner()) = None;
}

/// Benchmark result
pub struct BenchmarkResult {
    pub name: &'static str,
    pub iterations: u64,
    pub total_cycles: u64,
    pub min_cycles: u64,
    pub max_cycles: u64,
    pub avg_cycles: u64,
}

impl BenchmarkResult {
    pub fn new(name: &'static str) -> Self {
        BenchmarkResult {
            name,
            iterations: 0,
            total_cycles: 0,
            min_cycles: u64::MAX,
            max_cycles: 0,
            avg_cycles: 0,
        }
    }

    pub fn record(&mut self, cycles: u64) {
        self.iterations += 1;
        self.total_cycles += cycles;
        self.min_cycles = self.min_cycles.min(cycles);
        self.max_cycles = self.max_cycles.max(cycles);
        self.avg_cycles = self.total_cycles / self.iterations;
    }

    pub fn report(&self) {
        log::info!("  Benchmark: {}\n", self.name);
        log::info!("    Iterations: {}\n", self.iterations);
        log::info!("    Total cycles: {}\n", self.total_cycles);
        log::info!("    Min cycles: {}\n", self.min_cycles);
        log::info!("    Max cycles: {}\n", self.max_cycles);
        log::info!("    Avg cycles: {}\n", self.avg_cycles);
    }
}

async fn benchmark_network_paths() -> Result<(), &'static str> {
    use crate::net::security::firewall::{
        FirewallAction, FirewallDirection, set_default_policy_in,
    };

    let runtime = crate::net::runtime::create_runtime()
        .map_err(|_| "network benchmark runtime allocation failed")?;
    set_default_policy_in(runtime, FirewallDirection::Ingress, FirewallAction::Allow)
        .map_err(|_| "network benchmark ingress policy setup failed")?;
    set_default_policy_in(runtime, FirewallDirection::Egress, FirewallAction::Allow)
        .map_err(|_| "network benchmark egress policy setup failed")?;

    let state = Arc::new(BenchmarkPortState::new());
    let local_mac = [0x02, 0, 0, 0, 0xb0, 1];
    let remote_mac = [0x02, 0, 0, 0, 0xb0, 2];
    let info = NetDeviceInfo {
        port_id: NetPortId::new(0xb001),
        driver_name: "zero-copy-benchmark",
        queue_pairs: 1,
        max_tx_segments: core::num::NonZeroU16::new(8)
            .expect("benchmark TX segment limit is non-zero"),
        mtu: crate::net::runtime::stack::MTU as u32,
        mac: PortMacAddress::new(local_mac),
        flags: NETDEV_FLAG_ADMIN_UP
            | NETDEV_FLAG_HEALTHY
            | NETDEV_FLAG_LINK_UP
            | NETDEV_FLAG_INTERRUPT_MODERATION,
        ..NetDeviceInfo::default()
    };
    let driver: Box<dyn NetDevicePort> = Box::new(BenchmarkPort {
        state: Arc::clone(&state),
        info,
        measurement_peer: remote_mac,
    });
    let if_id = crate::net::runtime::device::register_port_in(
        runtime,
        NetPortRegistration::new(info, driver, PrimaryPortPolicy::Auto),
    )
    .map_err(|_| "network benchmark registration failed")?;
    crate::net::services::dhcp::unregister_interface_runtime_in(runtime, if_id);

    let benchmark_result = async {
        verify_tcp_segment_vectors(runtime)?;
        let local_ip = Ipv4Address::new([10, 176, 0, 2]);
        let remote_ip = Ipv4Address::new([10, 176, 0, 1]);
        configure_benchmark_address(runtime, if_id, local_ip)?;
        let online = crate::cpu::snapshot().online().clone();
        if online.is_empty() {
            return Err("network benchmark has no online CPU");
        }
        let handler = crate::net::runtime::command_handler::RuntimeCommandHandler::new();
        drain_runtime_commands(runtime, &handler, &online)?;
        for cpu_id in &online {
            let stack_lock = crate::net::runtime::stack::stack_for_cpu_in(runtime, cpu_id)
                .map_err(|_| "network benchmark stack unavailable")?;
            let mut stack_guard = stack_lock
                .lock()
                .map_err(|_| "network benchmark stack lock poisoned")?;
            let stack = stack_guard
                .as_mut()
                .ok_or("network benchmark stack is not initialized")?;
            stack.arp_cache_insert_on(
                if_id,
                Ipv4Address::new(TCP_RX_IP),
                crate::net::l2::ethernet::MacAddress::new(TCP_RX_MAC),
                1,
            );
            stack.arp_cache_insert_on(
                if_id,
                remote_ip,
                crate::net::l2::ethernet::MacAddress::new(remote_mac),
                1,
            );
        }

        let destination_port = 42_176;
        let endpoint = UdpEndpoint::bind_in(
            runtime,
            InterfaceScope::Pinned(if_id),
            destination_port,
            None,
        )
        .map_err(|_| "network benchmark UDP endpoint bind failed")?;
        let local = EndpointAddr::new(local_ip.octets(), 40_177);
        let remote = EndpointAddr::new(remote_ip.octets(), 443);
        let drain = || drain_runtime_commands(runtime, &handler, &online).map(|_| ());
        let frame_for = |payload: &[u8]| {
            build_udp_ipv4_frame(
                local_mac, remote_mac, remote_ip, local_ip, 40_176, destination_port, payload,
            )
        };
        for payload_len in [32, 256] {
            let payload_bytes = [0x5au8; 256];
            let payload = &payload_bytes[..payload_len];
            let frame = frame_for(payload)?;
            for burst in [1, NETWORK_PATH_MAX_BURST] {
                let workload = NetworkWorkload { payload_len, burst };
                let rx_burst = || measure_rx_burst(
                    &state, core::iter::repeat_n(frame.as_slice(), burst),
                    ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN, drain,
                    || endpoint.try_recv().and_then(|(_, _, _, packet)| match packet {crate::net::l4::udp::UdpPayload::Data(data)=>Some(data),crate::net::l4::udp::UdpPayload::Empty=>None}),
                );
                let tx_burst = async |sequence| {
                    send_benchmark_tcp_burst(
                        runtime, if_id, &state, local, remote, workload, sequence, drain,
                    )
                    .await
                };

                if !rx_burst()?.1 {
                    return Err("network benchmark RX warmup failed");
                }
                run_tx_measurement(&state, tx_burst(0)).await?;

                for repetition in 1..=NETWORK_PATH_REPETITIONS {
                    let rx_before = NetworkPathCounters::snapshot(runtime, port_rx_pool_stats(runtime, if_id)?);
                    let mut rx_cycles = ArrayVec::new();
                    let mut rx_identity_preserved = true;
                    for _ in 0..NETWORK_PATH_ITERATIONS / burst {
                        let (cycles, verified) = rx_burst()?;
                        rx_cycles.push(cycles);
                        rx_identity_preserved &= verified;
                    }
                    let rx_after = NetworkPathCounters::snapshot(runtime, port_rx_pool_stats(runtime, if_id)?);
                    workload.report(
                        "rx_to_udp_endpoint", repetition, rx_cycles, rx_before, rx_after, rx_identity_preserved,
                    );
                    if !rx_identity_preserved || rx_after.drops != rx_before.drops {
                        return Err("network benchmark RX lost a packet or changed its backing");
                    }

                    let tx_before = NetworkPathCounters::snapshot(runtime, runtime_pool_stats(runtime)?);
                    let tx_packets_before = state.measured_tx_packets.load(Ordering::Acquire);
                    let tx_bytes_before = state.measured_tx_bytes.load(Ordering::Acquire);
                    let mut tx_cycles = ArrayVec::new();
                    let tx_result = run_tx_measurement(&state, async {
                        for first in (0..NETWORK_PATH_ITERATIONS).step_by(burst) {
                            let start = rdtsc();
                            tx_burst((first + 1) as u32).await?;
                            tx_cycles.push(rdtsc().saturating_sub(start));
                        }
                        Ok(())
                    }).await;
                    let tx_after = NetworkPathCounters::snapshot(runtime, runtime_pool_stats(runtime)?);
                    let wire_len = ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + 20 + payload_len;
                    let tx_verified = tx_result.is_ok()
                        && state.tx_identity_mismatches.load(Ordering::Acquire) == 0
                        && state.tx_invalid_frames.load(Ordering::Acquire) == 0
                        && state.measured_tx_packets.load(Ordering::Acquire) - tx_packets_before == NETWORK_PATH_ITERATIONS as u64
                        && state.measured_tx_bytes.load(Ordering::Acquire) - tx_bytes_before == (wire_len * NETWORK_PATH_ITERATIONS) as u64;
                    workload.report(
                        "tcp_payload_to_driver_completion", repetition, tx_cycles, tx_before, tx_after, tx_verified,
                    );
                    tx_result?;
                    if !tx_verified || tx_after.drops != tx_before.drops {
                        return Err("network benchmark TX lost a frame or changed its backing or wire bytes");
                    }
                }
            }
        }
        benchmark_tcp_rx(
            runtime, if_id, &state, TcpRxPeer { local_mac, local_ip, next_seq: 5000 }, drain,
        )?;
        benchmark_interrupt_rx(runtime, if_id, &online, &state, &endpoint, frame_for).await
    }
    .await;

    let unregistered = crate::net::runtime::device::unregister_port_in(runtime, if_id)
        .map_err(|_| "network benchmark shutdown remains incomplete")?;
    if !unregistered {
        return Err("network benchmark port was not registered during cleanup");
    }
    benchmark_result
}

/// Benchmark network stack performance
fn bench_network() {
    use crate::net::l2::ethernet::{EthernetFrame, MacAddress};
    use crate::net::l3::ipv4::Ipv4Header;
    use kernel_api::resource::net::{DEFAULT_PACKET_HEADROOM, PacketPayload};

    const ITERATIONS: usize = 10000;

    log::info!("\n[BENCH] Network Stack Benchmark\n");

    // Ethernet frame parsing
    let mut eth_parse = BenchmarkResult::new("ethernet_parse");
    let frame_data = {
        let mut data = [0u8; 64];
        data[0..6].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        data[6..12].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        data[12..14].copy_from_slice(&[0x08, 0x00]);
        data
    };

    for _ in 0..ITERATIONS {
        let start = rdtsc();
        let frame = EthernetFrame::parse(&frame_data);
        let end = rdtsc();
        eth_parse.record(end - start);
        core::hint::black_box(frame);
    }
    eth_parse.report();

    // IPv4 packet parsing
    let mut ip_parse = BenchmarkResult::new("ipv4_parse");
    let packet_data = {
        let mut data = [0u8; 40];
        data[0] = 0x45;
        data[2..4].copy_from_slice(&[0x00, 0x28]);
        data[8] = 64;
        data[9] = 6;
        data[12..16].copy_from_slice(&[192, 168, 1, 1]);
        data[16..20].copy_from_slice(&[192, 168, 1, 2]);
        data
    };

    for _ in 0..ITERATIONS {
        let start = rdtsc();
        let header = Ipv4Header::parse_prefix(&packet_data, packet_data.len());
        let end = rdtsc();
        ip_parse.record(end - start);
        core::hint::black_box(header);
    }
    ip_parse.report();

    // MAC address comparison
    let mut mac_cmp = BenchmarkResult::new("mac_compare");
    let mac1 = MacAddress::from_octets(0x00, 0x11, 0x22, 0x33, 0x44, 0x55);
    let mac2 = MacAddress::from_octets(0x00, 0x11, 0x22, 0x33, 0x44, 0x56);

    for _ in 0..ITERATIONS {
        let start = rdtsc();
        let equal = mac1 == mac2;
        let end = rdtsc();
        mac_cmp.record(end - start);
        core::hint::black_box(equal);
    }
    mac_cmp.report();

    // Packet ownership handoff. The packet is allocated before the measured
    // steady-state loop so PacketPayload::One construction and destruction can
    // be observed independently from pool admission.
    let mut packet = crate::net::payload::alloc_packet_with_headroom(256, DEFAULT_PACKET_HEADROOM)
        .expect("network benchmark packet allocation");
    packet.data_mut().fill(0x5a);
    let backing = packet.as_ptr();
    let pool_allocations_before = crate::net::datapath::mempool::net_mempool()
        .map(crate::resource_registry::packet_pool::PacketPool::stats)
        .map_or(0, |stats| stats.alloc_count);
    let mut packet_handoff = BenchmarkResult::new("packet_payload_owner_handoff_256b");
    let heap_before = crate::profiler::profiler()
        .memory
        .stats()
        .kernel_heap_allocations;
    let mut backing_identity_preserved = true;
    for _ in 0..ITERATIONS {
        let start = rdtsc();
        let payload =
            PacketPayload::try_single(packet).expect("benchmark packet remains a non-empty owner");
        let mut segments = payload.into_segments();
        packet = segments.next().expect("single payload returns one owner");
        backing_identity_preserved &= packet.as_ptr() == backing;
        let end = rdtsc();
        packet_handoff.record(end - start);
    }
    let pool_allocations_after = crate::net::datapath::mempool::net_mempool()
        .map(crate::resource_registry::packet_pool::PacketPool::stats)
        .map_or(0, |stats| stats.alloc_count);
    let heap_after = crate::profiler::profiler()
        .memory
        .stats()
        .kernel_heap_allocations;
    packet_handoff.report();
    log::info!(
        "  Zero-copy record: backing_identity_preserved={} packet_pool_lease_delta={} kernel_heap_allocation_delta={} bytes={} cycles={}\n",
        backing_identity_preserved,
        pool_allocations_after.saturating_sub(pool_allocations_before),
        heap_after.saturating_sub(heap_before),
        256usize.saturating_mul(ITERATIONS),
        packet_handoff.total_cycles,
    );
    core::hint::black_box(packet);

    log::info!("[BENCH] Network benchmark completed\n\n");
}

pub(super) async fn run_network_benchmarks() -> Result<(), &'static str> {
    log::info!("\n[BENCH] Zero-copy Network Path Benchmark Suite\n");
    bench_network();
    benchmark_network_paths().await?;
    log::info!("[BENCH] Zero-copy network path benchmark suite completed\n\n");
    Ok(())
}
