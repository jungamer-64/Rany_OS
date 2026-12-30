// ============================================================================
// kernel/src/net/tests/qemu/tcp_retransmit_tests.rs - Retained TCP retransmission owners
// ============================================================================

use crate::net::l4::tcp::retransmit::{
    get_or_create_retransmit_queue, retransmit_queue_ack, retransmit_queue_admit,
    retransmit_queue_remove, retransmit_queue_transmit_ready,
};
use crate::net::l4::tcp::segment::TcpSegmentBuilder;
use crate::net::l4::types::EndpointAddr;
use crate::net::runtime::command::{
    ControlCommand, RawIpv4Transport, RawSendCommand, RuntimeCommand, RuntimeCommandQueue,
    TransportCommand, command_resources_for_cpu_in, try_enqueue_command_in,
};
use crate::net::runtime::manager::NetIfId;
use crate::resource_registry::tx::TxBody;

fn take_sent_segment(queue: &RuntimeCommandQueue) -> TxBody {
    match queue.recv().expect("accepted TCP request") {
        RuntimeCommand::Transport(TransportCommand::RawSend(RawSendCommand::Ipv4 {
            transport: RawIpv4Transport::Tcp { segment, .. },
            ..
        })) => segment,
        _ => panic!("queued TCP transmission must carry its segment"),
    }
}

/// A rejected transmission leaves the queued segment ready; every accepted
/// transmission sends a retained copy of the same backing.
pub fn tcp_retransmit_queue_rejection_and_return_smoke() -> bool {
    let runtime = crate::net::runtime::create_runtime().expect("retransmit runtime");
    let current = crate::cpu::CurrentCpu::acquire().expect("retransmit CPU");
    let resources = command_resources_for_cpu_in(runtime, current.id()).expect("command resources");
    let if_id = NetIfId(65_011);
    let local = EndpointAddr::new([127, 0, 0, 1], 55_011);
    let remote = EndpointAddr::new([127, 0, 0, 1], 80);
    assert!(get_or_create_retransmit_queue(
        runtime, if_id, local, remote
    ));
    let payload = TcpSegmentBuilder::new(local.port(), remote.port())
        .seq(100)
        .syn()
        .build_checked_packet(runtime, local, remote)
        .expect("retransmit packet");
    let backing = payload.segments()[0].data().as_ptr();
    assert_eq!(
        retransmit_queue_admit(runtime, if_id, local, remote, 100, || Ok(Some((
            1, payload
        )))),
        Ok(Some(1))
    );

    // LOOP_PROOF: mode=event; reason=This fresh runtime has no consumer, so each accepted request occupies a bounded slot until rejection takes the explicit break.;
    loop {
        if try_enqueue_command_in(
            runtime,
            RuntimeCommand::Control(ControlCommand::ProcessLocalTimeouts),
        )
        .is_err()
        {
            break;
        }
    }
    assert!(!retransmit_queue_transmit_ready(
        runtime, if_id, local, remote, 100
    ));
    // LOOP_PROOF: mode=condition; reason=The fixture is the sole consumer and no producer remains, so each receive removes one queued request until empty.;
    while resources.command_queue.recv().is_some() {}

    assert!(retransmit_queue_transmit_ready(
        runtime, if_id, local, remote, 100
    ));
    let first = take_sent_segment(&resources.command_queue);
    assert!(matches!(first, TxBody::Retained(_)));
    assert_eq!(first.payload().segments()[0].data().as_ptr(), backing);

    // The queue still owns the segment while the first copy is outstanding.
    assert!(retransmit_queue_transmit_ready(
        runtime, if_id, local, remote, 100
    ));
    let second = take_sent_segment(&resources.command_queue);
    assert_eq!(second.payload().segments()[0].data().as_ptr(), backing);
    assert!(resources.command_queue.recv().is_none());

    retransmit_queue_ack(runtime, if_id, local, remote, 101);
    assert!(!retransmit_queue_transmit_ready(
        runtime, if_id, local, remote, 100
    ));
    drop((first, second));
    retransmit_queue_remove(runtime, if_id, local, remote);
    true
}

/// An ACK releases the queue's owner at once; copies that are still waiting
/// for the device keep the bytes readable until they are released.
pub fn tcp_retransmit_ack_before_completion_smoke() -> bool {
    let runtime = crate::net::runtime::create_runtime().expect("ACK runtime");
    let current = crate::cpu::CurrentCpu::acquire().expect("ACK CPU");
    let resources = command_resources_for_cpu_in(runtime, current.id()).expect("command resources");
    let if_id = NetIfId(65_012);
    let local = EndpointAddr::new([127, 0, 0, 1], 55_012);
    let remote = EndpointAddr::new([127, 0, 0, 1], 80);
    assert!(get_or_create_retransmit_queue(
        runtime, if_id, local, remote
    ));
    let payload = TcpSegmentBuilder::new(local.port(), remote.port())
        .seq(200)
        .syn()
        .build_checked_packet(runtime, local, remote)
        .expect("ACK packet");
    let backing = payload.segments()[0].data().as_ptr();
    assert_eq!(
        retransmit_queue_admit(runtime, if_id, local, remote, 200, || Ok(Some((
            1, payload
        )))),
        Ok(Some(1))
    );
    assert!(retransmit_queue_transmit_ready(
        runtime, if_id, local, remote, 200
    ));
    let copy = take_sent_segment(&resources.command_queue);
    retransmit_queue_ack(runtime, if_id, local, remote, 201);
    assert!(!retransmit_queue_transmit_ready(
        runtime, if_id, local, remote, 200
    ));
    assert!(resources.command_queue.recv().is_none());
    assert_eq!(copy.payload().segments()[0].data().as_ptr(), backing);
    assert_eq!(copy.total_len(), 20);
    drop(copy);
    retransmit_queue_remove(runtime, if_id, local, remote);
    check_cumulative_progress(runtime, if_id, local, remote, &resources.command_queue);
    true
}

// Synthetic ticks exercise queue deadlines without sleeping or advancing the
// shared runtime clock. Only the retransmission enters this isolated TX queue.
fn check_cumulative_progress(
    runtime: crate::net::runtime::NetRuntimeHandle,
    if_id: NetIfId,
    local: EndpointAddr,
    remote: EndpointAddr,
    commands: &RuntimeCommandQueue,
) {
    use crate::net::l4::tcp::retransmit::{RetransmitAttempt, RetransmitQueue};
    use crate::net::payload::GeneratedPacketWriter;
    use kernel_api::resource::net::DEFAULT_PACKET_HEADROOM;

    let packet = |seq| {
        let mut writer = GeneratedPacketWriter::new(4, DEFAULT_PACKET_HEADROOM).unwrap();
        writer.write_generated_bytes(b"data").unwrap();
        TcpSegmentBuilder::new(local.port(), remote.port())
            .seq(seq)
            .ack(1)
            .ack_flag()
            .payload_packet(writer.finish().unwrap())
            .build_checked_packet(runtime, local, remote)
            .unwrap()
    };
    let mut queue = RetransmitQueue::new();
    let start = u32::MAX - 1;
    let second = packet(2);
    let backing = second.segments()[0].data().as_ptr();
    queue.push(start, 4, packet(start), 10);
    queue.push(2, 4, second, 11);
    queue.process_sack(&[(2, 6)]);

    // A partial cumulative ACK crosses wrap; duplicate and old ACKs must
    // neither postpone the new deadline nor release the front segment.
    let rto = queue.get_rto();
    assert!(queue.ack_received(0, 50));
    assert!(!queue.ack_received(0, 60));
    assert!(!queue.ack_received(start, 70));
    assert!(queue.check_timeout(10 + rto).is_none());
    let front = queue.check_timeout(50 + rto).unwrap();
    assert_eq!((front.seq, front.send_tick), (start, 10));

    // Only previously SACKed bytes remain. RTO overrides the advisory mark
    // but does not release the retained owner or change its wire image.
    let ack_tick = 50 + rto;
    assert!(queue.ack_received(2, ack_tick));
    let due = ack_tick + queue.get_rto();
    assert!(queue.check_timeout(due - 1).is_none());
    assert!(queue.check_timeout(due).unwrap().is_sacked);
    assert!(matches!(
        queue.fast_retransmit(runtime, if_id, local, remote, due - 1),
        RetransmitAttempt::NoReadySegment
    ));
    assert!(matches!(
        queue.retransmit(runtime, if_id, local, remote, due),
        RetransmitAttempt::Sent
    ));
    let sent = take_sent_segment(commands);
    assert_eq!(sent.payload().segments()[0].data().as_ptr(), backing);
    let retry = due + queue.get_rto();
    assert!(queue.check_timeout(retry - 1).is_none());
    let remaining = queue.check_timeout(retry).unwrap();
    assert!(!remaining.is_sacked);
    assert_eq!(remaining.retransmit_count, 1);
    assert!(queue.ack_received(6, retry));
    assert!(queue.is_empty());
}
