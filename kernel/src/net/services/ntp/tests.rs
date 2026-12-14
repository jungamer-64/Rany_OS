// ============================================================================
// kernel/src/net/services/ntp/tests.rs - サービス / NTP / テスト
// ============================================================================

use super::*;

#[cfg(feature = "qemu-test-export")]
pub(crate) fn verify_request_pool(runtime: NetRuntimeHandle) {
    use crate::net::datapath::mempool::header_pool_alloc_count_in;

    // Exercise the request builder without contacting a server or setting time.
    let mut request = NtpHeader::new_client_request();
    request.transmit_timestamp = NtpTimestamp::from_be_bytes([1, 2, 3, 4, 5, 6, 7, 8]);
    let before = header_pool_alloc_count_in(runtime).expect("isolated NTP header pool");
    let payload = request.request_payload_in(runtime).expect("NTP request");
    assert_eq!(header_pool_alloc_count_in(runtime), Some(before + 1));
    let [packet] = payload.segments() else {
        panic!("expected a single NTP request segment")
    };
    let mut expected = [0u8; 48];
    expected[0] = 0x23; // LI 0, version 4, client mode
    expected[40..].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(packet.headroom(), DEFAULT_PACKET_HEADROOM);
    assert_eq!(packet.data(), &expected);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
pub fn test_ntp_timestamp_to_unix() {
    // 2026-01-01 00:00:00 UTC
    // Unix: 1735689600
    // NTP: 1735689600 + 2208988800 = 3944678400
    let ntp = NtpTimestamp {
        seconds: 3944678400u32.to_be_bytes(),
        fraction: [0; 4],
    };
    assert_eq!(ntp.to_unix_seconds(), Some(1735689600));
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
pub fn test_ntp_timestamp_rejects_pre_unix_epoch() {
    let before_unix_epoch = NtpTimestamp {
        seconds: 2_208_988_799u32.to_be_bytes(),
        fraction: [0; 4],
    };

    assert_eq!(before_unix_epoch.to_unix_seconds(), None);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
pub fn test_ntp_timestamp_rejects_unsupported_era_without_anchor() {
    let era_one_low_word = NtpTimestamp {
        seconds: 1u32.to_be_bytes(),
        fraction: [0; 4],
    };

    assert_eq!(era_one_low_word.to_unix_seconds(), None);
}

#[cfg(test)]
#[cfg_attr(any(feature = "std", target_os = "linux"), test)]
#[cfg_attr(not(any(feature = "std", target_os = "linux")), test_case)]
fn test_ntp_one_deadline_covers_send_and_reply() {
    use core::cell::Cell;
    use core::future::poll_fn;
    use core::task::{Context, Poll, Waker};

    let mut cx = Context::from_waker(Waker::noop());
    for admit in [false, true] {
        let can_send = Cell::new(false);
        let waiting_for_reply = Cell::new(false);
        let expired = Cell::new(false);
        let send = poll_fn(|_| {
            assert!(!expired.get(), "send retried after expiry");
            if can_send.get() {
                Poll::Ready(Ok(NtpHeader::SIZE))
            } else {
                Poll::Pending
            }
        });
        let receive = poll_fn(|_| {
            waiting_for_reply.set(true);
            Poll::Pending::<Result<(), NetworkError>>
        });
        let deadline = poll_fn(|_| {
            if expired.get() {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        });
        let mut exchange = core::pin::pin!(exchange_with_deadline(send, receive, deadline));
        assert!(exchange.as_mut().poll(&mut cx).is_pending());
        assert!(!waiting_for_reply.get());
        can_send.set(admit);
        assert!(exchange.as_mut().poll(&mut cx).is_pending());
        assert_eq!(waiting_for_reply.get(), admit);
        expired.set(true);
        assert_eq!(
            exchange.as_mut().poll(&mut cx),
            Poll::Ready(Err(EndpointError::Timeout))
        );
    }
}

#[cfg(test)]
#[cfg_attr(any(feature = "std", target_os = "linux"), test)]
#[cfg_attr(not(any(feature = "std", target_os = "linux")), test_case)]
fn test_ntp_timer_failure_and_exchange_results_are_distinct() {
    use core::future::{pending, ready};
    use core::task::{Context, Poll, Waker};

    let mut cx = Context::from_waker(Waker::noop());
    let failed = exchange_with_deadline(
        ready(Ok(NtpHeader::SIZE)),
        ready(Ok(7u8)),
        ready(Err(TimerError::MemoryExhausted)),
    );
    assert_eq!(
        core::pin::pin!(failed).poll(&mut cx),
        Poll::Ready(Err(EndpointError::Timer(TimerError::MemoryExhausted)))
    );
    let mut run = |send, reply| {
        let exchange = exchange_with_deadline(ready(send), ready(reply), pending());
        core::pin::pin!(exchange).poll(&mut cx)
    };
    assert_eq!(run(Ok(48), Ok(7u8)), Poll::Ready(Ok(7)));
    assert_eq!(
        run(Err(NetworkError::ConnectionClosed), Ok(7)),
        Poll::Ready(Err(EndpointError::Internal))
    );
    assert_eq!(
        run(Ok(48), Err(NetworkError::ConnectionClosed)),
        Poll::Ready(Err(EndpointError::NotConnected))
    );
    assert_eq!(
        run(Ok(48), Err(NetworkError::ResourceExhausted)),
        Poll::Ready(Err(EndpointError::ResourceExhausted))
    );
}

#[cfg(test)]
#[cfg_attr(any(feature = "std", target_os = "linux"), test)]
#[cfg_attr(not(any(feature = "std", target_os = "linux")), test_case)]
fn test_ntp_time_selection_requires_a_synchronized_server_stratum() {
    let select = |flags, stratum| {
        let mut bytes = [0u8; NtpHeader::SIZE];
        bytes[0] = flags;
        bytes[1] = stratum;
        // Fixed era-0 time: one second after the Unix epoch.
        bytes[40..44].copy_from_slice(&2_208_988_801u32.to_be_bytes());
        NtpHeader::decode(&bytes)
            .expect("server header")
            .synchronized_server_seconds(4)
    };
    for stratum in [1, 2, 15] {
        assert_eq!(select(0x24, stratum), Some(1));
    }
    for stratum in [0, 16, 17, 255] {
        assert_eq!(select(0x24, stratum), None);
    }
    assert_eq!(select(0xe4, 1), None); // unsynchronized leap indicator
    assert_eq!(select(0x1c, 1), None); // wrong version
    assert_eq!(select(0x23, 1), None); // client mode
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
pub fn test_ntp_header_layout() {
    assert_eq!(NtpHeader::SIZE, 48);
    let req = NtpHeader::new_client_request();
    assert_eq!(req.mode(), 3);
    assert_eq!(req.version(), 4);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
pub fn test_ntp_header_roundtrip_uses_fixed_wire_bytes() {
    let mut header = NtpHeader::new_client_request();
    header.stratum = 2;
    header.poll = -6;
    header.precision = -20;
    header.root_delay = [1, 2, 3, 4];
    header.root_dispersion = [5, 6, 7, 8];
    header.reference_id = *b"LOCL";
    header.reference_timestamp = NtpTimestamp::from_be_bytes([9, 10, 11, 12, 13, 14, 15, 16]);
    header.origin_timestamp = NtpTimestamp::from_be_bytes([17, 18, 19, 20, 21, 22, 23, 24]);
    header.receive_timestamp = NtpTimestamp::from_be_bytes([25, 26, 27, 28, 29, 30, 31, 32]);
    header.transmit_timestamp = NtpTimestamp::from_be_bytes([33, 34, 35, 36, 37, 38, 39, 40]);

    let bytes = header.encode();
    assert_eq!(bytes.len(), NtpHeader::SIZE);
    assert_eq!(bytes[0], (4 << 3) | 3);
    assert_eq!(bytes[1], 2);
    assert_eq!(bytes[2], (-6i8) as u8);
    assert_eq!(bytes[3], (-20i8) as u8);
    assert_eq!(&bytes[4..8], &[1, 2, 3, 4]);
    assert_eq!(&bytes[12..16], b"LOCL");

    let decoded = NtpHeader::decode(&bytes).expect("encoded header should decode");
    assert_eq!(decoded.mode(), 3);
    assert_eq!(decoded.version(), 4);
    assert_eq!(decoded.stratum, 2);
    assert_eq!(decoded.poll, -6);
    assert_eq!(decoded.precision, -20);
    assert_eq!(
        decoded.transmit_timestamp.to_be_bytes(),
        [33, 34, 35, 36, 37, 38, 39, 40]
    );
}
