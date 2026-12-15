// ============================================================================
// kernel/src/net/services/dns/transport_tcp.rs - サービス / DNS / TCPトランスポート
// ============================================================================

use super::parser::{DnsQuestion, DnsReply};
use super::*;
use crate::net::l4::tcp::TcpConnection;
use crate::net::l4::udp::UdpAddr;
use crate::task::{self, TimeoutResult};

impl DnsClient {
    pub(super) async fn query_single_server(
        &self,
        socket: &crate::net::l4::udp::UdpEndpoint,
        server: DnsServerAddr,
        mut name: DnsNameOwned,
        qtype: DnsQueryType,
        policy: &ResolverPolicy,
    ) -> Result<DnsResponseView, (DnsNameOwned, &'static str)> {
        let dest = Self::udp_addr_for_server(server);
        let id = match self.next_query_id() {
            Ok(id) => id,
            Err(error) => return Err((name, error)),
        };
        for _ in 0..DNS_MAX_RETRIES {
            if !server.is_live(self.runtime)
                || !self.policy_is_current(policy, crate::task::current_tick())
            {
                return Err((name, "DNS server no longer active"));
            }
            let payload = match self.build_query_payload_for_name_with_id(&name, qtype, id) {
                Ok(payload) => payload,
                Err(error) => return Err((name, error)),
            };
            if socket
                .send(crate::net::l4::udp::UdpPayload::Data(payload), dest)
                .await
                .is_err()
            {
                return Err((name, "UDP send failed"));
            }

            let question_name = &mut name;
            let reply = async move {
                // LOOP_PROOF: mode=event; reason=Each receive awaits a datagram and unrelated traffic yields to the attempt deadline.;
                loop {
                    let (if_id, src, _ttl, packet) = socket.recv().await?;
                    let crate::net::l4::udp::UdpPayload::Data(packet) = packet else {
                        task::yield_now().await;
                        continue;
                    };
                    if Self::source_matches_server(src, server)
                        && src.port() == DNS_PORT
                        && !matches!(server.scope(), crate::net::types::InterfaceScope::Pinned(link) if link != if_id)
                    {
                        let question = DnsQuestion {
                            id,
                            name: &*question_name,
                            kind: qtype,
                            policy,
                        };
                        match self.parse_reply(packet, &question) {
                            DnsReply::Unrelated => {}
                            matched => return Ok(matched),
                        }
                    }
                    task::yield_now().await;
                }
            };
            match task::with_timeout(reply, DNS_RETRY_TIMEOUT_MS).await {
                TimeoutResult::Completed(Ok(DnsReply::Answer(result))) => {
                    return result.map_err(|_| (name, "DNS answer rejected"));
                }
                TimeoutResult::Completed(Ok(DnsReply::Truncated)) => {
                    return self.query_tcp(server, name, qtype, policy).await;
                }
                TimeoutResult::Completed(Err(
                    crate::net::types::NetworkError::ResourceExhausted,
                )) => {
                    return Err((name, "DNS receive resources exhausted"));
                }
                TimeoutResult::Completed(_) => return Err((name, "DNS receive ended")),
                TimeoutResult::TimedOut => {}
                TimeoutResult::TimerFailed(cause) => {
                    log::error!("DNS query timer failed: {cause}");
                    return Err((name, "DNS query timer unavailable"));
                }
            }
        }
        Err((name, "DNS query timed out"))
    }

    /// DNS query over TCP (RFC 7766)
    async fn query_tcp(
        &self,
        server: DnsServerAddr,
        name: DnsNameOwned,
        qtype: DnsQueryType,
        policy: &ResolverPolicy,
    ) -> Result<DnsResponseView, (DnsNameOwned, &'static str)> {
        if !server.is_live(self.runtime)
            || !self.policy_is_current(policy, crate::task::current_tick())
        {
            return Err((name, "DNS server no longer active"));
        }
        let query_id = match self.next_query_id() {
            Ok(query_id) => query_id,
            Err(err) => return Err((name, err)),
        };
        let payload = match self.build_tcp_query_payload_for_name_with_id(&name, qtype, query_id) {
            Ok(payload) => payload,
            Err(err) => return Err((name, err)),
        };

        // Keep the question outside the cancellable exchange so a timeout
        // can return the original name to the next server without cloning.
        let request = async move {
            let dest = Self::endpoint_addr_for_server(server);
            let mut connection = TcpConnection::dial_scoped_in(self.runtime, server.scope(), dest)
                .await
                .map_err(|_| "TCP connection failed")?;
            connection
                .send_payload(payload)
                .await
                .map_err(|_| "TCP write failed")?;
            connection
                .drain_tx()
                .await
                .map_err(|_| "TCP write drain failed")?;
            Ok(connection)
        };
        let msg_data = match Self::tcp_exchange(request, DNS_RETRY_TIMEOUT_MS).await {
            Ok(payload) => payload,
            Err(err) => return Err((name, err)),
        };

        let question = DnsQuestion {
            id: query_id,
            name: &name,
            kind: qtype,
            policy,
        };
        match self.parse_reply(msg_data, &question) {
            DnsReply::Answer(Ok(response)) => Ok(response),
            DnsReply::Answer(Err(_)) => Err((name, "DNS answer rejected")),
            DnsReply::Unrelated => Err((name, "DNS reply does not match the query")),
            DnsReply::Truncated => Err((name, "Truncated DNS reply over TCP")),
        }
    }

    /// One deadline covers the lazy dial/write/drain and both reads. Only a
    /// complete frame closes gracefully. Cancelling the exchange drops the
    /// owning TcpConnection, aborting even after a partial frame.
    async fn tcp_exchange(
        request: impl Future<Output = Result<TcpConnection, &'static str>>,
        timeout_ms: u64,
    ) -> Result<PacketPayload, &'static str> {
        async fn read_exact_payload(
            connection: &mut TcpConnection,
            stash: &mut Option<PacketPayload>,
            len: usize,
        ) -> Result<Option<PacketPayload>, &'static str> {
            // LOOP_PROOF: mode=condition; reason=Each iteration awaits a nonempty owned payload, advancing the requested byte prefix or ending on closure or allocation failure.;
            while stash.as_ref().map_or(0, |payload| payload.total_len()) < len {
                let Some(payload) = connection
                    .recv_payload()
                    .await
                    .map_err(|_| "DNS TCP receive failed")?
                else {
                    break;
                };
                let Some(queued) = stash.take() else {
                    *stash = Some(payload);
                    continue;
                };
                match queued.try_append(payload) {
                    Ok(combined) => *stash = Some(combined),
                    Err(error) => {
                        let (queued, _incoming) = error.into_owner();
                        *stash = Some(queued);
                        return Err("TCP receive payload allocation failed");
                    }
                }
            }
            let Some(queued) = stash.take() else {
                return Ok(None);
            };
            if queued.total_len() < len {
                *stash = Some(queued);
                return Ok(None);
            }
            let count = kernel_api::resource::net::PacketByteCount::new(len)
                .ok_or("TCP record length must be non-zero")?;
            match queued.try_take_front(count) {
                Ok(kernel_api::resource::net::PacketPayloadFront::Whole(payload)) => {
                    Ok(Some(payload))
                }
                Ok(kernel_api::resource::net::PacketPayloadFront::Prefix { front, remainder }) => {
                    *stash = Some(remainder);
                    Ok(Some(front))
                }
                Err(error) => {
                    *stash = Some(error.into_owner());
                    Err("TCP payload split failed")
                }
            }
        }

        let exchange = async move {
            let mut connection = request.await?;
            let mut stash = None;
            const BAD_PREFIX: &str =
                "TCP read length prefix failed (connection closed or incomplete)";
            let len_payload = read_exact_payload(&mut connection, &mut stash, 2)
                .await?
                .ok_or(BAD_PREFIX)?;
            let len_buf = crate::net::payload::PacketPayloadView::new(&len_payload)
                .read_array::<2>(0)
                .ok_or("TCP length prefix parse failed")?;
            let msg_len = u16::from_be_bytes(len_buf) as usize;
            if msg_len == 0 {
                return Err(BAD_PREFIX);
            }
            let msg_data = read_exact_payload(&mut connection, &mut stash, msg_len)
                .await?
                .ok_or("TCP read incomplete message")?;
            connection.close();
            Ok(msg_data)
        };
        match task::with_timeout(exchange, timeout_ms).await {
            TimeoutResult::Completed(result) => result,
            TimeoutResult::TimedOut => Err("DNS TCP query timed out"),
            TimeoutResult::TimerFailed(cause) => {
                log::error!("DNS TCP query timer failed: {cause}");
                Err("DNS query timer unavailable")
            }
        }
    }

    fn udp_addr_for_server(server: DnsServerAddr) -> UdpAddr {
        match server {
            DnsServerAddr::V4(ip) | DnsServerAddr::PrimaryV4 { address: ip, .. } => {
                UdpAddr::new(ip, DNS_PORT)
            }
            DnsServerAddr::ConfiguredV6(ip)
            | DnsServerAddr::PrimaryV6 { address: ip, .. }
            | DnsServerAddr::AdvertisedV6 { address: ip, .. } => UdpAddr::new_v6(ip, DNS_PORT),
        }
    }

    fn source_matches_server(src: UdpAddr, server: DnsServerAddr) -> bool {
        match server {
            DnsServerAddr::V4(ip) | DnsServerAddr::PrimaryV4 { address: ip, .. } => {
                src.ip_v4() == Some(ip)
            }
            DnsServerAddr::ConfiguredV6(ip)
            | DnsServerAddr::PrimaryV6 { address: ip, .. }
            | DnsServerAddr::AdvertisedV6 { address: ip, .. } => src.ip_v6() == Some(ip),
        }
    }

    fn endpoint_addr_for_server(server: DnsServerAddr) -> crate::net::l4::types::EndpointAddr {
        use crate::net::l4::types::EndpointAddr;

        match server {
            DnsServerAddr::V4(ip) | DnsServerAddr::PrimaryV4 { address: ip, .. } => {
                EndpointAddr::new(ip.octets(), DNS_PORT)
            }
            DnsServerAddr::ConfiguredV6(ip)
            | DnsServerAddr::PrimaryV6 { address: ip, .. }
            | DnsServerAddr::AdvertisedV6 { address: ip, .. } => {
                EndpointAddr::new_v6(ip.octets(), DNS_PORT)
            }
        }
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
mod tests {
    use super::*;
    use crate::net::l4::socket::{Socket, TcpSocketState, lookup_socket_in};
    use crate::net::l4::tcp::tcb::TcpControlBlock;
    use crate::net::l4::test_support::packet_fixture_with_data;
    use crate::net::l4::types::EndpointAddr;
    use crate::net::runtime::context::tests::runtime_fixture;
    use crate::net::runtime::manager::NetIfId;
    use crate::net::runtime::transport::tcp_table_in;
    use core::future::{pending, ready};
    use core::task::{Context, Poll, Waker};

    // The executor polls the exchange before its timer. A zero budget lets us
    // force expiration on the first wait without changing the shared clock.
    #[test]
    fn tcp_fallback_times_out_and_aborts_an_unfinished_dial() {
        let runtime = runtime_fixture();
        let socket = Socket::new_tcp_in(runtime, TcpSocketState::Connecting);
        let id = socket.socket_id();
        let table = tcp_table_in(runtime);
        table
            .insert(TcpControlBlock::start_connect(
                id,
                EndpointAddr::new([192, 0, 2, 1], 50001),
                EndpointAddr::new([192, 0, 2, 2], DNS_PORT),
                1,
                true,
                NetIfId(1),
            ))
            .unwrap();
        let dial = async move {
            let connection = TcpConnection::from_socket(socket);
            pending::<()>().await;
            Ok(connection)
        };
        let mut exchange = core::pin::pin!(DnsClient::tcp_exchange(dial, 0));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            exchange.as_mut().poll(&mut cx),
            Poll::Ready(Err("DNS TCP query timed out"))
        ));
        assert!(lookup_socket_in(runtime, id).is_none());
        assert!(table.read_by_socket_id(id, |_| ()).is_none());
    }

    #[test]
    fn tcp_fallback_aborts_stalled_prefix_and_body_but_accepts_complete_frames() {
        let runtime = runtime_fixture();
        for bytes in [b"".as_slice(), b"\0", b"\0\x02", b"\0\x02a", b"\0\x02ab"] {
            let socket = Socket::new_tcp_in(runtime, TcpSocketState::Connected);
            if !bytes.is_empty() {
                let payload = PacketPayload::try_single(packet_fixture_with_data(bytes)).unwrap();
                assert_eq!(socket.try_push_payload(payload).unwrap(), bytes.len());
            }
            let request = ready(Ok(TcpConnection::from_socket(socket)));
            let mut exchange = core::pin::pin!(DnsClient::tcp_exchange(request, 0));
            let mut cx = Context::from_waker(Waker::noop());
            let Poll::Ready(result) = exchange.as_mut().poll(&mut cx) else {
                panic!("a stalled DNS peer cannot outlive the deadline");
            };
            if bytes == b"\0\x02ab" {
                let frame = result.unwrap();
                let view = crate::net::payload::PacketPayloadView::new(&frame);
                assert_eq!(view.read_array::<2>(0), Some(*b"ab"));
            } else {
                assert!(matches!(result, Err("DNS TCP query timed out")));
                assert!(lookup_socket_in(runtime, socket.socket_id()).is_none());
            }
        }
    }
}
