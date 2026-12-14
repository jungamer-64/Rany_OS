// ============================================================================
// kernel/src/net/l3/ipv4/processor_runtime_impl.rs - L3 / IPv4 / ランタイム処理
// ============================================================================

use super::*;
use crate::net::datapath::mempool::PacketRef;
use crate::net::l3::delivery::IpDelivery;
use kernel_api::resource::net::PacketPayload;

pub(crate) struct Ipv4IngressPacket {
    packet: PacketRef,
    header: Ipv4Header,
}

impl Ipv4IngressPacket {
    pub(crate) fn parse(packet: PacketRef) -> Option<Self> {
        let data = packet.data();
        let header = *Ipv4Header::parse_prefix(data, data.len())?;
        Some(Self { packet, header })
    }

    pub(crate) fn header(&self) -> &Ipv4Header {
        &self.header
    }

    pub(crate) fn is_fragment(&self) -> bool {
        self.header.more_fragments() || self.header.fragment_offset() != 0
    }

    pub(crate) fn transport_bytes(&self) -> &[u8] {
        &self.packet.data()[self.header.header_len()..usize::from(self.header.total_length())]
    }

    pub(crate) fn into_packet(self) -> PacketRef {
        self.packet
    }
}

impl Ipv4Processor {
    pub(crate) fn process_ingress(
        &mut self,
        ingress: Ipv4IngressPacket,
        current_time: u64,
    ) -> Ipv4ProcessResult {
        let header = ingress.header;
        let header_len = header.header_len();
        let header_bytes = &ingress.packet.data()[..header_len];

        if !Ipv4Header::header_checksum_is_valid(header_bytes) {
            self.stats.checksum_errors += 1;
            return Ipv4ProcessResult::Error;
        }

        let dst = header.destination();
        if !self.is_for_us(&dst) {
            self.stats.rx_dropped += 1;
            return Ipv4ProcessResult::Dropped;
        }

        self.stats.rx_packets += 1;
        let src = header.source();
        if self.should_drop_src_dst_pair(src, dst)
            || self.should_drop_martian_source(src)
            || self.should_drop_forbidden_options(header_bytes, header_len)
        {
            return Ipv4ProcessResult::Dropped;
        }

        if ingress.is_fragment() {
            return self.process_fragment(
                ingress.packet,
                header,
                Self::normalize_time(current_time),
            );
        }

        let Ok(original) = PacketPayload::try_single(ingress.packet) else {
            self.stats.rx_errors += 1;
            return Ipv4ProcessResult::Error;
        };
        let protocol = header.protocol();
        if !matches!(
            protocol,
            IpProtocol::Icmp | IpProtocol::Igmp | IpProtocol::Tcp | IpProtocol::Udp
        ) {
            return Ipv4ProcessResult::UnknownProtocol(protocol.into(), src, original);
        }
        let Some(delivery) = IpDelivery::new(
            (src, dst),
            header.ttl(),
            protocol,
            original,
            header_len,
            usize::from(header.total_length()) - header_len,
        ) else {
            self.stats.rx_errors += 1;
            return Ipv4ProcessResult::Error;
        };
        Ipv4ProcessResult::Deliver(delivery)
    }

    #[inline]
    fn normalize_time(current_time: u64) -> u64 {
        // SECURITY: fragment timeout 処理のため valid timestamp を保証する。
        // If 0 is provided, fall back to the system uptime.
        if current_time == 0 {
            crate::time::get_uptime_ms()
        } else {
            current_time
        }
    }

    /// Check if a packet is for us
    pub(crate) fn is_for_us(&self, addr: &Ipv4Address) -> bool {
        // DHCP取得フェーズ（ローカルIP未設定=0.0.0.0）では、
        // サーバが提案IPアドレス宛にOFFER/ACKをユニキャスト送信するため
        // 全てのIPv4パケットを受理する。DHCPリース取得後は通常フィルタに戻る。
        if self.config.address.is_any() {
            return true;
        }
        *addr == self.config.address
            || addr.is_broadcast()
            || self.config.is_directed_broadcast(*addr)
            || addr.is_multicast() // Allow multicast for group processing
    }
}

#[cfg(test)]
#[test]
fn ipv4_local_delivery_distinguishes_point_to_point_peers_from_broadcast() {
    use crate::net::payload::RxSlotBudget;

    static SLOTS: RxSlotBudget = RxSlotBudget::new(1);
    let mut config = Ipv4Config::default();
    let mut ip = Ipv4Processor::new(config, &SLOTS);
    let low = Ipv4Address::new([10, 1, 2, 8]);
    let high = Ipv4Address::new([10, 1, 2, 9]);
    assert!(ip.is_for_us(&high), "allow a DHCP offer before assignment");
    for (local, peer) in [(low, high), (high, low)] {
        config.address = local;
        for mask in [254, 255] {
            config.subnet_mask = Ipv4Address::new([255, 255, 255, mask]);
            ip.set_config(config);
            assert!(ip.is_for_us(&local));
            assert!(!ip.is_for_us(&peer));
            assert!(ip.is_for_us(&Ipv4Address::BROADCAST));
            assert!(ip.is_for_us(&Ipv4Address::new([224, 0, 0, 1])));
        }
    }
    config.subnet_mask = Ipv4Address::new([255, 255, 255, 252]);
    ip.set_config(config);
    assert!(ip.is_for_us(&Ipv4Address::new([10, 1, 2, 11])));
    assert!(!ip.is_for_us(&Ipv4Address::new([10, 1, 2, 10])));
}
