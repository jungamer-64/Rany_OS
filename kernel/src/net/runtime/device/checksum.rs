//! Ethernet transport checksum preparation on single-owner frames.

use crate::net::l3::ipv4::{IpProtocol, Ipv4Address, pseudo_header_checksum};
use crate::net::l3::ipv6::{Ipv6Address, ipv6_pseudo_header_checksum};
use crate::resource_registry::tx::{ChecksumPlan, TxChecksumPreparation};
use kernel_api::service::netdev::{NETDEV_FLAG_TX_CSUM_OFFLOAD, NETDEV_FLAG_TX_CSUM_PARTIAL};

enum Mode {
    Transport,
    Partial,
}

pub(super) fn plan(flags: u32) -> Option<ChecksumPlan> {
    if flags & NETDEV_FLAG_TX_CSUM_PARTIAL != 0 {
        Some(|bytes| prepare(Mode::Partial, bytes))
    } else if flags & NETDEV_FLAG_TX_CSUM_OFFLOAD != 0 {
        Some(|bytes| prepare(Mode::Transport, bytes))
    } else {
        None
    }
}

fn prepare(mode: Mode, bytes: &[u8]) -> Option<TxChecksumPreparation> {
    let protocol_at = |offset| match *bytes.get(offset)? {
        6 => Some(IpProtocol::Tcp),
        17 => Some(IpProtocol::Udp),
        _ => None,
    };
    let (start, length, protocol, sum) = match (bytes.get(12..14)?, bytes.get(14)? >> 4) {
        ([0x08, 0x00], 4) if bytes.len() >= 34 => {
            let ihl = usize::from(bytes[14] & 0x0f) * 4;
            let total = u16::from_be_bytes([bytes[16], bytes[17]]);
            let fragment = u16::from_be_bytes([bytes[20], bytes[21]]);
            if ihl < 20 || fragment & 0x3fff != 0 {
                return None;
            }
            let length = total.checked_sub(ihl as u16)?;
            let protocol = protocol_at(23)?;
            let sum = pseudo_header_checksum(
                Ipv4Address::new(bytes[26..30].try_into().ok()?),
                Ipv4Address::new(bytes[30..34].try_into().ok()?),
                protocol,
                length,
            );
            (14 + ihl, length, protocol, sum)
        }
        ([0x86, 0xdd], 6) if bytes.len() >= 54 => {
            let length = u16::from_be_bytes([bytes[18], bytes[19]]);
            let protocol = protocol_at(20)?;
            let sum = ipv6_pseudo_header_checksum(
                &Ipv6Address::new(bytes[22..38].try_into().ok()?),
                &Ipv6Address::new(bytes[38..54].try_into().ok()?),
                protocol,
                u32::from(length),
            );
            (54, length, protocol, sum)
        }
        _ => return None,
    };
    // Partial offload covers every byte after start, including any
    // trailing data. Require an exact transport span.
    let transport = bytes.get(start..)?;
    if transport.len() != usize::from(length) {
        return None;
    }
    let offset: u16 = match protocol {
        IpProtocol::Tcp if transport.len() >= 20 => 16,
        IpProtocol::Udp
            if transport.len() >= 8
                && u16::from_be_bytes([transport[4], transport[5]]) == length =>
        {
            6
        }
        _ => return None,
    };
    let seed = match mode {
        Mode::Partial => {
            let sum = (sum & 0xffff) + (sum >> 16);
            ((sum & 0xffff) + (sum >> 16)) as u16
        }
        Mode::Transport => 0,
    };
    Some(TxChecksumPreparation {
        start: u16::try_from(start).ok()?,
        offset,
        seed,
    })
}
