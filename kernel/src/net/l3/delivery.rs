use super::ipv4::IpProtocol;
use crate::net::payload::{OwnedPayloadBounds, OwnedPayloadWindow};
use kernel_api::resource::net::PacketPayload;

/// RFC 792 and RFC 4443 §4.1 permit an Echo header with no following data.
/// Only the protocol can be empty; every PacketPayload still owns real bytes.
#[derive(Debug)]
pub(crate) enum EchoData {
    Empty,
    Bytes(PacketPayload),
}

impl EchoData {
    pub(crate) fn from_request(packet: PacketPayload, offset: usize, len: usize) -> Option<Self> {
        if offset.checked_add(len)? != packet.total_len() {
            return None;
        }
        if len == 0 {
            return Some(Self::Empty);
        }
        OwnedPayloadBounds::checked(&packet, offset, len)?
            .take_from(packet)?
            .into_payload()
            .ok()
            .map(Self::Bytes)
    }

    pub(crate) fn total_len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Bytes(data) => data.total_len(),
        }
    }

    pub(crate) fn append_to(self, header: PacketPayload) -> Option<PacketPayload> {
        match self {
            Self::Empty => Some(header),
            Self::Bytes(data) => header.try_append(data).ok(),
        }
    }
}

pub(crate) struct IpDelivery<A> {
    pub(crate) source: A,
    pub(crate) destination: A,
    pub(crate) hop_limit: u8,
    pub(crate) protocol: IpProtocol,
    pub(crate) transport: OwnedPayloadWindow,
}

impl<A> IpDelivery<A> {
    pub(crate) fn new(
        (source, destination): (A, A),
        hop_limit: u8,
        protocol: IpProtocol,
        packet: PacketPayload,
        offset: usize,
        length: usize,
    ) -> Option<Self> {
        let transport = OwnedPayloadBounds::checked(&packet, offset, length)?.take_from(packet)?;
        Some(Self {
            source,
            destination,
            hop_limit,
            protocol,
            transport,
        })
    }
}
