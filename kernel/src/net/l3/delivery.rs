use super::ipv4::IpProtocol;
use crate::net::payload::{OwnedPayloadBounds, OwnedPayloadWindow};
use kernel_api::resource::net::PacketPayload;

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
