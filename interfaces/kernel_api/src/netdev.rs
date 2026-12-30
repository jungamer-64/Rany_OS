// ============================================================================
// interfaces/kernel_api/src/netdev.rs - Network device discovery and runtime traits
// ============================================================================

extern crate alloc;

use crate::resource::net::{PacketByteCount, PacketDmaRegion, PacketRef};
use crate::service::kernel;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::num::NonZeroU16;
use core::num::NonZeroU64;
use core::num::NonZeroUsize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MacAddress(pub [u8; 6]);

impl MacAddress {
    pub const ZERO: Self = Self([0; 6]);

    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    pub const fn from_octets(a: u8, b: u8, c: u8, d: u8, e: u8, f: u8) -> Self {
        Self([a, b, c, d, e, f])
    }

    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NetPortId(pub u64);

impl NetPortId {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PrimaryPortPolicy {
    #[default]
    Auto,
    Prefer,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NetLogLevel {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
    Trace = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetDriverEvent {
    Interrupt,
    QueueWake { queue_index: u16 },
    Poll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetRxFrameLayout {
    frame_len: PacketByteCount,
    header_len: u16,
    payload_len: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum NetGsoKind {
    #[default]
    None = 0,
    TcpV4 = 1,
    TcpV6 = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetGso {
    kind: NetGsoKind,
    size: NonZeroU16,
}

impl NetGso {
    pub const fn new(kind: NetGsoKind, size: NonZeroU16) -> Option<Self> {
        if matches!(kind, NetGsoKind::None) {
            None
        } else {
            Some(Self { kind, size })
        }
    }

    pub const fn kind(self) -> NetGsoKind {
        self.kind
    }

    pub const fn size(self) -> NonZeroU16 {
        self.size
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct NetOffloadCapabilities(u32);

impl NetOffloadCapabilities {
    pub const TX_CSUM: u32 = 1 << 0;
    pub const RX_CSUM: u32 = 1 << 1;
    pub const TX_TSO4: u32 = 1 << 2;
    pub const TX_TSO6: u32 = 1 << 3;
    pub const RX_TSO4: u32 = 1 << 4;
    pub const RX_TSO6: u32 = 1 << 5;

    pub const fn new(bits: u32) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn contains(self, bit: u32) -> bool {
        self.0 & bit != 0
    }
}

impl NetRxFrameLayout {
    pub fn new(frame_len: PacketByteCount, header_len: usize, payload_len: usize) -> Option<Self> {
        if header_len > u16::MAX as usize || payload_len > u16::MAX as usize {
            return None;
        }
        if header_len.checked_add(payload_len)? != frame_len.get() {
            return None;
        }
        Some(Self {
            frame_len,
            header_len: header_len as u16,
            payload_len: payload_len as u16,
        })
    }

    pub fn whole_payload(frame_len: PacketByteCount) -> Option<Self> {
        Self::new(frame_len, 0, frame_len.get())
    }

    pub const fn frame_len(self) -> PacketByteCount {
        self.frame_len
    }

    pub const fn header_len(self) -> usize {
        self.header_len as usize
    }

    pub const fn payload_len(self) -> usize {
        self.payload_len as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetRxMeta {
    queue_index: u16,
    layout: NetRxFrameLayout,
    flags: u32,
    gso: Option<NetGso>,
}

pub const NET_RX_FLAG_IP_CSUM_VERIFIED: u32 = 1 << 0;
pub const NET_RX_FLAG_L4_CSUM_VERIFIED: u32 = 1 << 1;

impl NetRxMeta {
    pub const fn new(queue_index: u16, layout: NetRxFrameLayout, flags: u32) -> Self {
        Self {
            queue_index,
            layout,
            flags,
            gso: None,
        }
    }

    pub const fn queue_index(self) -> u16 {
        self.queue_index
    }

    pub const fn layout(self) -> NetRxFrameLayout {
        self.layout
    }

    pub const fn flags(self) -> u32 {
        self.flags
    }

    pub const fn gso(self) -> Option<NetGso> {
        self.gso
    }

    pub const fn with_gso(mut self, gso: Option<NetGso>) -> Self {
        self.gso = gso;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxCompletionTicket(NonZeroU64);

impl TxCompletionTicket {
    pub const fn new(id: u64) -> Option<Self> {
        match NonZeroU64::new(id) {
            Some(id) => Some(Self(id)),
            None => None,
        }
    }

    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetTxMeta {
    pub queue_index: Option<u16>,
    pub flags: u32,
    pub vlan_tag: Option<u16>,
    pub checksum_start: Option<u16>,
    pub checksum_offset: Option<u16>,
    pub gso: Option<NetGso>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TxLeaseId(NonZeroU64);

impl TxLeaseId {
    pub const fn new(id: u64) -> Option<Self> {
        match NonZeroU64::new(id) {
            Some(id) => Some(Self(id)),
            None => None,
        }
    }

    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxDeviceOutcome {
    Transmitted,
    NotTransmitted,
    OutcomeUnknown,
}

/// One published completion route over retained packet regions. The regions
/// carry backing lifetime; the runtime owns CPU access through completion.
pub struct TxPacketSubmission<'a> {
    lease_id: TxLeaseId,
    regions: &'a [PacketDmaRegion],
}
impl<'a> TxPacketSubmission<'a> {
    /// # Safety
    /// The runtime has published `lease_id` before calling the driver. Every
    /// region comes from a consumed packet owner or a frozen payload, so no CPU
    /// handle can write its bytes until exactly-once DMA completion or proven
    /// rejection. The driver may complete synchronously; regions retain backing
    /// until this descriptor visit ends. No DMA is authorized by addresses alone.
    ///
    /// # Errors
    /// Empty region lists grant no submission authority.
    pub unsafe fn new(lease_id: TxLeaseId, regions: &'a [PacketDmaRegion]) -> Option<Self> {
        (!regions.is_empty()).then_some(Self { lease_id, regions })
    }
    /// Read the frozen, initialized segments for the duration of this offer.
    pub fn chunks(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.regions.iter().map(|region| {
            // SAFETY: construction requires frozen or consumed CPU ownership
            // and TX grants read access only. Each counted region retains its
            // entire initialized range even through synchronous completion.
            unsafe { core::slice::from_raw_parts(region.cpu_ptr(), region.len().get()) }
        })
    }

    pub const fn lease_id(&self) -> TxLeaseId {
        self.lease_id
    }
    pub const fn regions(&self) -> &'a [PacketDmaRegion] {
        self.regions
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetPortStats {
    /// Driver-reported cumulative TX packet count. Drivers may count at
    /// submission admission or when a completion notification is accepted.
    /// This is not a uniform completion count or a guarantee of delivery.
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_errors: u64,
    pub rx_errors: u64,
    pub initialized: bool,
}

pub const NETDEV_FLAG_ADMIN_UP: u32 = 1 << 0;
pub const NETDEV_FLAG_BOUND_PORT: u32 = 1 << 1;
pub const NETDEV_FLAG_HEALTHY: u32 = 1 << 2;
pub const NETDEV_FLAG_PRIMARY: u32 = 1 << 3;
pub const NETDEV_FLAG_LINK_UP: u32 = 1 << 4;
/// The driver can reliably switch queue interrupt delivery on and off.
pub const NETDEV_FLAG_INTERRUPT_MODERATION: u32 = 1 << 5;
pub const NETDEV_FLAG_TX_CSUM_OFFLOAD: u32 = 1 << 6;
pub const NETDEV_FLAG_RX_CSUM_OFFLOAD: u32 = 1 << 7;
pub const NETDEV_FLAG_TX_TSO4_OFFLOAD: u32 = 1 << 8;
pub const NETDEV_FLAG_TX_TSO6_OFFLOAD: u32 = 1 << 9;
pub const NETDEV_FLAG_RX_TSO4_OFFLOAD: u32 = 1 << 10;
pub const NETDEV_FLAG_RX_TSO6_OFFLOAD: u32 = 1 << 11;
/// The TX checksum engine takes an in-packet transport pseudo-header seed.
pub const NETDEV_FLAG_TX_CSUM_PARTIAL: u32 = 1 << 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetDeviceInfo {
    pub port_id: NetPortId,
    pub if_id: Option<u16>,
    pub driver_name: &'static str,
    pub queue_pairs: u16,
    pub max_tx_segments: NonZeroU16,
    pub mtu: u32,
    pub mac: MacAddress,
    pub flags: u32,
}

impl Default for NetDeviceInfo {
    fn default() -> Self {
        Self {
            port_id: NetPortId::new(0),
            if_id: None,
            driver_name: "unknown",
            queue_pairs: 1,
            max_tx_segments: NonZeroU16::MIN,
            mtu: 1500,
            mac: MacAddress::ZERO,
            flags: 0,
        }
    }
}

#[derive(Clone, Copy)]
pub struct NetPortRuntimeCookie(NonZeroUsize);

impl NetPortRuntimeCookie {
    pub const unsafe fn from_raw_unchecked(raw: usize) -> Self {
        Self(unsafe { NonZeroUsize::new_unchecked(raw) })
    }

    pub const fn from_raw(raw: usize) -> Option<Self> {
        match NonZeroUsize::new(raw) {
            Some(raw) => Some(Self(raw)),
            None => None,
        }
    }

    pub const fn as_raw(self) -> usize {
        self.0.get()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxBufferErrorCause {
    VisibleData,
    EmptyWritableRegion,
}

#[derive(Debug)]
pub struct RxBufferBuildError {
    cause: RxBufferErrorCause,
    packet: PacketRef,
}

impl RxBufferBuildError {
    pub const fn cause(&self) -> RxBufferErrorCause {
        self.cause
    }

    pub fn into_packet(self) -> PacketRef {
        self.packet
    }
}

#[derive(Debug)]
pub struct RxBuffer {
    packet: PacketRef,
    region: PacketDmaRegion,
}

impl RxBuffer {
    /// # Errors
    /// Returns the unchanged packet if it already exposes data or has no writable
    /// capacity. Device admission is performed against the retained region.
    pub fn try_from_empty_packet(packet: PacketRef) -> Result<Self, RxBufferBuildError> {
        if !packet.is_empty() {
            return Err(RxBufferBuildError {
                cause: RxBufferErrorCause::VisibleData,
                packet,
            });
        }
        let Some(region) = packet.rx_dma_region() else {
            return Err(RxBufferBuildError {
                cause: RxBufferErrorCause::EmptyWritableRegion,
                packet,
            });
        };
        Ok(Self { packet, region })
    }

    pub const fn writable_region(&self) -> &PacketDmaRegion {
        &self.region
    }

    /// Write an entire software-received frame directly into its leased slot.
    ///
    /// # Errors
    /// A mismatched length or insufficient capacity returns the unchanged lease.
    pub fn receive(
        self,
        bytes: &[u8],
        meta: NetRxMeta,
    ) -> Result<ReceivedPacket, RxCompletionError> {
        if bytes.len() != meta.layout().frame_len().get() || bytes.len() > self.region.len().get() {
            return Err(RxCompletionError {
                cause: crate::resource::net::PacketWindowError::OutOfBounds,
                buffer: self,
            });
        }
        // SAFETY: the empty packet grants exclusive access to the writable
        // partition. No safe slice can alias it. The length check covers
        // the entire write and publication occurs only after the copy.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                self.region.cpu_ptr().cast_mut(),
                bytes.len(),
            );
            self.complete(meta)
        }
    }

    /// Complete a device write without initializing or exposing the unused tail.
    ///
    /// # Safety
    /// The driver has validated this buffer's hardware completion and the
    /// device no longer writes it. Every byte in the completed frame is
    /// initialized; the reported layout belongs to this same buffer lease.
    ///
    /// # Errors
    /// A frame beyond the writable region returns the same completed buffer.
    /// Its CPU owner may retry publication with a corrected validated layout.
    pub unsafe fn complete(mut self, meta: NetRxMeta) -> Result<ReceivedPacket, RxCompletionError> {
        // SAFETY: the caller proved DMA completion and initialization for this
        // buffer. Publication only changes the private visible window.
        if let Err(cause) = unsafe {
            self.packet
                .publish_device_written(meta.layout().frame_len())
        } {
            return Err(RxCompletionError {
                cause,
                buffer: self,
            });
        }
        Ok(ReceivedPacket {
            packet: self.packet,
            meta,
        })
    }
}

/// The frame bound was rejected. The buffer is CPU-owned and reusable.
#[derive(Debug)]
pub struct RxCompletionError {
    cause: crate::resource::net::PacketWindowError,
    buffer: RxBuffer,
}

impl RxCompletionError {
    pub const fn cause(&self) -> crate::resource::net::PacketWindowError {
        self.cause
    }
    pub fn into_buffer(self) -> RxBuffer {
        self.buffer
    }
}

#[derive(Debug)]
pub struct ReceivedPacket {
    packet: PacketRef,
    meta: NetRxMeta,
}

impl ReceivedPacket {
    pub fn into_parts(self) -> (PacketRef, NetRxMeta) {
        (self.packet, self.meta)
    }
}

/// A completed RX buffer was consumed but its frame was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxSubmitError {
    PortUnavailable,
    PortStopped,
    InterfaceDown,
    InvalidFrame,
    QueueUnavailable,
    QueueClosed,
    QueueFull,
    QueueContended,
}

impl RxSubmitError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PortUnavailable => "RX port unavailable",
            Self::PortStopped => "RX port stopped",
            Self::InterfaceDown => "RX interface not operational",
            Self::InvalidFrame => "invalid RX frame layout",
            Self::QueueUnavailable => "RX command queue unavailable",
            Self::QueueClosed => "RX command queue closed",
            Self::QueueFull => "RX command queue full",
            Self::QueueContended => "RX command queue contended",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RxLeaseError {
    PortUnavailable,
    PoolExhausted,
    BufferUnavailable,
}

pub struct NetPortRuntimeOps {
    pub lease_rx_buffer: fn(NetPortRuntimeCookie, NetPortId) -> Result<RxBuffer, RxLeaseError>,
    pub submit_rx: fn(NetPortRuntimeCookie, NetPortId, ReceivedPacket) -> Result<(), RxSubmitError>,
    pub complete_tx_lease:
        fn(NetPortRuntimeCookie, NetPortId, TxLeaseId, TxDeviceOutcome) -> Result<(), &'static str>,
    pub schedule_event:
        fn(NetPortRuntimeCookie, NetPortId, NetDriverEvent) -> Result<(), &'static str>,
    pub update_link: fn(NetPortRuntimeCookie, NetPortId, bool) -> Result<(), &'static str>,
    pub log: fn(NetLogLevel, &str),
}

impl NetPortRuntimeOps {
    pub const fn new(
        lease_rx_buffer: fn(NetPortRuntimeCookie, NetPortId) -> Result<RxBuffer, RxLeaseError>,
        submit_rx: fn(NetPortRuntimeCookie, NetPortId, ReceivedPacket) -> Result<(), RxSubmitError>,
        complete_tx_lease: fn(
            NetPortRuntimeCookie,
            NetPortId,
            TxLeaseId,
            TxDeviceOutcome,
        ) -> Result<(), &'static str>,
        schedule_event: fn(
            NetPortRuntimeCookie,
            NetPortId,
            NetDriverEvent,
        ) -> Result<(), &'static str>,
        update_link: fn(NetPortRuntimeCookie, NetPortId, bool) -> Result<(), &'static str>,
        log: fn(NetLogLevel, &str),
    ) -> Self {
        Self {
            lease_rx_buffer,
            submit_rx,
            complete_tx_lease,
            schedule_event,
            update_link,
            log,
        }
    }
}

#[derive(Clone, Copy)]
pub struct NetPortRuntimeHandle {
    context: NetPortRuntimeCookie,
    port_id: NetPortId,
    ops: &'static NetPortRuntimeOps,
}

impl NetPortRuntimeHandle {
    pub const fn new(
        context: NetPortRuntimeCookie,
        port_id: NetPortId,
        ops: &'static NetPortRuntimeOps,
    ) -> Self {
        Self {
            context,
            port_id,
            ops,
        }
    }

    pub const fn port_id(self) -> NetPortId {
        self.port_id
    }

    pub fn lease_rx_buffer(self) -> Option<RxBuffer> {
        self.try_lease_rx_buffer().ok()
    }

    /// # Errors
    /// Distinguishes transient pool pressure from stopped ports and backing failures.
    pub fn try_lease_rx_buffer(self) -> Result<RxBuffer, RxLeaseError> {
        (self.ops.lease_rx_buffer)(self.context, self.port_id)
    }

    /// # Errors
    /// Returns the admission failure after consuming the completed buffer.
    pub fn submit_rx(self, packet: ReceivedPacket) -> Result<(), RxSubmitError> {
        (self.ops.submit_rx)(self.context, self.port_id, packet)
    }

    /// # Errors
    ///
    /// Returns an error if the request is invalid, required resources are unavailable, or the operation fails.
    pub fn complete_tx_lease(
        self,
        lease_id: TxLeaseId,
        outcome: TxDeviceOutcome,
    ) -> Result<(), &'static str> {
        (self.ops.complete_tx_lease)(self.context, self.port_id, lease_id, outcome)
    }

    /// # Errors
    ///
    /// Returns an error if the request is invalid, required resources are unavailable, or the operation fails.
    pub fn schedule_event(self, event: NetDriverEvent) -> Result<(), &'static str> {
        (self.ops.schedule_event)(self.context, self.port_id, event)
    }

    /// # Errors
    ///
    /// Returns an error if the requested state transition is invalid or cannot be completed.
    pub fn update_link(self, up: bool) -> Result<(), &'static str> {
        (self.ops.update_link)(self.context, self.port_id, up)
    }

    pub fn log(self, level: NetLogLevel, message: &str) {
        (self.ops.log)(level, message);
    }
}

impl core::fmt::Debug for NetPortRuntimeHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NetPortRuntimeHandle")
            .field("port_id", &self.port_id)
            .finish()
    }
}

/// A device implementation owns every accepted DMA operation and completion.
///
/// # Safety
/// TX rejection must retain no device access. Acceptance grants reads until an
/// exactly-once completion after hardware access ends. RX writes stay within a
/// retained leased region and publication proves completion/initialization.
/// Successful stop ends every access and callback; failure retains their owners.
pub unsafe trait NetDevicePort: NetPortControl {
    /// # Safety
    /// Submit only to the port that owns the published completion route.
    /// Keep its leases until rejection, completion or confirmed shutdown.
    ///
    /// # Errors
    /// Rejection leaves no hardware access or pending completion.
    unsafe fn submit_tx_chain(
        &self,
        submission: TxPacketSubmission<'_>,
        meta: NetTxMeta,
    ) -> Result<(), &'static str>;
}
/// A CPU port can inspect initialized segments during the call. It cannot
/// transfer ownership of the submission to a device.
pub trait SoftwarePort: NetPortControl {
    /// # Errors
    /// Reject without completing the lease if the frame cannot be accepted.
    fn transmit(&self, frame: &TxPacketSubmission<'_>, meta: NetTxMeta)
    -> Result<(), &'static str>;
}

// SAFETY: the borrowed submission cannot be moved into a hardware driver.
// Safe CPU access is limited to frozen slices during this visit, and RX
// publication requires either initialized CPU bytes or an unsafe DMA proof.
unsafe impl<P: SoftwarePort> NetDevicePort for P {
    unsafe fn submit_tx_chain(
        &self,
        frame: TxPacketSubmission<'_>,
        meta: NetTxMeta,
    ) -> Result<(), &'static str> {
        self.transmit(&frame, meta)
    }
}

pub trait NetPortControl: Send + Sync {
    fn info(&self) -> NetDeviceInfo;

    /// Maximum concurrent posted leases. Synchronous software ports acquire
    /// one frame at a time; hardware ports must report all receive rings.
    fn posted_rx_slots(&self) -> u16 {
        1
    }

    /// # Errors
    ///
    /// Returns an error if the request is invalid, required resources are unavailable, or the operation fails.
    fn start(&self, runtime: NetPortRuntimeHandle) -> Result<(), &'static str>;

    /// # Errors
    ///
    /// Returns an error if the request is invalid, required resources are unavailable, or the operation fails.
    fn bind(&self, _if_id: u16) -> Result<(), &'static str> {
        Ok(())
    }

    /// # Errors
    ///
    /// Returns an error if the requested state transition is invalid or cannot be completed.
    fn set_interrupts_enabled(&self, _enabled: bool) -> Result<(), &'static str> {
        Ok(())
    }

    /// # Errors
    ///
    /// Returns an error if the service is not ready, times out, or reports a failed completion.
    fn poll(&self, _if_id: u16) -> Result<(), &'static str> {
        Ok(())
    }

    /// # Errors
    ///
    /// Returns an error if the service is not ready, times out, or reports a failed completion.
    fn handle_event(&self, if_id: u16, event: NetDriverEvent) -> Result<(), &'static str>;

    fn stats(&self) -> NetPortStats;

    /// Stops new DMA work and returns only after every device access to
    /// previously accepted buffers has been quiesced or revoked.
    ///
    /// # Errors
    ///
    /// Returns an error when DMA quiescence cannot be proven. The runtime must
    /// quarantine outstanding leases after such a failure.
    /// Complete device shutdown or retain every callback/DMA owner on failure.
    ///
    /// # Errors
    /// `Busy` means shutdown remains incomplete; the same owner may retry.
    fn stop(&self) -> crate::error::KapiResult<()>;
}

pub struct NetPortRegistration {
    pub info: NetDeviceInfo,
    pub driver: Box<dyn NetDevicePort>,
    pub primary_policy: PrimaryPortPolicy,
}

impl NetPortRegistration {
    pub fn new(
        info: NetDeviceInfo,
        driver: Box<dyn NetDevicePort>,
        primary_policy: PrimaryPortPolicy,
    ) -> Self {
        Self {
            info,
            driver,
            primary_policy,
        }
    }
}

pub trait NetDeviceServices: Send + Sync {
    fn devices(&self) -> Vec<NetDeviceInfo>;

    fn primary_device(&self) -> Option<NetDeviceInfo> {
        let devices = self.devices();
        devices
            .iter()
            .copied()
            .find(|device| device.flags & NETDEV_FLAG_PRIMARY != 0)
            .or_else(|| {
                devices
                    .into_iter()
                    .find(|device| device.flags & NETDEV_FLAG_BOUND_PORT != 0)
            })
    }
}

#[inline]
pub fn try_instance() -> Option<&'static dyn NetDeviceServices> {
    kernel::try_instance()?.netdev()
}

#[inline]
/// # Panics
///
/// Panics if network-device services have not been installed.
pub fn instance() -> &'static dyn NetDeviceServices {
    try_instance().expect("NetDeviceServices not installed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use alloc::vec;

    struct FakeServices {
        devices: Vec<NetDeviceInfo>,
    }

    impl NetDeviceServices for FakeServices {
        fn devices(&self) -> Vec<NetDeviceInfo> {
            self.devices.to_vec()
        }
    }

    struct FakePort {
        info: NetDeviceInfo,
        stats: NetPortStats,
    }

    impl SoftwarePort for FakePort {
        fn transmit(
            &self,
            _submission: &TxPacketSubmission<'_>,
            _meta: NetTxMeta,
        ) -> Result<(), &'static str> {
            Ok(())
        }
    }

    impl NetPortControl for FakePort {
        fn info(&self) -> NetDeviceInfo {
            self.info
        }

        fn start(&self, _runtime: NetPortRuntimeHandle) -> Result<(), &'static str> {
            Ok(())
        }

        fn handle_event(&self, _if_id: u16, _event: NetDriverEvent) -> Result<(), &'static str> {
            Ok(())
        }

        fn stats(&self) -> NetPortStats {
            self.stats
        }

        fn stop(&self) -> crate::error::KapiResult<()> {
            Ok(())
        }
    }

    #[test]
    fn mac_address_helpers_roundtrip() {
        let mac = MacAddress::from_octets(1, 2, 3, 4, 5, 6);
        assert_eq!(mac.as_bytes(), &[1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn gso_metadata_rejects_none_and_round_trips_tcp_kind() {
        assert!(NetGso::new(NetGsoKind::None, NonZeroU16::new(1460).unwrap()).is_none());
        let gso = NetGso::new(NetGsoKind::TcpV4, NonZeroU16::new(1460).unwrap()).unwrap();
        assert_eq!(gso.kind(), NetGsoKind::TcpV4);
        assert_eq!(gso.size().get(), 1460);
        let copy = NetRxMeta {
            queue_index: 0,
            layout: NetRxFrameLayout::whole_payload(PacketByteCount::new(1).unwrap()).unwrap(),
            flags: 0,
            gso: Some(gso),
        };
        assert_eq!(copy.gso(), Some(gso));
    }

    #[test]
    fn try_instance_is_none_before_kernel_install() {
        assert!(try_instance().is_none());
    }

    #[test]
    fn primary_device_prefers_primary_flag_over_bound_port() {
        let bound = NetDeviceInfo {
            port_id: NetPortId::new(1),
            flags: NETDEV_FLAG_BOUND_PORT,
            ..NetDeviceInfo::default()
        };
        let primary = NetDeviceInfo {
            port_id: NetPortId::new(2),
            flags: NETDEV_FLAG_PRIMARY,
            ..NetDeviceInfo::default()
        };
        let services = FakeServices {
            devices: vec![bound, primary],
        };

        assert_eq!(services.primary_device(), Some(primary));
    }

    #[test]
    fn net_device_port_trait_object_reports_info_and_stats() {
        let port: Box<dyn NetDevicePort> = Box::new(FakePort {
            info: NetDeviceInfo {
                port_id: NetPortId::new(99),
                driver_name: "fake-port",
                queue_pairs: 2,
                flags: NETDEV_FLAG_HEALTHY,
                ..NetDeviceInfo::default()
            },
            stats: NetPortStats {
                tx_packets: 3,
                rx_packets: 4,
                initialized: true,
                ..NetPortStats::default()
            },
        });

        assert_eq!(port.info().port_id, NetPortId::new(99));
        assert_eq!(port.stats().rx_packets, 4);
        assert!(port.stats().initialized);
    }

    #[test]
    fn rx_frame_layout_rejects_inconsistent_lengths() {
        let frame_len = PacketByteCount::new(8).expect("non-zero frame");

        assert!(NetRxFrameLayout::new(frame_len, 4, 3).is_none());
        assert!(NetRxFrameLayout::new(frame_len, u16::MAX as usize + 1, 0).is_none());

        let layout = NetRxFrameLayout::new(frame_len, 3, 5).expect("consistent layout");
        assert_eq!(layout.frame_len().get(), 8);
        assert_eq!(layout.header_len(), 3);
        assert_eq!(layout.payload_len(), 5);
    }
}
