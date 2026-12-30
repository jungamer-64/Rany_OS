// ============================================================================
// kernel_api/src/driver_abi.rs - Stable Driver ABI for Dynamic Loading
// ============================================================================
//!
//! # Stable Driver ABI
//!
//! This module defines a C-compatible, ABI-stable interface for dynamically
//! loaded drivers. Unlike Rust's `dyn Trait` which has unstable vtable layouts,
//! this uses `#[repr(C)]` to ensure binary compatibility across:
//!
//! - Different compiler versions
//! - Different build configurations
//! - Separately compiled driver binaries
//!
//! ## Usage
//!
//! Drivers export a symbol `_exorust_driver_entry` that returns a pointer
//! to a static `DriverVTable`. The kernel loads this symbol and uses the
//! vtable to call driver functions.
//!
//! Newer drivers can export a `DRIVER_EXPORTS` symbol that provides
//! a versioned `DriverExportsV1` header and a `KernelApiV4` function table
//! for initialization, while keeping `_exorust_driver_entry` as a fallback.
//!
//! ## ABI Stability Guidelines
//!
//! To maintain the validity of the text-based ABI hash verification in `build.rs`,
//! all ABI-critical structs (e.g., `DriverContext`, `DriverVTable`) MUST adhere to these rules:
//!
//! ABI declarations use explicit C layouts and opaque pointers. Declarations
//! moved into a submodule must remain inputs of the canonical hash generator;
//! both their layout attributes and fields are included in the hash.
//!
//! Violated this rule may cause the ABI hash to remain unchanged even when the memory layout changes,
//! leading to undefined behavior during driver loading.
//!
//! ## Safety
//!
//! All functions in the vtable use `extern "C"` calling convention and
//! only pass C-compatible types across the ABI boundary.

use crate::resource::net::PacketByteCount;
use core::num::NonZeroU64;

#[path = "driver_abi/async_driver.rs"]
mod async_driver;
pub use async_driver::AsyncDriverHost;

#[path = "driver_abi/task.rs"]
mod task;
pub use task::{AbiTaskFuture, AbiTaskOptions, AbiTaskSpawnResult, AbiTaskWaker};

#[path = "driver_abi/time.rs"]
mod time;
pub use time::{
    AbiTimeSnapshot, AbiTimerAdmission, AbiTimerRegistration, AbiTimerSchedule, AbiTimerStatistics,
};

#[path = "driver_abi/rx.rs"]
mod rx;
pub use rx::{
    CompletedRxLease, CpuRxLease, PostedRxLease, RxDeviceRegion, RxLeaseCloseError,
    RxLeaseCompletionError,
};

// ============================================================================
// ABI Version
// ============================================================================

/// Current ABI version for compatibility checking.
///
/// Increment this when making breaking changes to the vtable layout.
/// Drivers compiled with a different ABI version will be rejected.
pub const DRIVER_ABI_VERSION: u64 = 6;

// Include the generated type hash
include!(concat!(env!("OUT_DIR"), "/abi_hash.rs"));
include!(concat!(env!("OUT_DIR"), "/task_waker_abi.rs"));

/// The symbol name that all dynamically loadable drivers must export.
pub const DRIVER_ENTRY_SYMBOL: &str = "_exorust_driver_entry";
/// The symbol name for the driver exports table.
pub const DRIVER_EXPORTS_SYMBOL: &str = "DRIVER_EXPORTS";
/// The symbol name for the kernel API function table.
pub const KERNEL_API_SYMBOL: &str = "__exorust_kernel_services";
/// ABI version for the KernelApiV4 table.
pub const KERNEL_API_ABI_VERSION: u32 = 14;
/// ABI version for the DriverExportsV1 header.
pub const DRIVER_EXPORTS_ABI_VERSION: u32 = 3;

/// Exporter for a driver's provider descriptor slice.
///
/// The function writes the descriptor count into `count_out` when non-null and
/// returns a raw pointer to the first `ProviderDescriptorV1` entry.
pub type ProviderDescriptorsFn = extern "C" fn(count_out: *mut usize) -> *const ();
pub type DriverExportStateFn =
    extern "C" fn(ctx: *mut DriverContext, out: *mut AbiExportedState) -> i32;
/// Borrows the header and its bytes for one callback. Import must neither retain
/// nor free this storage; a Busy result leaves the source snapshot with its owner.
pub type DriverImportStateFn =
    extern "C" fn(ctx: *mut DriverContext, state: *mut AbiExportedState) -> i32;

// ============================================================================
// Error Codes
// ============================================================================

/// ABI-stable error codes returned by driver functions.
///
/// These are C-compatible integers for cross-boundary safety.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiError {
    /// Success (no error)
    Success = 0,
    /// Generic error
    Error = -1,
    /// Device not found
    DeviceNotFound = -2,
    /// Device busy
    DeviceBusy = -3,
    /// Invalid parameter
    InvalidParam = -4,
    /// Out of memory
    OutOfMemory = -5,
    /// Not supported
    NotSupported = -6,
    /// Timeout
    Timeout = -7,
    /// I/O error
    IoError = -8,
    /// Permission denied
    PermissionDenied = -9,
    /// Already initialized
    AlreadyInitialized = -10,
    /// Not initialized
    NotInitialized = -11,
    /// A finite admission budget is full; backing allocation need not be exhausted.
    ResourceExhausted = -12,
    /// Invalid or overflowing byte count.
    InvalidSize = -13,
    /// Invalid or unsupported memory alignment.
    InvalidAlignment = -14,
    /// Invalid or unrepresentable memory address/range.
    InvalidAddress = -15,
    /// No usable memory translation was established.
    MappingFailed = -16,
}

impl AbiError {
    /// Convert from raw i32 to AbiError
    pub fn from_raw(code: i32) -> Self {
        match code {
            0 => AbiError::Success,
            -2 => AbiError::DeviceNotFound,
            -3 => AbiError::DeviceBusy,
            -4 => AbiError::InvalidParam,
            -5 => AbiError::OutOfMemory,
            -6 => AbiError::NotSupported,
            -7 => AbiError::Timeout,
            -8 => AbiError::IoError,
            -9 => AbiError::PermissionDenied,
            -10 => AbiError::AlreadyInitialized,
            -11 => AbiError::NotInitialized,
            -12 => AbiError::ResourceExhausted,
            -13 => AbiError::InvalidSize,
            -14 => AbiError::InvalidAlignment,
            -15 => AbiError::InvalidAddress,
            -16 => AbiError::MappingFailed,
            _ => AbiError::Error,
        }
    }

    /// Check if this represents success
    pub fn is_success(self) -> bool {
        self == AbiError::Success
    }

    /// Interpret a completed ABI call using the same failure classes as native
    /// services. Admission exhaustion, RAM exhaustion and invalid memory inputs
    /// remain distinct so callers can choose retry, reclaim or request repair.
    /// # Errors
    /// Preserves the ABI status classification as a KAPI error; zero alone
    /// denotes success, and unknown status values are ABI contract failures.
    pub fn into_result(self) -> crate::KapiResult<()> {
        use crate::KapiError;
        Err(match self {
            Self::Success => return Ok(()),
            Self::InvalidParam => KapiError::InvalidHandle,
            Self::OutOfMemory => KapiError::OutOfMemory,
            Self::PermissionDenied => KapiError::PermissionDenied,
            Self::NotSupported => KapiError::NotSupported,
            Self::Timeout => KapiError::Timeout,
            Self::DeviceNotFound => KapiError::NotFound,
            Self::NotInitialized => KapiError::NotInitialized,
            Self::DeviceBusy => KapiError::Busy,
            Self::ResourceExhausted => KapiError::ResourceExhausted,
            Self::AlreadyInitialized => KapiError::AlreadyExists,
            Self::InvalidSize => KapiError::InvalidSize,
            Self::InvalidAlignment => KapiError::InvalidAlignment,
            Self::InvalidAddress => KapiError::InvalidAddress,
            Self::MappingFailed => KapiError::MappingFailed,
            Self::IoError | Self::Error => KapiError::IoError,
        })
    }
}

impl From<crate::KapiError> for AbiError {
    fn from(error: crate::KapiError) -> Self {
        use crate::KapiError;
        match error {
            KapiError::Busy | KapiError::NetRegistrationRetained { .. } => Self::DeviceBusy,
            KapiError::Mmio(cause) => match cause {
                crate::mmio::MmioAcquireError::Request(_) => Self::InvalidParam,
                crate::mmio::MmioAcquireError::PermissionDenied => Self::PermissionDenied,
                crate::mmio::MmioAcquireError::ResourceBusy => Self::DeviceBusy,
                crate::mmio::MmioAcquireError::ResourceExhausted => Self::ResourceExhausted,
                crate::mmio::MmioAcquireError::PhysicalMemoryConflict => Self::InvalidAddress,
                crate::mmio::MmioAcquireError::CachePolicy => Self::NotSupported,
                crate::mmio::MmioAcquireError::MappingFailed => Self::MappingFailed,
                crate::mmio::MmioAcquireError::OutOfMemory => Self::OutOfMemory,
                crate::mmio::MmioAcquireError::Unavailable => Self::NotInitialized,
            },
            KapiError::Timer(cause) => match cause {
                crate::service::time::TimerError::MemoryExhausted => Self::OutOfMemory,
                crate::service::time::TimerError::OrderExhausted
                | crate::service::time::TimerError::ClockExhausted => Self::ResourceExhausted,
                crate::service::time::TimerError::ServiceUnavailable => Self::NotInitialized,
                crate::service::time::TimerError::InvalidOptions
                | crate::service::time::TimerError::ZeroPeriodicInterval => Self::InvalidParam,
                crate::service::time::TimerError::InvalidAbiResponse
                | crate::service::time::TimerError::RuntimeAbiMismatch => Self::Error,
            },
            KapiError::OutOfMemory => Self::OutOfMemory,
            KapiError::PermissionDenied => Self::PermissionDenied,
            KapiError::NotSupported => Self::NotSupported,
            KapiError::Timeout => Self::Timeout,
            KapiError::NotFound => Self::DeviceNotFound,
            KapiError::NotInitialized => Self::NotInitialized,
            KapiError::AlreadyExists => Self::AlreadyInitialized,
            KapiError::ResourceExhausted => Self::ResourceExhausted,
            KapiError::InvalidHandle => Self::InvalidParam,
            KapiError::InvalidSize => Self::InvalidSize,
            KapiError::InvalidAlignment => Self::InvalidAlignment,
            KapiError::InvalidAddress => Self::InvalidAddress,
            KapiError::MappingFailed => Self::MappingFailed,
            KapiError::ConnectionError | KapiError::IoError | KapiError::Internal(_) => {
                Self::IoError
            }
        }
    }
}

// ============================================================================
// Driver Types (ABI-stable)
// ============================================================================

/// ABI-stable driver type enumeration.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiDriverType {
    /// Unknown/unspecified
    Unknown = 0,
    /// PCI device driver
    Pci = 1,
    /// USB device driver
    Usb = 2,
    /// Block device (storage)
    Block = 3,
    /// Network device
    Network = 4,
    /// HID (keyboard, mouse, etc.)
    Hid = 5,
    /// Graphics
    Graphics = 6,
    /// Serial/UART
    Serial = 7,
    /// Platform device
    Platform = 8,
}

/// ABI-stable PCI device locator packed into a single `u64`.
///
/// Layout:
/// - bits 63..32: PCI segment
/// - bits 23..16: bus
/// - bits 15..8: device
/// - bits 7..0: function
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PackedPciLocation(pub u64);

impl PackedPciLocation {
    pub const NULL: Self = Self(0);

    pub const fn new(segment: u16, bus: u8, device: u8, function: u8) -> Self {
        Self(
            ((segment as u64) << 32)
                | ((bus as u64) << 16)
                | ((device as u64) << 8)
                | (function as u64),
        )
    }

    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Whether every segment/BDF field fits the supported locator domain.
    /// Null remains a separate absence value at device acquisition boundaries.
    pub const fn is_canonical(self) -> bool {
        const MASK: u64 = (0xffff << 32) | (0xff << 16) | (0x1f << 8) | 7;
        self.0 & !MASK == 0
    }

    pub const fn is_null(self) -> bool {
        self.0 == 0
    }

    pub const fn segment(self) -> u16 {
        let bytes = self.0.to_le_bytes();
        u16::from_le_bytes([bytes[4], bytes[5]])
    }

    pub const fn bus(self) -> u8 {
        self.0.to_le_bytes()[2]
    }

    pub const fn device(self) -> u8 {
        self.0.to_le_bytes()[1]
    }

    pub const fn function(self) -> u8 {
        self.0.to_le_bytes()[0]
    }
}

impl From<u64> for PackedPciLocation {
    fn from(value: u64) -> Self {
        Self::from_raw(value)
    }
}

impl From<PackedPciLocation> for u64 {
    fn from(value: PackedPciLocation) -> Self {
        value.raw()
    }
}

// ============================================================================
// Driver Context
// ============================================================================

/// Context passed to driver functions.
///
/// This contains device-specific information needed by the driver.
/// The kernel populates this before calling probe().
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DriverContext {
    /// Base address of device memory (BAR0 for PCI, MMIO base, etc.)
    pub device_address: u64,
    /// Secondary device address (BAR1, etc.) or 0 if unused
    pub device_address_secondary: u64,
    /// Packed PCI segment:bus:device.function for device-scoped DMA
    pub pci_locator: u64,
    /// Interrupt number (IRQ)
    pub irq: u32,
    /// Driver-specific flags
    pub flags: u32,
    /// PCI Vendor ID (if applicable)
    pub vendor_id: u16,
    /// PCI Device ID (if applicable)
    pub device_id: u16,
    /// PCI Class code (if applicable)
    pub class_code: u32,
    /// Driver-specific data pointer (used to store `Box<Driver>` raw pointer)
    pub driver_data: u64,
    /// Reserved for future use
    pub reserved: [u64; 2],
}

impl DriverContext {
    /// Create a new empty context
    pub const fn new() -> Self {
        Self {
            device_address: 0,
            device_address_secondary: 0,
            pci_locator: PackedPciLocation::NULL.raw(),
            irq: 0,
            flags: 0,
            vendor_id: 0,
            device_id: 0,
            class_code: 0,
            driver_data: 0,
            reserved: [0; 2],
        }
    }

    /// Create context for a PCI device
    pub const fn for_pci(
        bar0: u64,
        irq: u32,
        vendor_id: u16,
        device_id: u16,
        class_code: u32,
        pci_locator: PackedPciLocation,
    ) -> Self {
        Self {
            device_address: bar0,
            device_address_secondary: 0,
            pci_locator: pci_locator.raw(),
            irq,
            flags: 0,
            vendor_id,
            device_id,
            class_code,
            driver_data: 0,
            reserved: [0; 2],
        }
    }

    pub const fn pci_location(&self) -> PackedPciLocation {
        PackedPciLocation::from_raw(self.pci_locator)
    }
}

impl Default for DriverContext {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Driver Capabilities Request
// ============================================================================

/// Capabilities that a driver can request during probe.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct DriverCapabilities {
    /// Request DMA capability
    pub needs_dma: bool,
    /// Request interrupt capability
    pub needs_irq: bool,
    /// Request I/O port access
    pub needs_io_ports: bool,
    /// Request MMIO access
    pub needs_mmio: bool,
    /// Padding for alignment
    _padding: [u8; 4],
}

// ============================================================================
// Driver VTable
// ============================================================================

/// The ABI-stable virtual function table for drivers.
///
/// This is the core interface between the kernel and dynamically loaded drivers.
/// All function pointers use `extern "C"` calling convention.
#[repr(C)]
pub struct DriverVTable {
    /// ABI version - MUST be first field for compatibility checking
    pub abi_version: u64,

    /// Type definition hash for ensuring layout compatibility
    pub type_hash: u64,

    /// Initialize and probe the device.
    pub probe: extern "C" fn(ctx: *mut DriverContext) -> i32,

    /// Start the driver after successful probe.
    ///
    /// # Asynchronous / Non-blocking Requirement
    ///
    /// This function MUST be non-blocking. It should only initiate the startup sequence
    /// (e.g., enabling interrupts, spawning a background task) and return immediately.
    ///
    /// If long-running initialization is required, it must be performed asynchronously.
    /// Blocking this function will stall the kernel executor.
    pub start: extern "C" fn(ctx: *mut DriverContext) -> i32,

    /// Stop the driver.
    pub stop: extern "C" fn(ctx: *mut DriverContext) -> i32,

    /// Remove/unload the driver.
    pub remove: extern "C" fn(ctx: *mut DriverContext) -> i32,

    /// Get driver name as a null-terminated C string.
    pub name: extern "C" fn() -> *const u8,

    /// Get driver name length (not including null terminator).
    pub name_len: extern "C" fn() -> usize,

    /// Returns the [`AbiDriverType`] tag as a `u32`.
    pub driver_type: extern "C" fn() -> u32,

    /// Get driver version as packed u64: (major << 32) | (minor << 16) | patch
    pub version: extern "C" fn() -> u64,

    /// Request capabilities needed by this driver (optional).
    pub request_capabilities: Option<extern "C" fn(caps: *mut DriverCapabilities)>,

    /// Relay-task IRQ entry. The caller retains the initialized context,
    /// driver instance and code throughout the synchronous borrow; never ISR.
    pub handle_irq: Option<unsafe extern "C" fn(ctx: *mut DriverContext) -> bool>,

    /// Export provider descriptors for this driver instance (optional).
    pub provider_descriptors: Option<ProviderDescriptorsFn>,

    /// Reserved for future expansion
    pub reserved: [u64; 6],
}

#[derive(Clone, Copy)]
pub struct DriverVTableFns {
    pub probe: extern "C" fn(ctx: *mut DriverContext) -> i32,
    pub start: extern "C" fn(ctx: *mut DriverContext) -> i32,
    pub stop: extern "C" fn(ctx: *mut DriverContext) -> i32,
    pub remove: extern "C" fn(ctx: *mut DriverContext) -> i32,
    pub name: extern "C" fn() -> *const u8,
    pub name_len: extern "C" fn() -> usize,
    pub driver_type: extern "C" fn() -> u32,
    pub version: extern "C" fn() -> u64,
    pub request_capabilities: Option<extern "C" fn(caps: *mut DriverCapabilities)>,
    pub handle_irq: Option<unsafe extern "C" fn(ctx: *mut DriverContext) -> bool>,
}

impl DriverVTable {
    /// Validate that this vtable is compatible with the current ABI version.
    /// # Errors
    ///
    /// Returns an error if the supplied representation violates the required invariants.
    pub fn validate(&self) -> Result<(), AbiError> {
        if self.abi_version != DRIVER_ABI_VERSION {
            return Err(AbiError::NotSupported);
        }
        if self.type_hash != DRIVER_TYPE_HASH {
            return Err(AbiError::InvalidParam); // Or specific mismatch error
        }
        Ok(())
    }

    /// Construct a `DriverVTable` for a driver.
    ///
    /// This function is `pub` and `const` so other crates (drivers) can invoke it
    /// to create their static vtables without accessing private fields.
    pub const fn new(abi_version: u64, fns: DriverVTableFns) -> Self {
        Self {
            abi_version,
            type_hash: DRIVER_TYPE_HASH,
            probe: fns.probe,
            start: fns.start,
            stop: fns.stop,
            remove: fns.remove,
            name: fns.name,
            name_len: fns.name_len,
            driver_type: fns.driver_type,
            version: fns.version,
            request_capabilities: fns.request_capabilities,
            handle_irq: fns.handle_irq,
            provider_descriptors: None,
            reserved: [0; 6],
        }
    }

    /// Attach a provider descriptor exporter without changing the ABI layout.
    /// NOTE: caller should use the returned value; mark as must_use.
    #[must_use]
    pub const fn with_provider_descriptors_export(
        mut self,
        provider_export: Option<ProviderDescriptorsFn>,
    ) -> Self {
        self.provider_descriptors = provider_export;
        self
    }

    /// Read the optional provider descriptor exporter from the reserved tail.
    pub fn provider_descriptors_export(&self) -> Option<ProviderDescriptorsFn> {
        self.provider_descriptors
    }
}

// ============================================================================
// Driver Entry Point
// ============================================================================

/// The type of the driver entry point function.
///
/// Every dynamically loadable driver must export a function with this signature
/// named `_exorust_driver_entry`. The function returns a pointer to a static
/// `DriverVTable`.
pub type DriverEntryFn = extern "C" fn() -> *const DriverVTable;

// ============================================================================
// Kernel API (Driver Domain C ABI)
// ============================================================================

/// Registry-owned allocation metadata. No backing pointer crosses this boundary.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct AbiDmaAllocation {
    pub lease_id: u64,
    pub device_address: u64,
    pub byte_count: usize,
}

impl AbiDmaAllocation {
    /// Transfer a CPU capability to an ABI recipient. The registry retains the
    /// allocation until explicit close or owner-shutdown reconciliation.
    pub fn export(lease: crate::dma::CpuDmaLease) -> Self {
        lease.export_abi()
    }
}

/// Wire operation tags are validated before selecting any registry operation.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiDmaOperation {
    Prepare = 1,
    Arm = 2,
    Abort = 3,
    Complete = 4,
    ReturnToCpu = 5,
    OutcomeUnknown = 6,
    Revoke = 7,
    Reconcile = 8,
    Close = 9,
    PrepareShared = 10,
    ActivateShared = 11,
    QuiesceShared = 12,
    /// Resume a failed CPU allocation close using the retained lease only.
    /// The mapping owner completes translation invalidation before release.
    RetryClose = 13,
    ReadShared = 14,
    WriteShared = 15,
    PreparedQueue = 16,
    Abandon = 17,
}

/// DMA protocol status preserves the registry's machine-readable failure.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiDmaStatus {
    Success = 0,
    StaleLease = -100,
    ForeignOwner = -101,
    InvalidState = -102,
    QueueMismatch = -103,
    NotSupported = -104,
    IommuFailure = -105,
    AuthorityViolation = -106,
    InvalidRange = -107,
    InvalidAlignment = -108,
}

impl AbiDmaStatus {
    /// Decode a status without transmuting an untrusted integer into an enum.
    pub const fn from_raw(raw: i32) -> Option<Self> {
        match raw {
            0 => Some(Self::Success),
            -100 => Some(Self::StaleLease),
            -101 => Some(Self::ForeignOwner),
            -102 => Some(Self::InvalidState),
            -103 => Some(Self::QueueMismatch),
            -104 => Some(Self::NotSupported),
            -105 => Some(Self::IommuFailure),
            -106 => Some(Self::AuthorityViolation),
            -107 => Some(Self::InvalidRange),
            -108 => Some(Self::InvalidAlignment),
            _ => None,
        }
    }

    /// Encode one registry result for the stable boundary.
    pub const fn from_result(result: Result<(), crate::dma::DmaLeaseError>) -> Self {
        match result {
            Ok(()) => Self::Success,
            Err(crate::dma::DmaLeaseError::StaleLease) => Self::StaleLease,
            Err(crate::dma::DmaLeaseError::ForeignOwner) => Self::ForeignOwner,
            Err(crate::dma::DmaLeaseError::InvalidState) => Self::InvalidState,
            Err(crate::dma::DmaLeaseError::QueueMismatch) => Self::QueueMismatch,
            Err(crate::dma::DmaLeaseError::NotSupported) => Self::NotSupported,
            Err(crate::dma::DmaLeaseError::IommuFailure) => Self::IommuFailure,
            Err(crate::dma::DmaLeaseError::AuthorityViolation) => Self::AuthorityViolation,
            Err(crate::dma::DmaLeaseError::InvalidRange) => Self::InvalidRange,
            Err(crate::dma::DmaLeaseError::InvalidAlignment) => Self::InvalidAlignment,
        }
    }

    /// Restore the exact registry failure observed across the ABI.
    ///
    /// # Errors
    /// Returns the [`crate::dma::DmaLeaseError`] encoded by every non-success status.
    pub const fn into_result(self) -> Result<(), crate::dma::DmaLeaseError> {
        match self {
            Self::Success => Ok(()),
            Self::StaleLease => Err(crate::dma::DmaLeaseError::StaleLease),
            Self::ForeignOwner => Err(crate::dma::DmaLeaseError::ForeignOwner),
            Self::InvalidState => Err(crate::dma::DmaLeaseError::InvalidState),
            Self::QueueMismatch => Err(crate::dma::DmaLeaseError::QueueMismatch),
            Self::NotSupported => Err(crate::dma::DmaLeaseError::NotSupported),
            Self::IommuFailure => Err(crate::dma::DmaLeaseError::IommuFailure),
            Self::AuthorityViolation => Err(crate::dma::DmaLeaseError::AuthorityViolation),
            Self::InvalidRange => Err(crate::dma::DmaLeaseError::InvalidRange),
            Self::InvalidAlignment => Err(crate::dma::DmaLeaseError::InvalidAlignment),
        }
    }
}

impl TryFrom<u32> for AbiDmaOperation {
    type Error = crate::dma::DmaLeaseError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Prepare),
            2 => Ok(Self::Arm),
            3 => Ok(Self::Abort),
            4 => Ok(Self::Complete),
            5 => Ok(Self::ReturnToCpu),
            6 => Ok(Self::OutcomeUnknown),
            7 => Ok(Self::Revoke),
            8 => Ok(Self::Reconcile),
            9 => Ok(Self::Close),
            10 => Ok(Self::PrepareShared),
            11 => Ok(Self::ActivateShared),
            12 => Ok(Self::QuiesceShared),
            13 => Ok(Self::RetryClose),
            14 => Ok(Self::ReadShared),
            15 => Ok(Self::WriteShared),
            16 => Ok(Self::PreparedQueue),
            17 => Ok(Self::Abandon),
            _ => Err(crate::dma::DmaLeaseError::InvalidState),
        }
    }
}

/// Untrusted ABI fields, decoded into queue identities and witnesses at entry.
/// Only the fields belonging to the selected operation are meaningful.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct AbiDmaRequest {
    pub operation: u32,
    pub device: u64,
    pub queue: u16,
    pub generation: u64,
    pub witness_lease: u64,
    pub offset: usize,
    pub width: u8,
    pub state: u8,
    pub value: u64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct AbiDmaResponse {
    pub value: u64,
    pub device: u64,
    pub queue: u16,
    pub generation: u64,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiBlockTransport {
    Nvme = 1,
    Ahci = 2,
    Other = 255,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiBlockCommandKind {
    Read = 1,
    Write = 2,
    Flush = 3,
    Discard = 4,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AbiBlockDeviceInfo {
    pub device_id: u64,
    pub namespace_id: u32,
    pub block_size: u32,
    pub block_count: u64,
    pub max_transfer_blocks: u32,
    pub transport: u32,
    pub flags: u32,
    pub controller_id: u32,
    pub port_id: u32,
}

#[path = "driver_abi/block.rs"]
mod block;
pub use block::{
    AbiBlockCompletion, AbiBlockDeviceRegistration, AbiBlockDisposition, AbiBlockQueueInfo,
    AbiBlockSubmission, AbiBlockSubmitOutcome,
};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AbiNvmeNamespaceInfo {
    pub device_id: u64,
    pub namespace_id: u32,
    pub block_size: u32,
    pub max_transfer_blocks: u32,
    pub max_sgl_entries: u32,
    pub total_blocks: u64,
    pub controller_id: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AbiNvmeNamespaceRegistration {
    pub abi_size: u64,
    pub info: AbiNvmeNamespaceInfo,
    pub reserved: [u64; 6],
}

impl AbiNvmeNamespaceRegistration {
    pub const fn new(info: AbiNvmeNamespaceInfo) -> Self {
        Self {
            // ABI header size recorded as u64 to avoid truncation on large targets.
            abi_size: core::mem::size_of::<Self>() as u64,
            info,
            reserved: [0; 6],
        }
    }
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiNetDriverEventKind {
    Interrupt = 1,
    QueueWake = 2,
    Poll = 3,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AbiNetRxFrameLayout {
    frame_len: usize,
    header_len: u16,
    payload_len: u16,
    reserved: u32,
}

impl AbiNetRxFrameLayout {
    pub fn new(frame_len: usize, header_len: usize, payload_len: usize) -> Option<Self> {
        if frame_len == 0
            || header_len > u16::MAX as usize
            || payload_len > u16::MAX as usize
            || header_len.checked_add(payload_len)? != frame_len
        {
            return None;
        }
        Some(Self {
            frame_len,
            header_len: header_len as u16,
            payload_len: payload_len as u16,
            reserved: 0,
        })
    }

    pub fn whole_payload(frame_len: usize) -> Option<Self> {
        Self::new(frame_len, 0, frame_len)
    }

    pub const fn frame_len(self) -> usize {
        self.frame_len
    }

    pub const fn header_len(self) -> usize {
        self.header_len as usize
    }

    pub const fn payload_len(self) -> usize {
        self.payload_len as usize
    }

    pub const fn is_valid(self) -> bool {
        self.frame_len != 0
            && self.header_len as usize + self.payload_len as usize == self.frame_len
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AbiNetRxMeta {
    queue_index: u16,
    reserved0: u16,
    flags: u32,
    layout: AbiNetRxFrameLayout,
    gso_type: u8,
    reserved1: u8,
    gso_size: u16,
}

impl AbiNetRxMeta {
    pub const fn new(queue_index: u16, layout: AbiNetRxFrameLayout, flags: u32) -> Self {
        Self {
            queue_index,
            reserved0: 0,
            flags,
            layout,
            gso_type: 0,
            reserved1: 0,
            gso_size: 0,
        }
    }

    pub const fn queue_index(self) -> u16 {
        self.queue_index
    }

    pub const fn flags(self) -> u32 {
        self.flags
    }

    pub const fn layout(self) -> AbiNetRxFrameLayout {
        self.layout
    }

    pub const fn gso(self) -> Option<crate::service::netdev::NetGso> {
        let kind = match self.gso_type {
            1 => crate::service::netdev::NetGsoKind::TcpV4,
            2 => crate::service::netdev::NetGsoKind::TcpV6,
            _ => return None,
        };
        let size = match core::num::NonZeroU16::new(self.gso_size) {
            Some(size) => size,
            None => return None,
        };
        crate::service::netdev::NetGso::new(kind, size)
    }

    pub const fn with_gso(mut self, gso: Option<crate::service::netdev::NetGso>) -> Self {
        match gso {
            Some(gso) => {
                self.gso_type = gso.kind() as u8;
                self.gso_size = gso.size().get();
            }
            None => {
                self.gso_type = 0;
                self.gso_size = 0;
            }
        }
        self
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AbiNetTxMeta {
    pub queue_index: u16,
    pub has_queue_index: bool,
    pub has_vlan_tag: bool,
    pub reserved0: u8,
    pub flags: u32,
    pub vlan_tag: u16,
    pub reserved1: u16,
    pub checksum_start: u16,
    pub checksum_offset: u16,
    pub gso_type: u8,
    pub reserved2: u8,
    pub gso_size: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AbiNetTxSegment {
    cpu_ptr: *const u8,
    device_addr: u64,
    len: usize,
}

impl AbiNetTxSegment {
    pub const fn from_checked_parts(
        cpu_ptr: *const u8,
        device_addr: u64,
        len: PacketByteCount,
    ) -> Option<Self> {
        if cpu_ptr.is_null() || device_addr == 0 {
            return None;
        }
        Some(Self {
            cpu_ptr,
            device_addr,
            len: len.get(),
        })
    }

    pub const fn is_valid(self) -> bool {
        !self.cpu_ptr.is_null()
            && self.device_addr != 0
            && self.len != 0
            && self.len <= isize::MAX as usize
    }
}

#[derive(Clone, Copy, Debug)]
pub struct CheckedAbiNetTxSegment<'a> {
    segment: &'a AbiNetTxSegment,
    len: PacketByteCount,
}

impl<'a> CheckedAbiNetTxSegment<'a> {
    fn new(segment: &'a AbiNetTxSegment) -> Option<Self> {
        Some(Self {
            segment,
            len: PacketByteCount::new(segment.len)?,
        })
    }

    pub const fn cpu_ptr(self) -> *const u8 {
        self.segment.cpu_ptr
    }

    pub const fn device_addr(self) -> u64 {
        self.segment.device_addr
    }

    pub const fn len(self) -> PacketByteCount {
        self.len
    }
}

pub struct AbiNetTxSegmentsIter<'a> {
    segments: core::slice::Iter<'a, AbiNetTxSegment>,
}

impl<'a> Iterator for AbiNetTxSegmentsIter<'a> {
    type Item = CheckedAbiNetTxSegment<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let segment = self.segments.next()?;
        Some(
            CheckedAbiNetTxSegment::new(segment)
                .expect("AbiNetTxSegments validates every TX segment"),
        )
    }
}

#[derive(Clone, Copy, Debug)]
pub struct AbiNetTxSegments<'a> {
    segments: &'a [AbiNetTxSegment],
}

impl<'a> AbiNetTxSegments<'a> {
    pub fn new(segments: &'a [AbiNetTxSegment]) -> Option<Self> {
        if segments.is_empty()
            || segments.iter().any(|segment| {
                !segment.is_valid() || segment.cpu_ptr.addr().checked_add(segment.len).is_none()
            })
        {
            return None;
        }
        Some(Self { segments })
    }

    pub fn iter(self) -> AbiNetTxSegmentsIter<'a> {
        AbiNetTxSegmentsIter {
            segments: self.segments.iter(),
        }
    }

    /// # Panics
    ///
    /// Panics only if the non-empty, fully validated segment invariant created
    /// by [`Self::new`] has been violated internally.
    pub fn first(self) -> CheckedAbiNetTxSegment<'a> {
        CheckedAbiNetTxSegment::new(&self.segments[0])
            .expect("AbiNetTxSegments validates every TX segment")
    }

    pub fn get(self, index: usize) -> Option<CheckedAbiNetTxSegment<'a>> {
        self.segments
            .get(index)
            .and_then(CheckedAbiNetTxSegment::new)
    }

    pub const fn count(self) -> usize {
        self.segments.len()
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AbiNetTxSubmission {
    lease_id: u64,
    segments_ptr: *const AbiNetTxSegment,
    segments_len: usize,
}

impl AbiNetTxSubmission {
    pub fn new(
        lease_id: crate::service::netdev::TxLeaseId,
        segments: &[AbiNetTxSegment],
    ) -> Option<Self> {
        AbiNetTxSegments::new(segments)?;
        Some(Self {
            lease_id: lease_id.get(),
            segments_ptr: segments.as_ptr(),
            segments_len: segments.len(),
        })
    }
    /// Borrow one submission during its synchronous host callback.
    ///
    /// # Safety
    /// The host must retain the initialized descriptor array and the frozen
    /// byte ranges it describes, with valid provenance for this entire borrow.
    /// Copying the wire capsule does not extend the lifetime of either.
    pub unsafe fn borrow(&self) -> Option<BorrowedNetTx<'_>> {
        let lease_id = crate::service::netdev::TxLeaseId::new(self.lease_id)?;
        let size = self
            .segments_len
            .checked_mul(core::mem::size_of::<AbiNetTxSegment>())?;
        if self.segments_ptr.is_null()
            || !self.segments_ptr.is_aligned()
            || size == 0
            || size > isize::MAX as usize
            || self.segments_ptr.addr().checked_add(size).is_none()
        {
            return None;
        }
        // SAFETY: the callback retains the immutable descriptor array. The
        // size and alignment checks precede formation of the borrowed slice.
        let descriptors =
            unsafe { core::slice::from_raw_parts(self.segments_ptr, self.segments_len) };
        Some(BorrowedNetTx {
            lease_id,
            segments: AbiNetTxSegments::new(descriptors)?,
        })
    }
}

/// Descriptor geometry alone does not authorize reading the packet bytes.
/// Only the callback borrow carries the host's immutable storage guarantee.
pub struct BorrowedNetTx<'a> {
    lease_id: crate::service::netdev::TxLeaseId,
    segments: AbiNetTxSegments<'a>,
}

impl<'a> BorrowedNetTx<'a> {
    pub const fn lease_id(&self) -> crate::service::netdev::TxLeaseId {
        self.lease_id
    }

    pub const fn segments(&self) -> AbiNetTxSegments<'a> {
        self.segments
    }

    pub fn first_bytes(&self) -> &'a [u8] {
        let first = self.segments.first();
        // SAFETY: the private constructor borrows frozen bytes for the
        // descriptor lifetime and bounds the first nonempty segment.
        unsafe { core::slice::from_raw_parts(first.cpu_ptr(), first.len().get()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dma_status_round_trips_machine_readable_failures() {
        use crate::dma::DmaLeaseError;

        let failures = [
            (AbiDmaStatus::StaleLease, DmaLeaseError::StaleLease),
            (AbiDmaStatus::ForeignOwner, DmaLeaseError::ForeignOwner),
            (AbiDmaStatus::InvalidState, DmaLeaseError::InvalidState),
            (AbiDmaStatus::QueueMismatch, DmaLeaseError::QueueMismatch),
            (AbiDmaStatus::NotSupported, DmaLeaseError::NotSupported),
            (AbiDmaStatus::IommuFailure, DmaLeaseError::IommuFailure),
            (
                AbiDmaStatus::AuthorityViolation,
                DmaLeaseError::AuthorityViolation,
            ),
            (AbiDmaStatus::InvalidRange, DmaLeaseError::InvalidRange),
            (
                AbiDmaStatus::InvalidAlignment,
                DmaLeaseError::InvalidAlignment,
            ),
        ];

        assert_eq!(AbiDmaStatus::Success.into_result(), Ok(()));
        for (status, error) in failures {
            assert_eq!(AbiDmaStatus::from_raw(status as i32), Some(status));
            assert_eq!(AbiDmaStatus::from_result(Err(error)), status);
            assert_eq!(status.into_result(), Err(error));
        }
        assert!(AbiDmaStatus::from_raw(i32::MIN).is_none());
    }

    #[test]
    fn dma_operation_rejects_unrecognized_wire_tags() {
        assert_eq!(
            AbiDmaOperation::try_from(0),
            Err(crate::dma::DmaLeaseError::InvalidState)
        );
        assert_eq!(
            AbiDmaOperation::try_from(u32::MAX),
            Err(crate::dma::DmaLeaseError::InvalidState)
        );
        for raw in 1..=17 {
            assert_eq!(
                AbiDmaOperation::try_from(raw).map(|value| value as u32),
                Ok(raw)
            );
        }
    }

    #[test]
    fn abi_tx_submission_rejects_empty_and_invalid_segments() {
        static BYTES: [u8; 4] = [0; 4];
        let valid_len = PacketByteCount::new(BYTES.len()).expect("non-empty segment");
        let valid = AbiNetTxSegment::from_checked_parts(BYTES.as_ptr(), 0x1000, valid_len)
            .expect("valid ABI segment");

        let lease_id = crate::service::netdev::TxLeaseId::new(1).expect("non-zero lease");
        assert!(AbiNetTxSubmission::new(lease_id, &[]).is_none());

        let null_cpu = [AbiNetTxSegment {
            cpu_ptr: core::ptr::null(),
            device_addr: 0x1000,
            len: 1,
        }];
        let zero_device = [AbiNetTxSegment {
            cpu_ptr: BYTES.as_ptr(),
            device_addr: 0,
            len: 1,
        }];
        let zero_len = [AbiNetTxSegment {
            cpu_ptr: BYTES.as_ptr(),
            device_addr: 0x1000,
            len: 0,
        }];

        assert!(AbiNetTxSegments::new(&null_cpu).is_none());
        assert!(AbiNetTxSegments::new(&zero_device).is_none());
        assert!(AbiNetTxSegments::new(&zero_len).is_none());

        let overflowing = [AbiNetTxSegment {
            cpu_ptr: core::ptr::without_provenance(usize::MAX),
            device_addr: 0x1000,
            len: 2,
        }];
        assert!(AbiNetTxSegments::new(&overflowing).is_none());

        let raw_invalid = AbiNetTxSubmission {
            lease_id: 7,
            segments_ptr: zero_len.as_ptr(),
            segments_len: zero_len.len(),
        };
        // SAFETY: zero_len is retained and initialized for this observation.
        assert!(unsafe { raw_invalid.borrow() }.is_none());

        let valid_segments = [valid];
        let lease_id = crate::service::netdev::TxLeaseId::new(9).expect("non-zero lease");
        let submission =
            AbiNetTxSubmission::new(lease_id, &valid_segments).expect("valid ABI submission");
        // SAFETY: valid_segments remains live and immutable during the borrow.
        let borrowed = unsafe { submission.borrow() }.expect("validated segments");
        assert_eq!(borrowed.lease_id(), lease_id);
        assert_eq!(borrowed.segments().count(), 1);
    }

    #[test]
    fn abi_tx_segments_preserve_fragmented_descriptor_windows() {
        static FIRST: [u8; 3] = [1, 2, 3];
        static SECOND: [u8; 5] = [4, 5, 6, 7, 8];
        let segments = [
            AbiNetTxSegment::from_checked_parts(
                FIRST.as_ptr(),
                0x1000,
                PacketByteCount::new(FIRST.len()).expect("first non-empty segment"),
            )
            .expect("first segment"),
            AbiNetTxSegment::from_checked_parts(
                SECOND.as_ptr(),
                0x2000,
                PacketByteCount::new(SECOND.len()).expect("second non-empty segment"),
            )
            .expect("second segment"),
        ];

        let validated = AbiNetTxSegments::new(&segments).expect("fragmented descriptors");
        assert_eq!(validated.count(), 2);
        assert_eq!(validated.first().device_addr(), 0x1000);
        assert_eq!(
            validated.get(1).expect("second segment").len().get(),
            SECOND.len()
        );

        let lease_id = crate::service::netdev::TxLeaseId::new(11).expect("non-zero lease");
        let submission =
            AbiNetTxSubmission::new(lease_id, &segments).expect("fragmented submission");
        // SAFETY: the exact segments slice is retained throughout the observation.
        let submitted = unsafe { submission.borrow() }.expect("validated submission segments");
        assert_eq!(submitted.first_bytes(), FIRST);
        assert_eq!(submitted.first_bytes().as_ptr(), FIRST.as_ptr());
        assert_eq!(
            submitted
                .segments()
                .get(1)
                .expect("second submitted segment")
                .device_addr(),
            0x2000
        );
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AbiNetDriverEvent {
    pub kind: u32,
    pub queue_index: u16,
    pub _padding: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AbiNetPortStats {
    /// Driver-reported cumulative TX packet count. Drivers may count at
    /// submission admission or when a completion notification is accepted.
    /// This is not a uniform completion count or a guarantee of delivery.
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_errors: u64,
    pub rx_errors: u64,
    pub initialized: bool,
    pub reserved: [u8; 7],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AbiNetPortInfo {
    pub port_id: u64,
    pub queue_pairs: u16,
    pub max_tx_segments: u16,
    pub mtu: u32,
    pub flags: u32,
    pub mac: [u8; 6],
    /// Maximum simultaneous RX leases across all negotiated receive queues.
    pub posted_rx_slots: u16,
    pub name_ptr: *const u8,
    pub name_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AbiRxWritableRegion {
    pub cpu_ptr: *mut u8,
    pub device_addr: u64,
    pub writable_len: usize,
}

#[repr(C)]
#[derive(Default)]
pub struct AbiRxLease {
    lease_id: u64,
    region: AbiRxWritableRegion,
    pub reserved: [u64; 2],
}

impl AbiRxLease {
    pub fn new(lease_id: NonZeroU64, region: AbiRxWritableRegion) -> Option<Self> {
        if region.cpu_ptr.is_null() || region.device_addr == 0 || region.writable_len == 0 {
            return None;
        }
        Some(Self {
            lease_id: lease_id.get(),
            region,
            reserved: [0; 2],
        })
    }

    pub const fn lease_id(&self) -> Option<NonZeroU64> {
        NonZeroU64::new(self.lease_id)
    }

    pub const fn writable_region(&self) -> Option<AbiRxWritableRegion> {
        if self.lease_id == 0
            || self.region.cpu_ptr.is_null()
            || self.region.device_addr == 0
            || self.region.writable_len == 0
        {
            None
        } else {
            Some(self.region)
        }
    }
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbiTxDeviceOutcome(u32);

impl AbiTxDeviceOutcome {
    pub const TRANSMITTED: Self = Self(0);
    pub const NOT_TRANSMITTED: Self = Self(1);
    pub const OUTCOME_UNKNOWN: Self = Self(2);

    pub const fn from_outcome(outcome: crate::service::netdev::TxDeviceOutcome) -> Self {
        match outcome {
            crate::service::netdev::TxDeviceOutcome::Transmitted => Self::TRANSMITTED,
            crate::service::netdev::TxDeviceOutcome::NotTransmitted => Self::NOT_TRANSMITTED,
            crate::service::netdev::TxDeviceOutcome::OutcomeUnknown => Self::OUTCOME_UNKNOWN,
        }
    }

    pub const fn into_outcome(self) -> Option<crate::service::netdev::TxDeviceOutcome> {
        match self.0 {
            0 => Some(crate::service::netdev::TxDeviceOutcome::Transmitted),
            1 => Some(crate::service::netdev::TxDeviceOutcome::NotTransmitted),
            2 => Some(crate::service::netdev::TxDeviceOutcome::OutcomeUnknown),
            _ => None,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
/// Borrowed callbacks into a retained network runtime. Calling any entry
/// requires its cookie and code owner to remain live. RX callbacks consume a
/// lease by clearing its wire slot; an uncleared slot remains framework owned.
pub struct AbiNetPortRuntime {
    pub abi_size: u64,
    pub runtime_cookie: u64,
    pub lease_rx_buffer:
        unsafe extern "C" fn(runtime_cookie: u64, out_lease: *mut AbiRxLease) -> i32,
    pub release_rx_buffer: unsafe extern "C" fn(runtime_cookie: u64, lease: *mut AbiRxLease) -> i32,
    pub submit_rx_buffer: unsafe extern "C" fn(
        runtime_cookie: u64,
        lease: *mut AbiRxLease,
        meta: AbiNetRxMeta,
    ) -> i32,
    pub complete_tx_lease: unsafe extern "C" fn(
        runtime_cookie: u64,
        lease_id: u64,
        outcome: AbiTxDeviceOutcome,
    ) -> i32,
    pub schedule_event: unsafe extern "C" fn(runtime_cookie: u64, event: AbiNetDriverEvent) -> i32,
    pub update_link: unsafe extern "C" fn(runtime_cookie: u64, up: bool) -> i32,
    pub log:
        unsafe extern "C" fn(runtime_cookie: u64, level: u32, msg_ptr: *const u8, msg_len: usize),
    pub reserved: [u64; 1],
}

impl AbiNetPortRuntime {
    #[expect(
        clippy::too_many_arguments,
        reason = "this ABI callback table binds one runtime cookie and all mandatory ownership and notification operations"
    )]
    pub const fn new(
        runtime_cookie: u64,
        lease_rx_buffer: unsafe extern "C" fn(u64, *mut AbiRxLease) -> i32,
        release_rx_buffer: unsafe extern "C" fn(u64, *mut AbiRxLease) -> i32,
        submit_rx_buffer: unsafe extern "C" fn(u64, *mut AbiRxLease, AbiNetRxMeta) -> i32,
        complete_tx_lease: unsafe extern "C" fn(u64, u64, AbiTxDeviceOutcome) -> i32,
        schedule_event: unsafe extern "C" fn(u64, AbiNetDriverEvent) -> i32,
        update_link: unsafe extern "C" fn(u64, bool) -> i32,
        log: unsafe extern "C" fn(u64, u32, *const u8, usize),
    ) -> Self {
        Self {
            // ABI header size recorded as u64 to avoid truncation on large targets.
            abi_size: core::mem::size_of::<Self>() as u64,
            runtime_cookie,
            lease_rx_buffer,
            release_rx_buffer,
            submit_rx_buffer,
            complete_tx_lease,
            schedule_event,
            update_link,
            log,
            reserved: [0; 1],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
/// Borrowed driver entry points. The host must retain the opaque instance,
/// callback admission guard and code lease throughout each call, including
/// every synchronous input/output borrow. Stop success ends device access;
/// Busy or failure retains the instance and all outstanding packet leases.
pub struct AbiNetPortRegistration {
    pub abi_size: u64,
    pub info: AbiNetPortInfo,
    pub opaque: u64,
    pub start: unsafe extern "C" fn(opaque: u64, runtime: *const AbiNetPortRuntime) -> i32,
    pub bind: unsafe extern "C" fn(opaque: u64, if_id: u16) -> i32,
    pub submit_tx_chain: unsafe extern "C" fn(
        opaque: u64,
        submission: *const AbiNetTxSubmission,
        meta: AbiNetTxMeta,
    ) -> i32,
    pub poll: unsafe extern "C" fn(opaque: u64, if_id: u16) -> i32,
    pub handle_event:
        unsafe extern "C" fn(opaque: u64, if_id: u16, event: AbiNetDriverEvent) -> i32,
    pub stats: unsafe extern "C" fn(opaque: u64, out: *mut AbiNetPortStats) -> i32,
    pub stop: unsafe extern "C" fn(opaque: u64) -> i32,
    pub set_interrupts_enabled: unsafe extern "C" fn(opaque: u64, enabled: bool) -> i32,
    pub reserved: [u64; 3],
}

#[derive(Clone, Copy)]
pub struct AbiNetPortOps {
    pub start: unsafe extern "C" fn(u64, *const AbiNetPortRuntime) -> i32,
    pub bind: unsafe extern "C" fn(u64, u16) -> i32,
    pub submit_tx_chain: unsafe extern "C" fn(u64, *const AbiNetTxSubmission, AbiNetTxMeta) -> i32,
    pub poll: unsafe extern "C" fn(u64, u16) -> i32,
    pub handle_event: unsafe extern "C" fn(u64, u16, AbiNetDriverEvent) -> i32,
    pub stats: unsafe extern "C" fn(u64, *mut AbiNetPortStats) -> i32,
    pub stop: unsafe extern "C" fn(u64) -> i32,
    pub set_interrupts_enabled: unsafe extern "C" fn(u64, bool) -> i32,
}

impl AbiNetPortRegistration {
    pub const fn new(info: AbiNetPortInfo, opaque: u64, ops: AbiNetPortOps) -> Self {
        Self {
            abi_size: core::mem::size_of::<Self>() as u64,
            info,
            opaque,
            start: ops.start,
            bind: ops.bind,
            submit_tx_chain: ops.submit_tx_chain,
            poll: ops.poll,
            handle_event: ops.handle_event,
            stats: ops.stats,
            stop: ops.stop,
            set_interrupts_enabled: ops.set_interrupts_enabled,
            reserved: [0; 3],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AbiMsixVectorInfo {
    pub vector: u32,
    pub table_index: u16,
    pub reserved: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AbiInterfaceScope {
    pub kind: u32,
    pub if_id: u16,
    pub reserved: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AbiExportedState {
    pub version: u32,
    pub reserved0: u32,
    pub data_ptr: *mut u8,
    pub data_len: usize,
    pub data_cap: usize,
    pub reserved: [u64; 4],
}

/// Metadata delivered once by a successful MMIO acquisition. Copying these
/// numbers does not create another grant; only the private runtime importer
/// constructs a HAL capability and releases this identity once on retirement.
#[repr(C)]
#[derive(Debug, Default)]
pub struct AbiMmioGrant {
    pub identity: u64,
    pub base: usize,
    pub length: usize,
}

/// Kernel API function table for drivers.
///
/// Drivers validate the exact `abi_version` and complete `abi_size` before
/// accessing this table. Required mapping and resource-lifetime entries are
/// part of that contract; a prefix is insufficient to establish authority.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct KernelApiV4 {
    pub abi_version: u32,
    pub abi_size: u64,
    /// Rust notification operations require this identity to match the
    /// importing build; C mapping/DMA/IRQ operations do not interpret it.
    pub task_waker_abi: u64,

    pub log: extern "C" fn(level: u32, msg_ptr: *const u8, msg_len: usize),

    /// Inputs must be aligned and live; `future` is exclusively borrowed and
    /// consumed once on both acceptance and rejection. Rejection publishes no
    /// task. The scheduler retains originating code until the Future retires.
    pub spawn: unsafe extern "C" fn(
        future: *mut AbiTaskFuture,
        options: *const AbiTaskOptions,
    ) -> AbiTaskSpawnResult,

    /// Timer inputs are initialized and aligned for the call. On acceptance,
    /// the returned receipt owns cancellation and provider storage.
    pub timer_register:
        unsafe extern "C" fn(schedule: *const AbiTimerSchedule) -> AbiTimerAdmission,
    pub time_snapshot: extern "C" fn() -> AbiTimeSnapshot,
    pub timer_statistics: extern "C" fn() -> AbiTimerStatistics,
    /// Reads the scheduler's monotonic clock without provider or timer locks.
    pub current_tick: extern "C" fn() -> u64,
    /// Execution identity is observed, never reconstructed from a global slot.
    /// Zero indicates execution outside an admitted task.
    pub current_task_id: extern "C" fn() -> u64,

    /// Snapshot the caller's authorized conventional PCI header. `out` must
    /// point to an exclusive writable 256-byte range for this synchronous call.
    /// Success writes the complete header; no PCI write authority is granted.
    pub pci_config_read: unsafe extern "C" fn(device: u64, out: *mut u8) -> i32,

    /// `aperture` is 0 for a complete BAR, 1 for the checked byte window.
    /// A successful call transfers one retained grant into aligned writable
    /// `out`; failure publishes no grant. Drivers validate the complete ABI.
    pub mmio_acquire: unsafe extern "C" fn(
        device_id: u64,
        bar: u8,
        aperture: u8,
        offset: usize,
        length: usize,
        out: *mut AbiMmioGrant,
    ) -> i32,
    /// Retires the unique grant after all derived register accesses have ended.
    /// This is not a DMA completion or device-stop proof.
    pub mmio_release: unsafe extern "C" fn(identity: u64),

    /// Allocation returns metadata only. `out` must be writable and aligned.
    pub dma_allocate: unsafe extern "C" fn(
        size: usize,
        device_id: u64,
        direction: u8,
        out: *mut AbiDmaAllocation,
    ) -> i32,
    /// Request/output pointers must be live and aligned. Completion, quiescence,
    /// reset, and reconciliation commands require the same hardware evidence as
    /// their Rust witness constructors. Numeric metadata alone is not evidence.
    /// Returns zero or an encoded `DmaLeaseError`, preserving failure semantics.
    pub dma_command: unsafe extern "C" fn(
        lease_id: u64,
        request: *const AbiDmaRequest,
        out: *mut AbiDmaResponse,
    ) -> i32,
    /// The callback runs synchronously while the registry pins CPU ownership.
    /// It must not retain the byte pointer or unwind across the ABI boundary.
    pub dma_read: unsafe extern "C" fn(
        lease_id: u64,
        context: *mut u8,
        visitor: unsafe extern "C" fn(*mut u8, *const u8, usize),
    ) -> i32,
    /// As for `dma_read`, with exclusive mutation for the callback duration.
    pub dma_write: unsafe extern "C" fn(
        lease_id: u64,
        context: *mut u8,
        visitor: unsafe extern "C" fn(*mut u8, *mut u8, usize),
    ) -> i32,

    pub irq_bind: extern "C" fn(irq: u32, cookie: u64) -> i32,
    pub irq_unbind: extern "C" fn(irq: u32) -> i32,

    /// Optional heap allocator for standalone cell runtime.
    pub heap_alloc: Option<extern "C" fn(size: usize) -> *mut u8>,
    /// Optional heap deallocator paired with `heap_alloc`.
    pub heap_dealloc: Option<extern "C" fn(ptr: *mut u8, size: usize)>,
    /// Optional panic abort hook for standalone cell runtime.
    pub report_cell_panic: Option<extern "C" fn(msg_ptr: *const u8, msg_len: usize)>,
    pub current_domain_id: extern "C" fn() -> u64,
    /// Lends an exclusive, initialized Rust ExchangeInit and a writable ID.
    pub exchange_create:
        unsafe extern "C-unwind" fn(init: *mut core::ffi::c_void, id: *mut u64) -> i32,
    /// Lends one synchronous Rust ExchangeVisit for a live typed ticket.
    pub exchange_visit: unsafe extern "C-unwind" fn(id: u64, visit: *mut core::ffi::c_void) -> i32,
    /// Consumes the unique ticket, possibly already revoked by owner cleanup.
    pub exchange_release: unsafe extern "C-unwind" fn(id: u64),
    pub ipc_create_channel_raw:
        extern "C" fn(receiver: u64, out_sender: *mut u64, out_receiver: *mut u64) -> i32,
    pub ipc_close_raw: extern "C" fn(handle: u64) -> i32,
    /// Takes the message from the caller's exclusive Option<IpcMessage> slot.
    pub ipc_send: unsafe extern "C" fn(handle: u64, slot: *mut core::ffi::c_void) -> i32,
    /// Writes a message to the caller's empty Option<IpcMessage> slot on success.
    pub ipc_recv: unsafe extern "C" fn(handle: u64, slot: *mut core::ffi::c_void) -> i32,

    pub register_block_device:
        extern "C" fn(registration: *const AbiBlockDeviceRegistration, out_handle: *mut u64) -> i32,
    pub unregister_block_device: extern "C" fn(handle: u64) -> i32,

    pub register_nvme_namespace: extern "C" fn(
        registration: *const AbiNvmeNamespaceRegistration,
        out_handle: *mut u64,
    ) -> i32,
    pub unregister_nvme_namespace: extern "C" fn(handle: u64) -> i32,

    /// `out_handle` is zero on rejection. DeviceBusy with a nonzero handle
    /// reports startup effects retained for explicit unregister/retry.
    pub register_netdev_port:
        extern "C" fn(registration: *const AbiNetPortRegistration, out_handle: *mut u64) -> i32,
    pub unregister_netdev_port: extern "C" fn(handle: u64) -> i32,

    pub reserved: [u64; 2],
    pub enable_msix_raw: Option<
        extern "C" fn(
            device_id: u64,
            requested_count: u16,
            out_vectors: *mut AbiMsixVectorInfo,
            capacity: usize,
            written: *mut usize,
        ) -> i32,
    >,
    pub disable_msix_raw: Option<extern "C" fn(device_id: u64) -> i32>,
    /// A successful call publishes one retained physical page reservation into
    /// aligned writable output. Failure transfers no reservation.
    pub balloon_page_reserve:
        unsafe extern "C" fn(device: u64, out: *mut crate::balloon::AbiBalloonPage) -> i32,
    /// Completion/reset transitions require the lease witness's exact hardware
    /// evidence. Release failure leaves the reservation unchanged and retained.
    pub balloon_page_command: crate::balloon::BalloonPageCommandFn,
}

/// Driver export header for `DRIVER_EXPORTS`.
#[repr(C)]
pub struct DriverExportsV1 {
    pub abi_version: u32,
    pub abi_size: u64,

    pub name_ptr: *const u8,
    pub name_len: usize,

    pub entry: DriverEntryFn,
    pub init: Option<extern "C" fn(api: *const KernelApiV4) -> i32>,
    /// Module teardown follows removal of every instance and release of ordinary
    /// code leases. Busy retains the mapped module and this same operation for
    /// retry; it must acknowledge deferred work and destructors before success.
    pub fini: Option<extern "C" fn() -> i32>,
    pub providers: Option<ProviderDescriptorsFn>,
    pub export_state: Option<DriverExportStateFn>,
    pub import_state: Option<DriverImportStateFn>,

    pub reserved: [u64; 5],
}

// SAFETY: `DriverExportsV1` is an immutable table of function pointers and raw
// pointers to static data emitted by a driver crate. It is read-only after
// initialization and safe to share as a `static`.
unsafe impl Sync for DriverExportsV1 {}

// ============================================================================
// Helper Functions
// ============================================================================

/// Helper to pack a version tuple into a u64.
#[inline]
#[must_use]
pub const fn pack_version(major: u16, minor: u16, patch: u16) -> u64 {
    ((major as u64) << 32) | ((minor as u64) << 16) | (patch as u64)
}

/// Helper to unpack a u64 version into (major, minor, patch).
#[inline]
#[must_use]
pub const fn unpack_version(packed: u64) -> (u16, u16, u16) {
    let bytes = packed.to_le_bytes();
    let major = u16::from_le_bytes([bytes[4], bytes[5]]);
    let minor = u16::from_le_bytes([bytes[2], bytes[3]]);
    let patch = u16::from_le_bytes([bytes[0], bytes[1]]);
    (major, minor, patch)
}

// ============================================================================
// Exported Macro for drivers
// ============================================================================
/// Export a C-compatible `DriverVTable` from a driver crate.
///
/// Example:
/// ```rust,no_run
/// use kernel_api::abi::driver::{AbiDriverType, DriverContext};
/// use kernel_api::export_driver;
/// # fn probe_fn(_ctx: &mut DriverContext) -> i32 { 0 }
/// # fn remove_fn(_ctx: &mut DriverContext) -> i32 { 0 }
/// # fn driver_name() -> &'static str { "example" }
/// export_driver!(
///     probe: probe_fn,
///     remove: remove_fn,
///     name: driver_name,
///     driver_type: AbiDriverType::Block,
///     version: 0x00010000_00010000, // optional packed version field
/// );
/// ```
///
/// Optional arguments supported:
/// - `start: my_start_fn` — called after a successful `probe` to start the device
/// - `stop: my_stop_fn` — called to stop the device
/// - `irq: my_irq_fn` — optional IRQ handler; included in the vtable when provided
///
/// Example with optional handlers:
/// ```rust,no_run
/// use kernel_api::abi::driver::{AbiDriverType, DriverContext};
/// use kernel_api::export_driver;
/// # fn my_probe(_ctx: &mut DriverContext) -> i32 { 0 }
/// # fn my_remove(_ctx: &mut DriverContext) -> i32 { 0 }
/// # fn my_name() -> &'static str { "example-pci" }
/// # fn my_start(_ctx: &mut DriverContext) -> i32 { 0 }
/// # fn my_irq_handler(_ctx: &mut DriverContext) -> bool { false }
/// export_driver!(
///     probe: my_probe,
///     remove: my_remove,
///     name: my_name,
///     driver_type: AbiDriverType::Pci,
///     version: 1,
///     start: my_start,
///     irq: my_irq_handler,
/// );
/// ```
#[macro_export]
macro_rules! export_driver {
    // Internal implementation entrypoint that receives explicit Option values
    // Implementation when an IRQ handler is provided
    (@impl
        probe = $probe:expr,
        remove = $remove:expr,
        name = $name:expr,
        driver_type = $driver_type:expr,
        version = $version:expr
        , providers = $providers:expr
        $(, start = $start:path)?
        $(, stop = $stop:path)?
        , irq = $irq:path
    ) => {
        pub fn standalone_driver_vtable() -> *const $crate::abi::driver::DriverVTable {
            // --- Mandatory Adapters ---
            extern "C" fn probe_adapter(ctx: *mut $crate::abi::driver::DriverContext) -> i32 {
                $crate::abi::driver::invoke_cell($crate::abi::driver::AbiError::IoError as i32, || {
                // SAFETY: The kernel guarantees ctx is valid when calling probe
                let ctx_safe = unsafe { &mut *ctx };
                ($probe)(ctx_safe)
                })
            }
            extern "C" fn remove_adapter(ctx: *mut $crate::abi::driver::DriverContext) -> i32 {
                $crate::abi::driver::invoke_cell($crate::abi::driver::AbiError::IoError as i32, || {
                // SAFETY: The kernel guarantees ctx is valid
                let ctx_safe = unsafe { &mut *ctx };
                ($remove)(ctx_safe)
                })
            }
            extern "C" fn name_adapter() -> *const u8 {
                $crate::abi::driver::invoke_cell(core::ptr::null(), || {
                ($name)().as_ptr()
                })
            }
            extern "C" fn name_len_adapter() -> usize {
                $crate::abi::driver::invoke_cell(0, || {
                ($name)().len()
                })
            }
            extern "C" fn type_adapter() -> u32 {
                $crate::abi::driver::invoke_cell(0, || {
                ($driver_type) as u32
                })
            }
            extern "C" fn version_adapter() -> u64 {
                $crate::abi::driver::invoke_cell(0, || {
                $version as u64
                })
            }
            extern "C" fn providers_adapter(count_out: *mut usize) -> *const () {
                $crate::abi::driver::invoke_cell(core::ptr::null(), || {
                let providers: &'static [$crate::provider::ProviderDescriptorV1] = $providers;
                if !count_out.is_null() {
                    unsafe {
                        *count_out = providers.len();
                    }
                }
                providers.as_ptr() as *const ()
                })
            }

            // --- Optional Adapters (start/stop) ---
            extern "C" fn start_adapter(ctx: *mut $crate::abi::driver::DriverContext) -> i32 {
                $crate::abi::driver::invoke_cell($crate::abi::driver::AbiError::IoError as i32, || {
                let mut rv: i32 = 0;
                // SAFETY: The kernel guarantees ctx is valid
                let ctx_safe = unsafe { &mut *ctx };
                $( rv = ($start)(ctx_safe); )?
                rv
                })
            }
            extern "C" fn stop_adapter(ctx: *mut $crate::abi::driver::DriverContext) -> i32 {
                $crate::abi::driver::invoke_cell($crate::abi::driver::AbiError::IoError as i32, || {
                let mut rv: i32 = 0;
                // SAFETY: The kernel guarantees ctx is valid
                let ctx_safe = unsafe { &mut *ctx };
                $( rv = ($stop)(ctx_safe); )?
                rv
                })
            }

            // IRQ adapter that wraps the user's IRQ handler
            extern "C" fn irq_adapter(ctx: *mut $crate::abi::driver::DriverContext) -> bool {
                $crate::abi::driver::invoke_cell(false, || {
                // SAFETY: The kernel guarantees ctx is valid
                let ctx_safe = unsafe { &mut *ctx };
                ($irq)(ctx_safe)
                })
            }

            static VTABLE: $crate::abi::driver::DriverVTable = $crate::abi::driver::DriverVTable::new(
                $crate::abi::driver::DRIVER_ABI_VERSION,
                $crate::abi::driver::DriverVTableFns {
                    probe: probe_adapter,
                    start: start_adapter,
                    stop: stop_adapter,
                    remove: remove_adapter,
                    name: name_adapter,
                    name_len: name_len_adapter,
                    driver_type: type_adapter,
                    version: version_adapter,
                    request_capabilities: None,
                    handle_irq: Some(irq_adapter),
                },
            ).with_provider_descriptors_export(Some(providers_adapter));

            &VTABLE
        }

        #[cfg(all(feature = "export_driver_entry", not(test)))]
        #[unsafe(no_mangle)]
        pub extern "C" fn _exorust_driver_entry() -> *const $crate::abi::driver::DriverVTable {
            standalone_driver_vtable()
        }

        // Provide a test-only entry symbol without export/no_mangle to make unit tests
        // able to call the entry function directly without requiring the feature.
        #[cfg(test)]
        pub extern "C" fn _exorust_driver_entry() -> *const $crate::abi::driver::DriverVTable {
            standalone_driver_vtable()
        }
    };

    // Implementation when no IRQ handler is provided
    (@impl
        probe = $probe:expr,
        remove = $remove:expr,
        name = $name:expr,
        driver_type = $driver_type:expr,
        version = $version:expr
        , providers = $providers:expr
        $(, start = $start:path)?
        $(, stop = $stop:path)?
    ) => {
        pub fn standalone_driver_vtable() -> *const $crate::abi::driver::DriverVTable {
            // --- Mandatory Adapters ---

            extern "C" fn probe_adapter(ctx: *mut $crate::abi::driver::DriverContext) -> i32 {
                $crate::abi::driver::invoke_cell($crate::abi::driver::AbiError::IoError as i32, || {
                // SAFETY: The kernel guarantees ctx is valid
                let ctx_safe = unsafe { &mut *ctx };
                ($probe)(ctx_safe)
                })
            }
            extern "C" fn remove_adapter(ctx: *mut $crate::abi::driver::DriverContext) -> i32 {
                $crate::abi::driver::invoke_cell($crate::abi::driver::AbiError::IoError as i32, || {
                // SAFETY: The kernel guarantees ctx is valid
                let ctx_safe = unsafe { &mut *ctx };
                ($remove)(ctx_safe)
                })
            }
            extern "C" fn name_adapter() -> *const u8 {
                $crate::abi::driver::invoke_cell(core::ptr::null(), || {
                ($name)().as_ptr()
                })
            }
            extern "C" fn name_len_adapter() -> usize {
                $crate::abi::driver::invoke_cell(0, || {
                ($name)().len()
                })
            }
            extern "C" fn type_adapter() -> u32 {
                $crate::abi::driver::invoke_cell(0, || {
                ($driver_type) as u32
                })
            }
            extern "C" fn version_adapter() -> u64 {
                $crate::abi::driver::invoke_cell(0, || {
                $version as u64
                })
            }
            extern "C" fn providers_adapter(count_out: *mut usize) -> *const () {
                $crate::abi::driver::invoke_cell(core::ptr::null(), || {
                let providers: &'static [$crate::provider::ProviderDescriptorV1] = $providers;
                if !count_out.is_null() {
                    unsafe {
                        *count_out = providers.len();
                    }
                }
                providers.as_ptr() as *const ()
                })
            }

            // --- Optional Adapters (start/stop) ---
            extern "C" fn start_adapter(ctx: *mut $crate::abi::driver::DriverContext) -> i32 {
                $crate::abi::driver::invoke_cell($crate::abi::driver::AbiError::IoError as i32, || {
                let mut rv: i32 = 0;
                // SAFETY: The kernel guarantees ctx is valid
                let ctx_safe = unsafe { &mut *ctx };
                $( rv = ($start)(ctx_safe); )?
                rv
                })
            }
            extern "C" fn stop_adapter(ctx: *mut $crate::abi::driver::DriverContext) -> i32 {
                $crate::abi::driver::invoke_cell($crate::abi::driver::AbiError::IoError as i32, || {
                let mut rv: i32 = 0;
                // SAFETY: The kernel guarantees ctx is valid
                let ctx_safe = unsafe { &mut *ctx };
                $( rv = ($stop)(ctx_safe); )?
                rv
                })
            }

            static VTABLE: $crate::abi::driver::DriverVTable = $crate::abi::driver::DriverVTable::new(
                $crate::abi::driver::DRIVER_ABI_VERSION,
                $crate::abi::driver::DriverVTableFns {
                    probe: probe_adapter,
                    start: start_adapter,
                    stop: stop_adapter,
                    remove: remove_adapter,
                    name: name_adapter,
                    name_len: name_len_adapter,
                    driver_type: type_adapter,
                    version: version_adapter,
                    request_capabilities: None,
                    handle_irq: None,
                },
            ).with_provider_descriptors_export(Some(providers_adapter));

            &VTABLE
        }

        #[cfg(all(feature = "export_driver_entry", not(test)))]
        #[unsafe(no_mangle)]
        pub extern "C" fn _exorust_driver_entry() -> *const $crate::abi::driver::DriverVTable {
            standalone_driver_vtable()
        }

        #[cfg(test)]
        pub extern "C" fn _exorust_driver_entry() -> *const $crate::abi::driver::DriverVTable {
            standalone_driver_vtable()
        }
    };

    // Public entry point - parses named arguments and builds Option values for optional fields
    (
        probe: $probe:path,
        remove: $remove:path,
        name: $name:path,
        driver_type: $driver_type:expr,
        version: $version:expr
        $(, providers: $providers:expr)?
        $(, dependencies: [$($dep:expr),* $(,)?])?
        $(, start: $start:path)? // Optional start
        $(, stop: $stop:path)?   // Optional stop
        $(, irq: $irq:path)?     // Optional irq
        $(,)? // allow optional trailing comma so doc examples can use a trailing comma
    ) => {
        $crate::declare_rany_type_id_section!(
            $crate::type_metadata::IPC_INTERFACE,
            $crate::type_metadata::KERNEL_API_INTERFACE,
            $crate::type_metadata::DRIVER_EXPORTS_INTERFACE
            $(, $($dep),*)?
        );
        $crate::export_driver!(@impl
            probe = $probe,
            remove = $remove,
            name = $name,
            driver_type = $driver_type,
            version = $version,
            providers = $crate::export_driver!(@providers $( $providers )?)
            $(, start = $start)?
            $(, stop = $stop)?
            $(, irq = $irq)?
        );
    };

    (@providers $providers:expr) => {
        $providers
    };

    (@providers) => {
        &[] as &[$crate::provider::ProviderDescriptorV1]
    };
}

/// Keeps cell Rust unwinding inside the cell image and returns the callback's
/// ABI failure value after reporting a caught panic.
#[inline]
pub fn invoke_cell<R>(on_panic: R, call: impl FnOnce() -> R) -> R {
    #[cfg(all(target_os = "none", feature = "cell_runtime"))]
    return crate::runtime_impl::invoke(on_panic, call);

    #[cfg(not(all(target_os = "none", feature = "cell_runtime")))]
    {
        let _ = on_panic;
        call()
    }
}
