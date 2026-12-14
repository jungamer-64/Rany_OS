//! The service host retains each cell instance and its registered callback
//! runtimes through acknowledged removal. Lifecycle waits run as host-owned
//! futures; cancellation leaves device and DMA resources in that instance.
#![deny(unsafe_code)]

use crate::core::QueueBuildError;
use crate::transport::PciTransportDiscoveryError;
use kernel_api::abi::driver::DriverContext;
use kernel_api::driver::{AsyncDriver, DriverType};
use kernel_api::pci_config::PciConfigReadError;
use kernel_api::{KapiError, KapiResult};

mod block;
mod net;

fn discovery_error(cause: PciTransportDiscoveryError) -> KapiError {
    match cause {
        PciTransportDiscoveryError::Configuration(cause) => match cause {
            PciConfigReadError::PermissionDenied => KapiError::PermissionDenied,
            PciConfigReadError::DeviceAbsent => KapiError::NotFound,
            PciConfigReadError::ResourceExhausted => KapiError::ResourceExhausted,
            // A busy configuration pin does not imply a resumable probe.
            PciConfigReadError::ResourceBusy
            | PciConfigReadError::InvalidDevice
            | PciConfigReadError::Unavailable
            | PciConfigReadError::InvalidResponse => KapiError::IoError,
        },
        PciTransportDiscoveryError::Mapping(cause) => KapiError::Mmio(cause),
        PciTransportDiscoveryError::Allocation => KapiError::OutOfMemory,
        _ => KapiError::IoError,
    }
}

// Only host metadata reservation identifies allocation failure here. The
// original build error still owns the exact RAM stages needed by retirement.
fn ring_build_status(cause: &QueueBuildError) -> KapiError {
    match cause {
        QueueBuildError::MetadataAllocation { .. } => KapiError::OutOfMemory,
        QueueBuildError::DescriptorLimit { .. } | QueueBuildError::Memory(_) => KapiError::IoError,
    }
}

enum Device {
    Unprobed,
    Block(block::BlockCell),
    Network(net::NetCell),
}

struct VirtioCell {
    device: Device,
}

impl VirtioCell {
    const fn new() -> Self {
        Self {
            device: Device::Unprobed,
        }
    }
}

impl AsyncDriver for VirtioCell {
    const IRQ_SOURCE: Option<kernel_api::driver::DriverIrqSourceAcquire<Self>> =
        Some(|cell| match &cell.device {
            Device::Network(cell) => cell.irq_source(),
            Device::Block(_) | Device::Unprobed => None,
        });
    fn name(&self) -> &str {
        "virtio"
    }
    fn driver_type(&self) -> DriverType {
        match self.device {
            Device::Block(_) => DriverType::Block,
            Device::Network(_) => DriverType::Network,
            Device::Unprobed => DriverType::Other,
        }
    }
    async fn probe(&mut self, context: &mut DriverContext) -> KapiResult<()> {
        if !matches!(self.device, Device::Unprobed) {
            return Err(KapiError::AlreadyExists);
        }
        if context.vendor_id != 0x1af4 || context.pci_location().is_null() {
            return Err(KapiError::NotFound);
        }
        self.device = match context.device_id {
            0x1000 | 0x1041 => Device::Network(net::NetCell::new()),
            0x1001 | 0x1042 => Device::Block(block::BlockCell::new()),
            _ => return Err(KapiError::NotSupported),
        };
        match &mut self.device {
            Device::Block(cell) => cell.probe(context).await,
            Device::Network(cell) => cell.probe(context).await,
            Device::Unprobed => Err(KapiError::NotFound),
        }
    }
    async fn start(&mut self) -> KapiResult<()> {
        match &mut self.device {
            Device::Block(cell) => cell.start().await,
            Device::Network(cell) => cell.start().await,
            Device::Unprobed => Err(KapiError::NotFound),
        }
    }
    async fn stop(&mut self) -> KapiResult<()> {
        match &mut self.device {
            Device::Block(cell) => cell.stop().await,
            Device::Network(cell) => cell.stop().await,
            Device::Unprobed => Ok(()),
        }
    }
    async fn remove(&mut self) -> KapiResult<()> {
        match &mut self.device {
            Device::Block(cell) => cell.remove().await?,
            Device::Network(cell) => cell.remove().await?,
            Device::Unprobed => {}
        }
        self.device = Device::Unprobed;
        Ok(())
    }
}

#[allow(
    unsafe_code,
    reason = "export_async_driver owns the permanent foreign lifecycle callbacks and retained host vtable"
)]
mod exports {
    use super::*;
    kernel_api::export_async_driver! {
        type: VirtioCell,
        constructor: VirtioCell::new(),
        name: || b"virtio",
        driver_type: kernel_api::abi::driver::AbiDriverType::Unknown,
        version: kernel_api::abi::driver::pack_version(0, 1, 0)
    }
}
pub use exports::standalone_driver_vtable;

#[cfg(test)]
#[test]
fn configuration_status_preserves_terminal_probe_causes() {
    use PciConfigReadError as Config;

    for (cause, expected) in [
        (Config::PermissionDenied, KapiError::PermissionDenied),
        (Config::DeviceAbsent, KapiError::NotFound),
        (Config::ResourceExhausted, KapiError::ResourceExhausted),
        (Config::ResourceBusy, KapiError::IoError),
        (Config::InvalidDevice, KapiError::IoError),
        (Config::Unavailable, KapiError::IoError),
        (Config::InvalidResponse, KapiError::IoError),
    ] {
        let error = PciTransportDiscoveryError::Configuration(cause);
        assert_eq!(discovery_error(error), expected);
    }
}
