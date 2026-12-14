// ============================================================================
// kernel/src/io/iommu/vendors/intel/driver_ops.rs
// ============================================================================

use super::*;
use crate::io::iommu::common::dma::mapping_outcome::{DeviceMapFailure, DeviceMappedRange};

mod domain_query;
mod invalidation;

fn all_translation_acknowledged(
    states: impl IntoIterator<Item = bool>,
) -> Result<bool, IommuError> {
    let mut states = states.into_iter();
    let first = states.next().ok_or(IommuError::NotPresent)?;
    Ok(first && states.all(core::convert::identity))
}

impl IntelIommuDriver {
    pub(crate) fn is_enabled(&self) -> bool {
        if self.controller.is_some() {
            return true;
        }
        get_iommu_registry().map_or(false, |r| !r.controllers.is_empty())
    }

    /// Consult the retained enable acknowledgements, not a live hardware snapshot.
    pub(in crate::io::iommu) fn translation_acknowledged(&self) -> Result<bool, IommuError> {
        let controllers = match &self.controller {
            Some(controller) => core::slice::from_ref(controller),
            None => self.registry()?.controllers.as_slice(),
        };
        all_translation_acknowledged(controllers.iter().map(|c| c.is_translation_enabled()))
    }

    pub(crate) fn enable(&self) -> Result<(), IommuError> {
        if let Some(ref controller) = self.controller {
            unsafe {
                return controller.enable();
            }
        }
        let registry = self.registry()?;
        for (_idx, controller) in registry.controllers.iter().enumerate() {
            unsafe {
                controller.enable()?;
            }
        }
        Ok(())
    }

    pub(crate) fn disable(&self) -> Result<(), IommuError> {
        if let Some(ref controller) = self.controller {
            unsafe {
                return controller.disable();
            }
        }
        let registry = self.registry()?;
        for (_idx, controller) in registry.controllers.iter().enumerate() {
            unsafe {
                controller.disable()?;
            }
        }
        Ok(())
    }

    pub(crate) fn handle_fault(&self) {
        if let Some(ref controller) = self.controller {
            controller.process_faults();
            return;
        }
        if let Ok(registry) = self.registry() {
            for controller in &registry.controllers {
                controller.process_faults();
            }
        }
    }

    pub(crate) fn wake_invalidation_waiters(&self) {
        if let Ok(registry) = self.registry() {
            for controller in &registry.controllers {
                controller.wake_invalidation_waiter();
            }
        }
    }

    pub(crate) fn set_security_notifier(&self, notifier: Arc<dyn SecurityNotifier>) -> bool {
        let registry = match self.registry() {
            Ok(registry) => registry,
            Err(_) => return false,
        };

        let mut any_set = false;
        for controller in &registry.controllers {
            if controller.set_security_notifier(Arc::clone(&notifier)) {
                any_set = true;
            }
        }
        any_set
    }

    pub(crate) fn map_interrupt(
        &self,
        segment: u16,
        bus: u8,
        device: u8,
        function: u8,
        vector: u8,
        destination: crate::cpu::ApicId,
        logical: bool,
    ) -> Result<u16, IommuError> {
        let registry = self.registry()?;
        let controller_idx = registry
            .find_controller_index_for_device(segment, bus, device, function)
            .ok_or(IommuError::NotPresent)?;
        let controller = registry
            .controllers
            .get(controller_idx)
            .ok_or(IommuError::NotPresent)?;

        if !controller.is_interrupt_remapping_enabled() {
            return Err(IommuError::NotSupported);
        }

        controller.allocate_irte(segment, bus, device, function, vector, destination, logical)
    }

    pub(crate) fn retire_interrupt(
        &self,
        device: DeviceId,
        index: u16,
        vector: u8,
    ) -> Result<(), IommuError> {
        let registry = self.registry()?;
        let controller = registry
            .find_controller_index_for_device(
                device.segment,
                device.bus,
                device.device,
                device.function,
            )
            .ok_or(IommuError::DeviceNotFound)?;
        registry.controllers[controller].retire_interrupt(device, index, vector)
    }

    pub(crate) fn get_remap_msi_message(&self, handle: u16) -> (u64, u32) {
        crate::io::iommu::runtime::irq::encode_remappable_msi_message(handle)
    }

    pub(crate) fn domain_id_for_device(&self, device: &DeviceId) -> Result<u16, IommuError> {
        if let Some(ref controller) = self.controller {
            return controller
                .get_domain_for_device(*device)
                .map(|d| d.unwrap_or(0));
        }
        let registry = self.registry()?;
        if registry.controllers.is_empty() {
            return Err(IommuError::NotPresent);
        }

        for controller in &registry.controllers {
            match controller.get_domain_for_device(*device) {
                Ok(Some(domain_id)) => return Ok(domain_id),
                Ok(None) => continue,
                Err(_) => continue,
            }
        }

        Err(IommuError::DomainNotFound)
    }

    pub(crate) unsafe fn map_for_device_with_perms(
        &self,
        device: &DeviceId,
        phys_addr: PhysAddr,
        size: u64,
        read: bool,
        write: bool,
    ) -> Result<DeviceMappedRange, DeviceMapFailure> {
        validate_dma_params(phys_addr, size)?;

        if let Some(ref controller) = self.controller {
            if let Ok(Some(domain_arc)) = controller.domain_for_device(*device) {
                return unsafe {
                    apply_mapping_sync(
                        controller,
                        &domain_arc,
                        device,
                        phys_addr.as_u64(),
                        size,
                        read,
                        write,
                    )
                };
            }
            return Err(IommuError::DomainNotFound.into());
        }

        let registry = self.registry()?;
        if registry.controllers.is_empty() {
            return Err(IommuError::NotPresent.into());
        }

        for controller in &registry.controllers {
            if let Ok(Some(domain_arc)) = controller.domain_for_device(*device) {
                return unsafe {
                    apply_mapping_sync(
                        controller,
                        &domain_arc,
                        device,
                        phys_addr.as_u64(),
                        size,
                        read,
                        write,
                    )
                };
            }
        }

        Err(IommuError::DomainNotFound.into())
    }

    pub(crate) async unsafe fn map_for_device_async(
        &self,
        device: &DeviceId,
        phys_addr: PhysAddr,
        size: u64,
    ) -> Result<DeviceMappedRange, DeviceMapFailure> {
        validate_dma_params(phys_addr, size)?;

        if let Some(controller) = &self.controller {
            let domain = controller
                .domain_for_device(*device)?
                .ok_or(IommuError::DomainNotFound)?;
            // SAFETY: this unsafe boundary inherits the caller's exclusive RAM
            // lifetime obligation until the returned mapping is retired.
            return unsafe {
                apply_mapping_async(controller, &domain, device, phys_addr.as_u64(), size).await
            };
        }

        let registry = self.registry()?;
        if registry.controllers.is_empty() {
            return Err(IommuError::NotPresent.into());
        }

        for controller in &registry.controllers {
            if let Ok(Some(domain_arc)) = controller.domain_for_device(*device) {
                return unsafe {
                    apply_mapping_async(controller, &domain_arc, device, phys_addr.as_u64(), size)
                }
                .await;
            }
        }

        Err(IommuError::DomainNotFound.into())
    }

    pub(crate) fn create_domain(
        &self,
        numa_node: Option<usize>,
        domain_type: IommuDomainType,
    ) -> Result<u16, IommuError> {
        if let Some(ref controller) = self.controller {
            return controller.create_domain(numa_node, domain_type);
        }
        let registry = self.registry()?;
        controller::IommuController::create_domain_on_all(
            registry.controllers.iter().map(Arc::as_ref),
            numa_node,
            domain_type,
        )
    }

    pub(crate) fn destroy_domain(&self, domain_id: u16) -> Result<(), IommuError> {
        if let Some(ref controller) = self.controller {
            return controller.destroy_domain(domain_id);
        }
        let registry = self.registry()?;
        // Try all controllers as the domain could be on any of them
        let mut found = false;
        for controller in &registry.controllers {
            if controller.domain(domain_id).is_some() {
                controller.destroy_domain(domain_id)?;
                found = true;
            }
        }
        if found {
            Ok(())
        } else {
            Err(IommuError::DomainNotFound)
        }
    }

    pub(crate) fn attach_device(&self, device: DeviceId, domain_id: u16) -> Result<(), IommuError> {
        if let Some(ref controller) = self.controller {
            return controller.attach_device(device, domain_id);
        }
        let registry = self.registry()?;
        let controller_idx = registry
            .find_controller_index_for_device(
                device.segment,
                device.bus,
                device.device,
                device.function,
            )
            .ok_or(IommuError::DeviceNotFound)?;
        let controller = registry
            .controllers
            .get(controller_idx)
            .ok_or(IommuError::DeviceNotFound)?;
        controller.attach_device(device, domain_id)
    }

    pub(crate) fn detach_device(&self, device: DeviceId) -> Result<(), IommuError> {
        if let Some(ref controller) = self.controller {
            return controller.detach_device(device);
        }
        let registry = self.registry()?;
        let controller_idx = registry
            .find_controller_index_for_device(
                device.segment,
                device.bus,
                device.device,
                device.function,
            )
            .ok_or(IommuError::DeviceNotFound)?;
        let controller = registry
            .controllers
            .get(controller_idx)
            .ok_or(IommuError::DeviceNotFound)?;
        controller.detach_device(device)
    }

    pub(crate) fn set_domain_numa(
        &self,
        domain_id: u16,
        numa_node: Option<usize>,
    ) -> Result<(), IommuError> {
        let registry = self.registry()?;
        for controller in &registry.controllers {
            if controller.domain(domain_id).is_some() {
                return controller.set_domain_numa(domain_id, numa_node);
            }
        }
        Err(IommuError::DomainNotFound)
    }

    /// # Errors
    ///
    /// Returns an error when the device has no controller or cache invalidation
    /// fails. Context entries may already be disabled on failure; mappings and
    /// backing must remain owned until a retry confirms hardware completion.
    pub fn isolate_device(&self, device: DeviceId) -> Result<(), IommuError> {
        let registry = self.registry()?;
        let controller_idx = registry
            .find_controller_index_for_device(
                device.segment,
                device.bus,
                device.device,
                device.function,
            )
            .ok_or(IommuError::DeviceNotFound)?;

        let controller = registry
            .controllers
            .get(controller_idx)
            .ok_or(IommuError::HardwareError)?;
        controller.isolate_device(
            device,
            crate::io::iommu::runtime::security::IsolationReason::PolicyViolation,
        )
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn intel_management_requires_every_translation_acknowledgement() {
    assert_eq!(
        all_translation_acknowledged([]),
        Err(IommuError::NotPresent)
    );
    assert_eq!(all_translation_acknowledged([false]), Ok(false));
    assert_eq!(all_translation_acknowledged([true]), Ok(true));
    assert_eq!(all_translation_acknowledged([true, false]), Ok(false));
    assert_eq!(all_translation_acknowledged([false, true]), Ok(false));
    assert_eq!(all_translation_acknowledged([true, true]), Ok(true));
}
