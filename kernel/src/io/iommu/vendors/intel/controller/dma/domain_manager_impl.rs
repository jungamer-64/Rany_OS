// ============================================================================
// kernel/src/io/iommu/vendors/intel/controller/dma/domain_manager_impl.rs
// ============================================================================

use super::*;
use crate::io::iommu::common::domain::IommuDomain;
use crate::io::iommu::vendors::intel::controller::init::CapabilityManager;
use alloc::vec::Vec;
use hashbrown::hash_map::Entry;

/// Reuse the admitted bucket: removing and reinserting can require growth
/// after publication. A rejected state is still removed before reporting
/// the invariant failure, while a missing entry stays absent.
fn finish_publication<K, V, S>(
    entry: Entry<'_, K, V, S>,
    promote: impl FnOnce(V) -> Option<V>,
) -> bool {
    let Entry::Occupied(slot) = entry else {
        return false;
    };
    matches!(
        slot.replace_entry_with(|_, state| promote(state)),
        Entry::Occupied(_)
    )
}

impl IommuController {
    pub(in crate::io::iommu) fn create_domain_on_all<'a>(
        controllers: impl ExactSizeIterator<Item = &'a Self>,
        numa_node: Option<usize>,
        domain_type: IommuDomainType,
    ) -> Result<u16, IommuError> {
        // Hold the registries in controller order through the entire admission.
        // Attach and per-controller creation cannot observe a partial domain.
        let mut units = Vec::new();
        units
            .try_reserve_exact(controllers.len())
            .map_err(|_| IommuError::MetadataAllocation)?;
        let mut first = 0;
        let mut limit = 1 << 16;
        for controller in controllers {
            let mut domains = controller
                .domains
                .lock()
                .map_err(|_| IommuError::HardwareError)?;
            domains
                .try_reserve(1)
                .map_err(|_| IommuError::MetadataAllocation)?;
            let ids = controller.domain_ids();
            first = first.max(ids.start);
            limit = limit.min(ids.end);
            units.push((controller, domains));
        }

        let (lead, _) = units.first().ok_or(IommuError::NotPresent)?;
        let count = limit - first;
        let hint = lead.next_domain_id.load(Ordering::Relaxed) % count;
        let offset = (hint..count)
            .chain(0..hint)
            .find(|offset| {
                let id = (first + offset) as u16;
                units.iter().all(|(_, domains)| !domains.contains_key(&id))
            })
            .ok_or(IommuError::OutOfMemory)?;
        let id = (first + offset) as u16;

        let mut prepared = Vec::new();
        prepared
            .try_reserve_exact(units.len())
            .map_err(|_| IommuError::MetadataAllocation)?;
        for (controller, _) in &units {
            match controller.prepare_domain(id, numa_node, domain_type) {
                Ok(domain) => prepared.push(domain),
                Err(error) => {
                    for owner in prepared {
                        let domain = Arc::into_inner(owner).expect("unpublished VT-d domain");
                        // SAFETY: this domain never entered a registry or a
                        // hardware table, so no invalidation is needed.
                        unsafe { domain.retire_after_invalidation() };
                    }
                    return Err(error);
                }
            }
        }

        lead.next_domain_id
            .store((offset + 1) % count, Ordering::Relaxed);
        for ((_, domains), domain) in units.iter_mut().zip(prepared) {
            domains.insert(id, domain);
        }
        Ok(id)
    }

    fn domain_ids(&self) -> core::ops::Range<u64> {
        // CAP.ND gives the hardware's domain count.
        let limit = match self.cap & 0x7 {
            0b000 => 16,
            0b001 => 64,
            0b010 => 256,
            0b011 => 1024,
            0b100 => 4096,
            0b101 => 16384,
            0b110 => 65536,
            _ => 65536,
        };

        // CAP.CM reserves DID 0 for cache entries that produce faults.
        let first = u64::from(self.cap & (1 << 7) != 0);
        first..limit
    }

    fn prepare_domain(
        &self,
        id: u16,
        numa_node: Option<usize>,
        domain_type: IommuDomainType,
    ) -> Result<Arc<IommuDomain>, IommuError> {
        let mut owner =
            Arc::<IommuDomain>::try_new_uninit().map_err(|_| IommuError::MetadataAllocation)?;
        let domain = IommuDomain::try_new(
            id,
            numa_node,
            self.supports_2mb_pages(),
            self.supports_1gb_pages(),
            self.selected_addr_bits(),
            self.selected_levels(),
            domain_type,
            self.page_table_pool.clone(),
            PteFormat::Intel,
        )?
        .with_page_table_cache(self.page_table_cache());
        Arc::get_mut(&mut owner)
            .expect("new domain owner")
            .write(domain);
        // SAFETY: the uniquely owned allocation now contains a complete domain.
        Ok(unsafe { owner.assume_init() })
    }
}

impl DomainManager for IommuController {
    fn create_domain(
        &self,
        numa_node: Option<usize>,
        domain_type: IommuDomainType,
    ) -> Result<u16, IommuError> {
        Self::create_domain_on_all(core::iter::once(self), numa_node, domain_type)
    }

    fn set_domain_numa(&self, domain_id: u16, numa_node: Option<usize>) -> Result<(), IommuError> {
        let domain_arc = match self.domains.lock() {
            Ok(domains) => domains
                .get(&domain_id)
                .cloned()
                .ok_or(IommuError::DomainNotFound)?,
            Err(_) => return Err(IommuError::HardwareError),
        };
        domain_arc.set_numa_node(numa_node);
        Ok(())
    }

    fn domain(&self, id: u16) -> Option<Arc<IommuDomain>> {
        match self.domains.lock() {
            Ok(domains) => domains.get(&id).cloned(),
            Err(_) => None,
        }
    }

    fn destroy_domain(&self, id: u16) -> Result<(), IommuError> {
        let mut domains = self.domains.lock().map_err(|_| IommuError::Poisoned)?;
        let domain = domains.get(&id).ok_or(IommuError::DomainNotFound)?;
        if Arc::strong_count(domain) != 1 || domain.active_dma_count() != 0 {
            return Err(IommuError::InUse);
        }

        // Failure retains the registry's owner and every retirement cohort for
        // retry. Mapping owners retain their backend's IOVA allocation through
        // completion and keep this domain busy until they return it.
        crate::io::iommu::common::domain::IommuInvalidator::invalidate(
            self,
            crate::io::iommu::common::domain::InvalidateRequest::domain(id).with_ats(),
        )?;
        let owner = domains.remove(&id).ok_or(IommuError::DomainNotFound)?;
        let domain = match Arc::try_unwrap(owner) {
            Ok(domain) => domain,
            Err(owner) => {
                domains.insert(id, owner);
                return Err(IommuError::InUse);
            }
        };
        drop(domains);
        // SAFETY: admission was excluded, all attached contexts were removed
        // with ATS closure, and domain paging-structure invalidation completed.
        unsafe { domain.retire_after_invalidation() };
        Ok(())
    }

    fn attach_device(&self, device: DeviceId, domain_id: u16) -> Result<(), IommuError> {
        if device.segment != self.segment || device.device >= 32 || device.function >= 8 {
            return Err(IommuError::InvalidAddress);
        }
        let (domain, bus, devfn) = self.resolve_domain_for_attach(domain_id, device)?;
        let mut bindings = self
            .device_bindings
            .lock()
            .map_err(|_| IommuError::Poisoned)?;
        match bindings.get(&device) {
            Some(DeviceBinding::Attached(context)) if context.domain.id() == domain_id => {
                return Ok(());
            }
            Some(DeviceBinding::Publishing(context)) if context.domain.id() == domain_id => {}
            Some(_) => return Err(IommuError::AlreadyMapped),
            None => {
                map_rmrr_for_device(&domain, device)?;
                bindings
                    .try_reserve(1)
                    .map_err(|_| IommuError::MetadataAllocation)?;
                let mut hardware = self.hardware.lock().map_err(|_| IommuError::Poisoned)?;
                let pasid = self
                    .is_scalable_mode_enabled()
                    .then(|| self.prepare_pasid(&domain))
                    .transpose()?;
                let context = PublishedContext::new(domain, pasid);
                bindings.insert(device, DeviceBinding::Publishing(context));
                let Some(DeviceBinding::Publishing(context)) = bindings.get(&device) else {
                    unreachable!("freshly admitted context");
                };
                if let Err(error) = self.publish_context(&mut hardware, bus, devfn, context) {
                    if let Some(DeviceBinding::Publishing(context)) = bindings.remove(&device) {
                        // SAFETY: publication validates every table before writing a context.
                        unsafe { context.retire() };
                    }
                    return Err(error);
                }
            }
        }

        let flush_domain = (self.cap & (1 << 7) == 0).then_some(domain_id);
        self.invalidate_context_translations(flush_domain)?;
        let attached = finish_publication(bindings.entry(device), |state| match state {
            DeviceBinding::Publishing(context) => Some(DeviceBinding::Attached(context)),
            _ => None,
        });
        if !attached {
            unreachable!("the binding lock protects publication");
        }
        Ok(())
    }

    fn detach_device(&self, device: DeviceId) -> Result<(), IommuError> {
        self.revoke_device_context(device, ContextRevocation::Detach)
    }

    fn get_domain_for_device(&self, device: DeviceId) -> Result<Option<u16>, IommuError> {
        let bindings = self
            .device_bindings
            .lock()
            .map_err(|_| IommuError::Poisoned)?;
        Ok(bindings.get(&device).and_then(DeviceBinding::domain_id))
    }

    fn handle_command_queue_entry(
        &self,
        kind: &crate::io::iommu::runtime::command::queue::IommuCommandKind,
    ) -> Result<i32, ()> {
        use crate::io::iommu::runtime::command::queue::IommuCommandKind;
        match kind {
            IommuCommandKind::InvalidateIotlbDomain { domain } => self
                .invalidate_iotlb(*domain, true)
                .map(|_| 0)
                .map_err(|_| ()),
            IommuCommandKind::InvalidateIotlbGlobal => self
                .invalidate_iotlb_global_sync()
                .map(|_| 0)
                .map_err(|_| ()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::finish_publication;

    #[cfg_attr(any(feature = "std", target_os = "linux"), test)]
    #[cfg_attr(not(any(feature = "std", target_os = "linux")), test_case)]
    fn publication_moves_pending_owner_and_preserves_rejection_semantics() {
        struct Owner(u16);
        enum State {
            Pending(Owner),
            Ready(Owner),
        }
        fn promote(state: State) -> Option<State> {
            match state {
                State::Pending(owner) => Some(State::Ready(owner)),
                State::Ready(_) => None,
            }
        }

        let mut slots = hashbrown::HashMap::new();
        slots.insert(1u8, State::Pending(Owner(19)));
        let capacity = slots.capacity();
        assert!(finish_publication(slots.entry(1), promote));
        assert_eq!(slots.len(), 1);
        assert_eq!(slots.capacity(), capacity);
        assert!(matches!(slots.get(&1), Some(State::Ready(Owner(19)))));

        // Rejecting a ready owner removes it; a later vacant lookup stays vacant.
        assert!(!finish_publication(slots.entry(1), promote));
        assert!(slots.is_empty());
        assert!(!finish_publication(slots.entry(1), Some));
        assert!(slots.is_empty());
    }
}
