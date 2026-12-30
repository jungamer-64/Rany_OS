// ============================================================================
// kernel/src/io/iommu/common/domain/mapping.rs
// ============================================================================

use super::*;

use super::leaf_walk::{PreparedDmaRange, PreparedLeaf, TablePath};

impl IommuDomain {
    /// Perform all fallible table and vector admission before publishing a leaf.
    /// The caller retains paging_lock through either drop or commit of the range.
    pub(super) fn prepare_range(
        &self,
        iova: u64,
        phys: u64,
        size: u64,
    ) -> Result<PreparedDmaRange<'_>, IommuError> {
        let bound = self.reserve_range_retirement(iova, size)?;
        let (first, path, mut consumed) = self.prepare_run(iova, phys, size)?;
        let mut prepared = PreparedDmaRange {
            first,
            path,
            more_leaves: Vec::new(),
            more_scopes: Vec::new(),
        };
        if consumed == size {
            return Ok(prepared);
        }

        // Only a range crossing runs needs additional storage. The first
        // path owns its attached tables throughout both fallible reservations.
        prepared
            .more_leaves
            .try_reserve_exact(bound)
            .map_err(|_| IommuError::MetadataAllocation)?;
        prepared
            .more_scopes
            .try_reserve_exact(bound)
            .map_err(|_| IommuError::MetadataAllocation)?;
        // LOOP_PROOF: mode=condition; reason=Each checked run covers a positive aligned extent of the remaining validated range. Failure rolls back the retained table paths before leaf publication.;
        while consumed < size {
            let (leaf, scopes, bytes) =
                self.prepare_run(iova + consumed, phys + consumed, size - consumed)?;
            assert!(prepared.more_scopes.capacity() - prepared.more_scopes.len() >= scopes.len());
            prepared.more_scopes.extend(scopes);
            prepared.more_leaves.push(leaf);
            consumed += bytes;
        }
        Ok(prepared)
    }

    fn prepare_run(
        &self,
        iova: u64,
        phys: u64,
        remaining: u64,
    ) -> Result<(PreparedLeaf, TablePath<'_>, u64), IommuError> {
        let level = if self.can_use_1gb_page(iova, phys, remaining) {
            3
        } else if self.can_use_2mb_page(iova, phys, remaining) {
            2
        } else {
            1
        };
        let index = Self::level_index(iova, level);
        let count = if level == 1 {
            core::cmp::min(remaining / 4096, (PT_ENTRIES - index) as u64) as usize
        } else {
            1
        };
        // SAFETY: the caller retains paging_lock through rollback or commit.
        let (table, table_phys, scopes) = unsafe { self.ensure_table_path_to_level(iova, level)? };
        // SAFETY: this run lies within the retained table. A conflict drops
        // the new scopes while the rollback reservation is still held.
        unsafe { Self::check_pt_no_conflicts(table, index, count)? };
        let bytes = (count as u64) << Self::level_shift(level);
        Ok((
            PreparedLeaf {
                table,
                table_phys,
                index,
                count,
                level,
                phys,
            },
            scopes,
            bytes,
        ))
    }

    /// Unmap a DMA region
    pub fn unmap(&self, iova: u64) -> Result<DmaMapping, IommuError> {
        let _paging_guard = self.paging_lock.lock();
        self.unmap_locked(iova)
    }

    /// Detach this owner's exact range. All fallible admission and leaf
    /// validation finish before any mutation; the caller records DataDetached
    /// immediately on success, before attempting fallible cohort capture.
    pub(in crate::io::iommu) fn detach_owned_range(
        &self,
        iova: u64,
        phys: u64,
        size: u64,
    ) -> Result<(), IommuError> {
        let _paging = self.paging_lock.lock();
        let mapping = self.mapping(iova).ok_or(IommuError::NotMapped)?;
        if mapping.phys != phys || mapping.size != size {
            return Err(IommuError::InvalidAddress);
        }
        self.unmap_locked(iova)?;
        Ok(())
    }
    pub(in crate::io::iommu) fn capture_detached_tables(
        &self,
    ) -> Result<super::super::dma::page_table_pool::DetachedTables, IommuError> {
        let _paging = self.paging_lock.lock();
        Ok(self
            .pending_pt_release
            .lock()
            .map_err(|_| IommuError::Poisoned)?
            .take_pending())
    }

    fn unmap_locked(&self, iova: u64) -> Result<DmaMapping, IommuError> {
        let start_shard = self.shard_for_iova(iova);
        let guard = self.shards[start_shard]
            .lock()
            .map_err(|_| IommuError::Poisoned)?;
        let mapping = guard
            .mappings
            .lookup_dma(iova)
            .cloned()
            .ok_or(IommuError::NotMapped)?;
        let (_, end_shard) = self.shard_range(iova, mapping.size)?;

        let mut guards = self.lock_shards(start_shard, end_shard, Some(guard))?;

        let mut registry = self
            .dma_registry
            .state
            .lock()
            .map_err(|_| IommuError::Poisoned)?;
        if self.domain_type != IommuDomainType::Passthrough {
            self.unmap_range(iova, mapping.size)?;
        }
        for guard in guards.iter_mut() {
            guard.mappings.remove(iova);
        }
        self.dma_registry.unregister_locked(&mut registry, iova);

        self.mapped_size.fetch_sub(mapping.size, Ordering::Relaxed);

        Ok(mapping)
    }

    /// Bound detached table owners by table windows, rather than leaf pages.
    /// A 1GiB range intersects 512 PT windows, one PD and one PDPT window.
    /// The root stays owned by the domain and is never queued here.
    pub(super) fn reserve_range_retirement(
        &self,
        iova: u64,
        size: u64,
    ) -> Result<usize, IommuError> {
        let count = super::leaf_walk::retirement_table_bound(iova, size, self.page_table_levels())?;
        self.pending_pt_release
            .lock()
            .map_err(|_| IommuError::Poisoned)?
            .reserve(count)?;
        Ok(count)
    }

    /// Validate every leaf before clearing any entry. The paging lock keeps
    /// this proof fresh through the mutation; partial huge leaves are rejected.
    fn validate_unmap_range(&self, iova: u64, size: u64) -> Result<(), IommuError> {
        if size == 0 || (iova | size) & 4095 != 0 {
            return Err(IommuError::InvalidAlignment);
        }
        let end = iova.checked_add(size).ok_or(IommuError::InvalidAddress)?;
        if !self.within_addr_width(iova, size) {
            return Err(IommuError::InvalidAddress);
        }
        let mut current = iova;
        // LOOP_PROOF: mode=condition; reason=Each verified leaf run advances current by a positive extent toward the validated end.;
        while current < end {
            current += unsafe {
                super::leaf_walk::unmap_leaf_run(
                    self.page_table,
                    self.page_table_levels(),
                    self.pte_format,
                    current,
                    end - current,
                )?
            }
            .0;
        }
        Ok(())
    }

    /// Admit metadata and validate all leaves before mutation. Callers retain
    /// mapping/registry metadata until this succeeds and hold the paging lock.
    pub(super) fn unmap_range(&self, iova: u64, size: u64) -> Result<(), IommuError> {
        self.validate_unmap_range(iova, size)?;
        self.reserve_range_retirement(iova, size)?;
        self.unmap_range_admitted(iova, size)
    }

    /// Rollback uses the capacity admitted before mapping; it must not request
    /// new heap memory after partial publication. The caller holds paging_lock.
    pub(super) fn unmap_range_admitted(&self, iova: u64, size: u64) -> Result<(), IommuError> {
        self.validate_unmap_range(iova, size)?;
        let mut current = iova;
        let mut remaining = size;
        // LOOP_PROOF: mode=condition; reason=Each verified unmap consumes a positive leaf run from remaining until the whole range is cleared.;
        while remaining > 0 {
            let (bytes, level) = unsafe {
                super::leaf_walk::unmap_leaf_run(
                    self.page_table,
                    self.page_table_levels(),
                    self.pte_format,
                    current,
                    remaining,
                )?
            };
            match level {
                3 => self.unmap_super_page_1gb(current)?,
                2 => self.unmap_super_page_2mb(current)?,
                1 => {
                    self.unmap_range_4k(current, (bytes / 4096) as usize)?;
                }
                _ => unreachable!("verified leaf level is 1, 2 or 3"),
            }
            current += bytes;
            remaining -= bytes;
        }
        Ok(())
    }

    pub(super) fn verify_pt_entries_present(
        pt_table: *mut SlPte,
        pt_idx: usize,
        count: usize,
    ) -> Result<(), IommuError> {
        for idx in 0..count {
            let pt_entry = unsafe { pt_table.add(pt_idx + idx) };
            if !unsafe { *pt_entry }.is_present() {
                return Err(IommuError::NotMapped);
            }
        }
        Ok(())
    }
}
