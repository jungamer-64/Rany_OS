// ============================================================================
// src/mm/bitmap.rs - Hierarchical Bitmap Allocator
//
// 3-level hierarchical bitmap with hinted free-slot search and per-word bit scans.
// Can be used for both IOVA allocation and physical frame allocation.
//
// Architecture:
//   Level 2 (L2): 1 bit per 4096 units (summary of summary)
//   Level 1 (L1): 1 bit per 64 units (summary)
//   Level 0 (L0): 1 bit per unit (detail)
//
// Bit semantics: 1 = free, 0 = allocated
// ============================================================================
extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

// ============================================================================
// Constants
// ============================================================================

/// Bits per word (u64)
const BITS_PER_WORD: usize = 64;

/// Units covered per L1 summary bit (= bits per detail word)
const UNITS_PER_L1_BIT: usize = BITS_PER_WORD;

/// Units covered per L2 summary bit (= 64 L1 bits = 4096 units)
const UNITS_PER_L2_BIT: usize = BITS_PER_WORD * BITS_PER_WORD;

// ============================================================================
// HierarchicalBitmap - Core 3-Level Bitmap
// ============================================================================

/// 3-level hierarchical bitmap for free-slot allocation.
///
/// This structure maintains a bitmap with three levels of summary:
/// - **Level 0 (detail)**: 1 bit per unit (free=1, allocated=0)
/// - **Level 1 (summary)**: 1 bit per 64 units (1 if any free in detail word)
/// - **Level 2 (summary_l2)**: 1 bit per 4096 units (1 if any free in L1 word)
///
/// # Performance
/// - `allocate_one()`: may scan every L2 word; trailing-zero counts select bits within candidate words.
/// - `mark_allocated()`: O(1) with atomic compare-exchange
/// - `mark_free()`: O(1) with atomic operations
///
/// # Thread Safety
/// All operations are lock-free using atomic operations.
/// Summary levels are maintained conservatively (may have false positives).
pub struct HierarchicalBitmap {
    /// Level 0: Detail bitmap (1 bit per unit)
    detail: Box<[AtomicU64]>,
    /// Level 1: Summary bitmap (1 bit per 64 units)
    summary: Box<[AtomicU64]>,
    /// Level 2: Summary of summary (1 bit per 4096 units)
    summary_l2: Box<[AtomicU64]>,
    /// Total number of units managed
    total_units: usize,
    /// Number of detail words
    detail_words: usize,
    /// Free count (may be slightly stale due to concurrent access)
    free_count: AtomicUsize,
    /// Valid bit mask for the last detail word
    last_word_mask: u64,
    /// Allocation hint (detail word index to start searching)
    pub(crate) hint: AtomicUsize,
}

impl HierarchicalBitmap {
    pub fn try_new(total_units: usize) -> Result<Self, BitmapError> {
        if total_units == 0 {
            return Err(BitmapError::InvalidRange);
        }
        let detail_words = total_units.div_ceil(BITS_PER_WORD);
        let summary_words = detail_words.div_ceil(BITS_PER_WORD);
        let summary_l2_words = summary_words.div_ceil(BITS_PER_WORD);
        fn words(count: usize, units: usize) -> Result<Box<[AtomicU64]>, BitmapError> {
            let mut result = Vec::new();
            result
                .try_reserve_exact(count)
                .map_err(|_| BitmapError::MetadataAllocation)?;
            for word in 0..count {
                let bits = units
                    .saturating_sub(word * BITS_PER_WORD)
                    .min(BITS_PER_WORD);
                result.push(AtomicU64::new(if bits == BITS_PER_WORD {
                    u64::MAX
                } else {
                    (1u64 << bits) - 1
                }));
            }
            Ok(result.into_boxed_slice())
        }
        Ok(Self {
            detail: words(detail_words, total_units)?,
            summary: words(summary_words, detail_words)?,
            summary_l2: words(summary_l2_words, summary_words)?,
            total_units,
            detail_words,
            free_count: AtomicUsize::new(total_units),
            last_word_mask: if total_units.is_multiple_of(BITS_PER_WORD) {
                u64::MAX
            } else {
                (1u64 << (total_units % BITS_PER_WORD)) - 1
            },
            hint: AtomicUsize::new(0),
        })
    }
    /// Create a new hierarchical bitmap
    ///
    /// # Arguments
    /// * `total_units` - Number of units to manage (e.g., pages)
    ///
    /// # Panics
    /// Panics if `total_units` is 0
    pub fn new(total_units: usize) -> Self {
        Self::try_new(total_units)
            .expect("bitmap construction requires nonzero capacity and metadata")
    }

    /// Get total number of units
    #[inline]
    pub fn total_units(&self) -> usize {
        self.total_units
    }

    /// Get current free count (may be slightly stale)
    #[inline]
    pub fn free_count(&self) -> usize {
        self.free_count.load(Ordering::Relaxed)
    }

    /// Check if the bitmap is empty (all allocated)
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.free_count() == 0
    }

    /// Check if the bitmap is full (all free)
    #[inline]
    pub fn is_full(&self) -> bool {
        self.free_count() == self.total_units
    }

    /// Get valid mask for a given word index
    #[inline]
    pub fn valid_mask(&self, word_idx: usize) -> u64 {
        if word_idx + 1 == self.detail_words {
            self.last_word_mask
        } else {
            u64::MAX
        }
    }

    /// Allocate one unit by searching from the L2 hint.
    ///
    /// Returns the index of the allocated unit, or `None` if no free units.
    pub fn allocate_one(&self) -> Option<usize> {
        // Start from hint for better locality
        let hint = self.hint.load(Ordering::Relaxed) % self.summary_l2.len().max(1);

        // Search L2 starting from hint
        for l2_offset in 0..self.summary_l2.len() {
            let l2_idx = (hint + l2_offset) % self.summary_l2.len();
            let l2_word = self.summary_l2[l2_idx].load(Ordering::Acquire);
            if l2_word == 0 {
                continue;
            }

            // Found non-zero L2 word, search L1 within it
            let l1_start = l2_idx * BITS_PER_WORD;
            let l1_end = (l1_start + BITS_PER_WORD).min(self.summary.len());

            for l1_idx in l1_start..l1_end {
                let l1_word = self.summary[l1_idx].load(Ordering::Acquire);
                if l1_word == 0 {
                    continue;
                }

                // Found non-zero L1 word, search detail within it
                let mut candidates = l1_word;
                // LOOP_PROOF: mode=condition; reason=Each iteration removes one candidate bit.;
                while candidates != 0 {
                    let detail_idx = l1_idx * BITS_PER_WORD + candidates.trailing_zeros() as usize;
                    candidates &= candidates - 1;
                    if detail_idx < self.detail.len()
                        && let Some(unit_idx) = self.try_allocate_from_word(detail_idx)
                    {
                        self.hint.store(l2_idx, Ordering::Relaxed);
                        return Some(unit_idx);
                    }
                }
            }
        }

        None
    }

    /// L1ブロック内でlimit未満の空きユニットを検索する
    fn scan_l1_for_free_below(&self, l1_idx: usize, limit_idx: usize) -> Option<usize> {
        let l1_word = self.summary[l1_idx].load(Ordering::Acquire);
        if l1_word == 0 {
            return None;
        }

        // L1ワード内の全ビットを走査
        let mut temp_l1 = l1_word;
        // LOOP_PROOF: mode=condition; reason=Loop termination is governed by the while condition and exits when it becomes false.;
        while temp_l1 != 0 {
            let l1_bit = temp_l1.trailing_zeros() as usize;
            let detail_idx = l1_idx * BITS_PER_WORD + l1_bit;

            if detail_idx * BITS_PER_WORD >= limit_idx {
                return None;
            }

            if detail_idx >= self.detail.len() {
                return None;
            }

            // このワード内での制限ビット位置を計算
            let bit_limit = if (detail_idx + 1) * BITS_PER_WORD <= limit_idx {
                BITS_PER_WORD
            } else {
                limit_idx % BITS_PER_WORD
            };

            if let Some(unit_idx) = self.try_allocate_from_word_below(detail_idx, bit_limit) {
                return Some(unit_idx);
            }

            // 次のビットへ
            temp_l1 &= !(1u64 << l1_bit);
        }
        None
    }

    /// Allocate a single unit below a specific limit index
    ///
    /// Searches from 0 up to limit, ensuring the allocated index is specifically < limit.
    pub fn allocate_one_below(&self, limit_idx: usize) -> Option<usize> {
        // Linear scan from 0 to ensure finding first fit below limit
        let limit_idx = limit_idx.min(self.total_units);
        let l2_limit = limit_idx.div_ceil(UNITS_PER_L2_BIT);
        let l2_scan_end = l2_limit.min(self.summary_l2.len());

        for l2_idx in 0..l2_scan_end {
            let l2_word = self.summary_l2[l2_idx].load(Ordering::Acquire);
            if l2_word == 0 {
                continue;
            }

            let l1_start = l2_idx * BITS_PER_WORD;
            let l1_end = (l1_start + BITS_PER_WORD).min(self.summary.len());

            for l1_idx in l1_start..l1_end {
                // Check if this L1 block starts beyond limit
                if l1_idx * UNITS_PER_L1_BIT >= limit_idx {
                    return None;
                }

                if let Some(unit_idx) = self.scan_l1_for_free_below(l1_idx, limit_idx) {
                    return Some(unit_idx);
                }
            }
        }

        None
    }

    /// Try to allocate a unit from a specific detail word
    ///
    pub fn try_allocate_from_word(&self, word_idx: usize) -> Option<usize> {
        self.try_allocate_from_word_below(word_idx, BITS_PER_WORD)
    }

    /// 指定されたビットインデックス未満のユニットを単一ワードから割り当て試行
    /// 脆弱性修正: limitチェックをCASの前に行うことで、範囲外のビットをリークさせる問題を解消。
    pub fn try_allocate_from_word_below(&self, word_idx: usize, bit_limit: usize) -> Option<usize> {
        let valid_mask = self.valid_mask(word_idx);
        let limit_mask = if bit_limit >= BITS_PER_WORD {
            u64::MAX
        } else {
            (1u64 << bit_limit) - 1
        };
        let mask = valid_mask & limit_mask;

        // LOOP_PROOF: mode=event; reason=Loop progress is controlled by explicit break or return on state transitions/events.;
        loop {
            let word = self.detail[word_idx].load(Ordering::Acquire);
            let available = word & mask;
            if available == 0 {
                return None;
            }

            // Find first free bit within mask
            let bit_idx = available.trailing_zeros() as usize;
            let bit_mask = 1u64 << bit_idx;

            // Try to atomically clear the bit
            match self.detail[word_idx].compare_exchange_weak(
                word,
                word & !bit_mask,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    // Successfully allocated
                    let unit_idx = word_idx * BITS_PER_WORD + bit_idx;

                    // Update summary if word became empty
                    if (word & !bit_mask) == 0 {
                        self.clear_summary_bit(word_idx);
                    }

                    // Decrement free count
                    self.free_count.fetch_sub(1, Ordering::Relaxed);

                    return Some(unit_idx);
                }
                Err(_) => {
                    // CAS failed, retry
                    core::hint::spin_loop();
                }
            }
        }
    }

    /// Mark a unit as allocated (returns true if it was free)
    pub fn mark_allocated(&self, index: usize) -> bool {
        if index >= self.total_units {
            return false;
        }

        let word_idx = index / BITS_PER_WORD;
        let bit_idx = index % BITS_PER_WORD;
        let bit_mask = 1u64 << bit_idx;

        // LOOP_PROOF: mode=event; reason=Loop progress is controlled by explicit break or return on state transitions/events.;
        loop {
            let word = self.detail[word_idx].load(Ordering::Acquire);
            if (word & bit_mask) == 0 {
                // Already allocated
                return false;
            }

            match self.detail[word_idx].compare_exchange_weak(
                word,
                word & !bit_mask,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    // Update summary if word became empty
                    if (word & !bit_mask) == 0 {
                        self.clear_summary_bit(word_idx);
                    }
                    self.free_count.fetch_sub(1, Ordering::Relaxed);
                    return true;
                }
                Err(_) => {
                    core::hint::spin_loop();
                }
            }
        }
    }

    /// Mark a unit as free (returns true if it was allocated)
    pub fn mark_free(&self, index: usize) -> bool {
        if index >= self.total_units {
            return false;
        }

        let word_idx = index / BITS_PER_WORD;
        let bit_idx = index % BITS_PER_WORD;
        let bit_mask = 1u64 << bit_idx;

        // LOOP_PROOF: mode=event; reason=Loop progress is controlled by explicit break or return on state transitions/events.;
        loop {
            let word = self.detail[word_idx].load(Ordering::Acquire);
            if (word & bit_mask) != 0 {
                // Already free
                return false;
            }

            match self.detail[word_idx].compare_exchange_weak(
                word,
                word | bit_mask,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    // Update summary if word became non-empty
                    if word == 0 {
                        self.set_summary_bit(word_idx);
                    }
                    self.free_count.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
                Err(_) => {
                    core::hint::spin_loop();
                }
            }
        }
    }

    /// Mark a range of units as allocated
    ///
    /// # Arguments
    /// * `start` - Starting index
    /// * `count` - Number of units to mark
    ///
    /// # Returns
    /// Number of units that were actually marked (were free before)
    pub fn mark_allocated_range(&self, start: usize, count: usize) -> usize {
        if count == 0 {
            return 0;
        }

        let end = start.saturating_add(count).min(self.total_units);
        let mut marked = 0;

        for index in start..end {
            if self.mark_allocated(index) {
                marked += 1;
            }
        }

        marked
    }

    /// Check if a unit is free
    #[inline]
    pub fn is_free(&self, index: usize) -> bool {
        if index >= self.total_units {
            return false;
        }
        let word_idx = index / BITS_PER_WORD;
        let bit_idx = index % BITS_PER_WORD;
        let word = self.detail[word_idx].load(Ordering::Acquire);
        (word & (1u64 << bit_idx)) != 0
    }

    /// Check if a range of units is free
    pub fn is_range_free(&self, start: usize, count: usize) -> bool {
        if count == 0 {
            return true;
        }
        if start
            .checked_add(count)
            .is_none_or(|end| end > self.total_units)
        {
            return false;
        }

        let end = start + count;
        let start_word = start / BITS_PER_WORD;
        let end_word = (end + BITS_PER_WORD - 1) / BITS_PER_WORD;

        for word_idx in start_word..end_word {
            let word = self.detail[word_idx].load(Ordering::Acquire);

            // Calculate which bits in this word we need to check
            let word_start_unit = word_idx * BITS_PER_WORD;
            let check_start = start.max(word_start_unit) - word_start_unit;
            let check_end = end.min(word_start_unit + BITS_PER_WORD) - word_start_unit;

            // Create mask for bits we need to check
            let check_mask = if check_end == BITS_PER_WORD {
                u64::MAX << check_start
            } else {
                ((1u64 << check_end) - 1) & (u64::MAX << check_start)
            };

            // All checked bits must be 1 (free)
            if (word & check_mask) != check_mask {
                return false;
            }
        }

        true
    }

    /// Try to claim an entire word (64 units) atomically
    ///
    /// Returns the previous value of the word (bits that were free).
    /// The word is cleared to 0 (all allocated).
    pub fn try_claim_word(&self, word_idx: usize) -> u64 {
        if word_idx >= self.detail.len() {
            return 0;
        }

        let valid_mask = self.valid_mask(word_idx);
        let claimed = self.detail[word_idx].swap(0, Ordering::AcqRel) & valid_mask;

        if claimed != 0 {
            // Update summary
            self.clear_summary_bit(word_idx);
            // Update free count
            let freed_count = claimed.count_ones() as usize;
            self.free_count.fetch_sub(freed_count, Ordering::Relaxed);
        }

        claimed
    }

    /// Return a claimed word (restore bits to free state)
    pub fn return_word(&self, word_idx: usize, bits: u64) {
        if word_idx >= self.detail.len() || bits == 0 {
            return;
        }

        let valid_bits = bits & self.valid_mask(word_idx);
        if valid_bits == 0 {
            return;
        }

        let old = self.detail[word_idx].fetch_or(valid_bits, Ordering::AcqRel);

        // Update summary if word was empty
        if old == 0 {
            self.set_summary_bit(word_idx);
        }

        // Update free count
        let new_free = (valid_bits & !old).count_ones() as usize;
        self.free_count.fetch_add(new_free, Ordering::Relaxed);
    }

    // ========================================================================
    // Private: Summary maintenance
    // ========================================================================

    /// Clear summary bit when a detail word becomes empty
    fn clear_summary_bit(&self, detail_word_idx: usize) {
        let l1_idx = detail_word_idx / BITS_PER_WORD;
        let l1_bit = detail_word_idx % BITS_PER_WORD;
        let l1_mask = 1u64 << l1_bit;

        let old_l1 = self.summary[l1_idx].fetch_and(!l1_mask, Ordering::AcqRel);

        // If L1 word became empty, clear L2 bit
        if (old_l1 & !l1_mask) == 0 {
            let l2_idx = l1_idx / BITS_PER_WORD;
            let l2_bit = l1_idx % BITS_PER_WORD;
            let l2_mask = 1u64 << l2_bit;
            self.summary_l2[l2_idx].fetch_and(!l2_mask, Ordering::AcqRel);
            // A concurrent return may have set L1 before this L2 clear.
            if self.summary[l1_idx].load(Ordering::Acquire) != 0 {
                self.summary_l2[l2_idx].fetch_or(l2_mask, Ordering::Release);
            }
        }
        // Clear is a projection update, never an authority over occupancy.
        if self.detail[detail_word_idx].load(Ordering::Acquire) != 0 {
            self.set_summary_bit(detail_word_idx);
        }
    }

    /// Set summary bit when a detail word becomes non-empty
    fn set_summary_bit(&self, detail_word_idx: usize) {
        let l1_idx = detail_word_idx / BITS_PER_WORD;
        let l1_bit = detail_word_idx % BITS_PER_WORD;
        let l1_mask = 1u64 << l1_bit;

        self.summary[l1_idx].fetch_or(l1_mask, Ordering::AcqRel);
        let l2_idx = l1_idx / BITS_PER_WORD;
        let l2_mask = 1u64 << (l1_idx % BITS_PER_WORD);
        self.summary_l2[l2_idx].fetch_or(l2_mask, Ordering::AcqRel);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitmapError {
    InvalidRange,
    MetadataAllocation,
    Occupied { index: usize },
}

/// An unpublished reservation. Dropping it restores only the words claimed by
/// this attempt. All sizes compete through the same detail-word CAS operation.
pub(crate) struct BitmapClaim<'a> {
    bitmap: &'a HierarchicalBitmap,
    start: usize,
    claimed_end: usize,
}

impl BitmapClaim<'_> {
    pub(crate) fn commit(self) -> usize {
        let start = self.start;
        core::mem::forget(self);
        start
    }
}

impl Drop for BitmapClaim<'_> {
    fn drop(&mut self) {
        self.bitmap
            .release_range(self.start, self.claimed_end - self.start);
    }
}

impl HierarchicalBitmap {
    fn range_mask(start: usize, end: usize, word: usize) -> u64 {
        let first = start
            .saturating_sub(word * BITS_PER_WORD)
            .min(BITS_PER_WORD);
        let last = end.saturating_sub(word * BITS_PER_WORD).min(BITS_PER_WORD);
        let low = if last == BITS_PER_WORD {
            u64::MAX
        } else {
            (1u64 << last) - 1
        };
        low & (u64::MAX << first)
    }

    /// Skip the occupied prefix of the bitmap word containing `page`.
    /// This observation is only a search hint. The eventual claim still uses CAS.
    pub(crate) fn next_candidate_after_collision(&self, page: usize) -> usize {
        let word = page / BITS_PER_WORD;
        let Some(detail) = self.detail.get(word) else {
            return page;
        };
        let free = detail.load(Ordering::Acquire) & (u64::MAX << (page % BITS_PER_WORD));
        (word * BITS_PER_WORD + free.trailing_zeros() as usize).min(self.total_units)
    }

    /// Claims whole word masks, rolling back on a conflicting page of any size.
    pub(crate) fn claim_range(
        &self,
        start: usize,
        count: usize,
    ) -> Result<BitmapClaim<'_>, BitmapError> {
        let end = start
            .checked_add(count)
            .filter(|end| *end <= self.total_units)
            .ok_or(BitmapError::InvalidRange)?;
        if count == 0 {
            return Err(BitmapError::InvalidRange);
        }
        let mut claim = BitmapClaim {
            bitmap: self,
            start,
            claimed_end: start,
        };
        for word in start / BITS_PER_WORD..end.div_ceil(BITS_PER_WORD) {
            let mask = Self::range_mask(start, end, word);
            let mut old = self.detail[word].load(Ordering::Acquire);
            // LOOP_PROOF: mode=event; reason=CAS commits the mask or a competing claim makes it unavailable.;
            loop {
                if old & mask != mask {
                    let index = word * BITS_PER_WORD + (mask & !old).trailing_zeros() as usize;
                    return Err(BitmapError::Occupied { index });
                }
                match self.detail[word].compare_exchange_weak(
                    old,
                    old & !mask,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(current) => old = current,
                }
            }
            self.free_count
                .fetch_sub(mask.count_ones() as usize, Ordering::Relaxed);
            claim.claimed_end = end.min((word + 1) * BITS_PER_WORD);
            if old & !mask == 0 {
                self.clear_summary_bit(word);
            }
        }
        Ok(claim)
    }

    /// The caller owns every occupied page in this range. No occupancy or
    /// summary is exposed to consumers for independent mutation.
    pub(crate) fn release_range(&self, start: usize, count: usize) {
        let end = start
            .checked_add(count)
            .expect("owned bitmap range overflow");
        assert!(
            end <= self.total_units,
            "owned bitmap range is outside its pool"
        );
        for word in start / BITS_PER_WORD..end.div_ceil(BITS_PER_WORD) {
            let mask = Self::range_mask(start, end, word);
            self.return_word(word, mask);
        }
    }

    /// Boot-time admission excludes holes before the pool is published.
    pub(crate) fn reserve_range(&self, start: usize, count: usize) -> Result<(), BitmapError> {
        let end = start
            .checked_add(count)
            .filter(|end| *end <= self.total_units)
            .ok_or(BitmapError::InvalidRange)?;
        for word in start / BITS_PER_WORD..end.div_ceil(BITS_PER_WORD) {
            let mask = Self::range_mask(start, end, word);
            let old = self.detail[word].fetch_and(!mask, Ordering::AcqRel);
            self.free_count
                .fetch_sub((old & mask).count_ones() as usize, Ordering::Relaxed);
            if old & !mask == 0 {
                self.clear_summary_bit(word);
            }
        }
        Ok(())
    }
}

impl core::fmt::Debug for HierarchicalBitmap {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HierarchicalBitmap")
            .field("total_units", &self.total_units)
            .field("free_count", &self.free_count())
            .finish()
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn bounded_bitmap_limit_is_exclusive_and_reuses_returned_units() {
    let bitmap = HierarchicalBitmap::new(65);
    assert_eq!(bitmap.allocate_one_below(0), None);
    assert_eq!(bitmap.mark_allocated_range(0, 64), 64);
    assert_eq!(bitmap.allocate_one_below(64), None);
    assert_eq!(bitmap.allocate_one_below(65), Some(64));
    assert_eq!(bitmap.allocate_one_below(68), None);
    assert!(bitmap.mark_free(64));
    assert_eq!(bitmap.allocate_one_below(68), Some(64));
    assert_eq!(bitmap.free_count(), 0);
}

#[cfg(feature = "qemu-test-export")]
#[path = "bitmap/qemu_tests.rs"]
pub mod qemu_tests;
#[cfg(test)]
#[path = "bitmap/tests.rs"]
mod tests;

// ============================================================================
