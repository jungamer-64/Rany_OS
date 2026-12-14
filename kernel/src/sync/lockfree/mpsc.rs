// ============================================================================
// src/sync/lockfree/mpsc.rs - MPSC (Multi-Producer Single-Consumer) リングバッファ
// 複数コアから単一コアへのメッセージ送信用
// ============================================================================

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicUsize, Ordering};

use super::CacheLinePadded;
use super::backoff::Backoff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MpscTryPushError {
    Full,
    Contended,
}

/// ロックフリーMPSC リングバッファ
///
/// 複数のプロデューサーが同時にプッシュ可能
/// CAS操作を使用して競合を解決
#[repr(C, align(64))]
pub struct MpscRingBuffer<T, const N: usize> {
    /// 予約済みの書き込み位置
    pub(crate) head: CacheLinePadded<AtomicUsize>,
    /// コミット済みの書き込み位置
    committed: CacheLinePadded<AtomicUsize>,
    /// 読み取り位置
    pub(crate) tail: CacheLinePadded<AtomicUsize>,
    /// バッファ
    buffer: CacheLinePadded<UnsafeCell<[MaybeUninit<T>; N]>>,
}

unsafe impl<T: Send, const N: usize> Send for MpscRingBuffer<T, N> {}
unsafe impl<T: Send, const N: usize> Sync for MpscRingBuffer<T, N> {}

impl<T, const N: usize> MpscRingBuffer<T, N> {
    /// # Panics
    /// Panics when `N < 2`; one slot is reserved to distinguish full from empty.
    pub const fn new() -> Self {
        assert!(N >= 2, "Ring buffer must have at least 2 slots");

        Self {
            head: CacheLinePadded::new(AtomicUsize::new(0)),
            committed: CacheLinePadded::new(AtomicUsize::new(0)),
            tail: CacheLinePadded::new(AtomicUsize::new(0)),
            buffer: CacheLinePadded::new(UnsafeCell::new(unsafe {
                MaybeUninit::uninit().assume_init()
            })),
        }
    }

    #[inline]
    pub const fn capacity(&self) -> usize {
        N - 1
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.committed.load(Ordering::Acquire) == self.tail.load(Ordering::Acquire)
    }

    /// コミット済みの要素数を返す。2つの位置は別々に読むため、
    /// 並行操作中は概算であり、空き容量の予約には使えない。
    #[inline]
    pub fn len(&self) -> usize {
        let committed = self.committed.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        Self::committed_len(committed, tail)
    }

    #[inline]
    fn committed_len(committed: usize, tail: usize) -> usize {
        // Both cursors wrap at N, not at the machine word boundary.
        if committed >= tail {
            committed - tail
        } else {
            N - (tail - committed)
        }
    }

    /// 要素をプッシュ（複数プロデューサー対応）
    ///
    /// CASループでスロットを予約してから書き込む
    /// 指数バックオフを使用して競合を緩和
    ///
    /// # Errors
    /// Returns the unchanged value when the ring is full. No slot is reserved
    /// on failure, so the caller may retry with that value.
    #[inline]
    pub fn push(&self, value: T) -> Result<(), T> {
        let mut backoff = Backoff::new();

        // LOOP_PROOF: mode=event; reason=Loop progress is controlled by explicit break or return on state transitions/events.;
        loop {
            let head = self.head.load(Ordering::Relaxed);
            let next_head = (head + 1) % N;

            // 満杯チェック
            if next_head == self.tail.load(Ordering::Acquire) {
                return Err(value);
            }

            // CASでスロットを予約
            match self.head.compare_exchange_weak(
                head,
                next_head,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    // 予約成功、書き込み
                    unsafe {
                        let slot = &mut (*self.buffer.value.get())[head];
                        slot.write(value);
                    }

                    // コミットを待機（順序保証）
                    // 前のスロットがコミットされるまで待つ
                    let mut commit_backoff = Backoff::new();
                    // LOOP_PROOF: mode=condition; reason=Loop termination is governed by the while condition and exits when it becomes false.;
                    while self.committed.load(Ordering::Acquire) != head {
                        commit_backoff.snooze();
                    }

                    // コミット
                    self.committed.store(next_head, Ordering::Release);

                    return Ok(());
                }
                Err(_) => {
                    // 競合、バックオフしてリトライ
                    backoff.spin();
                }
            }
        }
    }

    /// 要素をプッシュ（fail-fast）
    ///
    /// 既に別プロデューサーが予約中の場合は待機せず失敗する。
    /// ISR コンテキストなど、無期限にスピンできない呼び出し側向け。
    ///
    /// # Errors
    /// Returns the unchanged value when full, when a prior reservation remains
    /// unpublished, or when another producer wins the reservation. Failure
    /// consumes no slot; retrying is permitted even when the ring is not full.
    #[inline]
    pub fn try_push(&self, value: T) -> Result<(), (MpscTryPushError, T)> {
        let head = self.head.load(Ordering::Relaxed);
        let committed = self.committed.load(Ordering::Acquire);

        // 先行する未コミット書き込みがある場合は待機せず失敗する。
        if head != committed {
            return Err((MpscTryPushError::Contended, value));
        }

        let next_head = (head + 1) % N;
        if next_head == self.tail.load(Ordering::Acquire) {
            return Err((MpscTryPushError::Full, value));
        }

        if self
            .head
            .compare_exchange(head, next_head, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return Err((MpscTryPushError::Contended, value));
        }

        unsafe {
            let slot = &mut (*self.buffer.value.get())[head];
            slot.write(value);
        }

        self.committed.store(next_head, Ordering::Release);
        Ok(())
    }

    /// 要素をポップ（単一コンシューマー）
    #[inline]
    pub fn pop(&self) -> Option<T> {
        let tail = self.tail.load(Ordering::Relaxed);

        // コミット済みまでのデータのみ読める
        if tail == self.committed.load(Ordering::Acquire) {
            return None;
        }

        let value = unsafe {
            let slot = &(*self.buffer.value.get())[tail];
            slot.assume_init_read()
        };

        let next_tail = (tail + 1) % N;
        self.tail.store(next_tail, Ordering::Release);

        Some(value)
    }
}

impl<T, const N: usize> Default for MpscRingBuffer<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const N: usize> core::fmt::Debug for MpscRingBuffer<T, N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MpscRingBuffer")
            .field("capacity", &self.capacity())
            .field("len", &self.len())
            .finish()
    }
}

impl<T, const N: usize> Drop for MpscRingBuffer<T, N> {
    fn drop(&mut self) {
        // LOOP_PROOF: mode=condition; reason=Loop termination is governed by the while condition and exits when it becomes false.;
        while self.pop().is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(feature = "std", target_os = "linux"))]
    #[test]
    fn committed_len_follows_the_ring_modulus() {
        fn check<const N: usize>() {
            // LOOP_PROOF: mode=bounded; reason=Each tail position in the fixed test ring is visited once.;
            for tail in 0..N {
                // LOOP_PROOF: mode=bounded; reason=Each occupancy up to the fixed ring capacity is visited once.;
                for expected in 0..N {
                    let committed = (tail + expected) % N;
                    let actual = MpscRingBuffer::<u8, N>::committed_len(committed, tail);
                    assert_eq!(actual, expected);
                }
            }
        }
        check::<2>();
        check::<8>();
        check::<129>();
        check::<257>();
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn try_push_fails_fast_when_previous_reservation_is_uncommitted() {
        let rb: MpscRingBuffer<u32, 8> = MpscRingBuffer::new();

        rb.head.store(1, Ordering::Relaxed);
        rb.committed.store(0, Ordering::Relaxed);

        assert_eq!(rb.try_push(7), Err((MpscTryPushError::Contended, 7)));
    }
}
