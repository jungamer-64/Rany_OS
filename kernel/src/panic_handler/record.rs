pub(crate) struct FatalRecord {
    pub(crate) message: &'static str,
    pub(crate) phys: Option<u64>,
    pub(crate) capacity: usize,
}

#[cfg(not(target_os = "none"))]
pub(crate) fn record() -> Option<FatalRecord> {
    None
}

#[cfg(target_os = "none")]
pub(super) use capture::{publish, virtual_address};
#[cfg(target_os = "none")]
pub(crate) use capture::{record, register_physical_address};

#[cfg(target_os = "none")]
mod capture {
    use super::FatalRecord;
    use crate::mm::virt::higher_half::{VirtAddr, global_translate};
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicU32, Ordering};
    use spin::Once;

    use super::super::{MAX_PANIC_MSG, bounded_message};

    const SIZE: usize = crate::mm::types::PAGE_SIZE_4K;
    const EMPTY: u32 = 0;
    const WRITING: u32 = 1;
    const MAGIC: u32 = 0x5041_4e49;

    #[repr(C)]
    struct Payload {
        len: u32,
        message: [u8; MAX_PANIC_MSG],
    }

    // The loader maps this page with the kernel image. Its header is also
    // readable in a memory dump: magic, byte length, then UTF-8 message bytes.
    #[repr(C, align(4096))]
    struct RecordPage {
        magic: AtomicU32,
        payload: UnsafeCell<Payload>,
    }

    // SAFETY: the transition from EMPTY grants one writer exclusive access.
    // Readers acquire MAGIC before borrowing the permanently sealed payload.
    unsafe impl Sync for RecordPage {}

    const _: () = assert!(size_of::<RecordPage>() == SIZE && align_of::<RecordPage>() == SIZE);

    static PAGE: RecordPage = RecordPage {
        magic: AtomicU32::new(EMPTY),
        payload: UnsafeCell::new(Payload {
            len: 0,
            message: [0; MAX_PANIC_MSG],
        }),
    };
    static PHYSICAL_ADDRESS: Once<u64> = Once::new();

    pub(in crate::panic_handler) fn virtual_address() -> usize {
        (&raw const PAGE) as usize
    }

    pub(crate) fn register_physical_address() {
        // The kernel image mapping is retained for its lifetime. Cache its
        // physical location here because translation takes the page-table lock.
        if let Some(address) = global_translate(VirtAddr::new(virtual_address() as u64)) {
            PHYSICAL_ADDRESS.call_once(|| address.as_u64());
        }
    }

    pub(in crate::panic_handler) fn publish(message: &str) {
        if PAGE
            .magic
            .compare_exchange(EMPTY, WRITING, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }

        let message = bounded_message(message);
        // SAFETY: this call won the write transition and no reader can see
        // the payload until this call publishes MAGIC.
        let payload = unsafe { &mut *PAGE.payload.get() };
        let (destination, _) = payload.message.split_at_mut(message.len());
        destination.copy_from_slice(message.as_bytes());
        payload.len = message.len() as u32;
        PAGE.magic.store(MAGIC, Ordering::Release);
    }

    pub(crate) fn record() -> Option<FatalRecord> {
        if PAGE.magic.load(Ordering::Acquire) != MAGIC {
            return None;
        }

        // SAFETY: MAGIC publishes the immutable payload for the life of the
        // kernel. There is no transition that can grant another writer.
        let payload = unsafe { &*PAGE.payload.get() };
        let bytes = payload.message.get(..payload.len as usize)?;
        Some(FatalRecord {
            message: core::str::from_utf8(bytes).ok()?,
            phys: PHYSICAL_ADDRESS.get().copied(),
            capacity: SIZE,
        })
    }
}
