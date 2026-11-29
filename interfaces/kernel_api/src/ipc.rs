// ============================================================================
// kernel_api/src/ipc.rs - Public IPC metadata and zero-copy foundations
// ============================================================================

use crate::service::kernel;
use crate::{KapiError, KapiResult};
use alloc::vec::Vec;
use core::alloc::Layout;
use core::any::TypeId;
use core::mem::ManuallyDrop;
use core::ops::{Deref, DerefMut};
use core::ptr::{self, NonNull};

pub use crate::types_impl::ChannelHandle;

pub use crate::resource::domain::DomainId;

pub const fn fnv1a_hash(bytes: &[u8]) -> u64 {
    let mut state = 0xcbf2_9ce4_8422_2325u64;
    let mut index = 0;
    // LOOP_PROOF: mode=bounded; reason=Index increases once per byte and stops at the immutable input length.;
    while index < bytes.len() {
        state ^= bytes[index] as u64;
        state = state.wrapping_mul(0x0100_0000_01b3);
        index += 1;
    }
    state
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RRefError {
    Kernel(KapiError),
    TypeMismatch,
}

impl From<KapiError> for RRefError {
    fn from(value: KapiError) -> Self {
        Self::Kernel(value)
    }
}

/// The sole owner of an Exchange Heap value in transit. Type identity and
/// destruction are established while the value is still typed in Rust.
#[repr(C)]
pub struct IpcMessage {
    data: NonNull<u8>,
    owner: DomainId,
    layout: Layout,
    len: usize,
    identity: TypeId,
    drop_value: unsafe fn(NonNull<u8>, usize),
}

// SAFETY: only a unique RRef<T> with T: Send can be erased into a message.
unsafe impl Send for IpcMessage {}

impl IpcMessage {
    pub const fn owner(&self) -> DomainId {
        self.owner
    }

    /// # Errors
    /// Returns an error without changing the owner if the Exchange Heap
    /// rejects the transfer.
    pub fn transfer_to(&mut self, owner: DomainId) -> KapiResult<()> {
        // SAFETY: this message holds the only allocation owner and there are
        // no outstanding payload borrows.
        unsafe { kernel::instance().exchange_transfer_raw(self.data, self.owner, owner)? };
        self.owner = owner;
        Ok(())
    }
}

impl Drop for IpcMessage {
    fn drop(&mut self) {
        // SAFETY: erasure paired this destructor with the original live value.
        unsafe { (self.drop_value)(self.data, self.len) };
        release(self.data, self.owner, self.layout);
    }
}

/// A uniquely owned value stored in the Exchange Heap.
pub struct RRef<T: ?Sized> {
    ptr: NonNull<T>,
    owner: DomainId,
    layout: Layout,
}

// SAFETY: the Exchange Heap allocation is transferred with its sole owner.
unsafe impl<T: ?Sized + Send> Send for RRef<T> {}
// SAFETY: a shared borrow only exposes a shared reference to a Sync value.
unsafe impl<T: ?Sized + Sync> Sync for RRef<T> {}

impl<T: ?Sized> RRef<T> {
    pub const fn owner(&self) -> DomainId {
        self.owner
    }

    fn erase(self, len: usize, drop_value: unsafe fn(NonNull<u8>, usize)) -> IpcMessage
    where
        T: Send + 'static,
    {
        let this = ManuallyDrop::new(self);
        IpcMessage {
            data: this.ptr.cast(),
            owner: this.owner,
            layout: this.layout,
            len,
            identity: TypeId::of::<T>(),
            drop_value,
        }
    }
}

fn release(data: NonNull<u8>, owner: DomainId, layout: Layout) {
    // SAFETY: callers have finished with the sole owner of this allocation.
    if let Err(cause) = unsafe {
        kernel::instance().exchange_dealloc_raw(data, owner, layout.size(), layout.align())
    } {
        log::error!("Exchange Heap release failed: {cause:?}");
    }
}

impl<T: ?Sized> Drop for RRef<T> {
    fn drop(&mut self) {
        // SAFETY: this RRef owns the initialized value and no borrow survives.
        unsafe { ptr::drop_in_place(self.ptr.as_ptr()) };
        release(self.ptr.cast(), self.owner, self.layout);
    }
}

impl<T: ?Sized> Deref for RRef<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: the live RRef retains its initialized value.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T: ?Sized> DerefMut for RRef<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: the unique RRef has exclusive access.
        unsafe { self.ptr.as_mut() }
    }
}

impl<T> RRef<T> {
    /// # Errors
    /// Returns an allocation error if the Exchange Heap cannot store the value.
    pub fn new(value: T) -> Result<Self, RRefError> {
        let layout = Layout::new::<T>();
        let (data, owner) = kernel::instance().exchange_alloc_raw(layout.size(), layout.align())?;
        let ptr = data.cast::<T>();
        // SAFETY: the allocator grants unique aligned storage for this layout.
        unsafe { ptr.as_ptr().write(value) };
        Ok(Self { ptr, owner, layout })
    }

    /// # Errors
    /// Returns a channel error. Sending consumes the value on every outcome.
    pub fn send(self, channel: ChannelHandle) -> Result<(), RRefError>
    where
        T: Send + 'static,
    {
        unsafe fn drop_sized<T>(data: NonNull<u8>, _: usize) {
            // SAFETY: only a message erased from RRef<T> uses this callback.
            unsafe { ptr::drop_in_place(data.cast::<T>().as_ptr()) };
        }
        kernel::instance().ipc_send(channel, self.erase(0, drop_sized::<T>))?;
        Ok(())
    }

    /// # Errors
    /// Returns a channel error or consumes a message of a different type and
    /// returns TypeMismatch.
    pub fn recv(channel: ChannelHandle) -> Result<Self, RRefError>
    where
        T: Send + 'static,
    {
        let message = kernel::instance().ipc_recv(channel)?;
        if message.identity != TypeId::of::<T>() {
            return Err(RRefError::TypeMismatch);
        }
        let message = ManuallyDrop::new(message);
        Ok(Self {
            ptr: message.data.cast(),
            owner: message.owner,
            layout: message.layout,
        })
    }

    /// # Errors
    /// Returns an error if the Exchange Heap cannot release the allocation.
    pub fn into_inner(self) -> Result<T, RRefError> {
        let this = ManuallyDrop::new(self);
        // SAFETY: the initialized value is moved once from this sole owner.
        let value = unsafe { this.ptr.as_ptr().read() };
        // SAFETY: only the original allocation remains after the move.
        unsafe {
            kernel::instance().exchange_dealloc_raw(
                this.ptr.cast(),
                this.owner,
                this.layout.size(),
                this.layout.align(),
            )?
        };
        Ok(value)
    }
}

impl<T: Copy> RRef<[T]> {
    /// # Errors
    /// Returns an allocation error if the Exchange Heap cannot store the slice.
    pub fn from_slice_copy(values: &[T]) -> Result<Self, RRefError> {
        let layout = Layout::for_value(values);
        let (data, owner) = kernel::instance().exchange_alloc_raw(layout.size(), layout.align())?;
        let data = data.cast::<T>();
        // SAFETY: the new allocation holds the full slice at its required
        // alignment and does not overlap the source.
        unsafe { ptr::copy_nonoverlapping(values.as_ptr(), data.as_ptr(), values.len()) };
        Ok(Self {
            ptr: NonNull::slice_from_raw_parts(data, values.len()),
            owner,
            layout,
        })
    }

    /// # Errors
    /// Returns an allocation error if the Exchange Heap cannot store the slice.
    pub fn from_vec(values: Vec<T>) -> Result<Self, RRefError> {
        Self::from_slice_copy(&values)
    }
}

impl<T> RRef<[T]> {
    pub fn len(&self) -> usize {
        self.ptr.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// # Errors
    /// Returns a channel error. Sending consumes the value on every outcome.
    pub fn send(self, channel: ChannelHandle) -> Result<(), RRefError>
    where
        T: Send + 'static,
    {
        unsafe fn drop_slice<T>(data: NonNull<u8>, len: usize) {
            // SAFETY: erasure preserves the original initialized slice length.
            unsafe {
                ptr::drop_in_place(ptr::slice_from_raw_parts_mut(
                    data.cast::<T>().as_ptr(),
                    len,
                ))
            };
        }
        let len = self.len();
        kernel::instance().ipc_send(channel, self.erase(len, drop_slice::<T>))?;
        Ok(())
    }

    /// # Errors
    /// Returns a channel error or consumes a message of a different type and
    /// returns TypeMismatch.
    pub fn recv(channel: ChannelHandle) -> Result<Self, RRefError>
    where
        T: Send + 'static,
    {
        let message = kernel::instance().ipc_recv(channel)?;
        if message.identity != TypeId::of::<[T]>() {
            return Err(RRefError::TypeMismatch);
        }
        let message = ManuallyDrop::new(message);
        Ok(Self {
            ptr: NonNull::slice_from_raw_parts(message.data.cast(), message.len),
            owner: message.owner,
            layout: message.layout,
        })
    }
}

pub fn current_domain() -> DomainId {
    kernel::instance().ipc_current_domain()
}

/// # Errors
///
/// Returns an error if the supplied configuration is invalid or the required resources cannot be acquired.
pub fn create_channel() -> KapiResult<(ChannelHandle, ChannelHandle)> {
    kernel::instance().ipc_create_channel()
}

/// # Errors
///
/// Returns an error if the resource is invalid, still in use, or cannot be released.
pub fn close_channel(channel: ChannelHandle) -> KapiResult<()> {
    kernel::instance().ipc_close(channel)
}
