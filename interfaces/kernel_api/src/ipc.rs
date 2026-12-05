// ============================================================================
// kernel_api/src/ipc.rs - Public IPC metadata and zero-copy foundations
// ============================================================================

use crate::service::kernel;
use crate::{KapiError, KapiResult};
use alloc::vec::Vec;
use core::alloc::Layout;
use core::any::TypeId;
use core::ffi::c_void;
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

/// The kernel receives these callbacks only from the code that constructs the
/// typed Exchange Heap value. Initialization must finish synchronously.
#[repr(C)]
pub struct ExchangeInit {
    pub size: usize,
    pub align: usize,
    pub len: usize,
    pub context: *mut c_void,
    pub initialize: unsafe extern "C-unwind" fn(*mut c_void, NonNull<u8>),
    pub destroy: unsafe extern "C-unwind" fn(NonNull<u8>, usize),
}

/// A scoped, exclusive visit to an initialized Exchange Heap allocation.
#[repr(C)]
pub struct ExchangeVisit {
    pub context: *mut c_void,
    pub visitor: unsafe extern "C-unwind" fn(*mut c_void, NonNull<u8>, usize),
}

impl ExchangeVisit {
    fn new<F: FnMut(NonNull<u8>, usize)>(visitor: &mut F) -> Self {
        unsafe extern "C-unwind" fn call<F: FnMut(NonNull<u8>, usize)>(
            context: *mut c_void,
            pointer: NonNull<u8>,
            len: usize,
        ) {
            // SAFETY: this visitor exclusively borrows the original callback.
            let callback = unsafe { &mut *context.cast::<F>() };
            callback(pointer, len);
        }
        Self {
            context: ptr::from_mut(visitor).cast(),
            visitor: call::<F>,
        }
    }
}

/// The unique ticket for a typed allocation while it is in transit.
#[repr(C)]
pub struct IpcMessage {
    id: core::num::NonZeroU64,
    identity: TypeId,
}

impl IpcMessage {
    pub const fn id(&self) -> core::num::NonZeroU64 {
        self.id
    }
}

impl Drop for IpcMessage {
    fn drop(&mut self) {
        // SAFETY: only this ticket has release authority. The kernel can
        // already have revoked it during owner termination.
        unsafe { kernel::instance().exchange_release(self.id) };
    }
}

/// A uniquely owned value stored in the Exchange Heap. References are
/// scoped to a kernel-validated visit so owner reclamation can revoke tickets.
pub struct RRef<T: ?Sized> {
    ticket: IpcMessage,
    value_type: core::marker::PhantomData<T>,
}

impl<T: ?Sized + Send + 'static> RRef<T> {
    fn create<F: FnMut(NonNull<u8>)>(
        layout: Layout,
        len: usize,
        initialize: &mut F,
        destroy: unsafe extern "C-unwind" fn(NonNull<u8>, usize),
    ) -> Result<Self, RRefError> {
        unsafe extern "C-unwind" fn call<F: FnMut(NonNull<u8>)>(
            context: *mut c_void,
            pointer: NonNull<u8>,
        ) {
            // SAFETY: this initializer exclusively borrows the original callback.
            let callback = unsafe { &mut *context.cast::<F>() };
            callback(pointer);
        }
        // SAFETY: typed constructors pair the exact layout, initializer and
        // destructor; neither input references nor uninitialized values escape.
        let id = unsafe {
            kernel::instance().exchange_create(&mut ExchangeInit {
                size: layout.size(),
                align: layout.align(),
                len,
                context: ptr::from_mut(initialize).cast(),
                initialize: call::<F>,
                destroy,
            })?
        };
        Ok(Self {
            ticket: IpcMessage {
                id,
                identity: TypeId::of::<T>(),
            },
            value_type: core::marker::PhantomData,
        })
    }

    /// # Errors
    /// Returns a channel error. Every outcome consumes this ticket.
    pub fn send(self, channel: ChannelHandle) -> Result<(), RRefError> {
        kernel::instance().ipc_send(channel, self.ticket)?;
        Ok(())
    }

    /// # Errors
    /// Returns a channel error or consumes a differently typed value and
    /// returns TypeMismatch.
    pub fn recv(channel: ChannelHandle) -> Result<Self, RRefError> {
        let ticket = kernel::instance().ipc_recv(channel)?;
        if ticket.identity != TypeId::of::<T>() {
            return Err(RRefError::TypeMismatch);
        }
        Ok(Self {
            ticket,
            value_type: core::marker::PhantomData,
        })
    }

    fn visit<R>(&mut self, visitor: impl FnOnce(NonNull<u8>, usize) -> R) -> Result<R, RRefError> {
        let mut visitor = Some(visitor);
        let mut result = None;
        // SAFETY: the unique typed ticket lends a callback for this call
        // only, and its typed wrappers do not allow a payload borrow to escape.
        unsafe {
            kernel::instance().exchange_visit(
                self.ticket.id,
                &mut ExchangeVisit::new(&mut |data, len| {
                    let call = visitor.take().expect("one Exchange Heap visit");
                    result = crate::abi::driver::invoke_cell(None, || Some(call(data, len)));
                }),
            )?;
        }
        result.ok_or(RRefError::Kernel(KapiError::IoError))
    }
}

impl<T: Send + 'static> RRef<T> {
    /// # Errors
    /// Returns an error if the Exchange Heap or owner cannot admit the value.
    /// # Panics
    /// Panics if a kernel implementation invokes initialization again after
    /// the first invocation has consumed the supplied value.
    pub fn new(value: T) -> Result<Self, RRefError> {
        unsafe extern "C-unwind" fn destroy<T>(data: NonNull<u8>, _: usize) {
            // SAFETY: initialization stored exactly one T in this allocation.
            crate::abi::driver::invoke_cell((), || unsafe {
                ptr::drop_in_place(data.cast::<T>().as_ptr())
            });
        }
        let mut value = Some(value);
        Self::create(
            Layout::new::<T>(),
            0,
            &mut |data| {
                let typed = value.take().expect("one Exchange Heap initialization");
                // SAFETY: the allocation was prepared for exactly this layout.
                unsafe { data.cast::<T>().as_ptr().write(typed) };
            },
            destroy::<T>,
        )
    }

    /// # Errors
    /// Returns an error if the current domain cannot visit the allocation or
    /// its ticket has been revoked.
    pub fn with_mut<R>(&mut self, visitor: impl FnOnce(&mut T) -> R) -> Result<R, RRefError> {
        self.visit(|data, _| {
            // SAFETY: this live visit has exclusive access to the original T.
            visitor(unsafe { data.cast::<T>().as_mut() })
        })
    }
}

extern "C-unwind" fn discard_copy(_: NonNull<u8>, _: usize) {}

impl<T: Copy + Send + 'static> RRef<[T]> {
    /// # Errors
    /// Returns an error if the Exchange Heap or owner cannot admit the slice.
    pub fn from_slice_copy(values: &[T]) -> Result<Self, RRefError> {
        Self::create(
            Layout::for_value(values),
            values.len(),
            &mut |data| {
                // SAFETY: the destination matches the full size and alignment of the source slice.
                unsafe {
                    ptr::copy_nonoverlapping(
                        values.as_ptr(),
                        data.cast::<T>().as_ptr(),
                        values.len(),
                    )
                };
            },
            discard_copy,
        )
    }

    /// # Errors
    /// Returns an error if the Exchange Heap or owner cannot admit the slice.
    pub fn from_vec(values: Vec<T>) -> Result<Self, RRefError> {
        Self::from_slice_copy(&values)
    }
}

impl<T: Send + 'static> RRef<[T]> {
    /// # Errors
    /// Returns an error if the current domain cannot visit the allocation or
    /// its ticket has been revoked.
    pub fn with_mut<R>(&mut self, visitor: impl FnOnce(&mut [T]) -> R) -> Result<R, RRefError> {
        self.visit(|data, len| {
            // SAFETY: the exclusive visit retains the original element type and count.
            visitor(unsafe { core::slice::from_raw_parts_mut(data.cast::<T>().as_ptr(), len) })
        })
    }
}

pub fn current_domain() -> DomainId {
    kernel::instance().ipc_current_domain()
}

/// Create a channel whose sender belongs to the caller and whose receiver
/// belongs to the designated domain. Convey the receiver handle to that domain
/// through the application's setup boundary.
/// # Errors
/// Returns an error if the receiving domain is unavailable.
pub fn create_channel(receiver: DomainId) -> KapiResult<(ChannelHandle, ChannelHandle)> {
    kernel::instance().ipc_create_channel(receiver)
}

/// # Errors
/// Returns an error if the caller does not own the channel endpoint.
pub fn close_channel(channel: ChannelHandle) -> KapiResult<()> {
    kernel::instance().ipc_close(channel)
}
