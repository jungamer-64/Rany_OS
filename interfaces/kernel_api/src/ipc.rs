// ============================================================================
// kernel_api/src/ipc.rs - Public IPC metadata and zero-copy foundations
// ============================================================================

use crate::service::kernel;
use crate::KapiResult;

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
