// ============================================================================
// kernel/src/net/runtime/entropy.rs - Network runtime entropy provider
// ============================================================================

use crate::sync::InitOnce;
use x86_64::instructions::random::RdRand;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetEntropyError {
    SecureEntropyUnavailable,
    HardwareFailure,
}

pub(crate) fn fill_secure_random(output: &mut [u8]) -> Result<(), NetEntropyError> {
    static SOURCE: InitOnce<Option<RdRand>> = InitOnce::new();
    let source = SOURCE
        .call_once(RdRand::new)
        .ok_or(NetEntropyError::SecureEntropyUnavailable)?;
    for chunk in output.chunks_mut(size_of::<u64>()) {
        let word = (0..10)
            .find_map(|_| source.get_u64())
            .ok_or(NetEntropyError::HardwareFailure)?;
        chunk.copy_from_slice(&word.to_ne_bytes()[..chunk.len()]);
    }
    Ok(())
}
