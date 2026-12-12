// ============================================================================
// kernel/src/net/l4/mod.rs - L4 — トランスポート層
// ============================================================================
//! # L4 — トランスポート層
//!
//! TCP/UDPプロトコル実装とエンドポイント（ソケット）管理。

pub mod raw;
pub(crate) mod socket;
pub mod tcp;
#[cfg(test)]
pub(crate) mod test_support;
pub(crate) mod types;
pub mod udp;

pub use types::{EndpointAddr, EndpointError};

/// The pseudo-header and transport span form one sequence of big-endian
/// words. A segment boundary never supplies padding, even at an odd offset.
fn transport_checksum(span: crate::net::payload::PayloadSpanRef<'_>, pseudo: u32) -> u16 {
    let mut sum = u64::from(pseudo);
    let mut high = None;
    span.for_each_chunk(|chunk| {
        let bytes = if let Some(previous) = high.take() {
            sum += u64::from(u16::from_be_bytes([previous, chunk[0]]));
            &chunk[1..]
        } else {
            chunk
        };
        let (words, tail) = bytes.as_chunks::<2>();
        for word in words {
            sum += u64::from(u16::from_be_bytes(*word));
        }
        high = tail.first().copied();
    });
    if let Some(last) = high {
        sum += u64::from(last) << 8;
    }
    // LOOP_PROOF: mode=condition; reason=Folding each carry replaces the upper part of the finite sum by a strictly smaller contribution until it fits a word.;
    while sum > u64::from(u16::MAX) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
