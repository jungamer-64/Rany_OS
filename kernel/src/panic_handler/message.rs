use core::fmt::{self, Write};

use super::MAX_PANIC_MSG;

pub(super) struct MessageBuffer {
    bytes: [u8; MAX_PANIC_MSG],
    len: usize,
}

impl MessageBuffer {
    pub(super) fn new() -> Self {
        Self {
            bytes: [0; MAX_PANIC_MSG],
            len: 0,
        }
    }

    pub(super) fn diagnostic(&mut self, summary: &str, values: &[(&str, u64)]) -> &str {
        self.len = 0;
        // The sink stops at the longest UTF-8 prefix. Only core's string and
        // integer formatters run on this path.
        if self.write_str(summary).is_ok() {
            for (name, value) in values {
                if write!(self, " {name}={value}").is_err() {
                    break;
                }
            }
        }
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }
}

impl fmt::Write for MessageBuffer {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let remaining = &mut self.bytes[self.len..];
        let count = text.floor_char_boundary(remaining.len());
        remaining[..count].copy_from_slice(&text.as_bytes()[..count]);
        self.len += count;
        if count == text.len() {
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(any(feature = "std", target_os = "linux"), test)]
    #[cfg_attr(not(any(feature = "std", target_os = "linux")), test_case)]
    fn formats_diagnostic_values() {
        let mut buffer = MessageBuffer::new();
        assert_eq!(
            buffer.diagnostic(
                "Kernel allocation failed",
                &[("size", 16_384), ("align", 4096)]
            ),
            "Kernel allocation failed size=16384 align=4096"
        );
    }

    #[cfg_attr(any(feature = "std", target_os = "linux"), test)]
    #[cfg_attr(not(any(feature = "std", target_os = "linux")), test_case)]
    fn formatting_stops_at_a_truncated_utf8_value() {
        let mut buffer = MessageBuffer::new();
        let prefix = "a".repeat(MAX_PANIC_MSG - 2);
        assert_eq!(
            buffer.diagnostic(&prefix, &[("あ", 1), ("x", 2)]),
            alloc::format!("{prefix} ")
        );
    }
}
