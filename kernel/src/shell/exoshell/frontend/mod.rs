// ============================================================================
// kernel/src/shell/exoshell/frontend/mod.rs
// ============================================================================

pub mod serial;

use alloc::string::String;

use super::error::ExoResult;
use super::shell::ExoShell;
use super::types::ExoValue;

/// Shell Frontend Trait
///
/// Abstracts the input/output mechanism of the shell.
/// Implementations handle:
/// - Reading input lines (including line editing if applicable)
/// - Displaying prompts
/// - Displaying command outputs
pub(crate) trait ShellFrontend {
    type OutputError: core::fmt::Debug;

    fn read_line(
        &mut self,
        shell: &mut ExoShell,
    ) -> impl core::future::Future<Output = Result<Option<String>, Self::OutputError>> + Send;

    fn print_prompt(
        &mut self,
        cwd: &str,
    ) -> impl core::future::Future<Output = Result<(), Self::OutputError>> + Send;

    fn print_result(
        &mut self,
        result: &ExoResult<ExoValue<'static>>,
    ) -> impl core::future::Future<Output = Result<(), Self::OutputError>> + Send;

    fn print_message(
        &mut self,
        msg: &str,
    ) -> impl core::future::Future<Output = Result<(), Self::OutputError>> + Send;
}
