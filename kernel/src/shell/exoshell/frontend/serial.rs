// ============================================================================
// kernel/src/shell/exoshell/frontend/serial.rs
// ============================================================================

use alloc::format;
use alloc::string::{String, ToString};

use crate::drivers::serial::{self, ConsoleReadError, ConsoleWriteError};
use crate::shell::exoshell::display;
use crate::shell::exoshell::error::ExoResult;
use crate::shell::exoshell::history::HistoryNavigator;
use crate::shell::exoshell::{ExoShell, ExoValue};
use crate::shell::line_buffer::LineBuffer;

use super::ShellFrontend;

/// ANSI escape codes for colors
mod ansi {
    pub const RESET: &str = "\x1b[0m";
    pub const RED: &str = "\x1b[31m";
    pub const MAGENTA: &str = "\x1b[35m";
    pub const CYAN: &str = "\x1b[36m";
}

/// Serial Port Frontend
///
/// Handles input from the serial port with line editing capabilities.
pub(crate) struct SerialFrontend {
    line_buffer: LineBuffer,
    navigator: HistoryNavigator,
}

#[derive(Clone, Copy)]
enum InputState {
    Text,
    Escape,
    Csi,
    Delete,
    DiscardLine,
}

async fn write_str(text: &str) -> Result<(), ConsoleWriteError> {
    serial::write_shell(text).await
}

fn prompt(cwd: &str) -> String {
    format!(
        "{}exo{}:{}{}{} {}>{} ",
        ansi::MAGENTA,
        ansi::RESET,
        ansi::CYAN,
        cwd,
        ansi::RESET,
        ansi::MAGENTA,
        ansi::RESET
    )
}

impl SerialFrontend {
    pub fn new() -> Self {
        Self {
            line_buffer: LineBuffer::new(),
            navigator: HistoryNavigator::new(),
        }
    }

    async fn redraw_line(&self, shell: &ExoShell) -> Result<(), ConsoleWriteError> {
        let mut text = String::from("\r\x1b[2K");
        text.push_str(&prompt(&shell.cwd));
        text.push_str(self.line_buffer.as_str());
        let diff = self
            .line_buffer
            .len()
            .saturating_sub(self.line_buffer.cursor);
        if diff != 0 {
            text.push_str(&format!("\x1b[{diff}D"));
        }
        write_str(&text).await
    }
}

impl ShellFrontend for SerialFrontend {
    type OutputError = ConsoleWriteError;

    async fn print_message(&mut self, msg: &str) -> Result<(), ConsoleWriteError> {
        write_str(msg).await?;
        if !msg.ends_with('\n') {
            write_str("\n").await?;
        }
        Ok(())
    }

    async fn print_prompt(&mut self, cwd: &str) -> Result<(), ConsoleWriteError> {
        write_str(&prompt(cwd)).await
    }

    async fn print_result(
        &mut self,
        result: &ExoResult<ExoValue<'static>>,
    ) -> Result<(), ConsoleWriteError> {
        let output = match result {
            Ok(ExoValue::Error(error)) => {
                Some(format!("{}Error: {}{}", ansi::RED, error, ansi::RESET))
            }
            Ok(value) => display::format_shell_output(value),
            Err(error) => Some(format!("{}Error: {}{}", ansi::RED, error, ansi::RESET)),
        };
        if let Some(text) = output {
            self.print_message(&text).await?;
        }
        Ok(())
    }

    async fn read_line(
        &mut self,
        shell: &mut ExoShell,
    ) -> Result<Option<String>, ConsoleWriteError> {
        self.line_buffer.clear();
        self.navigator.reset_navigation();
        let mut state = InputState::Text;

        // LOOP_PROOF: mode=event; reason=Each step awaits input, and a complete line or closed UART ends the read.;
        loop {
            let byte = match serial::read_byte_for_shell().await {
                Ok(byte) => byte,
                Err(ConsoleReadError::Closed) => return Ok(None),
                Err(_) => {
                    if !matches!(state, InputState::DiscardLine) {
                        state = InputState::DiscardLine;
                        self.line_buffer.clear();
                        self.navigator.reset_navigation();
                        write_str(
                            "\r\nSerial input lost. Press Enter, then retype the command.\r\n",
                        )
                        .await?;
                    }
                    continue;
                }
            };
            state = match (state, byte) {
                (InputState::DiscardLine, b'\r' | b'\n') => {
                    self.print_prompt(&shell.cwd).await?;
                    InputState::Text
                }
                (InputState::DiscardLine, _) => InputState::DiscardLine,
                (InputState::Escape, b'[') => InputState::Csi,
                (InputState::Csi, b'3') => InputState::Delete,
                (InputState::Csi, byte) => {
                    self.handle_escape_csi(byte, shell).await?;
                    InputState::Text
                }
                (InputState::Delete, b'~') => {
                    if self.line_buffer.cursor < self.line_buffer.len() {
                        self.line_buffer.delete();
                        self.redraw_line(shell).await?;
                    }
                    InputState::Text
                }
                (InputState::Text, 0x1b) => InputState::Escape,
                (InputState::Text, b'\r' | b'\n') => {
                    write_str("\r\n").await?;
                    let line = self.line_buffer.as_str().to_string();
                    if !line.trim().is_empty() {
                        shell.add_history(line.clone());
                    }
                    return Ok(Some(line));
                }
                (InputState::Text, 0x08 | 0x7f) => {
                    if self.line_buffer.cursor > 0 {
                        self.line_buffer.backspace();
                        self.redraw_line(shell).await?;
                    }
                    InputState::Text
                }
                (InputState::Text, b'\t') => {
                    self.handle_tab(shell).await?;
                    InputState::Text
                }
                (InputState::Text, 0x03) => {
                    write_str("^C\n").await?;
                    self.line_buffer.clear();
                    self.navigator.reset_navigation();
                    self.print_prompt(&shell.cwd).await?;
                    InputState::Text
                }
                (InputState::Text, 0x20..=0x7e) => {
                    self.line_buffer.insert(char::from(byte));
                    self.redraw_line(shell).await?;
                    InputState::Text
                }
                _ => InputState::Text,
            };
        }
    }
}

impl SerialFrontend {
    async fn handle_tab(&mut self, shell: &ExoShell) -> Result<(), ConsoleWriteError> {
        let completions = shell.complete(self.line_buffer.as_str());
        if completions.len() == 1 {
            self.line_buffer.set(&completions[0]);
            self.redraw_line(shell).await?;
        } else if completions.len() > 1 {
            write_str("\r\n").await?;
            for c in &completions {
                write_str(&format!("  {}\n", c)).await?;
            }
            self.redraw_line(shell).await?;
        }
        Ok(())
    }

    async fn handle_escape_csi(
        &mut self,
        b3: u8,
        shell: &ExoShell,
    ) -> Result<(), ConsoleWriteError> {
        match b3 {
            b'A' => {
                // Up
                if let Some(prev) = self
                    .navigator
                    .prev(shell.history(), self.line_buffer.as_str())
                {
                    self.line_buffer.set(&prev);
                    self.redraw_line(shell).await?;
                }
            }
            b'B' => {
                // Down
                if let Some(next) = self.navigator.next(shell.history()) {
                    self.line_buffer.set(&next);
                    self.redraw_line(shell).await?;
                }
            }
            b'C' => {
                // Right
                if self.line_buffer.cursor < self.line_buffer.len() {
                    self.line_buffer.move_right();
                    self.redraw_line(shell).await?;
                }
            }
            b'D' => {
                // Left
                if self.line_buffer.cursor > 0 {
                    self.line_buffer.move_left();
                    self.redraw_line(shell).await?;
                }
            }
            b'H' => {
                // Home
                if self.line_buffer.cursor > 0 {
                    self.line_buffer.move_home();
                    self.redraw_line(shell).await?;
                }
            }
            b'F' => {
                // End
                if self.line_buffer.cursor < self.line_buffer.len() {
                    self.line_buffer.move_end();
                    self.redraw_line(shell).await?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}
