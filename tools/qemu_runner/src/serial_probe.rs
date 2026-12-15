use std::io::{self, Write};
use std::path::Path;
use std::process::Child;
use std::time::{Duration, Instant};

const PROMPT: &[u8] = b"\x1b[35m>\x1b[0m ";
const HELP_TITLE: &[u8] = b"ExoShell - Rust-style REPL Environment";
const HELP_END: &[u8] =
    b"ls, cd, pwd, cat, mkdir, rm, ifconfig, ping, netstat, route are also available";
const HANDOFF: &[u8] = b"[Recovery] Boot handoff marked successful";
const GDB_REPLY: &[u8] = b"+$S00#b3";

pub(super) enum SerialExchange {
    ShellHelp,
    Kgdb,
}

enum Progress {
    ShellPrompt,
    HelpOutput { from: usize },
    ShellExit { from: usize },
    Kgdb { next_request: Instant },
    Complete,
}

pub(super) struct SerialProbe {
    progress: Progress,
}

impl SerialProbe {
    pub(super) fn new(exchange: SerialExchange) -> Self {
        let progress = match exchange {
            SerialExchange::ShellHelp => Progress::ShellPrompt,
            SerialExchange::Kgdb => Progress::Kgdb {
                next_request: Instant::now(),
            },
        };
        Self { progress }
    }

    pub(super) fn advance(&mut self, log_path: &Path, child: &mut Child) -> io::Result<()> {
        if self.is_complete() {
            return Ok(());
        }
        let input = child
            .stdin
            .as_mut()
            .ok_or_else(|| io::Error::other("missing QEMU COM1 input pipe"))?;
        self.exchange(&std::fs::read(log_path)?, input)
    }

    fn exchange(&mut self, log: &[u8], stream: &mut impl Write) -> io::Result<()> {
        // QEMU's Windows stdio backend drops CR on piped input. The guest
        // shell accepts LF on both hosts. Never reconnect a failed exchange.
        let tail = |from| {
            log.get(from..)
                .ok_or_else(|| io::Error::other("COM1 transcript was truncated"))
        };
        match self.progress {
            Progress::ShellPrompt => {
                if find(log, b"COM1 interrupt-driven output ready").is_some()
                    && find(log, PROMPT).is_some()
                {
                    stream.write_all(b"help\n")?;
                    self.progress = Progress::HelpOutput { from: log.len() };
                }
            }
            Progress::HelpOutput { from } => {
                if complete_help(tail(from)?) {
                    stream.write_all(b"exit\n")?;
                    self.progress = Progress::ShellExit { from: log.len() };
                }
            }
            Progress::ShellExit { from } => {
                if find(tail(from)?, b"Goodbye!").is_some()
                    && find(tail(from)?, b"[SHELL] serial shell task exit").is_some()
                {
                    self.progress = Progress::Complete;
                }
            }
            Progress::Kgdb { next_request } => {
                if find(log, GDB_REPLY).is_some() {
                    self.progress = Progress::Complete;
                } else if Instant::now() >= next_request && find(log, HANDOFF).is_some() {
                    // Send a read-only stop-reply query. The firmware no
                    // longer consumes COM1 after the handoff marker.
                    stream.write_all(b"$?#3f")?;
                    self.progress = Progress::Kgdb {
                        next_request: Instant::now() + Duration::from_secs(1),
                    };
                }
            }
            Progress::Complete => {}
        }
        Ok(())
    }

    pub(super) fn is_complete(&self) -> bool {
        matches!(self.progress, Progress::Complete)
    }
}

fn find(bytes: &[u8], needle: &[u8]) -> Option<usize> {
    bytes
        .windows(needle.len())
        .position(|window| window == needle)
}

fn complete_help(bytes: &[u8]) -> bool {
    let Some(start) = find(bytes, HELP_TITLE) else {
        return false;
    };
    let Some(end) = find(&bytes[start..], HELP_END) else {
        return false;
    };
    end >= 4096 && find(&bytes[start + end + HELP_END.len()..], PROMPT).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_uses_the_child_input_and_checks_the_full_transcript() {
        let mut probe = SerialProbe::new(SerialExchange::ShellHelp);
        let mut input = Vec::new();
        let mut log = Vec::from(b"COM1 interrupt-driven output ready".as_slice());
        log.extend(PROMPT);
        probe.exchange(&log, &mut input).unwrap();
        assert_eq!(input, b"help\n");
        assert!(probe.exchange(b"", &mut input).is_err());
        log.extend(HELP_TITLE);
        log.extend([b' '; 4096]);
        log.extend(HELP_END);
        log.extend(PROMPT);
        probe.exchange(&log, &mut input).unwrap();
        assert_eq!(input, b"help\nexit\n");
        assert!(!probe.is_complete());
        log.extend(b"Goodbye!\n[SHELL] serial shell task exit");
        probe.exchange(&log, &mut input).unwrap();
        assert!(probe.is_complete());
    }

    #[test]
    fn com1_pipe_failure_is_terminal() {
        let (reader, mut writer) = io::pipe().unwrap();
        drop(reader);
        let mut probe = SerialProbe::new(SerialExchange::Kgdb);
        assert!(probe.exchange(HANDOFF, &mut writer).is_err());
        assert!(!probe.is_complete());
    }

    #[test]
    fn help_must_cross_the_send_queue_and_return_to_a_prompt() {
        let mut log = Vec::from(HELP_TITLE);
        log.extend(HELP_END);
        log.extend(PROMPT);
        assert!(!complete_help(&log));

        let mut log = Vec::from(HELP_TITLE);
        log.extend([b' '; 4096]);
        log.extend(HELP_END);
        assert!(!complete_help(&log));
        log.extend(PROMPT);
        assert!(complete_help(&log));
    }
}
