use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::Path;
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
    listener: TcpListener,
    stream: Option<TcpStream>,
    progress: Progress,
}

impl SerialProbe {
    pub(super) fn bind(exchange: SerialExchange) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let progress = match exchange {
            SerialExchange::ShellHelp => Progress::ShellPrompt,
            SerialExchange::Kgdb => Progress::Kgdb {
                next_request: Instant::now(),
            },
        };
        Ok(Self {
            listener,
            stream: None,
            progress,
        })
    }

    pub(super) fn chardev_arg(&self, log: &Path) -> io::Result<String> {
        let port = self.listener.local_addr()?.port();
        let log = log.display().to_string().replace(',', ",,");
        Ok(format!(
            "socket,id=com1,host=127.0.0.1,port={port},server=off,logfile={log}"
        ))
    }

    pub(super) fn advance(&mut self, log_path: &Path) -> io::Result<()> {
        if self.is_complete() {
            return Ok(());
        }
        if self.stream.is_none() {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(true)?;
                    self.stream = Some(stream);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(error) => return Err(error),
            }
        }

        let log = std::fs::read(log_path)?;
        let stream = self
            .stream
            .as_mut()
            .expect("serial probe accepted a QEMU connection");
        // QEMU's logfile provides the transcript. Drain the socket as well
        // so the peer keeps accepting output when the host buffers fill.
        let mut received = [0; 4096];
        for _ in 0..16 {
            match stream.read(&mut received) {
                Ok(0) => break,
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => break,
                Err(error) => return Err(error),
            }
        }
        match self.progress {
            Progress::ShellPrompt => {
                if find(&log, b"COM1 interrupt-driven output ready").is_some()
                    && find(&log, PROMPT).is_some()
                {
                    stream.write_all(b"help\r")?;
                    self.progress = Progress::HelpOutput { from: log.len() };
                }
            }
            Progress::HelpOutput { from } => {
                if complete_help(&log[from..]) {
                    stream.write_all(b"exit\r")?;
                    self.progress = Progress::ShellExit { from: log.len() };
                }
            }
            Progress::ShellExit { from } => {
                if find(&log[from..], b"Goodbye!").is_some()
                    && find(&log[from..], b"[SHELL] serial shell task exit").is_some()
                {
                    self.progress = Progress::Complete;
                }
            }
            Progress::Kgdb { next_request } => {
                if find(&log, GDB_REPLY).is_some() {
                    self.progress = Progress::Complete;
                } else if Instant::now() >= next_request && find(&log, HANDOFF).is_some() {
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
