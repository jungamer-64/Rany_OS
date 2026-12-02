//! Kernel-owned COM1 device and its runtime transport channels.

mod tx;

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use hal::IoPortRange;
use serial_driver::{
    BaudRate, DataBits, InterruptWork, Parity, ReceiveEvent, ReceiveFault, SerialError,
    SerialInterruptBudget, SerialInterruptMode, SerialPort, StopBits,
};

use super::byte_queue::RingBuffer;
use crate::sync::IrqPoisonLock;

const TRANSMIT_POLLS: usize = 100_000;
const INTERRUPT_BUDGET: SerialInterruptBudget = match SerialInterruptBudget::new(16, 256, 64) {
    Ok(budget) => budget,
    Err(_) => panic!("COM1 interrupt budget must be nonzero"),
};

static PORT: SerialPort = {
    // SAFETY: The kernel assigns COM1 exclusively to this owner for runtime.
    // Firmware and the assembly entry use the registers before runtime admission.
    let ports = match unsafe { IoPortRange::from_raw_parts(0x3f8, 8) } {
        Ok(ports) => ports,
        Err(_) => panic!("COM1 register range is invalid"),
    };
    match SerialPort::new(ports) {
        Ok(port) => port,
        Err(_) => panic!("COM1 requires eight I/O ports"),
    }
};

static INITIALIZED: AtomicBool = AtomicBool::new(false);
static INTERRUPTS_ROUTED: AtomicBool = AtomicBool::new(false);
static INPUT: IrqPoisonLock<ConsoleInput> = IrqPoisonLock::new(ConsoleInput::new());
static TRANSMIT: IrqPoisonLock<tx::TransmitQueues> = IrqPoisonLock::new(tx::TransmitQueues::new());
static DIRECT_OUTPUT: crate::sync::PoisonLock<()> = crate::sync::PoisonLock::new(());

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
enum Session {
    Console = 0,
    Debugger = 1,
    Panic = 2,
}

impl Session {
    fn load() -> Self {
        match SESSION.load(Ordering::Acquire) {
            value if value == Self::Console as u8 => Self::Console,
            value if value == Self::Debugger as u8 => Self::Debugger,
            value if value == Self::Panic as u8 => Self::Panic,
            _ => unreachable!("COM1 session is assigned from Session"),
        }
    }
}

static SESSION: AtomicU8 = AtomicU8::new(Session::Console as u8);

#[derive(Clone, Copy)]
pub(super) enum Channel {
    Log,
    Console,
    Debugger,
}

impl Channel {
    fn allowed(self) -> bool {
        self.allowed_in(Session::load())
    }

    fn allowed_in(self, session: Session) -> bool {
        match self {
            Self::Log | Self::Console => session == Session::Console,
            Self::Debugger => session == Session::Debugger,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConsoleReadError {
    Uart(ReceiveFault),
    QueueOverflow,
    Closed,
}

struct ConsoleInput {
    events: RingBuffer<1024, Result<u8, ConsoleReadError>>,
    overflow: bool,
}

impl ConsoleInput {
    const fn new() -> Self {
        Self {
            events: RingBuffer::filled(Ok(0)),
            overflow: false,
        }
    }

    fn push(&mut self, event: ReceiveEvent) {
        if !self.overflow && !self.events.push(&[event.map_err(ConsoleReadError::Uart)]) {
            self.overflow = true;
        }
    }

    fn pop(&mut self) -> Option<Result<u8, ConsoleReadError>> {
        self.events.pop().or_else(|| {
            core::mem::take(&mut self.overflow).then_some(Err(ConsoleReadError::QueueOverflow))
        })
    }

    fn clear(&mut self) {
        self.events.clear();
        self.overflow = false;
    }
}

pub(crate) fn init() -> Result<(), SerialError> {
    PORT.init(
        BaudRate::Baud115200,
        DataBits::Bits8,
        StopBits::Stop1,
        Parity::None,
        TRANSMIT_POLLS,
    )?;
    INITIALIZED.store(true, Ordering::Release);
    Ok(())
}

pub(crate) fn start_interrupts() -> Result<(), crate::interrupts::Com1RouteError> {
    if interrupts_routed() {
        return Ok(());
    }
    if !INITIALIZED.load(Ordering::Acquire) {
        return Err(crate::interrupts::Com1RouteError::UartUnavailable);
    }
    crate::interrupts::route_com1()?;
    PORT.update_interrupt_mode(|| {
        (Session::load() == Session::Console).then_some(SerialInterruptMode::Receive)
    });
    INTERRUPTS_ROUTED.store(true, Ordering::Release);
    Ok(())
}

pub(super) fn interrupts_routed() -> bool {
    INTERRUPTS_ROUTED.load(Ordering::Acquire)
}

/// Returns true when the IRQ owner owes another bounded pass.
pub(crate) fn handle_interrupt() -> bool {
    matches!(
        PORT.service(
            INTERRUPT_BUDGET,
            || Session::load() == Session::Console,
            |event| {
                INPUT
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(event);
            },
            || {
                TRANSMIT
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .next_byte()
            },
        ),
        InterruptWork::Repoll
    )
}

#[cfg(feature = "bench")]
pub(super) fn pending_log_bytes() -> usize {
    TRANSMIT
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .log
        .pending()
}

#[cfg(feature = "bench")]
pub(super) fn bench_clear() {
    TRANSMIT
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clear();
}

#[cfg(feature = "bench")]
pub(super) fn bench_push_log(bytes: &[u8]) -> bool {
    TRANSMIT
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .log
        .push(bytes)
}

#[cfg(feature = "bench")]
pub(super) fn bench_pop_logs(dst: &mut [u8]) -> usize {
    let mut queue = TRANSMIT.lock().unwrap_or_else(|error| error.into_inner());
    let n = dst.len().min(queue.log.pending());
    for byte in &mut dst[..n] {
        *byte = queue.log.pop().expect("checked the pending log bytes");
    }
    n
}

/// Exclusive polled access to COM1 for the registered debugger.
pub(crate) struct DebuggerSerial(());

pub(crate) fn reserve_for_debugger() -> Result<DebuggerSerial, SerialError> {
    let _direct = DIRECT_OUTPUT
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    PORT.handoff_to_polled(TRANSMIT_POLLS, || {
        SESSION
            .compare_exchange(
                Session::Console as u8,
                Session::Debugger as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    })?;
    TRANSMIT
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clear();
    INPUT
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clear();
    Ok(DebuggerSerial(()))
}

pub(super) fn log_channel_available() -> bool {
    Channel::Log.allowed()
}

pub(super) fn in_panic() -> bool {
    Session::load() == Session::Panic
}

#[cfg(target_os = "none")]
pub(crate) fn suppress_runtime_serial() {
    SESSION.store(Session::Panic as u8, Ordering::Release);
}

#[cfg(target_os = "none")]
pub(crate) struct FatalSerial {
    port: serial_driver::EmergencyTransmit<'static>,
    last_was_cr: bool,
    failed: bool,
}

#[cfg(target_os = "none")]
impl FatalSerial {
    /// Bypasses retained register locks after the peers have stopped.
    pub(crate) fn take_quiesced(_: crate::panic_handler::QuiescedPeers) -> Self {
        Self::new(PORT.take_emergency())
    }

    pub(crate) fn try_open() -> Option<Self> {
        PORT.try_emergency().map(Self::new)
    }

    fn new(port: serial_driver::EmergencyTransmit<'static>) -> Self {
        Self {
            port,
            last_was_cr: false,
            failed: false,
        }
    }

    pub(crate) fn finish(&self) {
        // Terminal best effort. A failed UART has no retry owner.
        let _drained = self.port.drain(TRANSMIT_POLLS);
    }
}

#[cfg(target_os = "none")]
impl core::fmt::Write for FatalSerial {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        if self.failed {
            return Err(core::fmt::Error);
        }
        for byte in text.bytes() {
            if (byte == b'\n'
                && !self.last_was_cr
                && self.port.send(b'\r', TRANSMIT_POLLS).is_err())
                || self.port.send(byte, TRANSMIT_POLLS).is_err()
            {
                self.failed = true;
                return Err(core::fmt::Error);
            }
            self.last_was_cr = byte == b'\r';
        }
        Ok(())
    }
}

/// Returns the prefix accepted by the queue or handed to the polled UART.
pub(super) fn write(channel: Channel, bytes: &[u8]) -> usize {
    #[cfg(all(test, any(feature = "std", target_os = "linux")))]
    {
        if channel.allowed() {
            return std::io::Write::write(&mut std::io::stderr(), bytes).unwrap_or(0);
        }
        return 0;
    }
    #[cfg(not(all(test, any(feature = "std", target_os = "linux"))))]
    {
        if !channel.allowed() {
            return 0;
        }
        if interrupts_routed() && matches!(channel, Channel::Log | Channel::Console) {
            let admitted = {
                let mut queue = match channel {
                    Channel::Log => {
                        let Ok(queue) = TRANSMIT.try_lock() else {
                            return 0;
                        };
                        queue
                    }
                    _ => TRANSMIT.lock().unwrap_or_else(|error| error.into_inner()),
                };
                match channel {
                    _ if !channel.allowed() => 0,
                    Channel::Log if queue.log.push(bytes) => bytes.len(),
                    Channel::Log => 0,
                    _ if queue.console.push(bytes) => bytes.len(),
                    _ => 0,
                }
            };
            if admitted != 0 {
                PORT.update_interrupt_mode(|| {
                    channel
                        .allowed()
                        .then_some(SerialInterruptMode::ReceiveAndTransmit)
                });
            }
            return admitted;
        }
        let Ok(_direct) = DIRECT_OUTPUT.try_lock() else {
            return 0;
        };
        bytes
            .iter()
            .take_while(|&&byte| channel.allowed() && PORT.try_send(byte, TRANSMIT_POLLS).is_ok())
            .count()
    }
}

fn read_console() -> Option<Result<u8, ConsoleReadError>> {
    PORT.read_with(|hardware| {
        if !Channel::Console.allowed() {
            return Some(Err(ConsoleReadError::Closed));
        }
        let queued = INPUT
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .pop();
        queued.or_else(|| {
            hardware
                .read()
                .map(|event| event.map_err(ConsoleReadError::Uart))
        })
    })
}

/// Best-effort drain before a terminal test runner shuts down the virtual UART.
pub(crate) async fn drain_for_shutdown() -> bool {
    if !Channel::Console.allowed() {
        return true;
    }

    let started = crate::time::best_effort_time_nanos();
    let budget = 2 * crate::time::NANOS_PER_SEC;
    // LOOP_PROOF: mode=bounded; reason=The runtime shutdown drain stops at the time or attempt limit even if the UART or diagnostic clock stops.;
    for _ in 0..65_536 {
        let pending = {
            let queues = TRANSMIT.lock().unwrap_or_else(|error| error.into_inner());
            queues.log.pending() != 0 || queues.console.pending() != 0
        };
        if !pending && PORT.transmitter_idle() {
            return true;
        }
        if crate::time::best_effort_time_nanos().saturating_sub(started) >= budget {
            break;
        }
        crate::task::yield_now().await;
    }
    false
}

pub(crate) fn write_console(bytes: &[u8]) -> usize {
    write(Channel::Console, bytes)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConsoleWriteFailure {
    Closed,
    Stalled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ConsoleWriteError {
    pub written: usize,
    pub failure: ConsoleWriteFailure,
}

/// Accepts the entire output in order, yielding while the UART backs up.
///
/// # Errors
/// Reports the accepted prefix if the console closes or stops making progress.
pub(crate) async fn write_shell(text: &str) -> Result<(), ConsoleWriteError> {
    let mut written = 0;
    let mut stalled_since = crate::time::best_effort_time_nanos();
    let mut stalled_attempts = 0;
    let mut use_timer = true;
    // LOOP_PROOF: mode=bounded; reason=Every successful pass advances the accepted prefix and consecutive stalled attempts terminate at their count or time limit.;
    while written < text.len() {
        if !console_available() {
            return Err(ConsoleWriteError {
                written,
                failure: ConsoleWriteFailure::Closed,
            });
        }
        let routed = interrupts_routed();
        let limit = if routed { tx::CONSOLE_FRAME_BYTES } else { 32 };
        let end = text.floor_char_boundary(written.saturating_add(limit).min(text.len()));
        // Prefer line boundaries when a display spans multiple frames, so
        // asynchronous logs can be inserted without splitting a line.
        let span = &text.as_bytes()[written..end];
        let length = if end < text.len() && routed {
            span.iter()
                .rposition(|byte| *byte == b'\n')
                .map_or(span.len(), |index| index + 1)
        } else {
            span.len()
        };
        let accepted = write_console(&span[..length]);
        written += accepted;
        if accepted != 0 {
            stalled_since = crate::time::best_effort_time_nanos();
            stalled_attempts = 0;
            if !routed && written < text.len() {
                crate::task::yield_now().await;
            }
            continue;
        }
        stalled_attempts += 1;
        if stalled_attempts == 65_536
            || crate::time::best_effort_time_nanos().saturating_sub(stalled_since)
                >= 2 * crate::time::NANOS_PER_SEC
        {
            return Err(ConsoleWriteError {
                written,
                failure: ConsoleWriteFailure::Stalled,
            });
        }
        wait_for_input_or_space(&mut use_timer).await;
    }
    Ok(())
}

pub(crate) fn console_available() -> bool {
    Channel::Console.allowed()
}

impl DebuggerSerial {
    pub(crate) fn write(&self, bytes: &[u8]) -> usize {
        write(Channel::Debugger, bytes)
    }

    pub(crate) fn read(&self) -> Option<ReceiveEvent> {
        PORT.read_with(|hardware| {
            if Channel::Debugger.allowed() {
                hardware.read()
            } else {
                None
            }
        })
    }
}

/// Reads from the same serialized stream in interrupt and polling modes.
///
/// # Errors
/// Returns when the console closes or a receive gap requires resynchronization.
pub(crate) async fn read_byte_for_shell() -> Result<u8, ConsoleReadError> {
    let mut use_timer = true;
    // LOOP_PROOF: mode=event; reason=An input event returns to the shell and an empty receive awaits the timer or scheduler before retrying.;
    loop {
        if let Some(event) = read_console() {
            return event;
        }
        wait_for_input_or_space(&mut use_timer).await;
    }
}

async fn wait_for_input_or_space(use_timer: &mut bool) {
    if *use_timer && crate::interrupts::are_interrupts_enabled() {
        if crate::task::sleep_ms(1).await.is_ok() {
            return;
        }
        *use_timer = false;
    }
    crate::task::yield_now().await;
}

#[cfg(test)]
mod tests {
    use super::{Channel, ConsoleInput, ConsoleReadError, Session};

    #[cfg_attr(any(feature = "std", target_os = "linux"), test)]
    #[cfg_attr(not(any(feature = "std", target_os = "linux")), test_case)]
    fn receive_overflow_is_delivered_between_the_retained_prefix_and_new_input() {
        let mut input = ConsoleInput::new();
        for _ in 0..1024 {
            input.push(Ok(b'a'));
        }
        input.push(Ok(b'b'));
        assert_eq!(input.pop(), Some(Ok(b'a')));
        input.push(Ok(b'c'));
        for _ in 1..1024 {
            assert_eq!(input.pop(), Some(Ok(b'a')));
        }
        assert_eq!(input.pop(), Some(Err(ConsoleReadError::QueueOverflow)));
        input.push(Ok(b'd'));
        assert_eq!(input.pop(), Some(Ok(b'd')));
        assert_eq!(input.pop(), None);
    }

    #[cfg_attr(any(feature = "std", target_os = "linux"), test)]
    #[cfg_attr(not(any(feature = "std", target_os = "linux")), test_case)]
    fn exclusive_debugger_and_terminal_diagnostics_have_distinct_transmit_authority() {
        assert!(!Channel::Debugger.allowed_in(Session::Console));
        assert!(Channel::Debugger.allowed_in(Session::Debugger));
        assert!(!Channel::Console.allowed_in(Session::Debugger));
        assert!(!Channel::Log.allowed_in(Session::Debugger));
        assert!(!Channel::Console.allowed_in(Session::Panic));
        assert!(!Channel::Log.allowed_in(Session::Panic));
        assert!(!Channel::Debugger.allowed_in(Session::Panic));
    }
}
