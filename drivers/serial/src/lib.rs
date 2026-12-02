#![no_std]
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicBool, Ordering};
use exorust_sync::IrqPoisonLock;

use hal::{IoPort, IoPortRange};

mod reg {
    pub const DATA: u16 = 0;
    pub const IER: u16 = 1;
    pub const IIR: u16 = 2;
    pub const FCR: u16 = 2;
    pub const LCR: u16 = 3;
    pub const MCR: u16 = 4;
    pub const LSR: u16 = 5;
    pub const SCRATCH: u16 = 7;
}

const FIFO_ENABLE: u8 = 1;
const RX_FIFO_RESET: u8 = 1 << 1;
const TX_FIFO_RESET: u8 = 1 << 2;
const RX_FIFO_TRIGGER_14: u8 = 0xc0;
const CONSOLE_FIFO: u8 = FIFO_ENABLE | RX_FIFO_TRIGGER_14;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DataBits {
    Bits5 = 0b00,
    Bits6 = 0b01,
    Bits7 = 0b10,
    Bits8 = 0b11,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StopBits {
    Stop1 = 0b0 << 2,
    Stop2 = 0b1 << 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Parity {
    None = 0b000 << 3,
    Odd = 0b001 << 3,
    Even = 0b011 << 3,
    Mark = 0b101 << 3,
    Space = 0b111 << 3,
}

#[derive(Debug, Clone, Copy)]
struct LineStatus(u8);

impl LineStatus {
    const DATA_READY: u8 = 1 << 0;
    const OVERRUN_ERROR: u8 = 1 << 1;
    const PARITY_ERROR: u8 = 1 << 2;
    const FRAMING_ERROR: u8 = 1 << 3;
    const BREAK_INTERRUPT: u8 = 1 << 4;
    const TX_HOLDING_EMPTY: u8 = 1 << 5;
    const TRANSMITTER_EMPTY: u8 = 1 << 6;
    fn from_u8(val: u8) -> Self {
        Self(val)
    }
    pub fn is_data_ready(&self) -> bool {
        self.0 & Self::DATA_READY != 0
    }
    pub fn is_tx_ready(&self) -> bool {
        self.0 & Self::TX_HOLDING_EMPTY != 0
    }
}

struct InterruptEnable;
impl InterruptEnable {
    const RX_AVAILABLE: u8 = 1 << 0;
    const TX_EMPTY: u8 = 1 << 1;
    const RX_LINE_STATUS: u8 = 1 << 2;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaudRate {
    Baud115200 = 1,
    Baud57600 = 2,
    Baud38400 = 3,
    Baud19200 = 6,
    Baud9600 = 12,
    Baud4800 = 24,
    Baud2400 = 48,
    Baud1200 = 96,
}

pub struct SerialPort {
    registers: SerialRegisters,
    transaction: IrqPoisonLock<ReceiveStatus>,
    initialized: AtomicBool,
}

/// The lock protects DLAB multiplexing and each status/data transaction from
/// concurrent interrupt handlers, transmitters, and reconfiguration.
/// Polled output owned by one irrevocable fatal report.
pub struct EmergencyTransmit<'a> {
    registers: &'a SerialRegisters,
    _transaction: Option<exorust_sync::IrqPoisonLockGuard<'a, ReceiveStatus>>,
}

impl EmergencyTransmit<'_> {
    /// # Errors
    /// Returns a timeout when the UART fails to make progress within the budget.
    pub fn send(&self, byte: u8, spin_budget: usize) -> Result<(), SerialError> {
        self.registers.send(byte, spin_budget, None)
    }

    pub fn drain(&self, spin_budget: usize) -> bool {
        for _ in 0..spin_budget {
            if self.registers.line_status().0 & LineStatus::TRANSMITTER_EMPTY != 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }
}

/// A receive fault reported by the UART. A damaged character is consumed by
/// the port; an overrun indicates loss even if the retained characters are valid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveFault {
    Overrun,
    InvalidCharacter {
        parity: bool,
        framing: bool,
        break_signal: bool,
    },
}

pub type ReceiveEvent = Result<u8, ReceiveFault>;

#[derive(Default)]
struct ReceiveStatus {
    overrun: bool,
    character_errors: u8,
}

impl ReceiveStatus {
    fn sample(&mut self, status: LineStatus) {
        self.overrun |= status.0 & LineStatus::OVERRUN_ERROR != 0;
        if status.is_data_ready() {
            self.character_errors |= status.0
                & (LineStatus::PARITY_ERROR
                    | LineStatus::FRAMING_ERROR
                    | LineStatus::BREAK_INTERRUPT);
        }
    }

    fn take_overrun(&mut self) -> bool {
        core::mem::take(&mut self.overrun)
    }

    fn consume_character(&mut self, byte: u8) -> ReceiveEvent {
        let errors = core::mem::take(&mut self.character_errors);
        if errors == 0 {
            Ok(byte)
        } else {
            Err(ReceiveFault::InvalidCharacter {
                parity: errors & LineStatus::PARITY_ERROR != 0,
                framing: errors & LineStatus::FRAMING_ERROR != 0,
                break_signal: errors & LineStatus::BREAK_INTERRUPT != 0,
            })
        }
    }
}

/// A polled receive inside a UART transaction. The consumer can inspect its
/// queued input before deciding whether to read the UART.
pub struct ReceiveReader<'a> {
    registers: &'a SerialRegisters,
    status: &'a mut ReceiveStatus,
}

impl ReceiveReader<'_> {
    pub fn read(self) -> Option<ReceiveEvent> {
        self.registers.receive(self.status)
    }
}

struct SerialRegisters {
    ports: IoPortRange,
}

impl SerialRegisters {
    fn port_at(&self, offset: u16) -> IoPort<'_, u8> {
        self.ports
            .port(offset)
            .expect("serial register offsets are contained in the UART range")
    }

    fn line_status(&self) -> LineStatus {
        LineStatus::from_u8(self.port_at(reg::LSR).read())
    }

    fn sample_line(&self, receive: &mut ReceiveStatus) -> LineStatus {
        let status = self.line_status();
        // LSR clears error bits on read, even when the caller only wants TX
        // readiness. Keep the head character's flags until its RBR read.
        receive.sample(status);
        status
    }

    fn clear_receive_fifo(&self) {
        self.port_at(reg::FCR).write(CONSOLE_FIFO | RX_FIFO_RESET);
    }

    fn receive(&self, receive: &mut ReceiveStatus) -> Option<ReceiveEvent> {
        let status = self.sample_line(receive);
        if receive.take_overrun() {
            // FIFO contents precede an unknown gap. Drop the retained prefix
            // so consumers can resynchronize on a boundary after the gap.
            self.clear_receive_fifo();
            *receive = ReceiveStatus::default();
            return Some(Err(ReceiveFault::Overrun));
        }
        status
            .is_data_ready()
            .then(|| receive.consume_character(self.port_at(reg::DATA).read()))
    }
}

impl SerialPort {
    /// Takes exclusive ownership of one UART register allocation.
    ///
    /// # Errors
    /// Returns `InvalidPortRange` unless the allocation contains exactly the
    /// eight UART port numbers. No I/O occurs on failure.
    pub const fn new(ports: IoPortRange) -> Result<Self, SerialError> {
        if ports.len() != 8 {
            return Err(SerialError::InvalidPortRange);
        }
        Ok(Self {
            registers: SerialRegisters { ports },
            transaction: IrqPoisonLock::new(ReceiveStatus {
                overrun: false,
                character_errors: 0,
            }),
            initialized: AtomicBool::new(false),
        })
    }
    /// # Errors
    ///
    /// On probe failure, the external UART is configured for polled I/O and
    /// its interrupts remain masked. The probe observes receive status at
    /// most `probe_polls` times.
    pub fn init(
        &self,
        baud_rate: BaudRate,
        data_bits: DataBits,
        stop_bits: StopBits,
        parity: Parity,
        probe_polls: usize,
    ) -> Result<(), SerialError> {
        let _transaction = self
            .transaction
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let registers = &self.registers;
        if self.initialized.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut data_port = registers.port_at(reg::DATA);
        let mut ier_port = registers.port_at(reg::IER);
        let mut fcr_port = registers.port_at(reg::FCR);
        let mut lcr_port = registers.port_at(reg::LCR);
        let mut mcr_port = registers.port_at(reg::MCR);
        let mut sr_port = registers.port_at(reg::SCRATCH);
        lcr_port.write(0x03);
        ier_port.write(0x00);
        lcr_port.write(1 << 7);
        let divisor = baud_rate as u16;
        data_port.write((divisor & 0xFF) as u8);
        ier_port.write(((divisor >> 8) & 0xFF) as u8);
        lcr_port.write((data_bits as u8) | (stop_bits as u8) | (parity as u8));
        fcr_port.write(CONSOLE_FIFO | RX_FIFO_RESET | TX_FIFO_RESET);
        const EXTERNAL_LINES: u8 = 0x01 | 0x02 | 0x08;
        const LOOPBACK: u8 = 0x10;
        const PROBE: u8 = 0xae;

        mcr_port.write(EXTERNAL_LINES | LOOPBACK);
        data_port.write(PROBE);
        let received = (0..probe_polls).find_map(|_| {
            if registers.line_status().is_data_ready() {
                Some(data_port.read())
            } else {
                core::hint::spin_loop();
                None
            }
        });
        // Polling callers may still use the configured external port after a
        // failed probe. Remove any probe data before reconnecting the pins.
        fcr_port.write(CONSOLE_FIFO | RX_FIFO_RESET | TX_FIFO_RESET);
        mcr_port.write(EXTERNAL_LINES);
        if received != Some(PROBE) {
            return Err(SerialError::LoopbackProbe(received));
        }
        sr_port.write(0x55);
        if sr_port.read() != 0x55 {
            return Err(SerialError::ScratchProbe);
        }
        self.initialized.store(true, Ordering::Release);
        Ok(())
    }
    /// Attempts one bounded transmit without waiting for another owner of the
    /// UART transaction lock.
    ///
    /// # Errors
    ///
    /// Returns [`SerialError::Busy`] if another CPU or the interrupt handler is
    /// using the UART, or [`SerialError::TransmitTimeout`] when the device does
    /// not become ready within `spin_budget` observations.
    pub fn try_send(&self, byte: u8, spin_budget: usize) -> Result<(), SerialError> {
        let Some(lock_result) = self.transaction.try_lock() else {
            return Err(SerialError::Busy);
        };
        let mut transaction = lock_result.unwrap_or_else(|error| error.into_inner());
        self.registers
            .send(byte, spin_budget, Some(&mut transaction))
    }
}

impl SerialRegisters {
    fn send(
        &self,
        byte: u8,
        spin_budget: usize,
        mut receive: Option<&mut ReceiveStatus>,
    ) -> Result<(), SerialError> {
        for _ in 0..=spin_budget {
            let status = match receive.as_deref_mut() {
                Some(receive) => self.sample_line(receive),
                None => self.line_status(),
            };
            if status.is_tx_ready() {
                self.port_at(reg::DATA).write(byte);
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(SerialError::TransmitTimeout)
    }
}

impl SerialPort {
    /// Checks whether both the transmit FIFO and shift register are empty.
    ///
    /// Returns false if a concurrent UART transaction prevents the observation.
    pub fn transmitter_idle(&self) -> bool {
        self.transaction.try_lock().is_some_and(|lock_result| {
            let mut transaction = lock_result.unwrap_or_else(|error| error.into_inner());
            self.registers.sample_line(&mut transaction).0 & LineStatus::TRANSMITTER_EMPTY != 0
        })
    }

    pub fn read_with<R>(&self, select: impl FnOnce(ReceiveReader<'_>) -> R) -> R {
        let mut transaction = self
            .transaction
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        select(ReceiveReader {
            registers: &self.registers,
            status: &mut transaction,
        })
    }

    /// Waits for locally submitted bytes to leave the wire before committing
    /// the transport handoff. RX bytes already buffered belong to the old session.
    ///
    /// # Errors
    /// A timeout leaves the old transport and interrupt mask active.
    /// `HandoffRejected` means the caller no longer authorizes the transition.
    pub fn handoff_to_polled(
        &self,
        polls: usize,
        commit: impl FnOnce() -> bool,
    ) -> Result<(), SerialError> {
        let mut status = self
            .transaction
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let registers = &self.registers;
        let idle = (0..polls).any(|_| {
            let idle = registers.sample_line(&mut status).0 & LineStatus::TRANSMITTER_EMPTY != 0;
            if !idle {
                core::hint::spin_loop();
            }
            idle
        });
        if !idle {
            return Err(SerialError::TransmitTimeout);
        }
        if !commit() {
            return Err(SerialError::HandoffRejected);
        }
        registers.port_at(reg::IER).write(0);
        registers.clear_receive_fifo();
        let _discarded_status = registers.line_status();
        *status = ReceiveStatus::default();
        Ok(())
    }

    /// Selects a UART interrupt mask under the register lock. The caller can
    /// validate or transfer transport ownership before publishing the mask.
    /// Returning `None` leaves the mask unchanged and reports no update.
    pub fn update_interrupt_mode(
        &self,
        select: impl FnOnce() -> Option<SerialInterruptMode>,
    ) -> bool {
        let _transaction = self
            .transaction
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let Some(mode) = select() else {
            return false;
        };
        self.registers
            .port_at(reg::IER)
            .write(mode.register_value());
        true
    }

    /// Takes over a terminal UART even if a stopped context owned its lock.
    ///
    /// The hardware handoff requires the caller to have stopped the normal
    /// UART users permanently, including any context interrupted inside a
    /// register transaction.
    pub fn take_emergency(&self) -> EmergencyTransmit<'_> {
        self.emergency(None)
    }

    /// Attempts emergency output while peers are still potentially active.
    pub fn try_emergency(&self) -> Option<EmergencyTransmit<'_>> {
        let guard = self
            .transaction
            .try_lock()?
            .unwrap_or_else(|error| error.into_inner());
        Some(self.emergency(Some(guard)))
    }

    fn emergency<'a>(
        &'a self,
        guard: Option<exorust_sync::IrqPoisonLockGuard<'a, ReceiveStatus>>,
    ) -> EmergencyTransmit<'a> {
        let registers = &self.registers;
        let mut lcr = registers.port_at(reg::LCR);
        let mut ier = registers.port_at(reg::IER);
        // Recovery may begin in divisor-latch mode or during the loopback test.
        lcr.write(0x03);
        ier.write(0);
        lcr.write(0x83);
        registers
            .port_at(reg::DATA)
            .write(BaudRate::Baud115200 as u8);
        ier.write(0);
        lcr.write(0x03);
        registers.port_at(reg::MCR).write(0x0b);
        registers.port_at(reg::FCR).write(FIFO_ENABLE);
        EmergencyTransmit {
            registers,
            _transaction: guard,
        }
    }

    /// RX and TX callbacks run under the device transaction lock. The IRQ
    /// owner must arrange another service pass when this returns `Repoll`,
    /// since an asserted source might not generate another edge.
    pub fn service(
        &self,
        budget: SerialInterruptBudget,
        admitted: impl FnOnce() -> bool,
        mut receive: impl FnMut(ReceiveEvent),
        mut next_transmit: impl FnMut() -> Option<u8>,
    ) -> InterruptWork {
        let mut status = self
            .transaction
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !admitted() {
            return InterruptWork::Complete;
        }

        let registers = &self.registers;
        let mut received = 0;
        let mut transmitted = 0;
        // LOOP_PROOF: mode=bounded; reason=Each pass consumes one interrupt cause slot and leaves unread causes for a continuation.;
        for _ in 0..budget.causes {
            // Reading a TX-empty IIR acknowledges that cause.
            if transmitted == budget.transmitted_bytes || received == budget.received_bytes {
                return InterruptWork::Repoll;
            }
            let cause = registers.port_at(reg::IIR).read() & 0x0f;
            match cause {
                0x02 => {
                    // LOOP_PROOF: mode=bounded; reason=Each successful TX FIFO write consumes one byte of the admitted budget.;
                    while transmitted < budget.transmitted_bytes
                        && registers.sample_line(&mut status).is_tx_ready()
                    {
                        let Some(byte) = next_transmit() else {
                            registers
                                .port_at(reg::IER)
                                .write(SerialInterruptMode::Receive.register_value());
                            break;
                        };
                        registers.port_at(reg::DATA).write(byte);
                        transmitted += 1;
                    }
                }
                0x04 | 0x06 | 0x0c => {
                    // LOOP_PROOF: mode=bounded; reason=Every UART input event consumes a slot in the receive service budget.;
                    while received < budget.received_bytes {
                        let Some(event) = registers.receive(&mut status) else {
                            break;
                        };
                        receive(event);
                        received += 1;
                    }
                }
                _ if status.overrun || status.character_errors != 0 => {
                    // A TX readiness check can acknowledge an RX error before
                    // IIR is sampled again, including when the RX FIFO is short.
                    let Some(event) = registers.receive(&mut status) else {
                        return InterruptWork::Complete;
                    };
                    receive(event);
                    received += 1;
                }
                _ => return InterruptWork::Complete,
            }
        }
        InterruptWork::Repoll
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialError {
    InvalidPortRange,
    InvalidInterruptBudget,
    LoopbackProbe(Option<u8>),
    ScratchProbe,
    HandoffRejected,
    Busy,
    TransmitTimeout,
}

/// Interrupt sources enabled at the UART.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SerialInterruptMode {
    Disabled,
    Receive,
    ReceiveAndTransmit,
}

impl SerialInterruptMode {
    const fn register_value(self) -> u8 {
        match self {
            Self::Disabled => 0,
            Self::Receive => InterruptEnable::RX_AVAILABLE | InterruptEnable::RX_LINE_STATUS,
            Self::ReceiveAndTransmit => Self::Receive.register_value() | InterruptEnable::TX_EMPTY,
        }
    }
}

#[must_use = "an exhausted pass needs explicit continuation"]
pub enum InterruptWork {
    Complete,
    Repoll,
}

/// Finite work admitted to one interrupt service pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SerialInterruptBudget {
    causes: usize,
    received_bytes: usize,
    transmitted_bytes: usize,
}

impl SerialInterruptBudget {
    /// Creates a non-empty budget for each independently bounded operation.
    ///
    /// # Errors
    ///
    /// Returns [`SerialError::InvalidInterruptBudget`] when any limit is zero.
    pub const fn new(
        causes: usize,
        received_bytes: usize,
        transmitted_bytes: usize,
    ) -> Result<Self, SerialError> {
        if causes == 0 || received_bytes == 0 || transmitted_bytes == 0 {
            return Err(SerialError::InvalidInterruptBudget);
        }
        Ok(Self {
            causes,
            received_bytes,
            transmitted_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observing_transmit_readiness_preserves_errors_for_the_fifo_head() {
        let mut receive = ReceiveStatus::default();
        receive.sample(LineStatus(
            LineStatus::DATA_READY
                | LineStatus::TX_HOLDING_EMPTY
                | LineStatus::OVERRUN_ERROR
                | LineStatus::FRAMING_ERROR
                | LineStatus::PARITY_ERROR,
        ));
        receive.sample(LineStatus(LineStatus::DATA_READY));
        assert!(receive.take_overrun());
        assert!(!receive.take_overrun());
        assert_eq!(
            receive.consume_character(b'a'),
            Err(ReceiveFault::InvalidCharacter {
                parity: true,
                framing: true,
                break_signal: false
            }),
        );
        assert_eq!(receive.consume_character(b'b'), Ok(b'b'));
    }

    #[test]
    fn interrupt_budget_rejects_unbounded_dimensions() {
        assert_eq!(
            SerialInterruptBudget::new(0, 1, 1),
            Err(SerialError::InvalidInterruptBudget)
        );
        assert_eq!(
            SerialInterruptBudget::new(1, 0, 1),
            Err(SerialError::InvalidInterruptBudget)
        );
        assert_eq!(
            SerialInterruptBudget::new(1, 1, 0),
            Err(SerialError::InvalidInterruptBudget)
        );
        assert!(SerialInterruptBudget::new(8, 64, 64).is_ok());
    }
}
