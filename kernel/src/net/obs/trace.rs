// ============================================================================
// kernel/src/net/obs/trace.rs - obs / trace
// ============================================================================

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::sync::PoisonLock;

extern crate alloc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetLayer {
    L2,
    L3,
    L4,
    Service,
    Security,
    Driver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetEventKind {
    Rx,
    Tx,
    Drop,
    Error,
    Timeout,
    QueuePressure,
}

#[derive(Debug, Clone, Copy)]
pub struct NetTraceEvent {
    pub ts_ms: u64,
    pub layer: NetLayer,
    pub kind: NetEventKind,
    pub message: &'static str,
}

const MAX_EVENTS: usize = 256;

pub struct NetTraceLog {
    events: PoisonLock<VecDeque<NetTraceEvent>>,
}

impl NetTraceLog {
    pub const fn new() -> Self {
        Self {
            events: PoisonLock::new(VecDeque::new()),
        }
    }

    pub fn push(&self, layer: NetLayer, kind: NetEventKind, message: &'static str) {
        let event = NetTraceEvent {
            ts_ms: crate::time::get_uptime_ms(),
            layer,
            kind,
            message,
        };

        if let Ok(mut events) = self.events.lock() {
            // An idle runtime needs no trace storage. Reserve the entire
            // ring on first use so recording traffic never grows it. Trace
            // is best effort: on OOM skip this event and retry on the next.
            if events.is_empty() && events.try_reserve_exact(MAX_EVENTS).is_err() {
                return;
            }
            if events.len() == MAX_EVENTS {
                events.pop_front();
            }
            events.push_back(event);
        }
    }

    pub fn recent(&self, limit: usize) -> Vec<NetTraceEvent> {
        if let Ok(events) = self.events.lock() {
            let n = core::cmp::min(limit, events.len());
            return events.iter().rev().take(n).copied().collect();
        }
        Vec::new()
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn trace_retains_the_latest_events_across_wraparound() {
    let log = NetTraceLog::new();
    log.push(NetLayer::Driver, NetEventKind::Rx, "expired");
    log.push(NetLayer::Driver, NetEventKind::Tx, "oldest");
    for _ in 2..MAX_EVENTS {
        log.push(NetLayer::Driver, NetEventKind::Rx, "middle");
    }
    log.push(NetLayer::Driver, NetEventKind::Drop, "latest");

    let history = log.recent(MAX_EVENTS + 1);
    assert_eq!(history.len(), MAX_EVENTS);
    assert_eq!(history.first().unwrap().message, "latest");
    assert_eq!(history.last().unwrap().message, "oldest");
    assert!(history.iter().all(|event| event.message != "expired"));
}
