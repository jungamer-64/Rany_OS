// ============================================================================
// kernel/src/net/l4/tcp/ooo_queue.rs - TCP Out-of-Order receive ownership
// ============================================================================
//! Each TCB owns its bounded out-of-order queue. A runtime-wide permit budget
//! bounds the aggregate packet backing retained by all connections.

use super::tcb::PeerFin;
use crate::net::l4::types::{EndpointAddr, seq_before};
use crate::net::payload::RxSlotBudget;
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::manager::NetIfId;
use crate::net::runtime::transport::{tcp_runtime_in, tcp_table_in};
use arrayvec::ArrayVec;
use kernel_api::resource::net::PacketPayload;

const MAX_OOO_SEGMENTS: usize = 16;
pub(crate) const MAX_OOO_SLOTS: usize = 512;

#[derive(Debug)]
struct OooSegment {
    seq: u32,
    payload: PacketPayload,
    _permit: crate::net::payload::RxSlotReservation,
}

impl OooSegment {
    fn end_seq(&self) -> u32 {
        self.seq.wrapping_add(self.payload.total_len() as u32)
    }
}

#[derive(Debug)]
pub(in crate::net::l4::tcp) struct ConnectionOooQueue {
    segments: ArrayVec<OooSegment, MAX_OOO_SEGMENTS>,
    fin: Option<PeerFin>,
}

impl ConnectionOooQueue {
    pub(in crate::net::l4::tcp) const fn new() -> Self {
        Self {
            segments: ArrayVec::new_const(),
            fin: None,
        }
    }

    pub(super) fn fin_at(&self, seq: u32) -> Option<PeerFin> {
        self.fin.filter(|fin| fin.seq == seq)
    }

    fn insert(
        &mut self,
        seq: u32,
        data: Option<PacketPayload>,
        fin: Option<PeerFin>,
        budget: &'static RxSlotBudget,
    ) {
        let Some(data) = data else {
            if self.fin.is_none() {
                self.fin = fin.filter(|fin| fin.seq == seq);
            }
            return;
        };
        let Some(permit) = budget.reserve(&data) else {
            return;
        };

        let fragment_end = seq.wrapping_add(data.total_len() as u32);
        if self.segments.iter().any(|segment| {
            seq_before(seq, segment.end_seq()) && seq_before(segment.seq, fragment_end)
        }) {
            log::warn!(
                "[NET-TCP] overlapping OOO segment at seq {}, dropping the connection queue",
                seq
            );
            // Drop overlapping payloads and release their permits. A
            // duplicate ending at or before a queued FIN does not conflict
            // with that FIN, even when this copy carries no FIN itself.
            self.segments.clear();
            self.fin = self.fin.filter(|original| {
                !seq_before(original.seq, fragment_end)
                    && fin.is_none_or(|repeat| repeat.seq == original.seq)
            });
            return;
        }

        if self.segments.is_full() {
            let last_seq = self
                .segments
                .last()
                .map(|segment| segment.seq)
                .expect("full OOO queue has a last segment");
            if seq_before(seq, last_seq) {
                self.segments.pop();
            } else {
                return;
            }
        }

        let position = self
            .segments
            .iter()
            .position(|segment| seq_before(seq, segment.seq))
            .unwrap_or(self.segments.len());
        self.segments.insert(
            position,
            OooSegment {
                seq,
                payload: data,
                _permit: permit,
            },
        );
        if self.fin.is_none() {
            self.fin = fin.filter(|fin| fin.seq == fragment_end);
        }
    }

    fn prune_outdated(&mut self, rcv_nxt: u32) {
        let mut index = 0usize;
        // LOOP_PROOF: mode=bounded; reason=The index advances or an outdated segment is removed or trimmed to rcv_nxt once, bounding visits by twice the exclusively borrowed segment count.;
        while index < self.segments.len() {
            if !seq_before(self.segments[index].seq, rcv_nxt) {
                index += 1;
                continue;
            }
            let segment = self.segments.remove(index);
            let segment_end = segment.end_seq();
            if !seq_before(rcv_nxt, segment_end) {
                continue;
            }
            let overlap = rcv_nxt.wrapping_sub(segment.seq) as usize;
            let OooSegment {
                payload,
                _permit: mut permit,
                ..
            } = segment;
            let end = payload.total_len();
            let Ok(trimmed) = payload.try_into_range(overlap..end) else {
                continue;
            };
            permit.retain_suffix(&trimmed);
            let trimmed_end = rcv_nxt.wrapping_add(trimmed.total_len() as u32);
            if self.segments.iter().any(|queued| {
                seq_before(rcv_nxt, queued.end_seq()) && seq_before(queued.seq, trimmed_end)
            }) {
                continue;
            }
            let position = self
                .segments
                .iter()
                .position(|queued| seq_before(rcv_nxt, queued.seq))
                .unwrap_or(self.segments.len());
            self.segments.insert(
                position,
                OooSegment {
                    seq: rcv_nxt,
                    payload: trimmed,
                    _permit: permit,
                },
            );
        }
    }

    fn drain_contiguous_with<F>(
        &mut self,
        mut rcv_nxt: u32,
        mut deliver: F,
    ) -> (u32, Option<PeerFin>)
    where
        F: FnMut(u32, PacketPayload) -> (usize, Option<PacketPayload>),
    {
        self.prune_outdated(rcv_nxt);
        // LOOP_PROOF: mode=event; reason=Each full delivery removes one contiguous segment from the bounded queue, while no contiguous segment or partial delivery ends the drain.;
        loop {
            if self.fin_at(rcv_nxt).is_some() {
                break;
            }
            let Some(position) = self
                .segments
                .iter()
                .position(|segment| segment.seq == rcv_nxt)
            else {
                break;
            };
            let OooSegment {
                payload,
                _permit: mut permit,
                ..
            } = self.segments.remove(position);
            let payload_len = payload.total_len();
            let (pushed, remainder) = deliver(rcv_nxt, payload);
            let pushed = pushed.min(payload_len);
            rcv_nxt = rcv_nxt.wrapping_add(pushed as u32);
            if pushed < payload_len {
                if let Some(remainder) = remainder {
                    permit.retain_suffix(&remainder);
                    let position = self
                        .segments
                        .iter()
                        .position(|segment| seq_before(rcv_nxt, segment.seq))
                        .unwrap_or(self.segments.len());
                    self.segments.insert(
                        position,
                        OooSegment {
                            seq: rcv_nxt,
                            payload: remainder,
                            _permit: permit,
                        },
                    );
                }
                break;
            }
            drop(permit);
            self.prune_outdated(rcv_nxt);
        }

        let fin_encountered = self.fin_at(rcv_nxt);
        if fin_encountered.is_some() {
            self.clear();
        }
        (rcv_nxt, fin_encountered)
    }

    pub(in crate::net::l4::tcp) fn is_empty(&self) -> bool {
        self.segments.is_empty() && self.fin.is_none()
    }

    pub(in crate::net::l4::tcp) fn clear(&mut self) {
        self.segments.clear();
        self.fin = None;
    }
}

pub fn insert_ooo_segment(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    local: EndpointAddr,
    remote: EndpointAddr,
    seq: u32,
    data: Option<PacketPayload>,
    fin: Option<PeerFin>,
) {
    if data.is_none() && fin.is_none() {
        return;
    }
    let budget = tcp_runtime_in(runtime).ooo();
    let _ = tcp_table_in(runtime).mutate_ooo_queue(if_id, local, remote, |queue| {
        queue.insert(seq, data, fin, budget);
    });
}

pub fn drain_ooo_contiguous<F>(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    local: EndpointAddr,
    remote: EndpointAddr,
    rcv_nxt: u32,
    deliver: F,
) -> (u32, Option<PeerFin>)
where
    F: FnMut(u32, PacketPayload) -> (usize, Option<PacketPayload>),
{
    tcp_table_in(runtime)
        .mutate_ooo_queue(if_id, local, remote, |queue| {
            queue.drain_contiguous_with(rcv_nxt, deliver)
        })
        .unwrap_or((rcv_nxt, None))
}

#[inline]
pub fn has_ooo_segments(
    runtime: NetRuntimeHandle,
    if_id: NetIfId,
    local: EndpointAddr,
    remote: EndpointAddr,
) -> bool {
    tcp_table_in(runtime)
        .read_ooo_queue(if_id, local, remote, |queue| !queue.is_empty())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::l4::test_support::packet_fixture_with_data;
    use alloc::boxed::Box;

    fn payload(count: usize) -> PacketPayload {
        PacketPayload::try_from_segments(
            (0..count).map(|_| packet_fixture_with_data(b"x")).collect(),
        )
        .unwrap()
    }

    #[test]
    fn multi_packet_segments_charge_every_slot_and_release_trimmed_prefixes() {
        let budget = Box::leak(Box::new(RxSlotBudget::new(3)));
        let mut queue = ConnectionOooQueue::new();
        queue.insert(10, Some(payload(2)), None, budget);
        queue.insert(12, Some(payload(2)), None, budget);
        queue.prune_outdated(11);
        queue.insert(15, Some(payload(2)), None, budget);
        assert!(budget.reserve(&payload(1)).is_none());
        let (end, _) = queue.drain_contiguous_with(11, |_, data| (data.total_len(), None));
        assert_eq!(end, 12);
        assert!(budget.reserve(&payload(1)).is_some());
        queue.clear();
        assert!(budget.reserve(&payload(3)).is_some());
    }
}
