// ============================================================================
// kernel/src/net/l4/socket/registry.rs - L4 / ソケット / レジストリ
// ============================================================================
//! Socket registry indexed by protocol-specific lookup tables.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use core::task::{Poll, Waker};
use kernel_api::resource::net::ReceiveRetentionBudget;

use crate::net::l4::socket::Socket;
use crate::net::l4::socket::state::{SocketState, TcpSocketState};
use crate::net::l4::types::{EndpointAddr, EndpointError, SocketId, SocketResult};
use crate::net::runtime::NetRuntimeHandle;
use crate::net::runtime::manager::NetIfId;
use crate::net::types::InterfaceScope;
use crate::sync::{PoisonLock, PoisonRwLock};

const EPHEMERAL_PORT_START: u16 = 49152;
const EPHEMERAL_PORT_END: u16 = 65535;
const SOCKET_TABLE_BUCKETS: usize = 256;
const SOCKET_TABLE_CAPACITY: usize = 4096;
const PORT_TABLE_BUCKETS: usize = 256;
const UDP_BINDING_CAPACITY: usize = 2048;
const RAW_SCOPE_TABLE_BUCKETS: usize = 64;
const RAW_SCOPE_TABLE_CAPACITY: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SocketFamily {
    Ipv4,
    Ipv6,
}

impl SocketFamily {
    fn from_addr(addr: EndpointAddr) -> Self {
        if addr.is_ipv6() {
            Self::Ipv6
        } else {
            Self::Ipv4
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct PortBindingKey {
    family: SocketFamily,
    port: u16,
    scope: InterfaceScope,
}

impl PortBindingKey {
    fn new(family: SocketFamily, port: u16, scope: InterfaceScope) -> Self {
        Self {
            family,
            port,
            scope,
        }
    }
}

fn socket_family_hash(family: SocketFamily) -> u32 {
    match family {
        SocketFamily::Ipv4 => 0x9E37_79B9,
        SocketFamily::Ipv6 => 0x85EB_CA6B,
    }
}

fn scope_hash(scope: InterfaceScope) -> u32 {
    match scope {
        InterfaceScope::Any => 0xC2B2_AE35,
        InterfaceScope::Pinned(if_id) => u32::from(if_id.0).wrapping_mul(0x27D4_EB2D),
    }
}

fn mix_hash(mut value: u32) -> usize {
    value ^= value >> 16;
    value = value.wrapping_mul(0x7FEB_352D);
    value ^= value >> 15;
    value = value.wrapping_mul(0x846C_A68B);
    (value ^ (value >> 16)) as usize
}

fn scopes_conflict(lhs: InterfaceScope, rhs: InterfaceScope) -> bool {
    match (lhs, rhs) {
        (InterfaceScope::Any, _) | (_, InterfaceScope::Any) => true,
        (InterfaceScope::Pinned(a), InterfaceScope::Pinned(b)) => a == b,
    }
}

struct SocketRecordEntry {
    key: SocketId,
    record: SocketRecord,
    next: Option<usize>,
}

struct SocketRecordTable {
    buckets: [Option<usize>; SOCKET_TABLE_BUCKETS],
    entries: Vec<SocketRecordEntry>,
}

impl SocketRecordTable {
    const fn new() -> Self {
        Self {
            buckets: [None; SOCKET_TABLE_BUCKETS],
            entries: Vec::new(),
        }
    }

    fn bucket_for(socket_id: SocketId) -> usize {
        mix_hash(socket_id.raw()) & (SOCKET_TABLE_BUCKETS - 1)
    }

    fn find_index(&self, socket_id: SocketId) -> Option<usize> {
        let mut index = self.buckets[Self::bucket_for(socket_id)];
        // LOOP_PROOF: mode=condition; reason=Each bucket link points to an earlier inserted entry, so lookup visits at most the finite socket table before None.;
        while let Some(current) = index {
            let entry = &self.entries[current];
            if entry.key == socket_id {
                return Some(current);
            }
            index = entry.next;
        }
        None
    }

    fn get(&self, socket_id: SocketId) -> Option<&SocketRecord> {
        self.find_index(socket_id)
            .map(|index| &self.entries[index].record)
    }

    fn insert(&mut self, socket_id: SocketId, record: SocketRecord) -> Result<(), SocketRecord> {
        if let Some(index) = self.find_index(socket_id) {
            self.entries[index].record = record;
            return Ok(());
        }
        if self.entries.len() >= SOCKET_TABLE_CAPACITY {
            return Err(record);
        }
        let bucket = Self::bucket_for(socket_id);
        let next = self.buckets[bucket];
        self.entries.push(SocketRecordEntry {
            key: socket_id,
            record,
            next,
        });
        self.buckets[bucket] = Some(self.entries.len() - 1);
        Ok(())
    }

    fn remove(&mut self, socket_id: SocketId) -> Option<SocketRecord> {
        let index = self.find_index(socket_id)?;
        let removed = self.entries.swap_remove(index).record;
        self.rebuild_index();
        Some(removed)
    }

    fn iter(&self) -> impl Iterator<Item = (SocketId, &SocketRecord)> {
        self.entries.iter().map(|entry| (entry.key, &entry.record))
    }

    fn rebuild_index(&mut self) {
        self.buckets = [None; SOCKET_TABLE_BUCKETS];
        for index in 0..self.entries.len() {
            let bucket = Self::bucket_for(self.entries[index].key);
            self.entries[index].next = self.buckets[bucket];
            self.buckets[bucket] = Some(index);
        }
    }
}

#[derive(Clone, Copy)]
struct PortBindingEntry {
    key: PortBindingKey,
    socket_id: SocketId,
    next: Option<usize>,
}

struct PortBindingTable {
    buckets: [Option<usize>; PORT_TABLE_BUCKETS],
    entries: Vec<PortBindingEntry>,
}

impl PortBindingTable {
    const fn new() -> Self {
        Self {
            buckets: [None; PORT_TABLE_BUCKETS],
            entries: Vec::new(),
        }
    }

    fn bucket_for(key: PortBindingKey) -> usize {
        let hash = socket_family_hash(key.family)
            ^ u32::from(key.port).wrapping_mul(0x9E37_79B9)
            ^ scope_hash(key.scope);
        mix_hash(hash) & (PORT_TABLE_BUCKETS - 1)
    }

    fn find_index(&self, key: PortBindingKey) -> Option<usize> {
        let mut index = self.buckets[Self::bucket_for(key)];
        // LOOP_PROOF: mode=condition; reason=Bucket links connect each port binding once to an earlier entry, bounding traversal by the finite binding table.;
        while let Some(current) = index {
            let entry = self.entries[current];
            if entry.key == key {
                return Some(current);
            }
            index = entry.next;
        }
        None
    }

    fn get(&self, key: PortBindingKey) -> Option<SocketId> {
        self.find_index(key)
            .map(|index| self.entries[index].socket_id)
    }

    fn has_any_scope_port(&self, port: u16) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.key.port == port && matches!(entry.key.scope, InterfaceScope::Any))
    }

    fn remove_socket(&mut self, socket_id: SocketId) {
        self.entries.retain(|entry| entry.socket_id != socket_id);
        self.rebuild_index();
    }

    fn rebuild_index(&mut self) {
        self.buckets = [None; PORT_TABLE_BUCKETS];
        for index in 0..self.entries.len() {
            let bucket = Self::bucket_for(self.entries[index].key);
            self.entries[index].next = self.buckets[bucket];
            self.buckets[bucket] = Some(index);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct UdpBindingKey {
    port: u16,
    scope: InterfaceScope,
}

#[derive(Clone, Copy)]
struct UdpBinding {
    key: UdpBindingKey,
    socket_id: SocketId,
    next: Option<usize>,
}

/// One UDP bind owns both IP families. Bucket links are rebuilt from entries
/// after removal; they never carry an independent binding or capacity fact.
struct UdpBindings {
    buckets: [Option<usize>; PORT_TABLE_BUCKETS],
    entries: Vec<UdpBinding>,
}

impl UdpBindings {
    const fn new() -> Self {
        Self {
            buckets: [None; PORT_TABLE_BUCKETS],
            entries: Vec::new(),
        }
    }

    fn bucket_for(key: UdpBindingKey) -> usize {
        let hash = u32::from(key.port).wrapping_mul(0x9E37_79B9) ^ scope_hash(key.scope);
        mix_hash(hash) & (PORT_TABLE_BUCKETS - 1)
    }

    fn find(&self, key: UdpBindingKey) -> Option<SocketId> {
        let mut next = self.buckets[Self::bucket_for(key)];
        // LOOP_PROOF: mode=condition; reason=Each bucket link points to an earlier entry in the finite binding vector.;
        while let Some(index) = next {
            let entry = self.entries[index];
            if entry.key == key {
                return Some(entry.socket_id);
            }
            next = entry.next;
        }
        None
    }

    fn get(&self, port: u16, ingress_if_id: NetIfId) -> Option<SocketId> {
        self.find(UdpBindingKey {
            port,
            scope: InterfaceScope::Pinned(ingress_if_id),
        })
        .or_else(|| {
            self.find(UdpBindingKey {
                port,
                scope: InterfaceScope::Any,
            })
        })
    }

    /// All rejection and allocation failures precede publication. Inserting
    /// one record establishes the bind for both address families together.
    ///
    /// # Errors
    /// Returns PortInUse for an overlapping scope, or ResourceExhausted when
    /// the binding budget or backing storage cannot admit one record.
    fn bind(&mut self, port: u16, scope: InterfaceScope, socket_id: SocketId) -> SocketResult<()> {
        if self
            .entries
            .iter()
            .any(|entry| entry.key.port == port && scopes_conflict(entry.key.scope, scope))
        {
            return Err(EndpointError::PortInUse);
        }
        if self.entries.len() >= UDP_BINDING_CAPACITY {
            return Err(EndpointError::ResourceExhausted);
        }
        self.entries
            .try_reserve(1)
            .map_err(|_| EndpointError::ResourceExhausted)?;
        let key = UdpBindingKey { port, scope };
        let bucket = Self::bucket_for(key);
        let index = self.entries.len();
        self.entries.push(UdpBinding {
            key,
            socket_id,
            next: self.buckets[bucket],
        });
        self.buckets[bucket] = Some(index);
        Ok(())
    }

    fn has_any_scope_port(&self, port: u16) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.key.port == port && entry.key.scope == InterfaceScope::Any)
    }

    fn has_port(&self, port: u16) -> bool {
        self.entries.iter().any(|entry| entry.key.port == port)
    }

    fn remove_socket(&mut self, socket_id: SocketId) {
        self.entries.retain(|entry| entry.socket_id != socket_id);
        self.buckets = [None; PORT_TABLE_BUCKETS];
        for index in 0..self.entries.len() {
            let bucket = Self::bucket_for(self.entries[index].key);
            self.entries[index].next = self.buckets[bucket];
            self.buckets[bucket] = Some(index);
        }
    }
}

#[derive(Clone, Copy)]
struct RawScopeEntry {
    key: InterfaceScope,
    socket_id: SocketId,
    next: Option<usize>,
}

struct RawScopeTable {
    buckets: [Option<usize>; RAW_SCOPE_TABLE_BUCKETS],
    entries: Vec<RawScopeEntry>,
}

impl RawScopeTable {
    const fn new() -> Self {
        Self {
            buckets: [None; RAW_SCOPE_TABLE_BUCKETS],
            entries: Vec::new(),
        }
    }

    fn bucket_for(scope: InterfaceScope) -> usize {
        mix_hash(scope_hash(scope)) & (RAW_SCOPE_TABLE_BUCKETS - 1)
    }

    fn find_index(&self, scope: InterfaceScope) -> Option<usize> {
        let mut index = self.buckets[Self::bucket_for(scope)];
        // LOOP_PROOF: mode=condition; reason=Each raw scope entry links to an earlier entry and traversal stops at the matching scope or the end of this finite bucket.;
        while let Some(current) = index {
            let entry = self.entries[current];
            if entry.key == scope {
                return Some(current);
            }
            index = entry.next;
        }
        None
    }

    fn get(&self, scope: InterfaceScope) -> Option<SocketId> {
        self.find_index(scope)
            .map(|index| self.entries[index].socket_id)
    }

    fn insert(&mut self, scope: InterfaceScope, socket_id: SocketId) -> SocketResult<()> {
        if self.find_index(scope).is_some() {
            return Err(EndpointError::ResourceExhausted);
        }
        if self.entries.len() >= RAW_SCOPE_TABLE_CAPACITY {
            return Err(EndpointError::ResourceExhausted);
        }
        let bucket = Self::bucket_for(scope);
        let next = self.buckets[bucket];
        self.entries.push(RawScopeEntry {
            key: scope,
            socket_id,
            next,
        });
        self.buckets[bucket] = Some(self.entries.len() - 1);
        Ok(())
    }

    fn remove_socket(&mut self, socket_id: SocketId) {
        self.entries.retain(|entry| entry.socket_id != socket_id);
        self.rebuild_index();
    }

    fn rebuild_index(&mut self) {
        self.buckets = [None; RAW_SCOPE_TABLE_BUCKETS];
        for index in 0..self.entries.len() {
            let bucket = Self::bucket_for(self.entries[index].key);
            self.entries[index].next = self.buckets[bucket];
            self.buckets[bucket] = Some(index);
        }
    }
}

fn random_ephemeral_start() -> Option<u16> {
    let random_bytes = crate::net::security::tls::crypto::generate_random().ok()?;
    let random_start = u16::from_be_bytes([random_bytes[0], random_bytes[1]]);
    let range_size = EPHEMERAL_PORT_END - EPHEMERAL_PORT_START + 1;
    Some(EPHEMERAL_PORT_START + (random_start % range_size))
}

/// Selects against a stable binding view; the caller retains its read guard.
/// Selection is a candidate only, and binding still performs admission.
fn select_ephemeral_port(start_port: u16, is_bound: impl Fn(u16) -> bool) -> Option<u16> {
    let range_size = EPHEMERAL_PORT_END - EPHEMERAL_PORT_START + 1;
    for offset in 0..range_size {
        let port = EPHEMERAL_PORT_START
            + ((start_port
                .wrapping_sub(EPHEMERAL_PORT_START)
                .wrapping_add(offset))
                % range_size);
        if !is_bound(port) {
            return Some(port);
        }
    }
    None
}

fn find_socket_by_port(
    ports: &PoisonRwLock<PortBindingTable>,
    sockets: &PoisonRwLock<SocketRecordTable>,
    family: SocketFamily,
    port: u16,
    ingress_if_id: NetIfId,
) -> Option<Socket> {
    let guard = ports.read().unwrap_or_else(|e| e.into_inner());
    let socket_id = guard
        .get(PortBindingKey::new(
            family,
            port,
            InterfaceScope::Pinned(ingress_if_id),
        ))
        .or_else(|| guard.get(PortBindingKey::new(family, port, InterfaceScope::Any)))?;
    drop(guard);
    sockets
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(socket_id)
        .map(|record| Socket::from_registered(socket_id, record.runtime))
}

pub(crate) struct SocketRecord {
    runtime: NetRuntimeHandle,
    state: PoisonLock<SocketState>,
}

impl SocketRecord {
    fn new(runtime: NetRuntimeHandle, state: SocketState) -> Self {
        Self {
            runtime,
            state: PoisonLock::new(state),
        }
    }
}

pub(crate) struct SocketRegistry {
    sockets: PoisonRwLock<SocketRecordTable>,
    tcp_ports: PoisonRwLock<PortBindingTable>,
    udp_ports: PoisonRwLock<UdpBindings>,
    raw_scopes: PoisonRwLock<RawScopeTable>,
    next_socket_id: AtomicU32,
    multicast_retirements: AtomicU64,
    retention: ReceiveRetentionBudget,
}

impl SocketRegistry {
    pub(crate) fn multicast_retirements(&self) -> u64 {
        self.multicast_retirements.load(Ordering::Acquire)
    }

    fn retire_multicast(&self, state: &mut SocketState) {
        if state.clear_multicast() {
            self.multicast_retirements.fetch_add(1, Ordering::Release);
        }
    }

    pub(crate) const fn retention(&self) -> &ReceiveRetentionBudget {
        &self.retention
    }

    pub const fn new() -> Self {
        Self {
            sockets: PoisonRwLock::new(SocketRecordTable::new()),
            tcp_ports: PoisonRwLock::new(PortBindingTable::new()),
            udp_ports: PoisonRwLock::new(UdpBindings::new()),
            raw_scopes: PoisonRwLock::new(RawScopeTable::new()),
            next_socket_id: AtomicU32::new(1),
            multicast_retirements: AtomicU64::new(0),
            retention: ReceiveRetentionBudget::new(super::RX_SOCKET_RETENTION_LIMIT),
        }
    }

    pub fn allocate_tcp_ephemeral_port(&self) -> Option<u16> {
        let start = random_ephemeral_start()?;
        let ports = self
            .tcp_ports
            .read()
            .unwrap_or_else(|error| error.into_inner());
        select_ephemeral_port(start, |port| ports.has_any_scope_port(port))
    }

    pub fn allocate_udp_ephemeral_port(&self) -> Option<u16> {
        let start = random_ephemeral_start()?;
        let ports = self
            .udp_ports
            .read()
            .unwrap_or_else(|error| error.into_inner());
        select_ephemeral_port(start, |port| ports.has_any_scope_port(port))
    }

    pub fn register(&self, socket: Socket, state: SocketState) -> SocketResult<()> {
        let record = SocketRecord::new(socket.runtime(), state);
        self.sockets
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(socket.socket_id(), record)
            .map_err(|_| EndpointError::ResourceExhausted)
    }

    /// Hold the registry read guard once and acquire the listener before the
    /// child. Termination releases the child lock before editing the backlog.
    pub(super) fn publish_tcp_accept(
        &self,
        listener: SocketId,
        child: SocketId,
    ) -> SocketResult<()> {
        let sockets = self.sockets.read().unwrap_or_else(|e| e.into_inner());
        let listener_record = sockets.get(listener).ok_or(EndpointError::NotFound)?;
        let child_record = sockets.get(child).ok_or(EndpointError::NotFound)?;
        let mut listener_state = listener_record
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let child_state = child_record.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(tcp) = listener_state
            .tcp_mut()
            .filter(|tcp| tcp.state == TcpSocketState::Listening)
        else {
            return Err(EndpointError::InvalidStateTransition);
        };
        if child_state.tcp_state() != Some(TcpSocketState::AwaitingAccept { listener }) {
            return Err(EndpointError::NotConnected);
        }
        if tcp.accept_queue.len() >= tcp.accept_backlog {
            return Err(EndpointError::BufferFull);
        }
        tcp.accept_queue
            .try_reserve(1)
            .map_err(|_| EndpointError::ResourceExhausted)?;
        tcp.accept_queue.push_back(child);
        listener_state.accept_waker.request_wake();
        let wake = listener_state.accept_waker.take_requested();
        drop(child_state);
        drop(listener_state);
        drop(sockets);
        if let Some(waker) = wake {
            waker.wake();
        }
        Ok(())
    }

    pub(super) fn poll_tcp_accept(
        &self,
        listener: SocketId,
        waker: &Waker,
    ) -> Poll<SocketResult<(Socket, EndpointAddr)>> {
        let mut replacement = Some(waker.clone());
        let sockets = self.sockets.read().unwrap_or_else(|e| e.into_inner());
        let Some(listener_record) = sockets.get(listener) else {
            return Poll::Ready(Err(EndpointError::NotFound));
        };
        let mut listener_state = listener_record
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(tcp) = listener_state
            .tcp_mut()
            .filter(|tcp| tcp.state == TcpSocketState::Listening)
        else {
            return Poll::Ready(Err(EndpointError::InvalidStateTransition));
        };
        // LOOP_PROOF: mode=condition; reason=Each iteration pops an entry from the exclusively locked listener backlog or returns a connection.;
        while let Some(id) = tcp.accept_queue.pop_front() {
            let Some(record) = sockets.get(id) else {
                continue;
            };
            let mut child = record.state.lock().unwrap_or_else(|e| e.into_inner());
            if child.tcp_state() != Some(TcpSocketState::AwaitingAccept { listener }) {
                continue;
            }
            let Some(remote) = child.remote_addr else {
                return Poll::Ready(Err(EndpointError::InvalidStateTransition));
            };
            child.set_tcp_state(TcpSocketState::Connected)?;
            return Poll::Ready(Ok((Socket::from_registered(id, record.runtime), remote)));
        }
        listener_state.accept_waker.register(&mut replacement);
        Poll::Pending
    }

    pub fn unregister(&self, socket_id: SocketId) -> Option<Socket> {
        let removed = self
            .sockets
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(socket_id);
        if let Some(record) = removed.as_ref() {
            let socket = Socket::from_registered(socket_id, record.runtime);
            let mut state = record.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.is_tcp() {
                self.tcp_ports
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove_socket(socket_id);
            } else if state.is_udp() {
                self.retire_multicast(&mut state);
                self.udp_ports
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove_socket(socket_id);
            } else if state.is_raw() {
                self.raw_scopes
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove_socket(socket_id);
            }
            let grant = state.udp_mut().and_then(|udp| udp.grant.take());
            drop(state);
            drop(grant);
            return Some(socket);
        }
        None
    }

    pub fn get(&self, socket_id: SocketId) -> Option<Socket> {
        self.sockets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(socket_id)
            .map(|record| Socket::from_registered(socket_id, record.runtime))
    }

    pub fn with_socket_state<R>(
        &self,
        socket_id: SocketId,
        f: impl FnOnce(&SocketState) -> R,
    ) -> Option<R> {
        let sockets = self.sockets.read().unwrap_or_else(|e| e.into_inner());
        let record = sockets.get(socket_id)?;
        let state = record.state.lock().unwrap_or_else(|e| e.into_inner());
        Some(f(&state))
    }

    pub fn with_socket_state_mut<R>(
        &self,
        socket_id: SocketId,
        f: impl FnOnce(&mut SocketState) -> R,
    ) -> Option<R> {
        let sockets = self.sockets.read().unwrap_or_else(|e| e.into_inner());
        let record = sockets.get(socket_id)?;
        let mut state = record.state.lock().unwrap_or_else(|e| e.into_inner());
        let result = f(&mut state);
        // Close may precede unregister or fail to enqueue its cleanup command.
        let closed_waiters = if state.is_udp() && !state.is_udp_bound() {
            self.retire_multicast(&mut state);
            state.udp_mut().map(|udp| core::mem::take(&mut udp.waiters))
        } else {
            None
        };
        // Detach while serialized with poll. Executor callbacks may poll
        // again or unregister the entire socket, requiring both locks.
        let wakes = [
            state.recv_waker.take_requested(),
            state.send_waker.take_requested(),
            state.connect_waker.take_requested(),
            state.accept_waker.take_requested(),
        ];
        drop(state);
        drop(sockets);
        if let Some(waiters) = closed_waiters {
            waiters.wake();
        }
        for waker in wakes.into_iter().flatten() {
            waker.wake();
        }
        Some(result)
    }

    /// A successful bind admits one record for both IP families. Rejection
    /// preserves the previously published bindings.
    ///
    /// # Errors
    /// Returns PortInUse for an overlapping scope or ResourceExhausted when
    /// the binding budget or backing storage is unavailable.
    pub fn bind_udp_dual_stack(
        &self,
        port: u16,
        scope: InterfaceScope,
        socket_id: SocketId,
    ) -> SocketResult<()> {
        self.udp_ports
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .bind(port, scope, socket_id)
    }

    pub fn register_raw_scope(
        &self,
        scope: InterfaceScope,
        socket_id: SocketId,
    ) -> SocketResult<()> {
        let mut guard = self.raw_scopes.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(scope, socket_id)
    }

    fn find_tcp_by_port(
        &self,
        family: SocketFamily,
        port: u16,
        ingress_if_id: NetIfId,
    ) -> Option<Socket> {
        find_socket_by_port(&self.tcp_ports, &self.sockets, family, port, ingress_if_id)
    }

    pub fn find_raw_by_scope(&self, ingress_if_id: NetIfId) -> Option<Socket> {
        let socket_id = {
            let guard = self.raw_scopes.read().unwrap_or_else(|e| e.into_inner());
            guard
                .get(InterfaceScope::Pinned(ingress_if_id))
                .or_else(|| guard.get(InterfaceScope::Any))
        }?;
        self.get(socket_id)
    }

    pub fn has_udp_port(&self, port: u16) -> bool {
        self.udp_ports
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .has_port(port)
    }

    pub fn find_udp_by_port(&self, port: u16, ingress_if_id: NetIfId) -> Option<Socket> {
        let socket_id = self
            .udp_ports
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .get(port, ingress_if_id)?;
        self.get(socket_id)
    }

    pub fn for_each<F>(&self, mut f: F)
    where
        F: FnMut(Socket),
    {
        let sockets = self.sockets.read().unwrap_or_else(|e| e.into_inner());
        for (socket_id, record) in sockets.iter() {
            f(Socket::from_registered(socket_id, record.runtime));
        }
    }

    pub fn generate_socket_id(&self) -> Option<SocketId> {
        // LOOP_PROOF: mode=event; reason=The identifier CAS returns on successful reservation or numeric exhaustion, and retries only after a concurrent reservation changed the counter.;
        loop {
            let current = self.next_socket_id.load(Ordering::Relaxed);
            if current == SocketId::INVALID.raw() {
                return None;
            }
            let next = current.checked_add(1)?;
            if self
                .next_socket_id
                .compare_exchange(current, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return Some(SocketId::from_raw(current));
            }
        }
    }
}

impl Default for SocketRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod wake_tests {
    use super::*;
    use crate::net::l4::test_support::packet_fixture_with_data;
    use crate::net::runtime::context::tests::runtime_fixture;
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use kernel_api::resource::net::PacketPayload;

    struct Reenter(Socket, AtomicU32);

    impl Wake for Reenter {
        fn wake(self: Arc<Self>) {
            let registry = &self.0.runtime().context().sockets;
            // Never block the test runner if either guard regresses.
            let table = registry
                .sockets
                .try_write()
                .and_then(Result::ok)
                .expect("socket registry unlocked");
            let record = table.get(self.0.socket_id()).expect("socket registered");
            assert!(record.state.try_lock().is_ok());
            drop(table);
            assert!(self.0.with_inner(|_| ()).is_some());
            self.1.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn observer(socket: Socket) -> (Arc<Reenter>, Waker) {
        let wake = Arc::new(Reenter(socket, AtomicU32::new(0)));
        let waker = Waker::from(Arc::clone(&wake));
        (wake, waker)
    }

    #[test]
    fn tcp_end_and_accept_release_socket_and_registry_before_wake() {
        let runtime = runtime_fixture();
        let listener = Socket::new_tcp_in(runtime, TcpSocketState::Listening);
        let (wake, waker) = observer(listener);
        assert!(listener.poll_accept(&waker).is_pending());
        let local = EndpointAddr::new([192, 0, 2, 1], 80);
        let remote = EndpointAddr::new([192, 0, 2, 2], 1024);
        let child = listener
            .prepare_passive_child(local, remote, NetIfId(1))
            .unwrap();
        listener.publish_passive_child(child).unwrap();
        assert_eq!(wake.1.load(Ordering::Relaxed), 1);
        assert!(matches!(listener.poll_accept(&waker), Poll::Ready(Ok(_))));

        let (wake, waker) = observer(child);
        let mut recv = Some(waker.clone());
        let mut send = Some(waker.clone());
        let mut connect = Some(waker);
        child
            .with_inner_mut(|state| {
                state.recv_waker.register(&mut recv);
                state.send_waker.register(&mut send);
                state.connect_waker.register(&mut connect);
                state.finish_tcp_receive();
            })
            .unwrap();
        assert_eq!(wake.1.load(Ordering::Relaxed), 1);
        child
            .with_inner_mut(|state| state.end_tcp_connection(None))
            .unwrap();
        assert_eq!(wake.1.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn raw_delivery_and_udp_close_release_registry_before_wake() {
        let runtime = runtime_fixture();
        let raw = Socket::new_raw_in(runtime);
        let (wake, waker) = observer(raw);
        assert!(raw.poll_recv_raw_payload(&waker).is_pending());
        let data = PacketPayload::try_single(packet_fixture_with_data(b"raw")).unwrap();
        raw.deliver_raw_payload(NetIfId(1), data).unwrap();
        assert_eq!(wake.1.load(Ordering::Relaxed), 1);
        assert!(matches!(
            raw.poll_recv_raw_payload(&waker),
            Poll::Ready(Ok(_))
        ));

        let udp = Socket::new_udp_in(runtime);
        let (wake, waker) = observer(udp);
        let mut first = None;
        let mut second = None;
        assert!(udp.poll_recv_udp_payload(&mut first, &waker).is_pending());
        assert!(udp.poll_recv_udp_payload(&mut second, &waker).is_pending());
        udp.with_inner_mut(SocketState::mark_closed).unwrap();
        assert_eq!(wake.1.load(Ordering::Relaxed), 2);
        assert!(matches!(
            udp.poll_recv_udp_payload(&mut first, &waker),
            Poll::Ready(Err(EndpointError::NotConnected))
        ));
    }
}

#[cfg(test)]
mod udp_binding_tests {
    use super::*;

    #[test]
    fn scoped_bindings_share_a_port_without_cross_interface_lookup() {
        let mut bindings = UdpBindings::new();
        let first = SocketId::from_raw(1);
        let second = SocketId::from_raw(2);
        assert_eq!(
            bindings.bind(80, InterfaceScope::Pinned(NetIfId(1)), first),
            Ok(())
        );
        assert_eq!(
            bindings.bind(80, InterfaceScope::Pinned(NetIfId(2)), second),
            Ok(())
        );
        assert_eq!(bindings.get(80, NetIfId(1)), Some(first));
        assert_eq!(bindings.get(80, NetIfId(2)), Some(second));
        assert_eq!(bindings.get(80, NetIfId(3)), None);
        assert_eq!(
            bindings.bind(80, InterfaceScope::Any, SocketId::from_raw(3)),
            Err(EndpointError::PortInUse)
        );
        bindings.remove_socket(first);
        assert_eq!(bindings.get(80, NetIfId(1)), None);
        assert_eq!(bindings.get(80, NetIfId(2)), Some(second));
    }

    #[test]
    fn any_scope_binding_rejects_overlaps_and_is_removed_with_its_owner() {
        let mut bindings = UdpBindings::new();
        let owner = SocketId::from_raw(1);
        assert_eq!(bindings.bind(80, InterfaceScope::Any, owner), Ok(()));
        assert_eq!(
            bindings.bind(81, InterfaceScope::Pinned(NetIfId(2)), owner),
            Ok(())
        );
        assert_eq!(
            bindings.bind(
                80,
                InterfaceScope::Pinned(NetIfId(2)),
                SocketId::from_raw(2)
            ),
            Err(EndpointError::PortInUse)
        );
        assert_eq!(
            bindings.bind(80, InterfaceScope::Any, SocketId::from_raw(2)),
            Err(EndpointError::PortInUse)
        );
        assert_eq!(bindings.get(80, NetIfId(2)), Some(owner));
        bindings.remove_socket(owner);
        assert!(!bindings.has_port(80));
        assert!(!bindings.has_port(81));
        assert_eq!(
            bindings.bind(
                80,
                InterfaceScope::Pinned(NetIfId(2)),
                SocketId::from_raw(2)
            ),
            Ok(())
        );
    }

    #[test]
    fn binding_budget_rejects_without_progress_and_removal_returns_capacity() {
        let mut bindings = UdpBindings::new();
        for value in 1..=UDP_BINDING_CAPACITY {
            let port = u16::try_from(value).expect("fixture fits the port range");
            bindings
                .bind(
                    port,
                    InterfaceScope::Any,
                    SocketId::from_raw(u32::from(port)),
                )
                .expect("admit binding within budget");
        }
        assert_eq!(
            bindings.bind(60_000, InterfaceScope::Any, SocketId::from_raw(60_000)),
            Err(EndpointError::ResourceExhausted)
        );
        assert!(!bindings.has_port(60_000));
        assert_eq!(bindings.get(1, NetIfId(1)), Some(SocketId::from_raw(1)));
        bindings.remove_socket(SocketId::from_raw(1));
        assert_eq!(
            bindings.bind(60_000, InterfaceScope::Any, SocketId::from_raw(60_000)),
            Ok(())
        );
        assert_eq!(
            bindings.get(60_000, NetIfId(1)),
            Some(SocketId::from_raw(60_000))
        );
        assert_eq!(bindings.get(2, NetIfId(1)), Some(SocketId::from_raw(2)));
    }
}

pub(crate) fn find_listening_tcp_socket_in(
    runtime: NetRuntimeHandle,
    local: EndpointAddr,
    ingress_if_id: NetIfId,
) -> Option<Socket> {
    let socket = runtime.context().sockets.find_tcp_by_port(
        SocketFamily::from_addr(local),
        local.port(),
        ingress_if_id,
    )?;
    socket
        .with_inner(|inner| inner.is_tcp_listening().then_some(socket))
        .flatten()
}
