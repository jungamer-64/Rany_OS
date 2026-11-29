use alloc::collections::{BTreeMap, VecDeque};
use core::sync::atomic::{AtomicU64, Ordering};

use kernel_api::error::KapiError;
use kernel_api::ipc::{ChannelHandle, DomainId, IpcMessage};

use crate::sync::PoisonLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChannelRole {
    Sender,
    Receiver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChannelEntry {
    channel_id: u64,
    role: ChannelRole,
    owner: u64,
}

struct ChannelState {
    queue: VecDeque<IpcMessage>,
    sender_count: usize,
    receiver_count: usize,
}

impl ChannelState {
    fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            sender_count: 0,
            receiver_count: 0,
        }
    }
}

struct ChannelRegistry {
    handles: PoisonLock<BTreeMap<u64, ChannelEntry>>,
    channels: PoisonLock<BTreeMap<u64, ChannelState>>,
    next_id: AtomicU64,
    next_channel_id: AtomicU64,
}

impl ChannelRegistry {
    const fn new() -> Self {
        Self {
            handles: PoisonLock::new(BTreeMap::new()),
            channels: PoisonLock::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
            next_channel_id: AtomicU64::new(1),
        }
    }

    fn create_channel(&self, owner: u64) -> (u64, u64) {
        let channel_id = self.next_channel_id.fetch_add(1, Ordering::Relaxed);
        self.channels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(channel_id, ChannelState::new());
        let sender = self.register_endpoint(ChannelEntry {
            channel_id,
            role: ChannelRole::Sender,
            owner,
        });
        let receiver = self.register_endpoint(ChannelEntry {
            channel_id,
            role: ChannelRole::Receiver,
            owner,
        });
        (sender, receiver)
    }

    fn register_endpoint(&self, entry: ChannelEntry) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, entry);
        if let Some(channel) = self
            .channels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&entry.channel_id)
        {
            match entry.role {
                ChannelRole::Sender => channel.sender_count += 1,
                ChannelRole::Receiver => channel.receiver_count += 1,
            }
        }
        id
    }

    fn entry(&self, id: u64) -> Option<ChannelEntry> {
        self.handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .copied()
    }

    fn entry_for_caller(&self, id: u64, caller: u64) -> Result<ChannelEntry, KapiError> {
        let entry = self.entry(id).ok_or(KapiError::InvalidHandle)?;
        if entry.owner != caller {
            return Err(KapiError::PermissionDenied);
        }
        Ok(entry)
    }

    fn unregister(&self, id: u64) -> Option<ChannelEntry> {
        let entry = self
            .handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id)?;

        let mut drained = VecDeque::new();
        {
            let mut channels = self.channels.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(channel) = channels.get_mut(&entry.channel_id) {
                match entry.role {
                    ChannelRole::Sender => {
                        channel.sender_count = channel.sender_count.saturating_sub(1)
                    }
                    ChannelRole::Receiver => {
                        channel.receiver_count = channel.receiver_count.saturating_sub(1);
                        if channel.receiver_count == 0 {
                            core::mem::swap(&mut drained, &mut channel.queue);
                        }
                    }
                }

                if channel.sender_count == 0
                    && channel.receiver_count == 0
                    && let Some(mut removed) = channels.remove(&entry.channel_id)
                {
                    drained.append(&mut removed.queue);
                }
            }
        }

        drop(drained);

        Some(entry)
    }

    fn send(
        &self,
        handle: ChannelHandle,
        caller: u64,
        mut message: IpcMessage,
    ) -> Result<(), KapiError> {
        let mut channel_states = self.channels.lock().unwrap_or_else(|e| e.into_inner());
        let entry = self.entry_for_caller(handle.id(), caller)?;
        if entry.role != ChannelRole::Sender || message.owner().as_u64() != caller {
            return Err(KapiError::PermissionDenied);
        }
        let channel = channel_states
            .get_mut(&entry.channel_id)
            .ok_or(KapiError::InvalidHandle)?;
        if channel.receiver_count == 0 {
            return Err(KapiError::NotFound);
        }
        channel
            .queue
            .try_reserve(1)
            .map_err(|_| KapiError::OutOfMemory)?;
        // Transfer only once publication is infallible. On rejection the
        // unchanged argument is dropped after the registry lock is released.
        message.transfer_to(DomainId::KERNEL)?;
        channel.queue.push_back(message);
        Ok(())
    }

    fn recv(&self, handle: ChannelHandle, caller: u64) -> Result<IpcMessage, KapiError> {
        let mut channel_states = self.channels.lock().unwrap_or_else(|e| e.into_inner());
        let entry = self.entry_for_caller(handle.id(), caller)?;
        if entry.role != ChannelRole::Receiver {
            return Err(KapiError::PermissionDenied);
        }
        let channel = channel_states
            .get_mut(&entry.channel_id)
            .ok_or(KapiError::InvalidHandle)?;
        let Some(message) = channel.queue.front_mut() else {
            return Err(if channel.sender_count == 0 {
                KapiError::NotFound
            } else {
                KapiError::ResourceExhausted
            });
        };
        // Failed transfer leaves the message queued for receive or cleanup.
        message.transfer_to(DomainId::new(caller))?;
        channel.queue.pop_front().ok_or(KapiError::IoError)
    }

    fn unregister_owned(&self, id: u64, caller: u64) -> Result<(), KapiError> {
        self.entry_for_caller(id, caller)?;
        self.unregister(id).ok_or(KapiError::InvalidHandle)?;
        Ok(())
    }
}

static CHANNEL_REGISTRY: ChannelRegistry = ChannelRegistry::new();

pub(crate) fn create_channel(owner: u64) -> (u64, u64) {
    CHANNEL_REGISTRY.create_channel(owner)
}

pub(crate) fn unregister_channel_owned(id: u64, caller: u64) -> Result<(), KapiError> {
    CHANNEL_REGISTRY.unregister_owned(id, caller)
}

pub(crate) fn send(
    handle: ChannelHandle,
    caller: u64,
    message: IpcMessage,
) -> Result<(), KapiError> {
    CHANNEL_REGISTRY.send(handle, caller, message)
}

pub(crate) fn recv(handle: ChannelHandle, caller: u64) -> Result<IpcMessage, KapiError> {
    CHANNEL_REGISTRY.recv(handle, caller)
}

pub(crate) fn cleanup_owner(owner: u64) -> usize {
    let ids: alloc::vec::Vec<u64> = CHANNEL_REGISTRY
        .handles
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter_map(|(id, entry)| (entry.owner == owner).then_some(*id))
        .collect();

    for id in &ids {
        let _ = CHANNEL_REGISTRY.unregister(*id);
    }

    ids.len()
}
