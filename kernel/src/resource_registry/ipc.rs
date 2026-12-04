use alloc::collections::VecDeque;
use alloc::vec::Vec;

use kernel_api::error::KapiError;
use kernel_api::ipc::{ChannelHandle, IpcMessage};

use crate::domain::DomainId;
use crate::sync::PoisonLock;

pub(crate) mod exchange;

struct Channel {
    id: u64,
    sender: Option<DomainId>,
    receiver: Option<DomainId>,
    queue: VecDeque<IpcMessage>,
}

struct Channels {
    next: u64,
    active: Vec<Channel>,
}

static CHANNELS: PoisonLock<Channels> = PoisonLock::new(Channels {
    next: 1,
    active: Vec::new(),
});

impl Channels {
    fn index(&self, handle: u64) -> Result<usize, KapiError> {
        self.active
            .binary_search_by_key(&(handle >> 1), |channel| channel.id)
            .map_err(|_| KapiError::InvalidHandle)
    }

    fn endpoint(
        &mut self,
        handle: u64,
        caller: DomainId,
        receiver: bool,
    ) -> Result<&mut Channel, KapiError> {
        let index = self.index(handle)?;
        let channel = &mut self.active[index];
        if (handle & 1 != 0) != receiver {
            return Err(KapiError::PermissionDenied);
        }
        let owner = if receiver {
            channel.receiver
        } else {
            channel.sender
        };
        match owner {
            Some(owner) if owner == caller => Ok(channel),
            Some(_) => Err(KapiError::PermissionDenied),
            None => Err(KapiError::InvalidHandle),
        }
    }

    fn close(&mut self, handle: u64, caller: DomainId) -> Result<VecDeque<IpcMessage>, KapiError> {
        let index = self.index(handle)?;
        let receiver = handle & 1 != 0;
        let channel = self.endpoint(handle, caller, receiver)?;
        let drained = if receiver {
            channel.receiver = None;
            core::mem::take(&mut channel.queue)
        } else {
            channel.sender = None;
            VecDeque::new()
        };
        if channel.sender.is_none() && channel.receiver.is_none() {
            self.active.remove(index);
        }
        Ok(drained)
    }
}

pub(crate) fn create_channel(
    sender: DomainId,
    receiver: DomainId,
) -> Result<(ChannelHandle, ChannelHandle), KapiError> {
    if !crate::domain::get_domain_state(sender).is_some_and(|state| state.is_runnable()) {
        return Err(KapiError::PermissionDenied);
    }
    let mut channels = CHANNELS.lock().unwrap_or_else(|error| error.into_inner());
    let id = channels.next;
    let Some(next) = id.checked_add(1).filter(|_| id <= u64::MAX >> 1) else {
        return Err(KapiError::ResourceExhausted);
    };
    channels
        .active
        .try_reserve(1)
        .map_err(|_| KapiError::OutOfMemory)?;
    // Receiver publication is allocation-free while termination is excluded.
    crate::domain::registry::with_resource_admission(
        receiver,
        channels,
        |admission, mut channels| {
            channels.next = next;
            channels.active.push(Channel {
                id,
                sender: Some(sender),
                receiver: Some(admission.domain()),
                queue: VecDeque::new(),
            });
            (
                ChannelHandle::new(id << 1),
                ChannelHandle::new((id << 1) | 1),
            )
        },
    )
    .map_err(|_| KapiError::PermissionDenied)
}

pub(crate) fn unregister_channel_owned(id: u64, caller: u64) -> Result<(), KapiError> {
    let drained = CHANNELS
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .close(id, DomainId::new(caller))?;
    // Payload destruction may call kernel services.
    drop(drained);
    Ok(())
}

pub(crate) fn send(
    handle: ChannelHandle,
    caller: u64,
    message: IpcMessage,
) -> Result<(), KapiError> {
    let caller = DomainId::new(caller);
    let mut channels = CHANNELS.lock().unwrap_or_else(|error| error.into_inner());
    let channel = channels.endpoint(handle.id(), caller, false)?;
    if channel.receiver.is_none() {
        return Err(KapiError::NotFound);
    }
    channel
        .queue
        .try_reserve(1)
        .map_err(|_| KapiError::OutOfMemory)?;
    exchange::enqueue(message.id(), caller)?;
    channel.queue.push_back(message);
    Ok(())
}

pub(crate) fn recv(handle: ChannelHandle, caller: u64) -> Result<IpcMessage, KapiError> {
    let caller = DomainId::new(caller);
    let mut channels = CHANNELS.lock().unwrap_or_else(|error| error.into_inner());
    let channel = channels.endpoint(handle.id(), caller, true)?;
    let Some(message) = channel.queue.front() else {
        return Err(if channel.sender.is_none() {
            KapiError::NotFound
        } else {
            KapiError::ResourceExhausted
        });
    };
    exchange::dequeue(message.id(), caller)?;
    channel.queue.pop_front().ok_or(KapiError::IoError)
}

pub(crate) fn cleanup_owner(owner: u64) -> usize {
    let domain = DomainId::new(owner);
    let mut done = 0;
    // LOOP_PROOF: mode=condition; reason=Each iteration removes an endpoint of a quiesced domain. Resource admission rejects new endpoints for it.;
    while let Some(drained) = {
        let mut channels = CHANNELS.lock().unwrap_or_else(|error| error.into_inner());
        let next = channels.active.iter().find_map(|channel| {
            if channel.sender == Some(domain) {
                Some(channel.id << 1)
            } else if channel.receiver == Some(domain) {
                Some((channel.id << 1) | 1)
            } else {
                None
            }
        });
        next.map(|next| {
            channels
                .close(next, domain)
                .expect("selected endpoint belongs to the quiesced domain")
        })
    } {
        drop(drained);
        done += 1;
    }
    done
}
