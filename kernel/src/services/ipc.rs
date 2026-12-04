use super::*;

pub(super) fn create_channel(
    receiver: kernel_api::ipc::DomainId,
) -> Result<(ChannelHandle, ChannelHandle), KapiError> {
    let sender = current_subject().domain;
    crate::resource_registry::ipc::create_channel(
        sender,
        crate::domain::DomainId::new(receiver.as_u64()),
    )
}

pub(super) fn close(channel: ChannelHandle) -> Result<(), KapiError> {
    let caller = current_subject().domain.as_u64();
    crate::resource_registry::ipc::unregister_channel_owned(channel.id(), caller)
}

pub(super) fn current_domain() -> kernel_api::ipc::DomainId {
    kernel_api::ipc::DomainId::new(current_subject().domain.as_u64())
}

pub(super) unsafe fn exchange_create(
    init: &mut kernel_api::ipc::ExchangeInit,
) -> Result<core::num::NonZeroU64, KapiError> {
    // SAFETY: the typed caller binds the initialization and destruction contract.
    unsafe { crate::resource_registry::ipc::exchange::create(current_subject().domain, init) }
}

pub(super) unsafe fn exchange_visit(
    id: core::num::NonZeroU64,
    visit: &mut kernel_api::ipc::ExchangeVisit,
) -> Result<(), KapiError> {
    // SAFETY: the caller retains the visitor context for the synchronous visit.
    unsafe { crate::resource_registry::ipc::exchange::visit(id, current_subject().domain, visit) }
}

pub(super) fn exchange_release(id: core::num::NonZeroU64) {
    crate::resource_registry::ipc::exchange::release(id);
}

pub(super) fn send(
    channel: ChannelHandle,
    message: kernel_api::ipc::IpcMessage,
) -> Result<(), KapiError> {
    let caller = current_subject().domain.as_u64();
    crate::resource_registry::ipc::send(channel, caller, message)
}

pub(super) fn recv(channel: ChannelHandle) -> Result<kernel_api::ipc::IpcMessage, KapiError> {
    let caller = current_subject().domain.as_u64();
    crate::resource_registry::ipc::recv(channel, caller)
}
