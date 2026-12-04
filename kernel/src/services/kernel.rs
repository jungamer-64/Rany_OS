use super::device_registration::{
    authorize_dma_device_for_current_subject, register_block_device_for_current_subject,
    register_netdev_port_for_current_subject, register_nvme_namespace_for_current_subject,
    unregister_block_device_for_current_subject, unregister_netdev_port_for_current_subject,
    unregister_nvme_namespace_for_current_subject,
};
use super::net::{
    endpoint_addr_from_kapi, endpoint_error_to_kapi, lookup_socket, stack_scope, tcp_error_to_kapi,
};
use super::*;
use kernel_api::abi::driver::{
    AbiBlockDeviceRegistration, AbiNetPortRegistration, AbiNvmeNamespaceRegistration,
    PackedPciLocation,
};
use kernel_api::ipc::IpcMessage;
use kernel_api::msix::MsixVectorInfo;

impl KernelServices for KernelServiceHost {
    fn read_pci_config(
        &self,
        device: PackedPciLocation,
    ) -> Result<kernel_api::pci_config::PciConfigSnapshot, kernel_api::pci_config::PciConfigReadError>
    {
        super::pci::read_config(device)
    }
    fn acquire_pci_mmio(
        &self,
        request: kernel_api::mmio::PciMmioRequest,
    ) -> Result<hal::MappedMmio, kernel_api::mmio::MmioAcquireError> {
        super::device_registration::authorize_pci_device_for_current_subject(request.device())
            .map_err(|_| kernel_api::mmio::MmioAcquireError::PermissionDenied)?;
        crate::resource_registry::mmio::acquire_native(current_subject().domain, request)
    }
    // ========================================================================
    // Task Management
    // ========================================================================

    fn spawn(
        &self,
        future: Pin<Box<dyn Future<Output = ()> + Send>>,
        options: TaskOptions,
    ) -> Result<TaskId, SpawnError> {
        super::task::spawn(future, options)
    }

    fn current_tick(&self) -> u64 {
        super::task::current_tick()
    }

    fn current_task_id(&self) -> u64 {
        super::task::current_task_id()
    }

    // ========================================================================
    // Memory Management
    // ========================================================================

    fn alloc_dma_for_device(
        &self,
        request: DmaAllocationRequest,
        device_id: PackedPciLocation,
    ) -> Result<CpuDmaLease, KapiError> {
        let caller = current_subject().domain;
        let dev_id = authorize_dma_device_for_current_subject(device_id)?;
        crate::resource_registry::dma::allocate(caller, device_id, dev_id, request).map_err(
            |error| {
                match error {
                    crate::resource_registry::dma::DmaAllocationError::MappingRejected(cause) => {
                        log::warn!("DMA admission rejected for {:?}: {:?}", device_id, cause);
                    }
                    crate::resource_registry::dma::DmaAllocationError::TranslationPending(
                        cause,
                    ) => {
                        log::error!(
                            "DMA publication retained for retirement on {:?}: {:?}",
                            device_id,
                            cause
                        );
                    }
                    _ => {}
                }
                super::dma_failure::allocation_error(error)
            },
        )
    }

    fn enable_msix(
        &self,
        device_id: PackedPciLocation,
        requested_count: u16,
    ) -> Result<alloc::vec::Vec<MsixVectorInfo>, KapiError> {
        crate::io::msix::enable_for_owner(current_subject().domain, device_id, requested_count)
    }

    fn reserve_balloon_page(
        &self,
        device: PackedPciLocation,
    ) -> Result<kernel_api::balloon::ReservedBalloonPage, kernel_api::balloon::BalloonPageError>
    {
        if device.is_null() || !device.is_canonical() {
            return Err(kernel_api::balloon::BalloonPageError::DeviceMismatch);
        }
        super::device_registration::authorize_pci_device_for_current_subject(device)
            .map_err(|_| kernel_api::balloon::BalloonPageError::NotAuthorized)?;
        crate::resource_registry::balloon::reserve(current_subject().domain, device)
    }

    fn disable_msix(&self, device_id: PackedPciLocation) -> Result<(), KapiError> {
        let owner = current_subject().domain;
        let vectors = crate::io::msix::owned_vectors(owner, device_id)?;
        crate::driver_registry::unbind_irqs_for_owner(owner, &vectors);
        crate::io::msix::disable_for_owner(owner, device_id)
    }

    fn bind_irq(&self, vector: u32, cookie: u64) -> Result<(), KapiError> {
        crate::driver_registry::bind_irq_for_current_domain(vector, cookie)
    }

    fn unbind_irq(&self, vector: u32) -> Result<(), KapiError> {
        crate::driver_registry::unbind_irq_for_current_domain(vector)
    }

    fn net_alloc_packet(
        &self,
        len: usize,
        headroom: usize,
    ) -> Result<kernel_api::resource::net::PacketRef, KapiError> {
        crate::net::payload::alloc_packet_with_headroom(len, headroom).ok_or(KapiError::OutOfMemory)
    }

    // ========================================================================
    // Logging
    // ========================================================================

    fn log(&self, message: &str) {
        log::info!("{}", message);
    }

    fn register_block_device(
        &self,
        registration: &AbiBlockDeviceRegistration,
    ) -> Result<u64, KapiError> {
        register_block_device_for_current_subject(registration)
    }

    fn unregister_block_device(&self, handle: u64) -> Result<(), KapiError> {
        unregister_block_device_for_current_subject(handle)
    }

    fn register_nvme_namespace(
        &self,
        registration: &AbiNvmeNamespaceRegistration,
    ) -> Result<u64, KapiError> {
        register_nvme_namespace_for_current_subject(registration)
    }

    fn unregister_nvme_namespace(&self, handle: u64) -> Result<(), KapiError> {
        unregister_nvme_namespace_for_current_subject(handle)
    }

    fn register_netdev_port(
        &self,
        registration: &AbiNetPortRegistration,
    ) -> Result<u64, KapiError> {
        register_netdev_port_for_current_subject(registration)
    }

    fn unregister_netdev_port(&self, handle: u64) -> Result<(), KapiError> {
        unregister_netdev_port_for_current_subject(handle)
    }

    // ========================================================================
    // Network (Connected to network stack)
    // ========================================================================

    fn net_tcp_connection_dial(
        &self,
        remote: kernel_api::resource::net::NetSocketAddr,
        scope: kernel_api::resource::net::InterfaceScope,
    ) -> Pin<Box<dyn Future<Output = KapiResult<kernel_api::resource::net::TcpConnection>> + Send>>
    {
        Box::pin(async move {
            let remote = endpoint_addr_from_kapi(remote);
            let stream = crate::net::l4::tcp::TcpConnection::dial_scoped_in(
                crate::net::runtime::default_runtime(),
                stack_scope(scope),
                remote,
            )
            .await
            .map_err(tcp_error_to_kapi)?;
            let fd = stream.into_retained_handle();
            Ok(kernel_api::resource::net::TcpConnection::from_raw_parts(
                fd.raw() as u64,
                scope,
            ))
        })
    }

    fn net_tcp_acceptor_bind(
        &self,
        local: kernel_api::resource::net::NetSocketAddr,
        scope: kernel_api::resource::net::InterfaceScope,
        backlog: u32,
    ) -> Pin<Box<dyn Future<Output = KapiResult<kernel_api::resource::net::TcpAcceptor>> + Send>>
    {
        Box::pin(async move {
            let local = endpoint_addr_from_kapi(local);
            let acceptor = crate::net::l4::tcp::TcpAcceptor::bind_scoped_in(
                crate::net::runtime::default_runtime(),
                stack_scope(scope),
                local,
                backlog,
            )
            .await
            .map_err(tcp_error_to_kapi)?;
            let fd = acceptor.into_retained_handle();
            Ok(kernel_api::resource::net::TcpAcceptor::from_raw_parts(
                fd.raw() as u64,
                scope,
            ))
        })
    }

    fn net_tcp_acceptor_next_connection(
        &self,
        listener: kernel_api::resource::net::TcpAcceptor,
    ) -> Pin<Box<dyn Future<Output = KapiResult<kernel_api::resource::net::TcpConnection>> + Send>>
    {
        let default_scope = listener.default_scope();
        Box::pin(async move {
            let fd = crate::net::l4::types::SocketId::from_raw(listener.id() as u32);
            let socket = lookup_socket(fd)?;
            let acceptor = crate::net::l4::tcp::TcpAcceptor::from_retained_socket(socket);
            let (connection, _addr) = acceptor
                .next_connection()
                .await
                .map_err(tcp_error_to_kapi)?;
            let fd = connection.into_retained_handle();
            Ok(kernel_api::resource::net::TcpConnection::from_raw_parts(
                fd.raw() as u64,
                default_scope,
            ))
        })
    }

    fn net_tcp_connection_close(
        &self,
        stream: kernel_api::resource::net::TcpConnection,
    ) -> Result<(), KapiError> {
        let socket = lookup_socket(crate::net::l4::types::SocketId::from_raw(stream.id() as u32))?;
        crate::net::l4::tcp::TcpConnection::from_retained_socket(socket).close();
        Ok(())
    }

    fn net_tcp_acceptor_close(
        &self,
        listener: kernel_api::resource::net::TcpAcceptor,
    ) -> Result<(), KapiError> {
        let socket = lookup_socket(crate::net::l4::types::SocketId::from_raw(
            listener.id() as u32
        ))?;
        // The retained handle owns the listener; reclaiming it as an owning
        // acceptor and dropping it releases the listener.
        drop(crate::net::l4::tcp::TcpAcceptor::from_socket(socket));
        Ok(())
    }

    fn net_tcp_connection_recv_payload(
        &self,
        stream: kernel_api::resource::net::TcpConnection,
    ) -> Pin<
        Box<dyn Future<Output = KapiResult<kernel_api::resource::net::TcpReceiveOutcome>> + Send>,
    > {
        Box::pin(async move {
            let fd = crate::net::l4::types::SocketId::from_raw(stream.id() as u32);
            let socket = lookup_socket(fd)?;
            let mut connection = crate::net::l4::tcp::TcpConnection::from_retained_socket(socket);
            match connection.recv_payload().await.map_err(tcp_error_to_kapi)? {
                Some(payload) => Ok(kernel_api::resource::net::TcpReceiveOutcome::Payload(
                    payload,
                )),
                None => Ok(kernel_api::resource::net::TcpReceiveOutcome::EndOfStream),
            }
        })
    }

    fn net_tcp_connection_send_payload(
        &self,
        stream: kernel_api::resource::net::TcpConnection,
        payload: kernel_api::resource::net::PacketPayload,
    ) -> Pin<Box<dyn Future<Output = Result<(), kernel_api::resource::net::PayloadSendError>> + Send>>
    {
        Box::pin(async move {
            let fd = crate::net::l4::types::SocketId::from_raw(stream.id() as u32);
            let socket = match lookup_socket(fd) {
                Ok(socket) => socket,
                Err(cause) => {
                    return Err(kernel_api::resource::net::PayloadSendError::new(
                        cause, payload,
                    ));
                }
            };
            let mut connection = crate::net::l4::tcp::TcpConnection::from_retained_socket(socket);
            connection.send_payload(payload).await.map_err(|error| {
                let (cause, payload) = error.into_parts();
                kernel_api::resource::net::PayloadSendError::new(tcp_error_to_kapi(cause), payload)
            })
        })
    }

    fn net_raw_endpoint_open(
        &self,
        scope: kernel_api::resource::net::InterfaceScope,
    ) -> Result<kernel_api::resource::net::RawEndpoint, KapiError> {
        // Security: Check for CAP_NET_RAW capability (Design Doc 8.2)
        let caller = current_subject().domain.as_u64();
        if !crate::security::capability::manager()
            .has_capability(caller, crate::security::capability::CAP_NET_RAW)
        {
            log::warn!(
                "[kernel-services][SECURITY] Domain {} tried to create a raw endpoint without CAP_NET_RAW",
                caller
            );
            return Err(KapiError::PermissionDenied);
        }

        let endpoint = crate::net::l4::raw::RawEndpoint::open_in(
            crate::net::runtime::default_runtime(),
            stack_scope(scope),
        )
        .map_err(endpoint_error_to_kapi)?;
        let fd = endpoint.into_retained_handle();

        Ok(kernel_api::resource::net::RawEndpoint::from_raw_parts(
            fd.raw() as u64,
            scope,
        ))
    }

    fn net_raw_endpoint_close(
        &self,
        endpoint: kernel_api::resource::net::RawEndpoint,
    ) -> Result<(), KapiError> {
        let fd = crate::net::l4::types::SocketId::from_raw(endpoint.id() as u32);
        let socket = lookup_socket(fd)?;
        crate::net::l4::raw::RawEndpoint::from_registered_socket(socket)
            .close()
            .map_err(endpoint_error_to_kapi)
    }

    fn net_raw_endpoint_recv_payload(
        &self,
        endpoint: kernel_api::resource::net::RawEndpoint,
    ) -> Pin<Box<dyn Future<Output = KapiResult<kernel_api::resource::net::PacketPayload>> + Send>>
    {
        // Security: Check for CAP_NET_RAW capability
        let caller = current_subject().domain.as_u64();
        if !crate::security::capability::manager()
            .has_capability(caller, crate::security::capability::CAP_NET_RAW)
        {
            log::warn!(
                "[kernel-services][SECURITY] Domain {} tried to recv raw without CAP_NET_RAW",
                caller
            );
            return Box::pin(async { Err(KapiError::PermissionDenied) });
        }

        Box::pin(async move {
            let fd = crate::net::l4::types::SocketId::from_raw(endpoint.id() as u32);
            let socket = lookup_socket(fd)?;
            let raw = crate::net::l4::raw::RawEndpoint::from_retained_socket(socket);
            raw.recv_payload()
                .await
                .map(|(payload, _if_id)| payload)
                .map_err(endpoint_error_to_kapi)
        })
    }

    fn net_raw_endpoint_send_payload(
        &self,
        endpoint: kernel_api::resource::net::RawEndpoint,
        payload: kernel_api::resource::net::PacketPayload,
    ) -> Pin<Box<dyn Future<Output = Result<(), kernel_api::resource::net::PayloadSendError>> + Send>>
    {
        // Security: Check for CAP_NET_RAW capability
        let caller = current_subject().domain.as_u64();
        if !crate::security::capability::manager()
            .has_capability(caller, crate::security::capability::CAP_NET_RAW)
        {
            log::warn!(
                "[kernel-services][SECURITY] Domain {} tried to send raw without CAP_NET_RAW",
                caller
            );
            return Box::pin(async move {
                Err(kernel_api::resource::net::PayloadSendError::new(
                    KapiError::PermissionDenied,
                    payload,
                ))
            });
        }

        Box::pin(async move {
            let resolved_scope = endpoint.default_scope();
            let fd = crate::net::l4::types::SocketId::from_raw(endpoint.id() as u32);
            let socket = match lookup_socket(fd) {
                Ok(socket) => socket,
                Err(cause) => {
                    return Err(kernel_api::resource::net::PayloadSendError::new(
                        cause, payload,
                    ));
                }
            };
            let raw = crate::net::l4::raw::RawEndpoint::from_retained_socket(socket);
            raw.set_scope(stack_scope(resolved_scope));
            raw.send_payload(payload).await.map_err(|error| {
                let (cause, payload) = error.into_parts();
                kernel_api::resource::net::PayloadSendError::new(
                    endpoint_error_to_kapi(cause),
                    payload,
                )
            })
        })
    }

    // ========================================================================
    // Filesystem (Connected to memfs)
    // ========================================================================

    fn fs_open_with_token<'a>(
        &'a self,
        path: &'a str,
        mode: OpenMode,
        token: Option<u64>,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<FileHandle, kernel_api::resource::fs::FsMutationError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(super::fs::open_with_token(path, mode, token))
    }

    fn fs_close(&self, handle: FileHandle) -> Result<(), KapiError> {
        super::fs::close(handle)
    }

    fn nvme_open_direct_with_token(
        &self,
        device_id: u64,
        start_block: u64,
        block_count: u64,
        token: Option<u64>,
    ) -> Result<DirectBlockHandle, KapiError> {
        super::storage::open_direct_with_token(device_id, start_block, block_count, token)
    }

    fn nvme_close_direct(&self, handle: DirectBlockHandle) -> Result<(), KapiError> {
        super::storage::close_direct(handle)
    }

    fn nvme_read_blocks_dma(
        &self,
        handle: DirectBlockHandle,
        block_offset: u64,
        buffer: CpuDmaLease,
    ) -> Pin<Box<dyn Future<Output = kernel_api::service::storage::BlockTransferOutcome> + Send>>
    {
        super::storage::read_blocks_dma(handle, block_offset, buffer)
    }

    fn nvme_write_blocks_dma(
        &self,
        handle: DirectBlockHandle,
        block_offset: u64,
        buffer: CpuDmaLease,
    ) -> Pin<Box<dyn Future<Output = kernel_api::service::storage::BlockTransferOutcome> + Send>>
    {
        super::storage::write_blocks_dma(handle, block_offset, buffer)
    }

    fn nvme_flush_direct(
        &self,
        handle: DirectBlockHandle,
    ) -> Pin<Box<dyn Future<Output = KapiResult<()>> + Send>> {
        super::storage::flush_direct(handle)
    }

    fn nvme_discard_direct(
        &self,
        handle: DirectBlockHandle,
        block_offset: u64,
        block_count: u64,
    ) -> Pin<Box<dyn Future<Output = KapiResult<()>> + Send>> {
        super::storage::discard_direct(handle, block_offset, block_count)
    }

    fn nvme_block_size(&self, device_id: u64) -> Option<u64> {
        super::storage::block_size(device_id)
    }

    fn nvme_sgl_max_entries(&self, device_id: u64) -> Option<usize> {
        super::storage::sgl_max_entries(device_id)
    }

    fn ipc_create_channel(
        &self,
        receiver: kernel_api::ipc::DomainId,
    ) -> Result<(ChannelHandle, ChannelHandle), KapiError> {
        super::ipc::create_channel(receiver)
    }

    fn ipc_close(&self, channel: ChannelHandle) -> Result<(), KapiError> {
        super::ipc::close(channel)
    }

    fn ipc_current_domain(&self) -> kernel_api::ipc::DomainId {
        super::ipc::current_domain()
    }

    unsafe fn exchange_create(
        &self,
        init: &mut kernel_api::ipc::ExchangeInit,
    ) -> Result<core::num::NonZeroU64, KapiError> {
        // SAFETY: the calling API binds the typed initializer and destructor.
        unsafe { super::ipc::exchange_create(init) }
    }

    unsafe fn exchange_visit(
        &self,
        id: core::num::NonZeroU64,
        visit: &mut kernel_api::ipc::ExchangeVisit,
    ) -> Result<(), KapiError> {
        // SAFETY: the caller retains the visitor context for the synchronous visit.
        unsafe { super::ipc::exchange_visit(id, visit) }
    }

    unsafe fn exchange_release(&self, id: core::num::NonZeroU64) {
        super::ipc::exchange_release(id);
    }

    fn ipc_send(&self, channel: ChannelHandle, message: IpcMessage) -> Result<(), KapiError> {
        super::ipc::send(channel, message)
    }

    fn ipc_recv(&self, channel: ChannelHandle) -> Result<IpcMessage, KapiError> {
        super::ipc::recv(channel)
    }

    fn time_service(&self) -> Option<&dyn kernel_api::service::time::TimeService> {
        super::providers::time_service()
    }

    fn platform_acpi(&self) -> Option<&dyn kernel_api::service::platform::AcpiServices> {
        super::providers::acpi_service()
    }

    fn platform_pci(&self) -> Option<&dyn kernel_api::service::platform::PciServices> {
        super::providers::pci_service()
    }

    fn platform_apic(&self) -> Option<&dyn kernel_api::service::platform::ApicServices> {
        super::providers::apic_service()
    }

    fn storage(&self) -> Option<&dyn kernel_api::service::storage::StorageServices> {
        super::providers::storage_service()
    }

    fn netdev(&self) -> Option<&dyn kernel_api::service::netdev::NetDeviceServices> {
        super::providers::netdev_service()
    }

    fn input(&self) -> Option<&dyn kernel_api::service::input::InputServices> {
        super::providers::input_service()
    }

    fn serial(&self) -> Option<&dyn kernel_api::service::serial::SerialServices> {
        super::providers::serial_service()
    }
}

#[cfg(test)]
mod dma_tests {
    use super::*;
    use crate::domain::DomainId;
    use crate::services::device_registration::authorize_pci_locator_for_domain;

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn authorize_pci_locator_allows_kernel_domain() {
        let locator = PackedPciLocation::new(0, 0, 1, 0);
        assert!(authorize_pci_locator_for_domain(DomainId::KERNEL, locator, None).is_ok());
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn authorize_pci_locator_rejects_missing_driver_binding() {
        let locator = PackedPciLocation::new(0, 0, 2, 0);
        let err = authorize_pci_locator_for_domain(DomainId::new(800), locator, None).unwrap_err();
        assert!(matches!(err, KapiError::PermissionDenied));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn authorize_pci_locator_rejects_mismatched_driver_binding() {
        let bound = PackedPciLocation::new(0, 0, 3, 0);
        let requested = PackedPciLocation::new(0, 0, 4, 0);
        let err = authorize_pci_locator_for_domain(DomainId::new(801), requested, Some(bound))
            .unwrap_err();
        assert!(matches!(err, KapiError::PermissionDenied));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn authorize_pci_locator_accepts_matching_driver_binding() {
        let locator = PackedPciLocation::new(0, 0, 5, 0);
        assert!(
            authorize_pci_locator_for_domain(DomainId::new(802), locator, Some(locator)).is_ok()
        );
    }
}
