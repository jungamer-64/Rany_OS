use super::tx::{self, NetPortTx};
use super::*;
use crate::net::runtime::NetRuntimeHandle;
use alloc::task::Wake;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use core::task::Waker;
use kernel_api::resource::net::{PacketByteCount, PacketPayload, PacketRef};
use kernel_api::service::netdev::NetRxMeta;

struct WakeCounter(AtomicUsize);

impl Wake for WakeCounter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

struct ModerationFixture {
    handled: AtomicUsize,
    masks: AtomicUsize,
    rearms: AtomicUsize,
    fail_rearm: AtomicBool,
    masked_completion: AtomicBool,
    rearm_completion: AtomicBool,
}

impl ModerationFixture {
    fn new() -> Self {
        Self {
            handled: AtomicUsize::new(0),
            masks: AtomicUsize::new(0),
            rearms: AtomicUsize::new(0),
            fail_rearm: AtomicBool::new(true),
            masked_completion: AtomicBool::new(false),
            rearm_completion: AtomicBool::new(false),
        }
    }
}

struct FakeDriverState {
    moderation: Option<ModerationFixture>,
    bind_calls: AtomicUsize,
    last_if_id: AtomicU16,
    last_event_queue: AtomicU16,
    poll_calls: AtomicUsize,
    stop_calls: AtomicUsize,
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
    initialized: AtomicBool,
    runtime: PoisonLock<Option<NetPortRuntimeHandle>>,
}

impl FakeDriverState {
    const fn new() -> Self {
        Self {
            moderation: None,
            bind_calls: AtomicUsize::new(0),
            last_if_id: AtomicU16::new(0),
            last_event_queue: AtomicU16::new(u16::MAX),
            poll_calls: AtomicUsize::new(0),
            stop_calls: AtomicUsize::new(0),
            tx_packets: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            initialized: AtomicBool::new(false),
            runtime: PoisonLock::new(None),
        }
    }

    fn set_stats(&self, tx_packets: u64, rx_packets: u64, initialized: bool) {
        self.tx_packets.store(tx_packets, Ordering::Release);
        self.rx_packets.store(rx_packets, Ordering::Release);
        self.initialized.store(initialized, Ordering::Release);
    }

    fn update_link(&self, up: bool) -> Result<(), &'static str> {
        let runtime = self
            .runtime
            .lock()
            .map_err(|_| "fake runtime lock poisoned")?
            .ok_or("fake runtime not installed")?;
        runtime.update_link(up)
    }

    fn submit_rx(&self, packet: PacketRef, meta: NetRxMeta) -> Result<(), &'static str> {
        let runtime = self
            .runtime
            .lock()
            .map_err(|_| "fake runtime lock poisoned")?
            .ok_or("fake runtime not installed")?;
        let buffer = runtime
            .lease_rx_buffer()
            .ok_or("fake driver could not lease RX storage")?;
        let region = buffer.writable_region();
        if packet.len() > region.len().get() {
            return Err("fake RX packet exceeds writable DMA region");
        }
        // SAFETY: the RX lease grants exclusive write access to the
        // advertised region until completion consumes it.
        unsafe {
            core::ptr::copy_nonoverlapping(
                packet.data().as_ptr(),
                region.cpu_ptr().cast_mut(),
                packet.len(),
            );
        }
        // SAFETY: the synchronous emulated device write above has finished.
        let received =
            unsafe { buffer.complete(meta) }.map_err(|_| "fake RX completion layout is invalid")?;
        runtime.submit_rx(received).map_err(|cause| cause.as_str())
    }
}

struct FakeDriver {
    state: Arc<FakeDriverState>,
    driver_name: &'static str,
    start_error: Option<&'static str>,
    stop_error: Option<kernel_api::error::KapiError>,
}

impl FakeDriver {
    const fn new(state: Arc<FakeDriverState>) -> Self {
        Self {
            state,
            driver_name: "fake",
            start_error: None,
            stop_error: None,
        }
    }

    const fn with_start_error(
        state: Arc<FakeDriverState>,
        driver_name: &'static str,
        start_error: &'static str,
    ) -> Self {
        Self {
            state,
            driver_name,
            start_error: Some(start_error),
            stop_error: None,
        }
    }

    const fn with_stop_error(
        state: Arc<FakeDriverState>,
        driver_name: &'static str,
        stop_error: kernel_api::error::KapiError,
    ) -> Self {
        Self {
            state,
            driver_name,
            start_error: None,
            stop_error: Some(stop_error),
        }
    }
}

fn fake_driver() -> (Arc<FakeDriverState>, Box<dyn NetDevicePort>) {
    let state = Arc::new(FakeDriverState::new());
    (Arc::clone(&state), Box::new(FakeDriver::new(state)))
}

fn fake_driver_with_start_error(
    driver_name: &'static str,
    start_error: &'static str,
) -> (Arc<FakeDriverState>, Box<dyn NetDevicePort>) {
    let state = Arc::new(FakeDriverState::new());
    (
        Arc::clone(&state),
        Box::new(FakeDriver::with_start_error(
            state,
            driver_name,
            start_error,
        )),
    )
}

fn fake_driver_with_stop_error(
    driver_name: &'static str,
    stop_error: kernel_api::error::KapiError,
) -> (Arc<FakeDriverState>, Box<dyn NetDevicePort>) {
    let state = Arc::new(FakeDriverState::new());
    (
        Arc::clone(&state),
        Box::new(FakeDriver::with_stop_error(state, driver_name, stop_error)),
    )
}

// SAFETY: this fixture performs no hardware access and holds no DMA authority after rejection or completion.
unsafe impl NetDevicePort for FakeDriver {
    fn info(&self) -> NetDeviceInfo {
        NetDeviceInfo {
            port_id: NetPortId::new(0x9009),
            if_id: None,
            driver_name: self.driver_name,
            queue_pairs: 1,
            max_tx_segments: core::num::NonZeroU16::new(8).expect("fake segment limit is non-zero"),
            mtu: stack::MTU as u32,
            mac: MacAddress::from_octets(0, 1, 2, 3, 4, 5),
            flags: NETDEV_FLAG_HEALTHY
                | self
                    .state
                    .moderation
                    .as_ref()
                    .map_or(0, |_| NETDEV_FLAG_INTERRUPT_MODERATION),
        }
    }

    fn start(&self, runtime: NetPortRuntimeHandle) -> Result<(), &'static str> {
        if let Some(error) = self.start_error {
            Err(error)
        } else {
            *self
                .state
                .runtime
                .lock()
                .map_err(|_| "fake runtime lock poisoned")? = Some(runtime);
            Ok(())
        }
    }

    fn bind(&self, if_id: u16) -> Result<(), &'static str> {
        self.state.bind_calls.fetch_add(1, Ordering::Relaxed);
        self.state.last_if_id.store(if_id, Ordering::Release);
        Ok(())
    }

    fn submit_tx_chain(
        &self,
        _submission: TxPacketSubmission<'_>,
        _meta: NetTxMeta,
    ) -> Result<(), &'static str> {
        Ok(())
    }

    fn set_interrupts_enabled(&self, enabled: bool) -> Result<(), &'static str> {
        if let Some(moderation) = &self.state.moderation {
            if enabled {
                moderation.rearms.fetch_add(1, Ordering::Relaxed);
                if moderation.fail_rearm.swap(false, Ordering::Relaxed) {
                    return Err("test interrupt rearm failed");
                }
                moderation.rearm_completion.store(true, Ordering::Relaxed);
            } else {
                moderation.masks.fetch_add(1, Ordering::Relaxed);
                moderation.masked_completion.store(true, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    fn poll(&self, if_id: u16) -> Result<(), &'static str> {
        self.state.last_if_id.store(if_id, Ordering::Release);
        self.state.poll_calls.fetch_add(1, Ordering::Relaxed);
        if let Some(moderation) = &self.state.moderation
            && (moderation.masked_completion.swap(false, Ordering::Relaxed)
                || moderation.rearm_completion.swap(false, Ordering::Relaxed))
        {
            self.state.rx_packets.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    fn handle_event(&self, if_id: u16, event: NetDriverEvent) -> Result<(), &'static str> {
        self.state.last_if_id.store(if_id, Ordering::Release);
        if let Some(moderation) = &self.state.moderation {
            moderation.handled.fetch_add(1, Ordering::Release);
        }
        if let NetDriverEvent::QueueWake { queue_index } = event {
            self.state
                .last_event_queue
                .store(queue_index, Ordering::Release);
        }
        Ok(())
    }

    fn stats(&self) -> NetPortStats {
        NetPortStats {
            tx_packets: self.state.tx_packets.load(Ordering::Acquire),
            rx_packets: self.state.rx_packets.load(Ordering::Acquire),
            tx_errors: 0,
            rx_errors: 0,
            initialized: self.state.initialized.load(Ordering::Acquire),
        }
    }

    fn stop(&self) -> kernel_api::error::KapiResult<()> {
        let stop_index = self.state.stop_calls.fetch_add(1, Ordering::Relaxed);
        match (self.stop_error, stop_index) {
            (Some(error), 0) => Err(error),
            _ => Ok(()),
        }
    }
}

fn test_port_id(index: u16) -> NetPortId {
    NetPortId::new(0x9000 + u64::from(index))
}

fn register_test_port(
    runtime: NetRuntimeHandle,
    index: u16,
    driver: Box<dyn NetDevicePort>,
    primary_policy: PrimaryPortPolicy,
) -> Result<NetIfId, NetPortRegistrationError> {
    // The panic reporter cannot format the dynamic error embedded by expect().
    try_register_test_port(runtime, index, driver, primary_policy).inspect_err(|error| {
        log::error!(
            "[kernel-test] register_port index={index} policy={primary_policy:?} error={error:?}"
        );
    })
}

fn try_register_test_port(
    runtime: NetRuntimeHandle,
    index: u16,
    driver: Box<dyn NetDevicePort>,
    primary_policy: PrimaryPortPolicy,
) -> Result<NetIfId, NetPortRegistrationError> {
    let info = NetDeviceInfo {
        port_id: test_port_id(index),
        driver_name: "fake",
        queue_pairs: 1,
        mtu: stack::MTU as u32,
        mac: MacAddress::from_octets(0, 1, 2, 3, 4, index as u8),
        flags: NETDEV_FLAG_HEALTHY | NETDEV_FLAG_ADMIN_UP | NETDEV_FLAG_LINK_UP,
        ..NetDeviceInfo::default()
    };
    register_port_in(
        runtime,
        NetPortRegistration::new(info, driver, primary_policy),
    )
}

fn unregister_test_port(runtime: NetRuntimeHandle, if_id: NetIfId) -> bool {
    unregister_port_in(runtime, if_id).expect("fake driver quiesces during stop")
}

struct PacketFixtureBytes(core::cell::UnsafeCell<Box<[u8]>>);
// SAFETY: this storage provides no access independently of packet windows.
// Descriptor and mapping leases only retain its allocation lifetime.
unsafe impl Sync for PacketFixtureBytes {}
struct PacketFixture {
    header: core::mem::MaybeUninit<kernel_api::resource::net::PacketBufferMemory>,
    releases: Arc<AtomicUsize>,
}
unsafe fn retire_packet_fixture(owner: core::ptr::NonNull<()>) {
    // SAFETY: construction transfers this sole Box to the last counted
    // window/descriptor; the retained counter remains valid on any CPU.
    let mut fixture = unsafe { Box::from_raw(owner.cast::<PacketFixture>().as_ptr()) };
    fixture.releases.fetch_add(1, Ordering::SeqCst);
    // SAFETY: the fixture initialized this header before sole acquisition.
    unsafe { fixture.header.assume_init_drop() };
}
pub(super) fn packet_fixture(len: usize, physical: u64) -> PacketRef {
    counted_packet_fixture(len, physical, &Arc::new(AtomicUsize::new(0)))
}
fn counted_packet_fixture(len: usize, physical: u64, releases: &Arc<AtomicUsize>) -> PacketRef {
    let capacity = len.max(64);
    assert!(physical.checked_add(capacity as u64 - 1).is_some());
    let mut storage = Arc::new(PacketFixtureBytes(core::cell::UnsafeCell::new(
        alloc::vec![0u8; capacity].into_boxed_slice(),
    )));
    let data =
        core::ptr::NonNull::new(Arc::get_mut(&mut storage).unwrap().0.get_mut().as_mut_ptr())
            .unwrap();
    let mut fixture = Box::new(PacketFixture {
        header: core::mem::MaybeUninit::uninit(),
        releases: Arc::clone(releases),
    });
    let owner = core::ptr::NonNull::from(fixture.as_mut()).cast();
    // SAFETY: this fixture models a physical RAM range without submitting
    // hardware access. Initialized retained storage has a stable header and
    // no independent CPU access; mapping retention owns a separate Arc.
    fixture.header.write(unsafe {
        kernel_api::resource::net::PacketBufferMemory::new(
            data,
            kernel_api::dma::DmaByteCount::new(capacity).unwrap(),
            kernel_api::resource::memory::PhysicalAddress::new(physical),
            kernel_api::resource::net::PacketBackingLease::new(
                kernel_api::resource::memory::PhysicalAddress::new(physical),
                kernel_api::dma::DmaByteCount::new(capacity).unwrap(),
                storage,
            ),
            owner,
            retire_packet_fixture,
        )
    });
    let header = core::ptr::NonNull::new(fixture.header.as_mut_ptr()).unwrap();
    // SAFETY: the fixture owns the live header at its first sole acquisition.
    let mut packet = unsafe { PacketRef::acquire(header, 0) }.unwrap();
    let _retirement_owner = Box::into_raw(fixture);
    packet.try_resize(len).unwrap();
    packet
}

async fn schedule_event_from_interrupt_context_enqueues_successfully(runtime: NetRuntimeHandle) {
    let (state, driver) = fake_driver();
    let if_id =
        register_test_port(runtime, 89, driver, PrimaryPortPolicy::Never).expect("register port");

    let result = with_port_handle_in(runtime, if_id, |handle| {
        handle.enqueue_event_from_isr(NetDriverEvent::QueueWake { queue_index: 3 })
    })
    .expect("handle");

    assert!(result);
    assert!(!crate::net::services::http::server::stats_in(runtime).running);
    let handled = async {
        // LOOP_PROOF: mode=event; reason=The ordinary port worker publishes handling of this event and a real timer bounds each observation under the enclosing deadline.;
        loop {
            if state.last_event_queue.load(Ordering::Acquire) == 3
                && state.poll_calls.load(Ordering::Acquire) > 0
            {
                return Ok::<_, kernel_api::service::time::TimerError>(());
            }
            crate::task::sleep_ms(1).await?;
        }
    };
    assert!(matches!(
        crate::task::with_timeout(handled, 5_000).await,
        crate::task::TimeoutResult::Completed(Ok(()))
    ));
    assert!(unregister_test_port(runtime, if_id));
}

async fn wait_for_port_observation(ready: impl Fn() -> bool) {
    let observed = async {
        // LOOP_PROOF: mode=condition; reason=The fake port publishes its observed driver calls and timer waits are bounded by the enclosing deadline.;
        while !ready() {
            crate::task::sleep_ms(1).await?;
        }
        Ok::<_, kernel_api::service::time::TimerError>(())
    };
    assert!(matches!(
        crate::task::with_timeout(observed, 5000).await,
        crate::task::TimeoutResult::Completed(Ok(()))
    ));
}

async fn moderated_port_handles_idle_and_burst_events(runtime: NetRuntimeHandle) {
    let state = Arc::new(FakeDriverState {
        moderation: Some(ModerationFixture::new()),
        ..FakeDriverState::new()
    });
    let if_id = register_test_port(
        runtime,
        83,
        Box::new(FakeDriver::new(Arc::clone(&state))),
        PrimaryPortPolicy::Never,
    )
    .expect("register moderated port");
    let moderation = state.moderation.as_ref().unwrap();

    assert_eq!(
        with_port_handle_in(runtime, if_id, |handle| {
            handle.enqueue_event_from_isr(NetDriverEvent::Interrupt)
        }),
        Some(true)
    );
    wait_for_port_observation(|| moderation.handled.load(Ordering::Acquire) == 1).await;
    assert_eq!(moderation.masks.load(Ordering::Relaxed), 0);
    assert_eq!(moderation.rearms.load(Ordering::Relaxed), 0);
    assert_eq!(state.poll_calls.load(Ordering::Relaxed), 0);

    let queued = with_port_handle_in(runtime, if_id, |handle| {
        let _gate = handle
            .driver_gate
            .write()
            .unwrap_or_else(|_| panic!("fake driver gate poisoned"));
        // Publish the full burst before the worker can dispatch it.
        for index in 0..=PORT_EVENT_BATCH {
            assert!(handle.enqueue_event(NetDriverEvent::QueueWake {
                queue_index: index as u16,
            }));
        }
    });
    assert_eq!(queued, Some(()));
    wait_for_port_observation(|| {
        state.rx_packets.load(Ordering::Acquire) == 2
            && moderation.handled.load(Ordering::Acquire) == PORT_EVENT_BATCH + 2
    })
    .await;
    assert_eq!(moderation.masks.load(Ordering::Relaxed), 1);
    assert_eq!(moderation.rearms.load(Ordering::Relaxed), 2);
    assert_eq!(
        state.last_event_queue.load(Ordering::Acquire),
        PORT_EVENT_BATCH as u16
    );
    assert!(unregister_test_port(runtime, if_id));
    assert_eq!(state.stop_calls.load(Ordering::Relaxed), 1);
    assert_eq!(lookup_if_by_port_id_in(runtime, test_port_id(83)), None);
}

fn unpublished_handle(
    runtime: NetRuntimeHandle,
    driver: Box<dyn NetDevicePort>,
    binding: NetDeviceBinding,
) -> NetDeviceHandle {
    let handle =
        match NetDeviceHandle::new(driver, binding, runtime.context(), manager::LinkState::Down) {
            Ok(handle) => handle,
            Err((_, cause)) => panic!("test device handle allocation failed: {cause}"),
        };
    handle
        .lifecycle
        .store(PortLifecycle::Running as u8, Ordering::Release);
    handle
}

fn port_info_for_test(runtime: NetRuntimeHandle, port_id: NetPortId) -> Option<NetDeviceInfo> {
    list_port_infos_in(runtime)
        .into_iter()
        .find(|info| info.port_id == port_id)
}

fn register_port_exposes_snapshot_smoke(runtime: NetRuntimeHandle) {
    let (state, driver) = fake_driver();
    state.set_stats(11, 7, true);

    let if_id =
        register_test_port(runtime, 90, driver, PrimaryPortPolicy::Never).expect("register port");

    let info = port_info_for_test(runtime, test_port_id(90)).expect("port info");
    let stats = port_stats_in(runtime, test_port_id(90)).expect("port stats");

    assert_eq!(
        lookup_if_by_port_id_in(runtime, test_port_id(90)),
        Some(if_id)
    );
    assert_eq!(info.port_id, test_port_id(90));
    assert_eq!(info.if_id, Some(if_id.0));
    assert_eq!(stats.tx_packets, 11);
    assert_eq!(stats.rx_packets, 7);
    assert!(list_port_ids_in(runtime).contains(&test_port_id(90)));

    assert!(unregister_test_port(runtime, if_id));
    assert_eq!(state.stop_calls.load(Ordering::Relaxed), 1);
}

fn register_port_rolls_back_device_state_when_driver_start_fails(runtime: NetRuntimeHandle) {
    let (_state, driver) = fake_driver_with_start_error("start-fail", "start failed");

    assert_eq!(
        try_register_test_port(runtime, 88, driver, PrimaryPortPolicy::Never),
        Err(NetPortRegistrationError::Released("start failed"))
    );
    assert_eq!(lookup_if_by_port_id_in(runtime, test_port_id(88)), None);
    assert!(!list_port_ids_in(runtime).contains(&test_port_id(88)));
    assert!(
        manager::list_interfaces_in(runtime)
            .expect("manager query")
            .iter()
            .all(|iface| iface.name != "start-fail")
    );
}

fn failed_start_retains_owned_interface_until_shutdown_acknowledges(runtime: NetRuntimeHandle) {
    let state = Arc::new(FakeDriverState::new());
    let driver = Box::new(FakeDriver {
        state: Arc::clone(&state),
        driver_name: "start-retained",
        start_error: Some("start failed"),
        stop_error: Some(kernel_api::error::KapiError::Busy),
    });
    let result = try_register_test_port(runtime, 84, driver, PrimaryPortPolicy::Never);
    let if_id = lookup_if_by_port_id_in(runtime, test_port_id(84))
        .expect("failed shutdown retains the owned index");
    assert_eq!(
        result,
        Err(NetPortRegistrationError::Retained {
            if_id,
            cause: "start failed",
            shutdown: kernel_api::error::KapiError::Busy,
        })
    );
    assert_eq!(state.stop_calls.load(Ordering::Acquire), 1);
    assert!(unregister_test_port(runtime, if_id));
    assert_eq!(state.stop_calls.load(Ordering::Acquire), 2);
    assert_eq!(lookup_if_by_port_id_in(runtime, test_port_id(84)), None);
}

fn duplicate_port_registration_preserves_the_canonical_interface(runtime: NetRuntimeHandle) {
    let (_, driver_a) = fake_driver();
    let (_, duplicate_driver) = fake_driver();

    let if_id = register_test_port(runtime, 86, driver_a, PrimaryPortPolicy::Auto)
        .expect("register first port");
    let duplicate = register_test_port(runtime, 86, duplicate_driver, PrimaryPortPolicy::Prefer)
        .expect("repeat registration");

    assert_eq!(duplicate, if_id);
    assert_eq!(
        lookup_if_by_port_id_in(runtime, test_port_id(86)),
        Some(if_id)
    );
    assert_eq!(manager::primary_interface_in(runtime), Some(if_id));
    assert!(unregister_test_port(runtime, if_id));
}

fn register_port_prefer_primary_updates_primary_selection_smoke(runtime: NetRuntimeHandle) {
    let (_, driver_a) = fake_driver();
    let (_, driver_b) = fake_driver();

    let if_a = register_test_port(runtime, 91, driver_a, PrimaryPortPolicy::Auto)
        .expect("register first port");
    let if_b = register_test_port(runtime, 92, driver_b, PrimaryPortPolicy::Prefer)
        .expect("register second port");

    assert_eq!(manager::primary_interface_in(runtime), Some(if_b));
    assert!(
        port_info_for_test(runtime, test_port_id(92))
            .expect("primary info")
            .flags
            & NETDEV_FLAG_PRIMARY
            != 0
    );

    assert!(unregister_test_port(runtime, if_b));
    assert_eq!(manager::primary_interface_in(runtime), Some(if_a));
    assert!(unregister_test_port(runtime, if_a));
}

fn primary_link_callback_promotes_secondary(runtime: NetRuntimeHandle) {
    let (state_a, driver_a) = fake_driver();
    state_a.set_stats(0, 0, true);
    let (_, driver_b) = fake_driver();

    let if_a = register_test_port(runtime, 93, driver_a, PrimaryPortPolicy::Auto)
        .expect("register first port");
    let if_b = register_test_port(runtime, 94, driver_b, PrimaryPortPolicy::Auto)
        .expect("register second port");
    assert_eq!(manager::primary_interface_in(runtime), Some(if_a));

    let link_up = || {
        let info = port_info_for_test(runtime, test_port_id(93)).expect("first port");
        info.flags & NETDEV_FLAG_LINK_UP != 0
    };
    assert!(link_up());
    state_a.update_link(false).expect("publish link down");
    assert!(
        port_stats_in(runtime, test_port_id(93))
            .unwrap()
            .initialized
    );
    assert!(!link_up());

    assert_eq!(manager::primary_interface_in(runtime), Some(if_b));
    assert!(!manager::is_interface_operational_in(runtime, if_a));
    assert!(manager::is_interface_operational_in(runtime, if_b));
    let payload =
        PacketPayload::try_single(packet_fixture(1, 0x4000)).expect("test payload is non-empty");
    let rejected = transmit_frame_in(runtime, if_a, TxFrame::whole(payload), NetTxMeta::default())
        .err()
        .expect("a down interface admits no frame");
    assert_eq!(rejected.cause(), TxAdmissionCause::InterfaceDown);
    assert_eq!(rejected.into_frame().total_len(), 1);

    assert!(unregister_test_port(runtime, if_b));
    assert!(unregister_test_port(runtime, if_a));
}

fn unregister_primary_without_survivor_clears_primary_runtime(runtime: NetRuntimeHandle) {
    let (_, driver) = fake_driver();
    let if_a =
        register_test_port(runtime, 95, driver, PrimaryPortPolicy::Auto).expect("register port");
    assert_eq!(manager::primary_interface_in(runtime), Some(if_a));

    assert!(unregister_test_port(runtime, if_a));
    assert_eq!(manager::primary_interface_in(runtime), None);
    assert!(
        manager::get_interface_in(runtime, if_a)
            .expect("manager query")
            .is_none()
    );
}

fn recovered_interface_does_not_reclaim_primary_after_failover(runtime: NetRuntimeHandle) {
    let (state_a, driver_a) = fake_driver();
    let (_, driver_b) = fake_driver();

    let if_a = register_test_port(runtime, 96, driver_a, PrimaryPortPolicy::Auto)
        .expect("register first port");
    let if_b = register_test_port(runtime, 97, driver_b, PrimaryPortPolicy::Auto)
        .expect("register second port");

    assert_eq!(manager::primary_interface_in(runtime), Some(if_a));
    state_a.update_link(false).expect("publish link down");
    assert_eq!(manager::primary_interface_in(runtime), Some(if_b));

    state_a.update_link(true).expect("publish link recovery");
    assert_eq!(manager::primary_interface_in(runtime), Some(if_b));

    assert!(unregister_test_port(runtime, if_b));
    assert!(unregister_test_port(runtime, if_a));
}

fn stopped_interface_rejects_rx_at_the_device_boundary(runtime: NetRuntimeHandle) {
    let (state, driver) = fake_driver();
    let if_id =
        register_test_port(runtime, 98, driver, PrimaryPortPolicy::Auto).expect("register port");
    state.update_link(false).expect("publish link down");

    let frame_len = PacketByteCount::new(14).expect("non-empty frame");
    let layout = kernel_api::service::netdev::NetRxFrameLayout::whole_payload(frame_len)
        .expect("valid frame layout");
    let packet = packet_fixture(frame_len.get(), 0x3000);
    assert_eq!(
        state.submit_rx(packet, NetRxMeta::new(0, layout, 0)),
        Err(RxSubmitError::InterfaceDown.as_str())
    );

    assert!(unregister_test_port(runtime, if_id));
}

fn igmp_ingress_and_membership_share_bootstrap(runtime: NetRuntimeHandle) {
    use crate::net::runtime::command::{
        ControlCommand, IngressCommand, RuntimeCommand, command_target, new_command_channel_in,
    };
    let owner = crate::net::l4::types::SocketId::from_raw(42);
    let if_id = NetIfId(1);
    let group = [224, 1, 2, 3];
    let (join, _joined) = new_command_channel_in(runtime);
    let (leave, _left) = new_command_channel_in(runtime);
    let bootstrap = Some(crate::cpu::CpuId::BOOTSTRAP);
    for control in [
        ControlCommand::MulticastJoin {
            owner,
            if_id,
            group,
            reply: join,
        },
        ControlCommand::MulticastLeave {
            owner,
            group,
            reply: leave,
        },
        ControlCommand::ProcessGlobalTimeouts,
    ] {
        assert_eq!(command_target(&RuntimeCommand::Control(control)), bootstrap);
    }
    // Hash 1 selects a different worker on SMP. Only IGMP overrides it.
    let ordinary = crate::cpu::snapshot().online().select(1);
    for (protocol, expected) in [(2, bootstrap), (17, ordinary)] {
        let mut packet = packet_fixture(60, 0x7400);
        packet.meta_mut().flow_hash = 1;
        let bytes = packet.data_mut();
        bytes[12..14].copy_from_slice(&[8, 0]);
        bytes[14] = 0x45;
        bytes[23] = protocol;
        let command = RuntimeCommand::Ingress(IngressCommand::Packet { if_id, packet });
        assert_eq!(command_target(&command), expected);
    }
}

fn rx_completion_preserves_backing_and_rechecks_queued_frames(runtime: NetRuntimeHandle) {
    use crate::net::runtime::command::{
        ControlCommand, IngressCommand, NETWORK_EVENT_QUEUE_CAPACITY, RuntimeCommand,
        command_resources_for_cpu_in,
    };
    use crate::net::runtime::command_handler::{EventHandleResult, RuntimeCommandHandler};
    use kernel_api::service::netdev::{
        NET_RX_FLAG_IP_CSUM_VERIFIED, NET_RX_FLAG_L4_CSUM_VERIFIED, NetRxFrameLayout,
    };

    const DEVICE_PREFIX: usize = 4;
    const FRAME_LEN: usize = 14 + 28;
    let (state, driver) = fake_driver();
    let if_id = register_test_port(runtime, 99, driver, PrimaryPortPolicy::Never)
        .expect("register RX fixture");
    crate::net::services::dhcp::unregister_interface_runtime_in(runtime, if_id);
    let callback = state
        .runtime
        .lock()
        .ok()
        .and_then(|entry| *entry)
        .expect("RX callback");
    // The Ethernet ARP frame falls in the zero-hash queue.
    let cpu = crate::cpu::snapshot()
        .online()
        .select(0)
        .expect("online CPU");
    let resources = command_resources_for_cpu_in(runtime, cpu).expect("RX command queue");
    let queue = &resources.command_queue;
    let releases = Arc::new(AtomicUsize::new(0));
    let completed = |address| {
        let mut packet = counted_packet_fixture(DEVICE_PREFIX + FRAME_LEN, address, &releases);
        let bytes = packet.data_mut();
        bytes[..DEVICE_PREFIX].fill(0xa5);
        let frame = &mut bytes[DEVICE_PREFIX..];
        frame[..6].fill(0xff);
        frame[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        frame[12..14].copy_from_slice(&[0x08, 0x06]);
        let len = PacketByteCount::new(packet.len()).expect("non-empty frame");
        let layout = NetRxFrameLayout::new(len, DEVICE_PREFIX, FRAME_LEN).expect("RX layout");
        packet
            .try_resize(0)
            .expect("hide bytes before publishing completion");
        let buffer = RxBuffer::try_from_empty_packet(packet).expect("RX buffer");
        let meta = NetRxMeta::new(
            0,
            layout,
            NET_RX_FLAG_IP_CSUM_VERIFIED | NET_RX_FLAG_L4_CSUM_VERIFIED,
        );
        // SAFETY: the fixture initialized all reported bytes and has no device writer.
        unsafe { buffer.complete(meta) }.expect("fixture RX completion")
    };
    let take_frame = || {
        (0..NETWORK_EVENT_QUEUE_CAPACITY)
            .find_map(|_| {
                let command = queue.recv()?;
                matches!(&command, RuntimeCommand::Ingress(IngressCommand::Packet {
                if_id: ingress_if, ..
            }) if *ingress_if == if_id)
                .then_some(command)
            })
            .expect("queued RX frame")
    };
    let dispatch = |command| {
        let mut guard = resources
            .stack
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let stack = guard.as_mut().expect("initialized RX stack");
        assert!(matches!(
            RuntimeCommandHandler::new().dispatch(runtime, command, Some(stack)),
            EventHandleResult::Success
        ));
        stack
            .interface_stats(if_id)
            .map(|stats| stats.rx_packets.load(Ordering::Relaxed))
    };

    for _ in 0..NETWORK_EVENT_QUEUE_CAPACITY {
        if queue.recv().is_none() {
            break;
        }
    }
    let wakes = Arc::new(WakeCounter(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut cx = Context::from_waker(&waker);
    let mut wait = queue.wait_for_events();
    assert!(Pin::new(&mut wait).poll(&mut cx).is_pending());
    // Registration can deliver a pending notification from the initial queue
    // activity. Poll again to park on the empty queue after that notification.
    assert!(Pin::new(&mut wait).poll(&mut cx).is_pending());
    let before = wakes.0.load(Ordering::Relaxed);
    assert_eq!(callback.submit_rx(completed(0xd000)), Ok(()));
    assert!(
        wakes.0.load(Ordering::Relaxed) == before + 1,
        "task RX must wake the parked consumer directly"
    );
    let Poll::Ready(Some(command)) = Pin::new(&mut wait).poll(&mut cx) else {
        panic!("task completion must be ready after the direct wake");
    };
    let RuntimeCommand::Ingress(IngressCommand::Packet { packet, .. }) = &command else {
        unreachable!("take_frame returned an Ethernet command");
    };
    assert_eq!(packet.phys_addr().as_u64(), 0xd000 + DEVICE_PREFIX as u64);
    assert_eq!(packet.len(), FRAME_LEN);
    assert_eq!(&packet.data()[12..14], &[0x08, 0x06]);
    assert!(packet.meta().ip_csum_verified() && packet.meta().l4_csum_verified());
    assert_eq!(dispatch(command), Some(1));
    assert_eq!(releases.load(Ordering::Relaxed), 1);

    assert!(Pin::new(&mut wait).poll(&mut cx).is_pending());
    let before = wakes.0.load(Ordering::Relaxed);
    let received = completed(0xe000);
    x86_64::instructions::interrupts::without_interrupts(|| {
        {
            let current = crate::cpu::CurrentCpu::acquire().expect("interrupt injection CPU");
            let _interrupt = current.enter_interrupt();
            assert_eq!(callback.submit_rx(received), Ok(()));
            assert!(
                wakes.0.load(Ordering::Relaxed) == before,
                "interrupt RX must defer the consumer wake"
            );
        }
        crate::sync::atomic_waker::process_deferred_wakes();
    });
    assert!(
        wakes.0.load(Ordering::Relaxed) == before + 1,
        "deferred notification must wake the parked consumer"
    );
    let queued = take_frame();
    manager::set_interface_down_in(runtime, if_id).expect("disable RX interface");
    assert!(dispatch(queued).is_none_or(|received| received == 1));
    assert_eq!(releases.load(Ordering::Relaxed), 2);
    manager::set_interface_up_in(runtime, if_id).expect("enable RX interface");

    let timeout_command = || RuntimeCommand::Control(ControlCommand::ProcessLocalTimeouts);
    for _ in 0..NETWORK_EVENT_QUEUE_CAPACITY {
        if !queue.send(timeout_command()) {
            break;
        }
    }
    assert!(!queue.send(timeout_command()));
    let drops = &crate::net::obs::observability_in(runtime).counters().drops;
    let before = drops.load(Ordering::Relaxed);
    assert_eq!(
        callback.submit_rx(completed(0xf000)),
        Err(RxSubmitError::QueueFull)
    );
    assert_eq!(drops.load(Ordering::Relaxed), before + 1);
    assert_eq!(releases.load(Ordering::Relaxed), 3);
    for _ in 0..NETWORK_EVENT_QUEUE_CAPACITY {
        assert!(queue.recv().is_some());
    }
    assert!(unregister_test_port(runtime, if_id));
}

fn port_tx(max_segments: usize) -> NetPortTx {
    NetPortTx::new(max_segments, 1, tx::TxChecksumOffload::Disabled).expect("test TX lease storage")
}

/// Submit the oldest queued lease and let the fake device accept it.
fn accept_next(tx: &NetPortTx) -> TxLeaseId {
    let mut lease_id = None;
    assert_eq!(
        tx.submit_batch(0, |id, _, _| {
            assert!(lease_id.replace(id).is_none());
            TxSubmissionOutcome::Accepted
        }),
        1
    );
    lease_id.expect("queued lease")
}

fn admitted_frame_regions_follow_header_then_body(_runtime: NetRuntimeHandle) {
    let tx = port_tx(8);
    let releases = Arc::new(AtomicUsize::new(0));
    let header = counted_packet_fixture(14, 0x1000, &releases);
    let body = PacketPayload::try_pair(
        counted_packet_fixture(8, 0x2000, &releases),
        counted_packet_fixture(16, 0x3000, &releases),
    )
    .expect("non-empty body segments");
    tx.admit(
        TxFrame::with_header(header, TxBody::Owned(body)),
        NetTxMeta::default(),
    )
    .ok()
    .expect("admitted frame");
    let mut lease_id = None;
    assert_eq!(
        tx.submit_batch(0, |id, regions, _| {
            lease_id = Some(id);
            let layout: Vec<_> = regions
                .iter()
                .map(|region| (region.physical_address().as_u64(), region.len().get()))
                .collect();
            assert_eq!(layout, alloc::vec![(0x1000, 14), (0x2000, 8), (0x3000, 16)]);
            TxSubmissionOutcome::Accepted
        }),
        1
    );
    let lease_id = lease_id.expect("submitted lease");
    assert_eq!(releases.load(Ordering::SeqCst), 0);
    tx.complete(lease_id, TxDeviceOutcome::Transmitted)
        .expect("accepted lease completes");
    assert_eq!(releases.load(Ordering::SeqCst), 3);
    assert_eq!(tx.stats().transmitted, 1);
}

fn small_leading_body_segment_moves_into_header_to_fit_fanout(_runtime: NetRuntimeHandle) {
    let tx = port_tx(2);
    let header = packet_fixture(14, 0x1000);
    let mut small = packet_fixture(4, 0x2000);
    small.data_mut().copy_from_slice(b"tcph");
    let body = PacketPayload::try_pair(small, packet_fixture(16, 0x3000))
        .expect("non-empty body segments");
    tx.admit(
        TxFrame::with_header(header, TxBody::Owned(body)),
        NetTxMeta::default(),
    )
    .ok()
    .expect("coalesced frame fits two descriptors");
    assert_eq!(
        tx.submit_batch(0, |_, regions, _| {
            assert_eq!(regions.len(), 2);
            assert_eq!(regions[0].physical_address().as_u64(), 0x1000);
            assert_eq!(regions[0].len().get(), 18);
            // SAFETY: the fixture region is initialized and no device accesses it.
            let moved = unsafe { core::slice::from_raw_parts(regions[0].cpu_ptr().add(14), 4) };
            assert_eq!(moved, b"tcph");
            assert_eq!(regions[1].physical_address().as_u64(), 0x3000);
            TxSubmissionOutcome::Rejected
        }),
        1
    );
}

fn stopped_port_returns_all_original_frame_segments(_runtime: NetRuntimeHandle) {
    let tx = port_tx(2);
    tx.close_and_release_queued();
    let header = packet_fixture(14, 0x1000);
    let mut small = packet_fixture(4, 0x2000);
    small.data_mut().copy_from_slice(b"tcph");
    let body = PacketPayload::try_pair(small, packet_fixture(16, 0x3000))
        .expect("non-empty body segments");
    let rejected = tx
        .admit(
            TxFrame::with_header(header, TxBody::Owned(body)),
            NetTxMeta::default(),
        )
        .err()
        .expect("closed port rejects the frame");
    assert_eq!(rejected.cause(), TxAdmissionCause::PortStopped);
    let (header, body) = rejected.into_frame().into_parts();
    assert_eq!(header.as_ref().map(PacketRef::len), Some(14));
    assert_eq!(body.payload().segments().len(), 2);
    assert_eq!(body.payload().segments()[0].data(), b"tcph");
}

fn frame_beyond_fanout_is_returned_unchanged(_runtime: NetRuntimeHandle) {
    let tx = port_tx(1);
    let releases = Arc::new(AtomicUsize::new(0));
    let header = counted_packet_fixture(14, 0x1000, &releases);
    let body = PacketPayload::try_single(counted_packet_fixture(32, 0x2000, &releases))
        .expect("non-empty body");
    let rejected = tx
        .admit(
            TxFrame::with_header(header, TxBody::Owned(body)),
            NetTxMeta::default(),
        )
        .err()
        .expect("two descriptors exceed a one-descriptor device");
    assert_eq!(rejected.cause(), TxAdmissionCause::TooManySegments);
    let (header, body) = rejected.into_frame().into_parts();
    assert_eq!(header.as_ref().map(PacketRef::len), Some(14));
    assert_eq!(body.total_len(), 32);
    assert_eq!(
        tx.submit_batch(0, |_, _, _| panic!("rejected frame must not be queued")),
        0
    );
    drop((header, body));
    assert_eq!(releases.load(Ordering::SeqCst), 2);
}

fn accepted_lease_retains_backing_until_exactly_one_completion(_runtime: NetRuntimeHandle) {
    let tx = port_tx(8);
    let releases = Arc::new(AtomicUsize::new(0));
    let payload = PacketPayload::try_single(counted_packet_fixture(8, 0x9100, &releases))
        .expect("counted payload is non-empty");
    tx.admit(TxFrame::whole(payload), NetTxMeta::default())
        .ok()
        .expect("admitted frame");
    let lease_id = accept_next(&tx);
    assert_eq!(releases.load(Ordering::SeqCst), 0);
    tx.complete(lease_id, TxDeviceOutcome::OutcomeUnknown)
        .expect("first completion");
    assert_eq!(releases.load(Ordering::SeqCst), 1);
    assert_eq!(
        tx.complete(lease_id, TxDeviceOutcome::Transmitted),
        Err(TxCompletionError::UnknownLease)
    );
    assert_eq!(tx.stats().outcome_unknown, 1);
}

fn synchronous_completion_releases_backing_after_the_descriptor_visit(_runtime: NetRuntimeHandle) {
    let tx = port_tx(8);
    let releases = Arc::new(AtomicUsize::new(0));
    let payload = PacketPayload::try_single(counted_packet_fixture(8, 0x9200, &releases))
        .expect("counted payload is non-empty");
    tx.admit(TxFrame::whole(payload), NetTxMeta::default())
        .ok()
        .expect("admitted frame");
    let mut lease_id = None;
    assert_eq!(
        tx.submit_batch(0, |id, _, _| {
            lease_id = Some(id);
            tx.complete(id, TxDeviceOutcome::Transmitted)
                .expect("completion during submission");
            assert_eq!(
                tx.complete(id, TxDeviceOutcome::Transmitted),
                Err(TxCompletionError::AlreadyCompleted)
            );
            assert_eq!(releases.load(Ordering::SeqCst), 0);
            TxSubmissionOutcome::Accepted
        }),
        1
    );
    let lease_id = lease_id.expect("submitted lease");
    assert_eq!(releases.load(Ordering::SeqCst), 1);
    assert_eq!(
        tx.complete(lease_id, TxDeviceOutcome::Transmitted),
        Err(TxCompletionError::UnknownLease)
    );
}

fn driver_rejection_releases_backing_without_a_completion(_runtime: NetRuntimeHandle) {
    let tx = port_tx(8);
    let releases = Arc::new(AtomicUsize::new(0));
    let payload = PacketPayload::try_single(counted_packet_fixture(8, 0x9300, &releases))
        .expect("counted payload is non-empty");
    tx.admit(TxFrame::whole(payload), NetTxMeta::default())
        .ok()
        .expect("admitted frame");
    assert_eq!(
        tx.submit_batch(0, |lease_id, _, _| {
            assert_eq!(tx.complete(lease_id, TxDeviceOutcome::Transmitted), Ok(()));
            TxSubmissionOutcome::Rejected
        }),
        1
    );
    assert_eq!(releases.load(Ordering::SeqCst), 1);
    assert_eq!(tx.stats().driver_rejected, 1);
    assert_eq!(tx.stats().transmitted, 0);
}

fn tx_batch_preserves_queue_order_and_individual_outcomes(_runtime: NetRuntimeHandle) {
    const FRAMES: usize = TX_SUBMISSION_BATCH + 2;
    let tx = port_tx(8);
    let releases = Arc::new(AtomicUsize::new(0));
    let address = |index: usize| 0xa000 + 64 * index as u64;
    for index in 0..FRAMES {
        let packet = counted_packet_fixture(8, address(index), &releases);
        let payload = PacketPayload::try_single(packet).expect("non-empty frame");
        assert!(
            tx.admit(TxFrame::whole(payload), NetTxMeta::default())
                .is_ok()
        );
    }

    let mut index = 0;
    let mut delayed = None;
    let mut submit =
        |id, regions: &[kernel_api::resource::net::PacketDmaRegion], meta: NetTxMeta| {
            assert_eq!(meta.queue_index, Some(0));
            assert_eq!(regions[0].physical_address().as_u64(), address(index));
            let outcome = match index {
                0 => {
                    delayed = Some(id);
                    TxSubmissionOutcome::Accepted
                }
                1 => TxSubmissionOutcome::Rejected,
                _ => {
                    tx.complete(id, TxDeviceOutcome::Transmitted)
                        .expect("synchronous completion");
                    TxSubmissionOutcome::Accepted
                }
            };
            index += 1;
            outcome
        };
    assert_eq!(tx.submit_batch(0, &mut submit), TX_SUBMISSION_BATCH);
    assert_eq!(releases.load(Ordering::SeqCst), TX_SUBMISSION_BATCH - 1);
    assert_eq!(tx.submit_batch(0, submit), 2);
    assert_eq!(index, FRAMES);
    assert_eq!(releases.load(Ordering::SeqCst), FRAMES - 1);
    tx.complete(
        delayed.expect("accepted lease"),
        TxDeviceOutcome::Transmitted,
    )
    .expect("delayed completion");
    assert_eq!(releases.load(Ordering::SeqCst), FRAMES);
    assert_eq!(tx.stats().driver_rejected, 1);
    assert_eq!(tx.stats().transmitted, (FRAMES - 1) as u64);
}

fn stop_during_tx_batch_releases_only_unsubmitted_leases(runtime: NetRuntimeHandle) {
    const FRAMES: usize = TX_SUBMISSION_BATCH + 1;
    let (_, driver) = fake_driver();
    let handle = unpublished_handle(
        runtime,
        driver,
        NetDeviceBinding {
            port_id: test_port_id(306),
            if_id: NetIfId(306),
        },
    );
    let releases = Arc::new(AtomicUsize::new(0));
    for index in 0..FRAMES {
        let packet = counted_packet_fixture(8, 0xb000 + index as u64 * 64, &releases);
        let frame = TxFrame::whole(PacketPayload::try_single(packet).expect("non-empty frame"));
        assert!(handle.transmit(frame, NetTxMeta::default()).is_ok());
    }
    let mut shutdown = None;
    let mut offered = 0;
    {
        let _guard = handle
            .driver_gate
            .read()
            .unwrap_or_else(|error| error.into_inner());
        assert_eq!(
            handle.tx.submit_batch(0, |_, _, _| {
                offered += 1;
                if offered == 1 {
                    TxSubmissionOutcome::Accepted
                } else {
                    shutdown = Some(
                        handle
                            .begin_shutdown(PortLifecycle::Running)
                            .expect("start stop"),
                    );
                    TxSubmissionOutcome::PortStopping
                }
            }),
            2
        );
    }
    assert!(!handle.tx.has_queued(0));
    assert_eq!(releases.load(Ordering::SeqCst), FRAMES - 1);
    let stats = handle.tx_stats();
    assert_eq!(stats.released_unsubmitted, (FRAMES - 1) as u64);
    assert_eq!(stats.driver_rejected, 0);
    assert_eq!(stats.released_by_stop, 0);
    shutdown
        .expect("shutdown began during submission")
        .finish()
        .expect("device quiesces");
    assert_eq!(releases.load(Ordering::SeqCst), FRAMES);
    assert_eq!(handle.tx_stats().released_by_stop, 1);
}

fn tx_wakes_parked_worker_when_the_queue_becomes_nonempty(runtime: NetRuntimeHandle) {
    let (_, driver) = fake_driver();
    let handle = unpublished_handle(
        runtime,
        driver,
        NetDeviceBinding {
            port_id: test_port_id(307),
            if_id: NetIfId(307),
        },
    );
    let counter = Arc::new(WakeCounter(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&counter));
    let mut context = Context::from_waker(&waker);

    for expected_wakes in [1, 2] {
        let mut wait = DeviceQueueWaitFuture {
            handle: &handle,
            kind: DeviceQueueKind::Tx(0),
        };
        assert!(Pin::new(&mut wait).poll(&mut context).is_pending());
        for address in [0xc000, 0xc100] {
            let payload =
                PacketPayload::try_single(packet_fixture(8, address)).expect("non-empty frame");
            assert!(
                handle
                    .transmit(TxFrame::whole(payload), NetTxMeta::default())
                    .is_ok()
            );
        }
        assert_eq!(counter.0.load(Ordering::Relaxed), expected_wakes);
        assert!(Pin::new(&mut wait).poll(&mut context).is_ready());
        assert_eq!(
            handle.tx.submit_batch(0, |lease, _, _| {
                handle
                    .tx
                    .complete(lease, TxDeviceOutcome::Transmitted)
                    .expect("synchronous completion");
                TxSubmissionOutcome::Accepted
            }),
            2
        );
    }
    handle
        .begin_shutdown(PortLifecycle::Running)
        .expect("start stop")
        .finish()
        .expect("device quiesces");
}

fn completion_of_another_ports_lease_is_rejected(_runtime: NetRuntimeHandle) {
    let port_a = port_tx(8);
    let port_b = port_tx(8);
    let releases = Arc::new(AtomicUsize::new(0));
    let payload = PacketPayload::try_single(counted_packet_fixture(8, 0x9380, &releases))
        .expect("counted payload is non-empty");
    port_a
        .admit(TxFrame::whole(payload), NetTxMeta::default())
        .ok()
        .expect("admitted frame");
    let second = PacketPayload::try_single(counted_packet_fixture(8, 0x9400, &releases))
        .expect("second payload");
    port_b
        .admit(TxFrame::whole(second), NetTxMeta::default())
        .ok()
        .expect("second port admits its first frame");
    let lease_id = accept_next(&port_a);
    let other_id = accept_next(&port_b);
    assert_eq!(
        port_b.complete(lease_id, TxDeviceOutcome::Transmitted),
        Err(TxCompletionError::UnknownLease)
    );
    assert_eq!(releases.load(Ordering::SeqCst), 0);
    port_a
        .complete(lease_id, TxDeviceOutcome::Transmitted)
        .expect("owning port completes its lease");
    assert_eq!(releases.load(Ordering::SeqCst), 1);
    port_b
        .complete(other_id, TxDeviceOutcome::Transmitted)
        .expect("second port retained its own lease");
    assert_eq!(releases.load(Ordering::SeqCst), 2);
}

fn concurrent_tx_batches_keep_their_own_completion_prefix(_runtime: NetRuntimeHandle) {
    let tx = NetPortTx::new(8, 2, tx::TxChecksumOffload::Disabled).expect("two TX queues");
    let releases = Arc::new(AtomicUsize::new(0));
    for index in 0..=TX_SUBMISSION_BATCH {
        let packet = counted_packet_fixture(8, 0xa000 + 64 * index as u64, &releases);
        let payload = PacketPayload::try_single(packet).expect("non-empty frame");
        let flow = u32::from(index == TX_SUBMISSION_BATCH);
        assert!(
            tx.admit(TxFrame::whole(payload).in_flow(flow), NetTxMeta::default())
                .is_ok()
        );
    }
    let mut offered = 0;
    assert_eq!(
        tx.submit_batch(0, |id, _, _| {
            offered += 1;
            if offered == TX_SUBMISSION_BATCH {
                assert_eq!(
                    tx.submit_batch(1, |other, _, _| {
                        tx.complete(other, TxDeviceOutcome::Transmitted)
                            .expect("other queue can finish within this queue's offer");
                        TxSubmissionOutcome::Accepted
                    }),
                    1
                );
            }
            tx.complete(id, TxDeviceOutcome::Transmitted)
                .expect("other queue cannot clear this queue's active prefix");
            TxSubmissionOutcome::Accepted
        }),
        TX_SUBMISSION_BATCH
    );
    assert_eq!(releases.load(Ordering::SeqCst), TX_SUBMISSION_BATCH + 1);
}

fn retained_body_outlives_its_owner_until_completion(_runtime: NetRuntimeHandle) {
    let tx = port_tx(8);
    let releases = Arc::new(AtomicUsize::new(0));
    let retained = PacketPayload::try_single(counted_packet_fixture(24, 0x9400, &releases))
        .expect("counted payload is non-empty")
        .into_retained();
    let copy = retained.try_retain().expect("retained copy");
    tx.admit(
        TxFrame::with_header(packet_fixture(14, 0x9480), TxBody::Retained(copy)),
        NetTxMeta::default(),
    )
    .ok()
    .expect("admitted frame");
    let lease_id = accept_next(&tx);
    drop(retained);
    assert_eq!(releases.load(Ordering::SeqCst), 0);
    tx.complete(lease_id, TxDeviceOutcome::Transmitted)
        .expect("completion");
    assert_eq!(releases.load(Ordering::SeqCst), 1);
}

fn successful_stop_releases_queued_and_device_owned_leases_after_quiesce(
    runtime: NetRuntimeHandle,
) {
    let (state, driver) = fake_driver();
    let handle = unpublished_handle(
        runtime,
        driver,
        NetDeviceBinding {
            port_id: test_port_id(304),
            if_id: NetIfId(304),
        },
    );
    let owned_releases = Arc::new(AtomicUsize::new(0));
    let owned_payload =
        PacketPayload::try_single(counted_packet_fixture(8, 0x9500, &owned_releases))
            .expect("owned payload is non-empty");
    handle
        .transmit(TxFrame::whole(owned_payload), NetTxMeta::default())
        .ok()
        .expect("first frame admitted");
    let _device_owned = accept_next(&handle.tx);

    let queued_releases = Arc::new(AtomicUsize::new(0));
    let queued_payload =
        PacketPayload::try_single(counted_packet_fixture(8, 0x9600, &queued_releases))
            .expect("queued payload is non-empty");
    handle
        .transmit(TxFrame::whole(queued_payload), NetTxMeta::default())
        .ok()
        .expect("second frame admitted");

    assert_eq!(queued_releases.load(Ordering::SeqCst), 0);
    assert_eq!(owned_releases.load(Ordering::SeqCst), 0);
    handle
        .begin_shutdown(PortLifecycle::Running)
        .unwrap()
        .finish()
        .expect("fake driver quiesces");
    assert_eq!(state.stop_calls.load(Ordering::Relaxed), 1);
    assert_eq!(queued_releases.load(Ordering::SeqCst), 1);
    assert_eq!(owned_releases.load(Ordering::SeqCst), 1);
    let rejected = handle
        .transmit(
            TxFrame::whole(PacketPayload::try_single(packet_fixture(8, 0x9680)).expect("payload")),
            NetTxMeta::default(),
        )
        .err()
        .expect("a stopped port admits no frame");
    assert_eq!(rejected.cause(), TxAdmissionCause::PortStopped);
}

fn failed_stop_keeps_device_owned_lease_until_completion(runtime: NetRuntimeHandle) {
    let (state, driver) =
        fake_driver_with_stop_error("stop-fail", kernel_api::error::KapiError::Busy);
    let handle = unpublished_handle(
        runtime,
        driver,
        NetDeviceBinding {
            port_id: test_port_id(305),
            if_id: NetIfId(305),
        },
    );
    let releases = Arc::new(AtomicUsize::new(0));
    let payload = PacketPayload::try_single(counted_packet_fixture(8, 0x9700, &releases))
        .expect("counted payload is non-empty");
    handle
        .transmit(TxFrame::whole(payload), NetTxMeta::default())
        .ok()
        .expect("frame admitted");
    let lease_id = accept_next(&handle.tx);

    assert_eq!(
        handle
            .begin_shutdown(PortLifecycle::Running)
            .unwrap()
            .finish(),
        Err(kernel_api::error::KapiError::Busy)
    );
    assert_eq!(releases.load(Ordering::SeqCst), 0);
    handle
        .tx
        .complete(lease_id, TxDeviceOutcome::OutcomeUnknown)
        .expect("late completion of a retained lease");
    assert_eq!(releases.load(Ordering::SeqCst), 1);
    handle
        .begin_shutdown(PortLifecycle::StopFailed)
        .unwrap()
        .finish()
        .expect("retried stop quiesces");
    assert_eq!(state.stop_calls.load(Ordering::Relaxed), 2);
}

fn failed_unregister_keeps_the_port_registered_for_retry(runtime: NetRuntimeHandle) {
    let (_state, driver) =
        fake_driver_with_stop_error("stop-fail", kernel_api::error::KapiError::Busy);
    let if_id = register_test_port(runtime, 85, driver, PrimaryPortPolicy::Never)
        .expect("register stop-failure port");
    assert_eq!(
        unregister_port_in(runtime, if_id),
        Err(kernel_api::error::KapiError::Busy)
    );
    assert_eq!(
        lookup_if_by_port_id_in(runtime, test_port_id(85)),
        Some(if_id)
    );
    assert!(unregister_test_port(runtime, if_id));
    assert_eq!(lookup_if_by_port_id_in(runtime, test_port_id(85)), None);
}

pub(crate) async fn device_ownership() -> bool {
    let runtime = crate::net::runtime::create_runtime().expect("isolated device runtime");
    log::info!("[kernel-test][net][device] ISR event delivery");
    schedule_event_from_interrupt_context_enqueues_successfully(runtime).await;
    log::info!("[kernel-test][net][device] interrupt moderation and rearm");
    moderated_port_handles_idle_and_burst_events(runtime).await;
    let cases: &[(&str, fn(NetRuntimeHandle))] = &[
        (
            "register_port_exposes_snapshot_smoke",
            register_port_exposes_snapshot_smoke,
        ),
        (
            "register_port_rolls_back_device_state_when_driver_start_fails",
            register_port_rolls_back_device_state_when_driver_start_fails,
        ),
        (
            "failed_start_retains_owned_interface_until_shutdown_acknowledges",
            failed_start_retains_owned_interface_until_shutdown_acknowledges,
        ),
        (
            "duplicate_port_registration_preserves_the_canonical_interface",
            duplicate_port_registration_preserves_the_canonical_interface,
        ),
        (
            "register_port_prefer_primary_updates_primary_selection_smoke",
            register_port_prefer_primary_updates_primary_selection_smoke,
        ),
        (
            "primary_link_callback_promotes_secondary",
            primary_link_callback_promotes_secondary,
        ),
        (
            "unregister_primary_without_survivor_clears_primary_runtime",
            unregister_primary_without_survivor_clears_primary_runtime,
        ),
        (
            "recovered_interface_does_not_reclaim_primary_after_failover",
            recovered_interface_does_not_reclaim_primary_after_failover,
        ),
        (
            "stopped_interface_rejects_rx_at_the_device_boundary",
            stopped_interface_rejects_rx_at_the_device_boundary,
        ),
        (
            "igmp_ingress_and_membership_share_bootstrap",
            igmp_ingress_and_membership_share_bootstrap,
        ),
        (
            "rx_completion_preserves_backing_and_rechecks_queued_frames",
            rx_completion_preserves_backing_and_rechecks_queued_frames,
        ),
        (
            "admitted_frame_regions_follow_header_then_body",
            admitted_frame_regions_follow_header_then_body,
        ),
        (
            "small_leading_body_segment_moves_into_header_to_fit_fanout",
            small_leading_body_segment_moves_into_header_to_fit_fanout,
        ),
        (
            "stopped_port_returns_all_original_frame_segments",
            stopped_port_returns_all_original_frame_segments,
        ),
        (
            "frame_beyond_fanout_is_returned_unchanged",
            frame_beyond_fanout_is_returned_unchanged,
        ),
        (
            "accepted_lease_retains_backing_until_exactly_one_completion",
            accepted_lease_retains_backing_until_exactly_one_completion,
        ),
        (
            "synchronous_completion_releases_backing_after_the_descriptor_visit",
            synchronous_completion_releases_backing_after_the_descriptor_visit,
        ),
        (
            "driver_rejection_releases_backing_without_a_completion",
            driver_rejection_releases_backing_without_a_completion,
        ),
        (
            "tx_batch_preserves_queue_order_and_individual_outcomes",
            tx_batch_preserves_queue_order_and_individual_outcomes,
        ),
        (
            "stop_during_tx_batch_releases_only_unsubmitted_leases",
            stop_during_tx_batch_releases_only_unsubmitted_leases,
        ),
        (
            "tx_wakes_parked_worker_when_the_queue_becomes_nonempty",
            tx_wakes_parked_worker_when_the_queue_becomes_nonempty,
        ),
        (
            "queued_lease_cannot_be_completed_before_submission",
            tx::tests::queued_lease_cannot_be_completed_before_submission,
        ),
        (
            "completion_of_another_ports_lease_is_rejected",
            completion_of_another_ports_lease_is_rejected,
        ),
        (
            "concurrent_tx_batches_keep_their_own_completion_prefix",
            concurrent_tx_batches_keep_their_own_completion_prefix,
        ),
        (
            "checksum_offload_seeds_only_admitted_frames",
            tx::tests::checksum_offload_seeds_only_admitted_frames,
        ),
        (
            "retained_body_outlives_its_owner_until_completion",
            retained_body_outlives_its_owner_until_completion,
        ),
        (
            "successful_stop_releases_queued_and_device_owned_leases_after_quiesce",
            successful_stop_releases_queued_and_device_owned_leases_after_quiesce,
        ),
        (
            "failed_stop_keeps_device_owned_lease_until_completion",
            failed_stop_keeps_device_owned_lease_until_completion,
        ),
        (
            "failed_unregister_keeps_the_port_registered_for_retry",
            failed_unregister_keeps_the_port_registered_for_retry,
        ),
    ];
    for (name, run) in cases {
        log::info!("[kernel-test][net][device] {name}");
        run(runtime);
        assert!(list_port_ids_in(runtime).is_empty());
        crate::task::yield_now().await;
    }
    true
}
