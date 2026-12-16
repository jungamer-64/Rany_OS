use kernel_api::service::time::{SleepFuture, TimeService};

/// The concrete time cell implementation linked into the kernel.
#[inline]
pub(crate) fn concrete_service() -> &'static time_driver::TimeManagement {
    time_driver::time_service()
}

#[inline]
pub fn register_builtin_service() {
    crate::provider_registry::provider_registry().register_builtin_time(concrete_service());
}

/// Preferred time access path for kernel code.
///
/// Once the kernel service table is installed, this resolves through
/// `kernel_api`. During early boot or unit tests it falls back to the
/// statically linked time driver instance.
#[inline]
pub fn service() -> &'static dyn TimeService {
    kernel_api::service::time::try_instance().unwrap_or_else(|| concrete_service())
}

#[inline]
pub fn handle_timer_interrupt() {
    // ISR/hot paths must not consult the provider registry because that path
    // is lock-based and can deadlock if an interrupt lands while the same CPU
    // is already resolving the active provider.
    concrete_service().on_timer_interrupt();
}

#[inline]
pub fn process_pending_timer_wakers() {
    concrete_service().process_pending_wakers();
}

#[inline]
pub fn timer_stats() -> kernel_api::service::time::TimerServiceStats {
    service().stats()
}

#[inline]
pub fn current_tick() -> u64 {
    concrete_service().current_tick_ms()
}

#[inline]
pub fn unix_timestamp() -> u64 {
    concrete_service().unix_timestamp()
}

#[inline]
pub fn unix_timestamp_ms() -> u64 {
    concrete_service().unix_timestamp_ms()
}

#[inline]
pub(crate) fn boot_timestamp_secs() -> u64 {
    concrete_service().boot_timestamp_secs()
}

#[inline]
pub fn adjust_wall_clock(delta_ns: i64) {
    concrete_service().adjust_wall_clock(delta_ns);
}

#[inline]
pub fn set_unix_timestamp(unix_secs: u64) {
    set_unix_timestamp_ms(unix_secs.saturating_mul(1000));
}

pub fn set_unix_timestamp_ms(target_ms: u64) {
    let current_ms = unix_timestamp_ms();
    let delta_ms = target_ms as i128 - current_ms as i128;
    let delta_ns = delta_ms.saturating_mul(crate::time::NANOS_PER_MILLI as i128);
    adjust_wall_clock(delta_ns.clamp(i64::MIN as i128, i64::MAX as i128) as i64);
}

#[inline]
pub fn sleep_ms(duration_ms: u64) -> SleepFuture {
    SleepFuture::new(service(), duration_ms)
}

/// Isolated host-test clock. Exercise the builtin provider without advancing
/// the shared kernel clock or publishing a replacement service.
#[cfg(all(test, any(feature = "std", target_os = "linux")))]
pub(crate) struct TestClock(time_driver::TimeManagement);

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
impl TestClock {
    pub(crate) const fn new() -> Self {
        Self(time_driver::TimeManagement::new())
    }

    pub(crate) fn sleep_ms(&'static self, delay_ms: u64) -> SleepFuture {
        SleepFuture::new(&self.0, delay_ms)
    }

    pub(crate) fn tick(&self) {
        self.0.on_timer_interrupt();
        self.0.process_pending_wakers();
    }

    pub(crate) fn active_timers(&self) -> usize {
        self.0.stats().active_timers
    }
}
