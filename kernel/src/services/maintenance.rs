//! The image-lifetime service host owns background admission and its failure.

use super::host::{KERNEL_SERVICE_HOST, KernelServiceHost};
use crate::io::iommu::types::IommuError;
use kernel_api::resource::task::{SpawnError, TaskId, TaskOptions};
use kernel_api::service::time::{
    TimeService, TimerError, TimerMode, TimerRegistration, TimerSchedule,
};

#[derive(Clone, Copy, Debug)]
pub(crate) enum Failure {
    Timer(TimerError),
    Iommu(IommuError),
    ExecutionUnavailable,
    Returned,
}

impl core::fmt::Display for Failure {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Timer(cause) => write!(formatter, "timer: {cause}"),
            Self::Iommu(cause) => write!(formatter, "IOMMU: {cause:?}"),
            Self::ExecutionUnavailable => formatter.write_str("service has no current CPU"),
            Self::Returned => formatter.write_str("service returned unexpectedly"),
        }
    }
}

pub(super) enum State {
    Idle,
    Running(TaskId),
    Failed { task: TaskId, cause: Failure },
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Job {
    Maintenance,
    BlockIo,
    CapabilityGrants,
    SecurityMonitor,
    IntelCommands,
    IntelFaults,
    AmdCommands,
    AmdFaults,
}

#[derive(Debug)]
pub(crate) enum ServiceTaskError {
    Admission {
        job: Job,
        cause: SpawnError,
    },
    Failed {
        job: Job,
        task: TaskId,
        cause: Failure,
    },
}

impl core::fmt::Display for ServiceTaskError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Admission { job, cause } => {
                write!(formatter, "{job:?} admission failed: {cause}")
            }
            Self::Failed { job, task, cause } => {
                write!(formatter, "{job:?} task={} failed: {cause}", task.as_u64())
            }
        }
    }
}

/// One periodic registration belongs to the block service for its lifetime.
/// A tick coalesced during a long poll is not permission to poll again in
/// the same millisecond. Each completed turn waits for the next clock tick.
struct BlockIoTimer<'a> {
    clock: &'a dyn TimeService,
    ticks: TimerRegistration,
}

impl<'a> BlockIoTimer<'a> {
    fn register(clock: &'a dyn TimeService) -> Result<Self, TimerError> {
        let ticks = clock.register_timer(TimerSchedule::After {
            interval_ms: 1,
            mode: TimerMode::Periodic,
        })?;
        Ok(Self { clock, ticks })
    }

    async fn wait_after_turn(&mut self) -> Result<(), TimerError> {
        let completed = self.clock.current_tick_ms();
        // LOOP_PROOF: mode=event; reason=The registration coalesces earlier ticks into one notification. Further progress requires a later tick or a terminal timer failure.;
        loop {
            (&mut self.ticks).await?;
            if self.clock.current_tick_ms() > completed {
                return Ok(());
            }
        }
    }
}

impl KernelServiceHost {
    fn job_state(&self, job: Job) -> &crate::sync::Mutex<State> {
        match job {
            Job::Maintenance => &self.maintenance,
            Job::BlockIo => &self.block_io,
            Job::CapabilityGrants => &self.capability_grants,
            Job::SecurityMonitor => &self.security_monitor,
            Job::IntelCommands => &self.intel_commands,
            Job::IntelFaults => &self.intel_faults,
            Job::AmdCommands => &self.amd_commands,
            Job::AmdFaults => &self.amd_faults,
        }
    }

    fn start_job(&'static self, job: Job) -> Result<(), ServiceTaskError> {
        let mut state = self.job_state(job).lock();
        match &*state {
            State::Running(_) => return Ok(()),
            State::Failed { task, cause } => {
                return Err(ServiceTaskError::Failed {
                    job,
                    task: *task,
                    cause: *cause,
                });
            }
            State::Idle => {}
        }
        // Host code and dependencies live in the kernel image. A driver callback
        // requesting admission does not become the background task's domain.
        let task = crate::task::spawn_in_domain(
            async move {
                let result = match job {
                    Job::Maintenance => self.maintain_runtime().await.map_err(Failure::Timer),
                    Job::BlockIo => self.service_block_io().await,
                    Job::CapabilityGrants => crate::security::capability::maintain_grants().await.map_err(Failure::Timer),
                    Job::SecurityMonitor => {
                        crate::io::iommu::runtime::security::security_monitor_task()
                            .await
                            .map_err(Failure::Timer)
                    }
                    Job::IntelCommands => crate::io::iommu::vendors::intel::controller::init_global::command_queue_worker()
                        .await.map_err(Failure::Iommu),
                    Job::IntelFaults => crate::io::iommu::vendors::intel::controller::fault::fault_handler_task()
                        .await.map_err(Failure::Timer),
                    Job::AmdCommands => crate::io::iommu::vendors::amd::command_queue_worker()
                        .await
                        .map_err(Failure::Iommu),
                    Job::AmdFaults => crate::io::iommu::vendors::amd::fault_handler_task()
                        .await
                        .map_err(Failure::Iommu),
                };
                {
                    let cause = result.err().unwrap_or(Failure::Returned);
                    let mut state = self.job_state(job).lock();
                    let State::Running(task) = *state else {
                        unreachable!(
                            "service admission publishes its task before releasing the lock"
                        );
                    };
                    *state = State::Failed { task, cause };
                    log::error!(
                        "service {job:?} task={} failed with its owner retained: {cause}",
                        task.as_u64()
                    );
                }
            },
            TaskOptions::any(),
            crate::domain::DomainId::KERNEL,
        )
        .map_err(|cause| ServiceTaskError::Admission { job, cause })?;
        *state = State::Running(task);
        Ok(())
    }

    async fn service_block_io(&self) -> Result<(), Failure> {
        let coordinator = crate::io::io_scheduler::hybrid_coordinator();
        let run_turn = || {
            let current = crate::cpu::CurrentCpu::acquire().ok_or(Failure::ExecutionUnavailable)?;
            coordinator.service_turn(&current);
            Ok::<_, Failure>(())
        };
        run_turn()?;
        let clock = kernel_api::service::time::try_instance()
            .ok_or(Failure::Timer(TimerError::ServiceUnavailable))?;
        let mut timer = BlockIoTimer::register(clock).map_err(Failure::Timer)?;
        // LOOP_PROOF: mode=event; reason=The service host owns the periodic registration. Each bounded I/O turn waits for a new tick and failures return to the host.;
        loop {
            timer.wait_after_turn().await.map_err(Failure::Timer)?;
            run_turn()?;
        }
    }

    async fn maintain_runtime(&self) -> Result<(), TimerError> {
        let mut dma_retirement = crate::resource_registry::dma::DmaRetirementSweep::new();
        // LOOP_PROOF: mode=event; reason=The service host owns this worker, each iteration waits for an admitted timer and reports timer failure to that owner.;
        loop {
            crate::integration::progress_device_retirement();
            dma_retirement.service_turn();
            crate::driver_domain::fault::progress_cell_panics();
            crate::driver_domain::lifecycle::progress_startups();
            crate::driver_domain::fault::progress_restarts();
            crate::loader::live_update::poll_pending_updates();
            crate::driver_domain::hot_swap::poll_validation_windows();
            crate::io::iommu::vendors::amd::poll_firmware_event_logs();
            kernel_api::service::time::sleep_ms(10).await?;
        }
    }
}

/// Boot treats missing essential background admission as a terminal error.
/// The service host retains every already admitted task if a later admission fails.
pub(crate) fn start_runtime_maintenance() -> Result<(), ServiceTaskError> {
    for job in [Job::Maintenance, Job::BlockIo, Job::CapabilityGrants] {
        KERNEL_SERVICE_HOST.start_job(job)?;
    }
    Ok(())
}

pub(crate) fn start_security_monitor() -> Result<(), ServiceTaskError> {
    KERNEL_SERVICE_HOST.start_job(Job::SecurityMonitor)
}

/// A published backend remains retained if either admission fails. The host
/// keeps the first task's receipt and retries only a job still in Idle.
pub(crate) fn start_amd_services() -> Result<(), IommuError> {
    for job in [Job::AmdCommands, Job::AmdFaults] {
        KERNEL_SERVICE_HOST
            .start_job(job)
            .map_err(|error| match error {
                ServiceTaskError::Admission { cause, .. } => IommuError::ServiceAdmission(cause),
                ServiceTaskError::Failed {
                    cause: Failure::Iommu(cause),
                    ..
                } => cause,
                ServiceTaskError::Failed { .. } => IommuError::RuntimeUnavailable,
            })?;
    }
    Ok(())
}

pub(crate) fn start_intel_services() -> Result<(), IommuError> {
    for job in [Job::IntelCommands, Job::IntelFaults] {
        KERNEL_SERVICE_HOST
            .start_job(job)
            .map_err(|error| match error {
                ServiceTaskError::Admission { cause, .. } => IommuError::ServiceAdmission(cause),
                ServiceTaskError::Failed {
                    cause: Failure::Iommu(cause),
                    ..
                } => cause,
                ServiceTaskError::Failed { .. } => IommuError::RuntimeUnavailable,
            })?;
    }
    Ok(())
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn block_io_waits_past_ticks_coalesced_during_a_turn() {
    use core::task::{Context, Poll, Waker};
    let clock = crate::drivers::time::service();
    let mut timer = BlockIoTimer::register(clock).unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let tick = || {
        crate::drivers::time::handle_timer_interrupt();
        crate::drivers::time::process_pending_timer_wakers();
    };

    for _ in 0..3 {
        tick();
    }
    for _ in 0..2 {
        let mut wait = core::pin::pin!(timer.wait_after_turn());
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        tick();
        assert_eq!(wait.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        assert_eq!(clock.stats().active_timers, 1);
    }
    drop(timer);
    assert_eq!(clock.stats().active_timers, 0);
}
