use super::*;

struct CompletionDevice;
impl DeviceOps for CompletionDevice {
    fn submit(&self, submission: IoSubmission, _cpu_id: crate::cpu::CpuId) -> IoSubmitOutcome {
        IoSubmitOutcome::Rejected {
            cause: IoError::NotSupported,
            submission,
        }
    }
    fn is_ready(&self) -> bool {
        true
    }
}

fn registered_scheduler() -> Arc<IoScheduler> {
    let scheduler = Arc::new(IoScheduler::new());
    scheduler.register_device_ops(DeviceId::Custom(1), Arc::new(CompletionDevice));
    scheduler.register_device_ops(
        DeviceId::Nvme {
            controller: 0,
            namespace: 1,
        },
        Arc::new(CompletionDevice),
    );
    scheduler
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn registered_block_keeps_the_prepared_mode_controller_until_unregister() {
    let scheduler = IoScheduler::new();
    let device = DeviceId::RegisteredBlock { handle: 1 };
    let previous = Arc::try_new(DeviceIoModeController::new(device, Default::default())).unwrap();
    let previous_weak = Arc::downgrade(&previous);
    scheduler.register_prepared_mode(device, previous);
    assert!(previous_weak.upgrade().is_some());

    let mode = Arc::try_new(DeviceIoModeController::new(device, Default::default())).unwrap();
    let weak = Arc::downgrade(&mode);
    scheduler.register_prepared_mode(device, mode.clone());
    assert!(previous_weak.upgrade().is_none());
    {
        let modes = scheduler
            .mode_controllers
            .read()
            .unwrap_or_else(|e| e.into_inner());
        assert!(Arc::ptr_eq(modes.get(&device).unwrap(), &mode));
    }
    assert_eq!(scheduler.device_mode(device), IoMode::Interrupt);
    drop(mode);
    assert!(weak.upgrade().is_some());
    // Unregister reports removal of device ops, not the controller.
    assert!(!scheduler.unregister_device(device));
    assert!(weak.upgrade().is_none());
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn admitted_request_retains_the_original_device_through_registry_replacement() {
    let scheduler = Arc::new(IoScheduler::new());
    let device = DeviceId::Custom(1);
    let original: Arc<dyn DeviceOps> = Arc::new(CompletionDevice);
    scheduler.register_device_ops(device, original.clone());
    let original_weak = Arc::downgrade(&original);
    let mut future = scheduler.submit_command(device, IoCommand::Flush, IoPriority::Normal);
    scheduler.register_device_ops(device, Arc::new(CompletionDevice));
    let (submission, target) = scheduler.take_submission(future.request_id()).unwrap();
    assert!(Arc::ptr_eq(&target, &original));
    assert!(scheduler.unregister_device(device));
    drop(original);
    let (route, _) = submission.into_parts();
    scheduler.complete_request(route.finish(IoCompletion::control(Ok(0))));
    drop(target);
    assert!(original_weak.upgrade().is_some());
    assert_eq!(ready_result(&mut future), IoResult::Success(0));
    assert!(original_weak.upgrade().is_none());
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_io_priority_ordering() {
    assert!(IoPriority::Realtime > IoPriority::High);
    assert!(IoPriority::High > IoPriority::Normal);
    assert!(IoPriority::Normal > IoPriority::Idle);
    assert!(IoPriority::Idle > IoPriority::Background);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_io_mode_stats() {
    let stats = IoModeStats::new();
    stats.record_io(100);
    stats.record_io(200);
    stats.record_io(50);

    assert_eq!(stats.total_count(), 3);
    assert_eq!(stats.avg_latency_us(), 116); // (100+200+50)/3
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn io_mode_ignores_unmeasured_latency_but_accepts_measured_zero() {
    let controller = DeviceIoModeController::new(DeviceId::Custom(1), ModeThresholds::default());

    for now in [100, 200, 300] {
        assert_eq!(controller.evaluate_mode(now), None);
        assert_eq!(controller.current_mode(), IoMode::Interrupt);
    }

    for now in [400, 500] {
        controller.record_completion(0);
        assert_eq!(controller.evaluate_mode(now), None);
        assert_eq!(controller.current_mode(), IoMode::Interrupt);
    }

    controller.record_completion(0);
    assert_eq!(controller.evaluate_mode(600), Some(IoMode::Polling));
    assert_eq!(controller.current_mode(), IoMode::Polling);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn test_scheduler_submit() {
    let scheduler = registered_scheduler();
    let device = DeviceId::Nvme {
        controller: 0,
        namespace: 1,
    };

    let mut future = scheduler.submit_command(device, IoCommand::Flush, IoPriority::Normal);
    let id = future.request_id();
    assert_eq!(scheduler.get_state(id), Some(IoState::Pending));
    let (route, command) = scheduler.take_submission(id).unwrap().0.into_parts();
    assert!(matches!(command, IoCommand::Flush));
    assert!(!future.cancel());
    scheduler.complete_request(route.finish(IoCompletion::control(Ok(0))));
    assert_eq!(scheduler.get_state(id), Some(IoState::Completed));
    assert_eq!(ready_result(&mut future), IoResult::Success(0));
    assert_eq!(scheduler.get_state(id), None);
}

fn ready_result(future: &mut IoFuture) -> IoResult {
    let mut context = Context::from_waker(Waker::noop());
    match Pin::new(future).poll(&mut context) {
        Poll::Ready(completion) => completion.result(),
        Poll::Pending => panic!("expected a terminal control result"),
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn queued_cancellation_preserves_one_terminal_result() {
    let scheduler = registered_scheduler();
    let mut future =
        scheduler.submit_command(DeviceId::Custom(1), IoCommand::Flush, IoPriority::Normal);
    let id = future.request_id();
    assert!(future.cancel());
    assert!(!future.cancel());
    assert!(scheduler.take_submission(id).is_none());
    assert_eq!(
        ready_result(&mut future),
        IoResult::Error(IoError::Cancelled)
    );
    assert_eq!(scheduler.stats.total_completed.load(Ordering::Relaxed), 1);
    assert_eq!(
        scheduler.stats.current_queue_depth.load(Ordering::Relaxed),
        0
    );
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn abandoned_in_flight_request_remains_owned_until_completion() {
    let scheduler = registered_scheduler();
    let future =
        scheduler.submit_command(DeviceId::Custom(1), IoCommand::Flush, IoPriority::Normal);
    let id = future.request_id();
    let (route, _) = scheduler.take_submission(id).unwrap().0.into_parts();
    drop(future);
    assert_eq!(scheduler.get_state(id), Some(IoState::InProgress));
    scheduler.complete_request(route.finish(IoCompletion::outcome_unknown(
        IoOperationType::Flush,
        IoError::Timeout,
    )));
    assert_eq!(scheduler.get_state(id), None);
    assert_eq!(scheduler.stats.total_completed.load(Ordering::Relaxed), 1);
    let retained = scheduler
        .abandoned_completions
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    assert_eq!(retained.len(), 1);
    assert_eq!(
        retained[0].result(),
        IoResult::OutcomeUnknown(IoError::Timeout)
    );
    drop(retained);
    scheduler.reap_abandoned();
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn only_controls_cancelled_by_abandonment_skip_retention() {
    for command in [IoCommand::Flush, IoCommand::Discard { lba: 0, blocks: 1 }] {
        let cancelled = IoCompletion::rejected(command, IoError::Cancelled);
        assert!(!IoScheduler::needs_abandoned_retention(&cancelled, true));
        assert!(IoScheduler::needs_abandoned_retention(&cancelled, false));
    }
    for completion in [
        IoCompletion::control(Ok(0)),
        IoCompletion::control(Err(IoError::NotSupported)),
        IoCompletion::outcome_unknown(IoOperationType::Flush, IoError::Timeout),
        IoCompletion::authority_quarantined(IoOperationType::Read, IoError::DeviceError),
    ] {
        assert!(IoScheduler::needs_abandoned_retention(&completion, true));
        assert!(IoScheduler::needs_abandoned_retention(&completion, false));
    }
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn queue_rejection_preserves_the_original_cpu_transfer() {
    use crate::resource_registry::dma::assert_abandoned_transfer_retirement;

    let scheduler = registered_scheduler();
    assert_abandoned_transfer_retirement(&scheduler, |buffer| {
        let lease = buffer.lease_id();
        let mut phase = RequestPhase::Queued(IoCommand::BlockRead {
            lba: 0,
            blocks: 1,
            buffer,
        });
        assert!(phase.reject_queued(IoError::NoResources));
        assert!(!phase.cancel());
        assert_eq!(phase.state(), IoState::Failed);
        let RequestPhase::Finished(completion) = phase else {
            panic!("an unpublished transfer must be terminal");
        };
        assert!(matches!(
            &completion,
            IoCompletion::TransferReturned {
                result: Err(IoError::NoResources),
                buffer
            } if buffer.lease_id() == lease
        ));
        scheduler.retain_abandoned(completion);
    });
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn queue_admission_retains_priority_and_fifo_order() {
    let scheduler = registered_scheduler();
    let device = DeviceId::Custom(1);
    let first = scheduler.submit_command(device, IoCommand::Flush, IoPriority::Normal);
    let high = scheduler.submit_command(device, IoCommand::Flush, IoPriority::High);
    let last = scheduler.submit_command(device, IoCommand::Flush, IoPriority::Normal);
    for mut future in [high, first, last] {
        assert_eq!(scheduler.next_request(), Some(future.request_id()));
        assert!(future.cancel());
        assert_eq!(
            ready_result(&mut future),
            IoResult::Error(IoError::Cancelled)
        );
    }
    assert_eq!(scheduler.next_request(), None);
    assert_eq!(scheduler.stats.max_queue_depth.load(Ordering::Relaxed), 3);
    assert_eq!(
        scheduler.stats.current_queue_depth.load(Ordering::Relaxed),
        0
    );
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn cancelled_and_dispatched_transfers_retire_the_returned_cpu_lease_once() {
    use crate::resource_registry::dma::assert_abandoned_transfer_retirement;

    for dispatched in [false, true] {
        let scheduler = registered_scheduler();
        assert_abandoned_transfer_retirement(&scheduler, |buffer| {
            let lease = buffer.lease_id();
            let command = IoCommand::BlockRead {
                lba: 0,
                blocks: 1,
                buffer,
            };
            let future = scheduler.submit_command(DeviceId::Custom(1), command, IoPriority::Normal);
            let id = future.request_id();
            assert_eq!(scheduler.next_request(), Some(id));
            let expected = if dispatched {
                // Take the route locally; no driver sees or arms this CPU lease.
                let (route, command) = scheduler.take_submission(id).unwrap().0.into_parts();
                assert!(!future.cancel());
                drop(future);
                scheduler.reap_abandoned();
                assert_eq!(scheduler.get_state(id), Some(IoState::InProgress));
                let completion = IoCompletion::rejected(command, IoError::NotSupported);
                scheduler.complete_request(route.finish(completion));
                IoError::NotSupported
            } else {
                assert!(future.cancel());
                drop(future);
                assert!(scheduler.take_submission(id).is_none());
                IoError::Cancelled
            };
            assert_eq!(scheduler.get_state(id), None);
            assert_eq!(scheduler.stats.total_completed.load(Ordering::Relaxed), 1);
            assert_eq!(
                scheduler.stats.current_queue_depth.load(Ordering::Relaxed),
                0
            );
            let retained = scheduler
                .abandoned_completions
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let [IoCompletion::TransferReturned { result, buffer }] = retained.as_slice() else {
                panic!("expected one returned CPU lease");
            };
            assert_eq!(*result, Err(expected));
            assert_eq!(buffer.lease_id(), lease);
        });
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn shutdown_cancels_only_queued_commands() {
    let scheduler = registered_scheduler();
    let device = DeviceId::Custom(1);
    let mut active = scheduler.submit_command(device, IoCommand::Flush, IoPriority::Normal);
    let (route, _) = scheduler
        .take_submission(active.request_id())
        .unwrap()
        .0
        .into_parts();
    let mut queued = scheduler.submit_command(device, IoCommand::Flush, IoPriority::Normal);
    scheduler.shutdown();
    let mut rejected = scheduler.submit_command(device, IoCommand::Flush, IoPriority::Normal);
    assert_eq!(
        ready_result(&mut queued),
        IoResult::Error(IoError::Cancelled)
    );
    assert_eq!(
        ready_result(&mut rejected),
        IoResult::Error(IoError::Cancelled)
    );
    assert!(!active.cancel());
    scheduler.complete_request(route.finish(IoCompletion::control(Ok(0))));
    assert_eq!(ready_result(&mut active), IoResult::Success(0));
    assert_eq!(
        scheduler.stats.current_queue_depth.load(Ordering::Relaxed),
        0
    );
    assert_eq!(scheduler.stats.total_completed.load(Ordering::Relaxed), 3);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn completion_hook_can_reenter_scheduler() {
    let scheduler = registered_scheduler();
    let mut future =
        scheduler.submit_command(DeviceId::Custom(1), IoCommand::Flush, IoPriority::Normal);
    let id = future.request_id();
    let observed = Arc::new(AtomicBool::new(false));
    let hook_scheduler = scheduler.clone();
    let hook_observed = observed.clone();
    assert!(
        scheduler
            .register_completion_hook(
                id,
                Box::new(move |status| {
                    assert_eq!(hook_scheduler.get_state(id), Some(IoState::Completed));
                    assert_eq!(status, IoResult::Success(0));
                    hook_observed.store(true, Ordering::Release);
                })
            )
            .is_ok()
    );
    let (route, _) = scheduler.take_submission(id).unwrap().0.into_parts();
    scheduler.complete_request(route.finish(IoCompletion::control(Ok(0))));
    assert!(observed.load(Ordering::Acquire));
    assert_eq!(ready_result(&mut future), IoResult::Success(0));
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn replacing_waker_drops_its_owner_outside_scheduler_lock() {
    struct ReentrantWake {
        scheduler: alloc::sync::Weak<IoScheduler>,
        request: IoRequestId,
        dropped: Arc<AtomicBool>,
    }
    #[expect(
        clippy::manual_noop_waker,
        reason = "the custom last-owner destructor is the reentrancy contract under test"
    )]
    impl alloc::task::Wake for ReentrantWake {
        fn wake(self: Arc<Self>) {}
    }
    impl Drop for ReentrantWake {
        fn drop(&mut self) {
            let scheduler = self.scheduler.upgrade().unwrap();
            assert_eq!(scheduler.get_state(self.request), Some(IoState::Pending));
            self.dropped.store(true, Ordering::Release);
        }
    }
    let scheduler = registered_scheduler();
    let mut future =
        scheduler.submit_command(DeviceId::Custom(1), IoCommand::Flush, IoPriority::Normal);
    let dropped = Arc::new(AtomicBool::new(false));
    let waker = Waker::from(Arc::new(ReentrantWake {
        scheduler: Arc::downgrade(&scheduler),
        request: future.request_id(),
        dropped: dropped.clone(),
    }));
    assert!(
        Pin::new(&mut future)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(waker);
    assert!(!dropped.load(Ordering::Acquire));
    assert!(
        Pin::new(&mut future)
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert!(dropped.load(Ordering::Acquire));
    assert!(future.cancel());
    assert_eq!(
        ready_result(&mut future),
        IoResult::Error(IoError::Cancelled)
    );
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn completion_wakes_only_the_current_observer() {
    struct CountWake(AtomicU64);
    impl alloc::task::Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    let scheduler = registered_scheduler();
    let mut future =
        scheduler.submit_command(DeviceId::Custom(1), IoCommand::Flush, IoPriority::Normal);
    let first = Arc::new(CountWake(AtomicU64::new(0)));
    let current = Arc::new(CountWake(AtomicU64::new(0)));
    for counter in [&first, &current] {
        let waker = Waker::from(counter.clone());
        assert!(
            Pin::new(&mut future)
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
    }
    let (route, _) = scheduler
        .take_submission(future.request_id())
        .unwrap()
        .0
        .into_parts();
    scheduler.complete_request(route.finish(IoCompletion::control(Ok(0))));
    assert_eq!(first.0.load(Ordering::Relaxed), 0);
    assert_eq!(current.0.load(Ordering::Relaxed), 1);
    assert_eq!(ready_result(&mut future), IoResult::Success(0));
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn unregister_drops_the_last_poller_after_releasing_the_registry() {
    struct LastPoller {
        executor: alloc::sync::Weak<PollingExecutor>,
        dropped_unlocked: Arc<AtomicBool>,
    }
    impl PollHandler for LastPoller {
        fn is_ready(&self) -> bool {
            false
        }
        fn poll_completions(&self) -> Vec<DeviceCompletion> {
            Vec::new()
        }
    }
    impl Drop for LastPoller {
        fn drop(&mut self) {
            if let Some(executor) = self.executor.upgrade()
                && let Some(Ok(handlers)) = executor.poll_handlers.try_read()
            {
                self.dropped_unlocked
                    .store(handlers.groups.is_empty(), Ordering::Release);
            }
        }
    }
    let executor = Arc::new(PollingExecutor::new(registered_scheduler()));
    let dropped_unlocked = Arc::new(AtomicBool::new(false));
    let device = DeviceId::Custom(1);
    executor.register_handler(
        device,
        Arc::new(LastPoller {
            executor: Arc::downgrade(&executor),
            dropped_unlocked: dropped_unlocked.clone(),
        }),
    );
    executor.start();
    assert_eq!(executor.poll_once(), 0);
    assert!(executor.unregister_handler(device));
    assert!(dropped_unlocked.load(Ordering::Acquire));
    assert!(!executor.unregister_handler(device));
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn poll_snapshot_visits_every_queue_in_device_and_registration_order() {
    struct OrderedPoller {
        next: Arc<AtomicU32>,
        ordinal: u32,
    }
    impl PollHandler for OrderedPoller {
        fn is_ready(&self) -> bool {
            true
        }
        fn poll_completions(&self) -> Vec<DeviceCompletion> {
            assert_eq!(self.next.fetch_add(1, Ordering::Relaxed), self.ordinal);
            Vec::new()
        }
    }

    let executor = PollingExecutor::new(registered_scheduler());
    executor.start();
    assert_eq!(executor.poll_once(), 0);
    let next = Arc::new(AtomicU32::new(0));
    for (device, ordinal) in [(2, 2), (1, 0), (1, 1)] {
        executor.register_handler(
            DeviceId::Custom(device),
            Arc::new(OrderedPoller {
                next: next.clone(),
                ordinal,
            }),
        );
    }
    assert_eq!(executor.poll_once(), 0);
    assert_eq!(next.load(Ordering::Relaxed), 3);

    assert!(executor.unregister_handler(DeviceId::Custom(2)));
    next.store(0, Ordering::Relaxed);
    assert_eq!(executor.poll_once(), 0);
    assert_eq!(next.load(Ordering::Relaxed), 2);

    executor.register_handler(
        DeviceId::Custom(1),
        Arc::new(OrderedPoller {
            next: next.clone(),
            ordinal: 2,
        }),
    );
    next.store(0, Ordering::Relaxed);
    assert_eq!(executor.poll_once(), 0);
    assert_eq!(next.load(Ordering::Relaxed), 3);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn poll_callback_can_unregister_without_losing_completion() {
    struct RetiringPoller {
        executor: alloc::sync::Weak<PollingExecutor>,
        completion: PoisonLock<Option<DeviceCompletion>>,
        device: DeviceId,
    }
    impl PollHandler for RetiringPoller {
        fn is_ready(&self) -> bool {
            true
        }
        fn poll_completions(&self) -> Vec<DeviceCompletion> {
            assert!(
                self.executor
                    .upgrade()
                    .unwrap()
                    .unregister_handler(self.device)
            );
            self.completion
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .take()
                .into_iter()
                .collect()
        }
    }
    let scheduler = registered_scheduler();
    let executor = Arc::new(PollingExecutor::new(scheduler.clone()));
    let device = DeviceId::Custom(1);
    let mut future = scheduler.submit_command(device, IoCommand::Flush, IoPriority::Normal);
    let (route, _) = scheduler
        .take_submission(future.request_id())
        .unwrap()
        .0
        .into_parts();
    executor.register_handler(
        device,
        Arc::new(RetiringPoller {
            executor: Arc::downgrade(&executor),
            completion: PoisonLock::new(Some(route.finish(IoCompletion::control(Ok(0))))),
            device,
        }),
    );
    executor.start();
    assert_eq!(executor.poll_once(), 1);
    assert_eq!(executor.poll_once(), 0);
    assert_eq!(ready_result(&mut future), IoResult::Success(0));
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn service_turn_retries_retirement_once_after_all_poll_notifications() {
    use crate::resource_registry::dma::assert_single_retirement_turn;

    struct OneCompletion {
        polls: AtomicU32,
        completion: PoisonLock<Option<DeviceCompletion>>,
    }
    impl PollHandler for OneCompletion {
        fn is_ready(&self) -> bool {
            true
        }
        fn poll_completions(&self) -> Vec<DeviceCompletion> {
            self.polls.fetch_add(1, Ordering::Relaxed);
            self.completion
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .take()
                .into_iter()
                .collect()
        }
    }

    let scheduler = registered_scheduler();
    let coordinator = HybridIoCoordinator::new(scheduler.clone());
    let executor = coordinator.polling_executor();
    let device = DeviceId::Custom(1);
    let mut future = scheduler.submit_command(device, IoCommand::Flush, IoPriority::Normal);
    let request = scheduler.next_request().unwrap();
    assert_eq!(request, future.request_id());
    let (route, _) = scheduler.take_submission(request).unwrap().0.into_parts();
    let poller = Arc::new(OneCompletion {
        polls: AtomicU32::new(0),
        completion: PoisonLock::new(Some(route.finish(IoCompletion::control(Ok(0))))),
    });
    executor.register_handler(device, poller.clone());

    coordinator.set_global_mode(IoMode::Interrupt);
    assert_single_retirement_turn(&scheduler, || {
        assert_eq!(executor.poll_once(), 0);
        assert_eq!(executor.poll_batch(), 0);
        coordinator.poll_by_global_mode();
    });
    assert_eq!(poller.polls.load(Ordering::Relaxed), 0);

    coordinator.set_global_mode(IoMode::Polling);
    assert_single_retirement_turn(&scheduler, || coordinator.poll_by_global_mode());
    assert_eq!(poller.polls.load(Ordering::Relaxed), 2);
    assert_eq!(ready_result(&mut future), IoResult::Success(0));

    coordinator.set_global_mode(IoMode::Hybrid);
    assert_single_retirement_turn(&scheduler, || coordinator.poll_by_global_mode());
    assert_eq!(poller.polls.load(Ordering::Relaxed), 3);
    assert_single_retirement_turn(&scheduler, || assert_eq!(executor.poll_once(), 0));
    assert_single_retirement_turn(&scheduler, || assert_eq!(executor.poll_batch(), 0));
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
#[test]
fn cancelling_and_dispatching_on_different_threads_has_one_winner() {
    use std::sync::Barrier;
    for _ in 0..128 {
        let scheduler = registered_scheduler();
        let future =
            scheduler.submit_command(DeviceId::Custom(1), IoCommand::Flush, IoPriority::Normal);
        let id = future.request_id();
        let start = Barrier::new(2);
        std::thread::scope(|scope| {
            let cancel = scope.spawn(|| {
                start.wait();
                let cancelled = future.cancel();
                (cancelled, future)
            });
            start.wait();
            let submitted = scheduler.take_submission(id);
            let (cancelled, mut future) = cancel.join().unwrap();
            match submitted {
                Some((submission, _target)) => {
                    assert!(!cancelled);
                    let (route, _) = submission.into_parts();
                    scheduler.complete_request(route.finish(IoCompletion::control(Ok(0))));
                    assert_eq!(ready_result(&mut future), IoResult::Success(0));
                }
                None => {
                    assert!(cancelled);
                    assert_eq!(
                        ready_result(&mut future),
                        IoResult::Error(IoError::Cancelled)
                    );
                }
            }
        });
        assert_eq!(scheduler.stats.total_completed.load(Ordering::Relaxed), 1);
        assert_eq!(
            scheduler.stats.current_queue_depth.load(Ordering::Relaxed),
            0
        );
    }
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn storage_routes_preserve_registration_and_transport_coordinates() {
    use kernel_api::abi::driver::PackedPciLocation;
    for (route, encoded) in [
        (
            DeviceId::Nvme {
                controller: 255,
                namespace: u32::MAX,
            },
            0x0100_00ff_ffff_ffff,
        ),
        (
            DeviceId::Ahci {
                controller: PackedPciLocation::new(0x1234, 0x56, 0x1b, 7),
                port: 31,
            },
            0x0300_1234_561b_071f,
        ),
        (
            DeviceId::RegisteredBlock { handle: 1 },
            0x0400_0000_0000_0001,
        ),
        (
            DeviceId::RegisteredBlock {
                handle: DeviceId::MAX_STORAGE_REGISTRATION,
            },
            0x04ff_ffff_ffff_ffff,
        ),
    ] {
        assert_eq!(route.storage_id(), Some(encoded));
        assert_eq!(DeviceId::from_storage_id(encoded), Some(route));
    }
    for invalid in [
        0,
        0x0100_0000_0000_0000,
        0x0100_0100_0000_0001,
        0x0300_0000_0020_0000,
        0x0300_0000_0000_0020,
        0x0400_0000_0000_0000,
    ] {
        assert_eq!(DeviceId::from_storage_id(invalid), None);
    }
    assert_eq!(
        DeviceId::RegisteredBlock {
            handle: DeviceId::MAX_STORAGE_REGISTRATION + 1,
        }
        .storage_id(),
        None
    );
}
