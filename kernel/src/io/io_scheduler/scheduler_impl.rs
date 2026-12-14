use super::*;

mod io_future;
pub use io_future::*;

impl Default for IoScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl IoScheduler {
    pub const fn new() -> Self {
        Self {
            queues: [
                PoisonLock::new(VecDeque::new()),
                PoisonLock::new(VecDeque::new()),
                PoisonLock::new(VecDeque::new()),
                PoisonLock::new(VecDeque::new()),
                PoisonLock::new(VecDeque::new()),
            ],
            requests: PoisonLock::new(BTreeMap::new()),
            mode_controllers: PoisonRwLock::new(BTreeMap::new()),
            device_ops: PoisonRwLock::new(BTreeMap::new()),
            stats: IoSchedulerStats::new(),
            abandoned_completions: PoisonLock::new(Vec::new()),
            failed_closes: PoisonLock::new(VecDeque::new()),
            shutdown: AtomicBool::new(false),
        }
    }

    pub fn register_device(&self, device: DeviceId, thresholds: ModeThresholds) {
        self.register_prepared_mode(
            device,
            Arc::new(DeviceIoModeController::new(device, thresholds)),
        );
    }

    pub(crate) fn register_prepared_mode(
        &self,
        device: DeviceId,
        controller: Arc<DeviceIoModeController>,
    ) {
        let retired_mode = self
            .mode_controllers
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .insert(device, controller);
        drop(retired_mode);
    }

    pub fn register_device_ops(&self, device: DeviceId, ops: Arc<dyn DeviceOps>) {
        let retired = self
            .device_ops
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .insert(device, ops);
        drop(retired);
    }

    pub fn unregister_device(&self, device: DeviceId) -> bool {
        let retired_mode = self
            .mode_controllers
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&device);
        drop(retired_mode);
        let retired = self
            .device_ops
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&device);
        let removed = retired.is_some();
        drop(retired);
        removed
    }

    pub fn get_device_ops(&self, device: DeviceId) -> Option<Arc<dyn DeviceOps>> {
        self.device_ops
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .get(&device)
            .cloned()
    }

    pub fn registered_devices(&self) -> Vec<DeviceId> {
        self.device_ops
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .keys()
            .copied()
            .collect()
    }

    /// Enqueue one owned command. Shutdown rejection still returns its complete
    /// CPU ownership through the same completion consumer as normal requests.
    ///
    /// # Panics
    /// Request identity exhaustion is terminal; identities must never wrap and
    /// replace live requests. No further command is admitted in that case.
    pub fn submit_command(
        self: &Arc<Self>,
        device: DeviceId,
        command: IoCommand,
        priority: IoPriority,
    ) -> IoFuture {
        self.enqueue(device, self.get_device_ops(device), command, priority)
    }

    /// A retained device lease binds admission to this owner. Queue dispatch
    /// cannot resolve the locator to a replacement device after a wait.
    pub(crate) fn submit_to_device(
        self: &Arc<Self>,
        device: DeviceId,
        target: Arc<dyn DeviceOps>,
        command: IoCommand,
        priority: IoPriority,
    ) -> IoFuture {
        self.enqueue(device, Some(target), command, priority)
    }

    fn enqueue(
        self: &Arc<Self>,
        device: DeviceId,
        target: Option<Arc<dyn DeviceOps>>,
        command: IoCommand,
        priority: IoPriority,
    ) -> IoFuture {
        let id = IoRequestId::next();
        let mut requests = self
            .requests
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let phase = if self.shutdown.load(Ordering::Acquire) {
            RequestPhase::Finished(IoCompletion::rejected(command, IoError::Cancelled))
        } else if target.is_some() {
            RequestPhase::Queued(command)
        } else {
            RequestPhase::Finished(IoCompletion::rejected(command, IoError::NotSupported))
        };
        let mut pending = matches!(phase, RequestPhase::Queued(_));
        requests.insert(
            id,
            IoRequest {
                id,
                device,
                phase,
                target,
                submitted_at: current_tick(),
                waker: None,
                hook: None,
                abandoned: false,
            },
        );
        self.stats.total_submitted.fetch_add(1, Ordering::Relaxed);
        if pending {
            let mut queue = self.queues[priority as usize]
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if queue.try_reserve(1).is_ok() {
                let depth = self
                    .stats
                    .current_queue_depth
                    .fetch_add(1, Ordering::Relaxed)
                    + 1;
                self.stats
                    .max_queue_depth
                    .fetch_max(depth, Ordering::Relaxed);
                queue.push_back(id);
            } else {
                // No ID was published. The original command is still exclusively
                // owned by this request, including any CPU transfer lease.
                let request = requests.get_mut(&id).expect("new request remains locked");
                let rejected = request.phase.reject_queued(IoError::NoResources);
                assert!(rejected, "new request was queued under the same lock");
                pending = false;
            }
        }
        if !pending {
            self.stats.total_completed.fetch_add(1, Ordering::Relaxed);
            self.stats.total_errors.fetch_add(1, Ordering::Relaxed);
        }
        IoFuture {
            scheduler: self.clone(),
            request_id: id,
        }
    }

    fn next_request(&self) -> Option<IoRequestId> {
        for queue in self.queues.iter().rev() {
            if let Some(id) = queue
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .pop_front()
            {
                return Some(id);
            }
        }
        None
    }

    /// Dispatch and cancellation both consume Queued under the same lock.
    /// No command can be borrowed, cloned, or dispatched twice.
    fn take_submission(&self, id: IoRequestId) -> Option<(IoSubmission, Arc<dyn DeviceOps>)> {
        let mut requests = self
            .requests
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if self.shutdown.load(Ordering::Acquire) {
            return None;
        }
        let request = requests.get_mut(&id)?;
        if !matches!(request.phase, RequestPhase::Queued(_)) {
            return None;
        }
        let RequestPhase::Queued(command) =
            core::mem::replace(&mut request.phase, RequestPhase::Dispatched)
        else {
            unreachable!("queued phase was checked under exclusive ownership")
        };
        Some((
            IoSubmission {
                completion: IoCompletionRoute {
                    request_id: request.id,
                    device: request.device,
                },
                command,
            },
            Arc::clone(
                request
                    .target
                    .as_ref()
                    .expect("queued request admitted a device owner"),
            ),
        ))
    }

    fn report_completion_stats(&self, device: DeviceId, submitted_at: u64, status: IoResult) {
        self.stats.total_completed.fetch_add(1, Ordering::Relaxed);
        self.stats
            .current_queue_depth
            .fetch_sub(1, Ordering::Relaxed);
        if !matches!(status, IoResult::Success(_)) {
            self.stats.total_errors.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(controller) = self
            .mode_controllers
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .get(&device)
        {
            controller.record_completion(
                current_tick()
                    .saturating_sub(submitted_at)
                    .saturating_mul(1000),
            );
        }
    }

    /// Accept only the terminal outcome of a dispatched request. A duplicate,
    /// late, or unmatched event cannot overwrite another completion or consume
    /// queued CPU ownership; its resources remain in the finalization owner.
    pub(super) fn complete_request(&self, event: DeviceCompletion) {
        let DeviceCompletion { route, completion } = event;
        let id = route.request_id;
        let status = completion.result();
        let (notification, retired) = {
            let mut requests = self
                .requests
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let Some(request) = requests.get_mut(&id).filter(|request| {
                request.device == route.device && matches!(request.phase, RequestPhase::Dispatched)
            }) else {
                drop(requests);
                self.retain_abandoned(completion);
                self.stats
                    .unmatched_completions
                    .fetch_add(1, Ordering::Relaxed);
                return;
            };
            request.phase = RequestPhase::Finished(completion);
            let notification = (
                request.device,
                request.submitted_at,
                request.waker.take(),
                request.hook.take(),
            );
            let retired = if request.abandoned {
                requests.remove(&id)
            } else {
                None
            };
            (notification, retired)
        };
        if let Some(request) = retired {
            let RequestPhase::Finished(completion) = request.phase else {
                unreachable!("retired request reached completion");
            };
            self.retain_abandoned(completion);
        }
        self.deliver_completion(notification, status);
    }

    fn deliver_completion(
        &self,
        (device, submitted_at, waker, hook): (DeviceId, u64, Option<Waker>, Option<CompletionHook>),
        status: IoResult,
    ) {
        self.report_completion_stats(device, submitted_at, status);
        // No scheduler lock may be held while invoking a reentrant consumer.
        if let Some(hook) = hook {
            hook.run(status);
        }
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Cancel before dispatch and preserve the original CPU lease. Once
    /// dispatched, cancellation is only abandonment of observation, never a
    /// claim that device access has stopped.
    pub(super) fn cancel_request(&self, id: IoRequestId) -> bool {
        let (notification, retired) = {
            let mut requests = self
                .requests
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let Some(request) = requests.get_mut(&id) else {
                return false;
            };
            if !request.phase.cancel() {
                return false;
            }
            let notification = (
                request.device,
                request.submitted_at,
                request.waker.take(),
                request.hook.take(),
            );
            let retired = if request.abandoned {
                requests.remove(&id)
            } else {
                None
            };
            (notification, retired)
        };
        if let Some(request) = retired {
            let RequestPhase::Finished(completion) = request.phase else {
                unreachable!("retired request reached completion");
            };
            self.retain_abandoned(completion);
        }
        self.deliver_completion(notification, IoResult::Error(IoError::Cancelled));
        true
    }

    /// A dropped future cannot release a driver's in-flight buffer. A returned
    /// or not-yet-submitted lease is moved to this scheduler's finalization owner.
    fn abandon_request(&self, id: IoRequestId) {
        let (retired_waker, notification, retired) = {
            let mut requests = self
                .requests
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let Some(request) = requests.get_mut(&id) else {
                return;
            };
            request.abandoned = true;
            let retired_waker = request.waker.take();
            let notification = request.phase.cancel().then(|| {
                (
                    request.device,
                    request.submitted_at,
                    None,
                    request.hook.take(),
                )
            });
            let retired = if matches!(request.phase, RequestPhase::Finished(_)) {
                requests.remove(&id)
            } else {
                None
            };
            (retired_waker, notification, retired)
        };
        if let Some(request) = retired {
            let RequestPhase::Finished(completion) = request.phase else {
                unreachable!("retired request reached completion");
            };
            // Only this call's queued cancellation produces a notification.
            // A never-issued control has no buffer or device outcome to retire.
            if Self::needs_abandoned_retention(&completion, notification.is_some()) {
                self.retain_abandoned(completion);
            }
        }
        drop(retired_waker);
        if let Some(notification) = notification {
            self.deliver_completion(notification, IoResult::Error(IoError::Cancelled));
        }
    }

    fn needs_abandoned_retention(completion: &IoCompletion, cancelled_while_queued: bool) -> bool {
        !matches!(
            completion,
            IoCompletion::Control { result: Err(IoError::Cancelled) } if cancelled_while_queued
        )
    }

    pub fn get_state(&self, id: IoRequestId) -> Option<IoState> {
        self.requests
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&id)
            .map(|request| request.phase.state())
    }

    /// A status projection has no ownership or completion-publication authority.
    pub fn get_result(&self, id: IoRequestId) -> Option<IoResult> {
        self.requests
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&id)
            .and_then(|request| match &request.phase {
                RequestPhase::Finished(completion) => Some(completion.result()),
                _ => None,
            })
    }

    /// Poll and waker registration share a lock with completion publication.
    fn poll_result_or_register_waker(&self, id: IoRequestId, waker: &Waker) -> Poll<IoCompletion> {
        // RawWaker clone/drop callbacks may be reentrant. Neither runs while
        // holding scheduler state, including when replacing an older waker.
        let replacement = waker.clone();
        let mut requests = self
            .requests
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let Some(request) = requests.get_mut(&id) else {
            return Poll::Ready(IoCompletion::control(Err(IoError::InvalidParameter)));
        };
        if matches!(request.phase, RequestPhase::Finished(_)) {
            let request = requests
                .remove(&id)
                .expect("request remains under the same lock");
            drop(requests);
            let RequestPhase::Finished(completion) = request.phase else {
                unreachable!("terminal phase was checked under exclusive ownership")
            };
            Poll::Ready(completion)
        } else {
            let retired = if request
                .waker
                .as_ref()
                .is_none_or(|old| !old.will_wake(waker))
            {
                request.waker.replace(replacement)
            } else {
                Some(replacement)
            };
            drop(requests);
            drop(retired);
            Poll::Pending
        }
    }

    /// Register one status observer. Returning the hook on failure preserves
    /// the caller's notification responsibility.
    ///
    /// # Errors
    /// Returns the hook if the request was consumed or already has an observer.
    pub fn register_completion_hook(
        &self,
        id: IoRequestId,
        hook: CompletionHook,
    ) -> Result<(), CompletionHook> {
        let status = {
            let mut requests = self
                .requests
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let Some(request) = requests.get_mut(&id) else {
                return Err(hook);
            };
            if request.hook.is_some() {
                return Err(hook);
            }
            match &request.phase {
                RequestPhase::Finished(completion) => completion.result(),
                _ => {
                    request.hook = Some(hook);
                    return Ok(());
                }
            }
        };
        hook.run(status);
        Ok(())
    }

    fn retain_abandoned(&self, completion: IoCompletion) {
        self.abandoned_completions
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(completion);
    }

    fn retain_failed_close(&self, failure: kernel_api::dma::DmaCloseError) {
        // Owner cleanup may already have retired this generation. It cannot
        // become current again; drop the stale token outside the queue lock.
        if failure.cause() == kernel_api::dma::DmaLeaseError::StaleLease {
            return;
        }
        self.failed_closes
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push_back(failure);
    }

    /// Consume a returned CPU lease. Incomplete retirement stays with this
    /// scheduler; callers receive the original cause even for stale leases.
    pub(crate) fn finalize_transfer(
        &self,
        buffer: CpuDmaLease,
    ) -> Result<(), kernel_api::dma::DmaLeaseError> {
        match buffer.close() {
            Ok(()) => Ok(()),
            Err(failure) => {
                let cause = failure.cause();
                self.retain_failed_close(failure);
                Err(cause)
            }
        }
    }

    /// Resume failed retirement outside request and retention locks, then close
    /// abandoned completions. Each retained lease is attempted at most once per
    /// turn; repeated failure preserves its allocation and completed unmap steps.
    pub fn reap_abandoned(&self) {
        const RETIREMENT_BATCH_LIMIT: usize = 64;
        let retiring: [Option<kernel_api::dma::DmaCloseError>; RETIREMENT_BATCH_LIMIT] = {
            let mut retained = self
                .failed_closes
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            core::array::from_fn(|_| retained.pop_front())
        };
        for failure in retiring.into_iter().flatten() {
            let (_, lease) = failure.into_parts();
            if let Err(failure) = lease.retry_close() {
                self.retain_failed_close(failure);
            }
        }
        let completions = core::mem::take(
            &mut *self
                .abandoned_completions
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
        );
        for completion in completions {
            if let IoCompletion::TransferReturned { buffer, .. } = completion {
                match self.finalize_transfer(buffer) {
                    Ok(()) => {}
                    Err(kernel_api::dma::DmaLeaseError::StaleLease) => {
                        log::warn!("abandoned I/O transfer close not retained: StaleLease");
                    }
                    Err(cause) => log::warn!("abandoned I/O transfer close retained: {cause:?}"),
                }
            }
        }
    }

    pub fn device_mode(&self, device: DeviceId) -> IoMode {
        self.mode_controllers
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .get(&device)
            .map_or(IoMode::Interrupt, |controller| controller.current_mode())
    }

    pub fn evaluate_modes(&self, current_tick: u64) {
        for controller in self
            .mode_controllers
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .values()
        {
            controller.evaluate_mode(current_tick);
        }
    }

    pub fn stats(&self) -> &IoSchedulerStats {
        &self.stats
    }

    /// Stop admission, cancel queued owners, and leave dispatched requests with
    /// their device owners. This does not assert hardware shutdown completion.
    pub fn shutdown(&self) {
        let pending: Vec<_> = {
            let requests = self
                .requests
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            self.shutdown.store(true, Ordering::Release);
            requests
                .iter()
                .filter_map(|(id, request)| {
                    matches!(request.phase, RequestPhase::Queued(_)).then_some(*id)
                })
                .collect()
        };
        for id in pending {
            self.cancel_request(id);
        }
        self.reap_abandoned();
    }

    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }
}
