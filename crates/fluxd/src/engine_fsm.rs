//! Event-driven §9.4 engine supervision FSM built as one algebraic state enum.
//!
//! Every combination of running child, in-flight `sing-box check -c`,
//! cold-start arming pause, graceful stop, readiness wait, and listener
//! registration lives in a single [`EngineState`] variant so illegal parallel
//! combinations are unrepresentable at compile time.
//!
//! Pending subscription bytes (`PendingSubBytes`) move **by ownership** into
//! [`CandidatePlan`] when a candidate generation opens and are released
//! automatically on any rejection, cancellation, or failure, eliminating
//! orphaned generation locks by construction.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use flux_core::engine_config::{self, EngineParams};
use flux_core::runtime::Generations;
use flux_core::subscription::RemoteSource;

use crate::engine_process::{
    drain_output_head, draw_ports, generated_bytes_equal, has_exited, is_retryable,
    ready_deadline_for, signal, spawn, spawn_check, terminate, verify_process_identity,
    write_effective, EngineCheck, EngineChild, EngineError, EngineSpec, LineBuffer, CHECK_DEADLINE,
    READY_DEADLINE, TERMINATE_GRACE,
};
use crate::epoll::{Poller, Timer};
use crate::layout::Layout;
use crate::listeners::find_verified_listeners;

/// Uncommitted remote subscription bytes owned by an in-flight candidate.
pub(crate) type PendingSubBytes = BTreeMap<RemoteSource, Vec<u8>>;

#[derive(Debug)]
struct OldGeneration {
    params: EngineParams,
    effective: PathBuf,
}

#[derive(Debug)]
struct CandidatePlan {
    generation: u64,
    params: EngineParams,
    candidate: PathBuf,
    user: serde_json::Value,
    empty_groups: Vec<String>,
    old: Option<OldGeneration>,
    /// True on a cold-start (not yet armed) candidate so the reactor arms
    /// the data plane after `sing-box check -c` succeeds and before `run` spawns.
    needs_arm_before_spawn: bool,
    /// Remote subscription bytes staged for this candidate; persisted only
    /// when this generation reaches listener registration commit.
    pending_sub: Option<PendingSubBytes>,
}

impl CandidatePlan {
    fn remove_candidate(&self) {
        let _ = fs::remove_file(&self.candidate);
    }

    fn remove_old(&self) {
        if let Some(old) = &self.old {
            let _ = fs::remove_file(&old.effective);
        }
    }

    fn cleanup_all(&self) {
        self.remove_candidate();
        self.remove_old();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CheckDisposition {
    Normal,
    TimedOut,
    Cancelled,
    SupervisionFailed(String),
}

#[derive(Debug)]
enum StartRole {
    Candidate(CandidatePlan),
    Recovery { candidate_error: EngineError },
}

impl StartRole {
    fn into_stop_next(self, error: EngineError) -> StopNext {
        match self {
            Self::Candidate(plan) => StopNext::Recover {
                plan,
                candidate_error: error,
            },
            Self::Recovery { candidate_error } => StopNext::FinishRecoveryFailure {
                candidate_error,
                recovery_error: error,
            },
        }
    }

    fn cleanup_on_cancel(&self) {
        if let Self::Candidate(plan) = self {
            plan.remove_old();
        }
    }
}

#[derive(Debug)]
enum StopNext {
    StartCandidate(CandidatePlan),
    Recover {
        plan: CandidatePlan,
        candidate_error: EngineError,
    },
    FinishRecoveryFailure {
        candidate_error: EngineError,
        recovery_error: EngineError,
    },
    /// Stop all engine work and settle in [`EngineState::Idle`].
    Idle,
}

/// Single algebraic state of the engine supervisor.
#[derive(Debug)]
enum EngineState {
    Idle,
    Running {
        child: EngineChild,
    },
    Checking {
        active: Option<EngineChild>,
        check: EngineCheck,
        plan: CandidatePlan,
        deadline: Instant,
        disposition: CheckDisposition,
    },
    AwaitingArm {
        active: Option<EngineChild>,
        plan: CandidatePlan,
    },
    Stopping {
        child: EngineChild,
        next: StopNext,
        deadline: Instant,
        kill_sent: bool,
    },
    Starting {
        child: EngineChild,
        role: StartRole,
        deadline: Instant,
        backoff: Duration,
    },
    AwaitingRegister {
        child: EngineChild,
        role: StartRole,
    },
}

/// Stable epoll tokens owned by [`EngineSupervisor`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct EngineTokens {
    pub pidfd: u64,
    pub out: u64,
    pub tx_pidfd: u64,
    pub tx_out: u64,
    pub check_pidfd: u64,
    pub check_out: u64,
}

/// Terminal or handoff event emitted by [`EngineSupervisor`] back to the reactor.
#[derive(Debug)]
pub(crate) enum EngineEvent {
    /// Transaction still in flight or idle.
    None,
    /// `sing-box check -c` passed for a cold-start candidate whose data plane
    /// has not been armed yet (Decision 1A). The reactor must enforce policy
    /// and call [`EngineSupervisor::launch_checked`] or [`EngineSupervisor::abort_checked`].
    CheckPassedNeedsArm,
    /// A child reached 4/4 verified sockets and is awaiting listener registration.
    ReadyToRegister,
    /// The active supervised engine exited unexpectedly.
    ActiveExited {
        /// True when a replacement candidate is still being checked.
        during_check: bool,
        ran_for: Duration,
        exit: String,
        output_head: String,
    },
    /// A candidate or recovery transaction terminated in error.
    TransactionFailed {
        error: EngineError,
        recovery_error: Option<EngineError>,
        retryable: bool,
    },
    /// The old engine survived SIGKILL confirmation; supervision is retained.
    StopConfirmationFailed,
    /// All engine work was cancelled and stopped cleanly into [`EngineState::Idle`].
    Stopped,
}

/// Owns the algebraic [`EngineState`] FSM, generation numbering, and child
/// output line buffering.
pub(crate) struct EngineSupervisor {
    state: EngineState,
    timer: Timer,
    line_buf: LineBuffer,
    pub generations: Generations,
    current_user: Option<serde_json::Value>,
    current_empty_groups: Vec<String>,
    tokens: EngineTokens,
}

impl EngineSupervisor {
    pub fn new(tokens: EngineTokens) -> io::Result<Self> {
        Ok(Self {
            state: EngineState::Idle,
            timer: Timer::new()?,
            line_buf: LineBuffer::default(),
            generations: Generations::new(),
            current_user: None,
            current_empty_groups: Vec::new(),
            tokens,
        })
    }

    pub fn timer_fd(&self) -> RawFd {
        self.timer.as_raw_fd()
    }

    pub fn child(&self) -> Option<&EngineChild> {
        match &self.state {
            EngineState::Running { child } | EngineState::AwaitingRegister { child, .. } => {
                Some(child)
            }
            EngineState::Checking { active, .. } | EngineState::AwaitingArm { active, .. } => {
                active.as_ref()
            }
            EngineState::Idle | EngineState::Stopping { .. } | EngineState::Starting { .. } => None,
        }
    }

    pub fn has_child(&self) -> bool {
        self.child().is_some()
    }

    pub fn is_idle(&self) -> bool {
        matches!(self.state, EngineState::Idle)
    }

    pub fn awaiting_commit(&self) -> bool {
        matches!(self.state, EngineState::AwaitingRegister { .. })
    }

    pub fn is_busy(&self) -> bool {
        !matches!(self.state, EngineState::Idle | EngineState::Running { .. })
    }

    /// True while a cancellation stop toward [`EngineState::Idle`] is in flight.
    /// False during a hot-reload switch in `DesiredMode::Run`.
    pub fn is_stopping_to_idle(&self) -> bool {
        matches!(
            self.state,
            EngineState::Stopping {
                next: StopNext::Idle,
                ..
            } | EngineState::Checking {
                disposition: CheckDisposition::Cancelled,
                ..
            }
        )
    }

    pub fn current_user(&self) -> Option<&serde_json::Value> {
        self.current_user.as_ref()
    }

    pub fn current_empty_groups(&self) -> &[String] {
        &self.current_empty_groups
    }

    pub fn set_current_empty_groups(&mut self, empty_groups: Vec<String>) {
        self.current_empty_groups = empty_groups;
    }

    pub fn needs_switch(&self, candidate: &serde_json::Value) -> bool {
        self.has_child()
            && self
                .current_user
                .as_ref()
                .is_none_or(|current| !generated_bytes_equal(current, candidate))
    }

    pub fn take_listeners(&mut self) -> Option<[OwnedFd; 4]> {
        match &mut self.state {
            EngineState::Running { child } | EngineState::AwaitingRegister { child, .. } => {
                child.listeners.take()
            }
            EngineState::Checking { active, .. } | EngineState::AwaitingArm { active, .. } => {
                active.as_mut().and_then(|child| child.listeners.take())
            }
            EngineState::Idle | EngineState::Stopping { .. } | EngineState::Starting { .. } => None,
        }
    }

    pub fn mark_registered(&mut self) {
        self.set_registered(true);
    }

    /// Clears `registered` on the active child (for example after a
    /// `listener_rollback_failed` error) so `Phase::observe` never stays
    /// `Active` with broken `SOCKMAP` slots.
    pub fn mark_unregistered(&mut self) {
        self.set_registered(false);
    }

    fn set_registered(&mut self, registered: bool) {
        match &mut self.state {
            EngineState::Running { child } | EngineState::AwaitingRegister { child, .. } => {
                child.registered = registered
            }
            EngineState::Checking { active, .. } | EngineState::AwaitingArm { active, .. } => {
                if let Some(child) = active.as_mut() {
                    child.registered = registered;
                }
            }
            EngineState::Idle | EngineState::Stopping { .. } | EngineState::Starting { .. } => {}
        }
    }

    /// Takes ownership of the pending subscription bytes staged inside an
    /// `AwaitingRegister` candidate right before committing to the source cache.
    pub fn take_pending_sub_for_commit(&mut self) -> Option<PendingSubBytes> {
        match &mut self.state {
            EngineState::AwaitingRegister {
                role: StartRole::Candidate(plan),
                ..
            } => plan.pending_sub.take(),
            _ => None,
        }
    }

    /// Commits a child whose listeners were just registered. Returns the
    /// preserved candidate error when recovering an old generation, or `None`
    /// on a clean candidate commit / re-registration.
    pub fn commit_activation(
        &mut self,
        log: &mut dyn FnMut(&str),
    ) -> Option<(String, Option<String>)> {
        match std::mem::replace(&mut self.state, EngineState::Idle) {
            EngineState::AwaitingRegister { child, role } => {
                let generation = child.params.generation;
                self.generations.commit(generation);
                let _ = fs::remove_file(&child.effective);
                let recovered_error = match role {
                    StartRole::Candidate(plan) => {
                        if let Some(old) = plan.old {
                            let _ = fs::remove_file(old.effective);
                        }
                        self.current_user = Some(plan.user);
                        self.current_empty_groups = plan.empty_groups;
                        log(&format!(
                            "generation {generation}: 4/4 listeners registered; selected flows are proxied"
                        ));
                        None
                    }
                    StartRole::Recovery { candidate_error } => {
                        log(&format!(
                            "generation {generation}: old generation recovered; selected flows are proxied"
                        ));
                        Some((candidate_error.token(), candidate_error.detail()))
                    }
                };
                self.state = EngineState::Running { child };
                recovered_error
            }
            EngineState::Running { child } => {
                let generation = child.params.generation;
                self.generations.commit(generation);
                let _ = fs::remove_file(&child.effective);
                log(&format!(
                    "generation {generation}: listeners registered again"
                ));
                self.state = EngineState::Running { child };
                None
            }
            other => {
                self.state = other;
                None
            }
        }
    }

    /// Handles a listener-registration or cache-commit failure on an awaiting
    /// child. Returns `None` when no activation transaction was in flight (so
    /// the caller keeps the running child and queues a policy retry).
    pub fn fail_activation(
        &mut self,
        error: EngineError,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> Option<EngineEvent> {
        let state = std::mem::replace(&mut self.state, EngineState::Idle);
        let EngineState::AwaitingRegister { child, role } = state else {
            self.state = state;
            return None;
        };
        self.begin_stop(child, role.into_stop_next(error), poller, log);
        Some(EngineEvent::None)
    }

    /// Starts §9.4 step 1 (`write_effective` + async `sing-box check -c`).
    /// Must only be called when [`is_busy`](Self::is_busy) is `false`.
    #[allow(clippy::too_many_arguments)]
    pub fn start_generation(
        &mut self,
        layout: &Layout,
        spec: &EngineSpec,
        poller: &Poller,
        user: serde_json::Value,
        empty_groups: Vec<String>,
        generation: u64,
        needs_arm_before_spawn: bool,
        pending_sub: Option<PendingSubBytes>,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        let active = match std::mem::replace(&mut self.state, EngineState::Idle) {
            EngineState::Idle => None,
            EngineState::Running { child } => Some(child),
            other => {
                self.state = other;
                return EngineEvent::None;
            }
        };

        let (port_v4, port_v6) = match draw_ports() {
            Ok(ports) => ports,
            Err(e) => {
                self.restore_active(active);
                return self.finish_transaction_error(EngineError::Io(e), None);
            }
        };
        let params = EngineParams {
            generation,
            port_v4,
            port_v6,
        };
        let effective = match engine_config::build_effective(&user, &params) {
            Ok(value) => value,
            Err(e) => {
                self.restore_active(active);
                return self.finish_transaction_error(EngineError::ConfigInvalid(e), None);
            }
        };
        let candidate = match write_effective(layout, &effective, generation) {
            Ok(path) => path,
            Err(e) => {
                self.restore_active(active);
                return self.finish_transaction_error(e, None);
            }
        };
        let mut check = match spawn_check(spec, &candidate) {
            Ok(check) => check,
            Err(e) => {
                let _ = fs::remove_file(&candidate);
                self.restore_active(active);
                return self.finish_transaction_error(e, None);
            }
        };
        let registration = poller
            .add(check.pidfd(), self.tokens.check_pidfd)
            .and_then(|()| poller.add(check.output_fd(), self.tokens.check_out));
        let disposition = match registration {
            Ok(()) => CheckDisposition::Normal,
            Err(e) => {
                let detail = format!("cannot watch engine check: {e}");
                log(&detail);
                let _ = check.kill();
                CheckDisposition::SupervisionFailed(detail)
            }
        };
        let normal = disposition == CheckDisposition::Normal;
        self.state = EngineState::Checking {
            active,
            check,
            plan: CandidatePlan {
                generation,
                params,
                candidate,
                user,
                empty_groups,
                old: None,
                needs_arm_before_spawn,
                pending_sub,
            },
            deadline: Instant::now() + CHECK_DEADLINE,
            disposition,
        };
        self.timer.arm(if normal {
            CHECK_DEADLINE
        } else {
            Duration::from_millis(10)
        });
        EngineEvent::None
    }

    /// Resumes a cold-start candidate right after the reactor armed the data plane.
    pub fn launch_checked(
        &mut self,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        let state = std::mem::replace(&mut self.state, EngineState::Idle);
        let EngineState::AwaitingArm { active, mut plan } = state else {
            self.state = state;
            return EngineEvent::None;
        };
        plan.needs_arm_before_spawn = false;
        if let Some(child) = active {
            plan.old = Some(OldGeneration {
                params: child.params,
                effective: child.effective.clone(),
            });
            self.begin_stop(child, StopNext::StartCandidate(plan), poller, log);
            EngineEvent::None
        } else {
            self.start_candidate(plan, spec, poller, log)
        }
    }

    /// Cleans up a checked cold-start candidate when arming failed or the daemon
    /// became disabled/paused before spawning.
    pub fn abort_checked(&mut self) {
        let state = std::mem::replace(&mut self.state, EngineState::Idle);
        let EngineState::AwaitingArm { active, plan } = state else {
            self.state = state;
            return;
        };
        plan.cleanup_all();
        // `plan.pending_sub` is dropped automatically here.
        self.restore_active(active);
    }

    pub fn on_check_exit(
        &mut self,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        let state = std::mem::replace(&mut self.state, EngineState::Idle);
        let EngineState::Checking {
            active,
            check,
            plan,
            deadline,
            disposition,
        } = state
        else {
            self.state = state;
            return EngineEvent::None;
        };
        self.poll_checking(
            active,
            check,
            plan,
            deadline,
            disposition,
            false,
            spec,
            poller,
            log,
        )
    }

    pub fn on_check_output(&mut self) {
        if let EngineState::Checking { check, .. } = &mut self.state {
            check.drain_output();
        }
    }

    pub fn on_timer(
        &mut self,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        self.timer.drain();
        let state = std::mem::replace(&mut self.state, EngineState::Idle);
        match state {
            EngineState::Checking {
                active,
                check,
                plan,
                deadline,
                disposition,
            } => self.poll_checking(
                active,
                check,
                plan,
                deadline,
                disposition,
                true,
                spec,
                poller,
                log,
            ),
            EngineState::Starting {
                child,
                role,
                deadline,
                backoff,
            } => self.advance_starting(child, role, deadline, backoff, spec, poller, log),
            EngineState::Stopping {
                child,
                next,
                deadline,
                kill_sent,
            } => {
                if has_exited(&child.pidfd) {
                    self.complete_stopped(child, next, spec, poller, log)
                } else if Instant::now() < deadline {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    self.state = EngineState::Stopping {
                        child,
                        next,
                        deadline,
                        kill_sent,
                    };
                    self.timer.arm(remaining);
                    EngineEvent::None
                } else if !kill_sent {
                    if let Err(e) = signal(&child, libc::SIGKILL) {
                        log(&format!("cannot SIGKILL engine: {e}"));
                    }
                    let deadline = Instant::now() + Duration::from_secs(2);
                    self.state = EngineState::Stopping {
                        child,
                        next,
                        deadline,
                        kill_sent: true,
                    };
                    self.timer.arm(Duration::from_secs(2));
                    EngineEvent::None
                } else {
                    self.stop_confirmation_failed(child, next, poller, log)
                }
            }
            other => {
                self.state = other;
                EngineEvent::None
            }
        }
    }

    pub fn on_transaction_pidfd(
        &mut self,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        let state = std::mem::replace(&mut self.state, EngineState::Idle);
        match state {
            EngineState::Starting {
                child,
                role,
                deadline,
                backoff,
            } => self.advance_starting(child, role, deadline, backoff, spec, poller, log),
            EngineState::Stopping { child, next, .. } => {
                self.complete_stopped(child, next, spec, poller, log)
            }
            other => {
                self.state = other;
                EngineEvent::None
            }
        }
    }

    pub fn on_transaction_output(&mut self, log: &mut dyn FnMut(&str)) {
        let state = std::mem::replace(&mut self.state, EngineState::Idle);
        match &state {
            EngineState::Starting { child, .. } | EngineState::Stopping { child, .. } => {
                self.drain_child_output(child, log);
            }
            _ => {}
        }
        self.state = state;
    }

    pub fn on_active_pidfd(
        &mut self,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        let state = std::mem::replace(&mut self.state, EngineState::Idle);
        match state {
            EngineState::Running { child } => {
                let (ran_for, exit, output_head) = self.reap_unexpected_exit(child, log);
                EngineEvent::ActiveExited {
                    during_check: false,
                    ran_for,
                    exit,
                    output_head,
                }
            }
            EngineState::Checking {
                active: Some(child),
                check,
                plan,
                deadline,
                disposition,
            } => {
                let (ran_for, exit, output_head) = self.reap_unexpected_exit(child, log);
                self.state = EngineState::Checking {
                    active: None,
                    check,
                    plan,
                    deadline,
                    disposition,
                };
                EngineEvent::ActiveExited {
                    during_check: true,
                    ran_for,
                    exit,
                    output_head,
                }
            }
            EngineState::AwaitingArm {
                active: Some(child),
                plan,
            } => {
                let (ran_for, exit, output_head) = self.reap_unexpected_exit(child, log);
                self.state = EngineState::AwaitingArm { active: None, plan };
                EngineEvent::ActiveExited {
                    during_check: true,
                    ran_for,
                    exit,
                    output_head,
                }
            }
            EngineState::AwaitingRegister { child, role } => {
                let (_, exit, output_head) = self.reap_unexpected_exit(child, log);
                let activation_error = EngineError::Exited { exit, output_head };
                match role {
                    StartRole::Candidate(plan) => {
                        self.begin_candidate_failure(plan, activation_error, spec, poller, log)
                    }
                    StartRole::Recovery { candidate_error } => {
                        self.finish_transaction_error(candidate_error, Some(activation_error))
                    }
                }
            }
            other => {
                self.state = other;
                EngineEvent::None
            }
        }
    }

    pub fn on_active_output(&mut self, log: &mut dyn FnMut(&str)) {
        let state = std::mem::replace(&mut self.state, EngineState::Idle);
        match &state {
            EngineState::Running { child } | EngineState::AwaitingRegister { child, .. } => {
                self.drain_child_output(child, log);
            }
            EngineState::Checking {
                active: Some(child),
                ..
            }
            | EngineState::AwaitingArm {
                active: Some(child),
                ..
            } => {
                self.drain_child_output(child, log);
            }
            _ => {}
        }
        self.state = state;
    }

    /// Idempotently cancels any in-flight work and drives any running child
    /// toward [`EngineState::Idle`].
    ///
    /// Calling this while already in [`EngineState::Stopping`] only switches
    /// the post-exit continuation to [`StopNext::Idle`] and cleans up pending
    /// candidate files — it **never** resets the `SIGTERM -> SIGKILL` deadline
    /// or re-sends `SIGTERM`.
    pub fn cancel_work(&mut self, poller: &Poller, log: &mut dyn FnMut(&str)) {
        let state = std::mem::replace(&mut self.state, EngineState::Idle);
        match state {
            EngineState::Idle => {}
            EngineState::Running { child } => {
                self.begin_stop(child, StopNext::Idle, poller, log);
            }
            EngineState::Checking {
                active,
                mut check,
                plan,
                deadline,
                disposition,
            } => {
                let next_deadline = if disposition != CheckDisposition::Cancelled {
                    let _ = check.kill();
                    self.timer.arm(Duration::from_millis(10));
                    Instant::now() + Duration::from_secs(2)
                } else {
                    deadline
                };
                self.state = EngineState::Checking {
                    active,
                    check,
                    plan,
                    deadline: next_deadline,
                    disposition: CheckDisposition::Cancelled,
                };
            }
            EngineState::AwaitingArm { active, plan } => {
                plan.cleanup_all();
                if let Some(child) = active {
                    self.begin_stop(child, StopNext::Idle, poller, log);
                }
            }
            EngineState::Stopping {
                child,
                next,
                deadline,
                kill_sent,
            } => {
                cleanup_cancelled_stop_next(&next);
                self.state = EngineState::Stopping {
                    child,
                    next: StopNext::Idle,
                    deadline,
                    kill_sent,
                };
            }
            EngineState::Starting { child, role, .. }
            | EngineState::AwaitingRegister { child, role } => {
                role.cleanup_on_cancel();
                self.begin_stop(child, StopNext::Idle, poller, log);
            }
        }
    }

    // --------------------------------------------------------- internal steps

    #[allow(clippy::too_many_arguments)]
    fn poll_checking(
        &mut self,
        active: Option<EngineChild>,
        mut check: EngineCheck,
        plan: CandidatePlan,
        deadline: Instant,
        mut disposition: CheckDisposition,
        from_timer: bool,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        if from_timer && disposition == CheckDisposition::Normal && Instant::now() >= deadline {
            disposition = CheckDisposition::TimedOut;
            if let Err(e) = check.kill() {
                log(&format!("cannot kill timed-out check: {e}"));
            }
            return self.poll_checking(
                active,
                check,
                plan,
                Instant::now() + Duration::from_secs(2),
                disposition,
                true,
                spec,
                poller,
                log,
            );
        }
        match check.finish() {
            Ok(Some(result)) => {
                self.complete_check(active, check, plan, disposition, result, spec, poller, log)
            }
            Ok(None) => {
                if disposition != CheckDisposition::Normal && Instant::now() >= deadline {
                    return self.complete_check(
                        active,
                        check,
                        plan,
                        disposition,
                        Err(EngineError::Io(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "engine check did not exit after SIGKILL",
                        ))),
                        spec,
                        poller,
                        log,
                    );
                }
                let is_normal = disposition == CheckDisposition::Normal;
                self.state = EngineState::Checking {
                    active,
                    check,
                    plan,
                    deadline,
                    disposition,
                };
                if from_timer {
                    self.timer.arm(if is_normal {
                        deadline.saturating_duration_since(Instant::now())
                    } else {
                        Duration::from_millis(10)
                    });
                }
                EngineEvent::None
            }
            Err(e) => {
                log(&format!(
                    "engine check supervision failed: {} ({:?})",
                    e.token(),
                    e.detail()
                ));
                let _ = check.kill();
                let was_normal = disposition == CheckDisposition::Normal;
                let next_disposition = if disposition == CheckDisposition::Cancelled {
                    CheckDisposition::Cancelled
                } else {
                    let detail = e
                        .detail()
                        .unwrap_or_else(|| "engine check supervision failed".to_string());
                    CheckDisposition::SupervisionFailed(detail)
                };
                if !was_normal && Instant::now() >= deadline {
                    return self.complete_check(
                        active,
                        check,
                        plan,
                        next_disposition,
                        Err(e),
                        spec,
                        poller,
                        log,
                    );
                }
                let next_deadline = if was_normal {
                    Instant::now() + Duration::from_secs(2)
                } else {
                    deadline
                };
                self.state = EngineState::Checking {
                    active,
                    check,
                    plan,
                    deadline: next_deadline,
                    disposition: next_disposition,
                };
                self.timer.arm(Duration::from_millis(10));
                EngineEvent::None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn complete_check(
        &mut self,
        active: Option<EngineChild>,
        mut check: EngineCheck,
        mut plan: CandidatePlan,
        disposition: CheckDisposition,
        result: Result<(), EngineError>,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        self.timer.disarm();
        match disposition {
            CheckDisposition::Cancelled => {
                plan.remove_candidate();
                self.finish_stopped(active, poller, log)
            }
            CheckDisposition::TimedOut => {
                let error = check.timeout_error();
                plan.remove_candidate();
                self.restore_active(active);
                self.finish_transaction_error(error, None)
            }
            CheckDisposition::SupervisionFailed(detail) => {
                plan.remove_candidate();
                self.restore_active(active);
                self.finish_transaction_error(EngineError::Io(io::Error::other(detail)), None)
            }
            CheckDisposition::Normal => match result {
                Err(error) => {
                    plan.remove_candidate();
                    self.restore_active(active);
                    self.finish_transaction_error(error, None)
                }
                Ok(()) => {
                    log(&format!(
                        "generation {}: candidate checked (ports {}/{})",
                        plan.generation, plan.params.port_v4, plan.params.port_v6
                    ));
                    if plan.needs_arm_before_spawn {
                        self.state = EngineState::AwaitingArm { active, plan };
                        EngineEvent::CheckPassedNeedsArm
                    } else if let Some(child) = active {
                        plan.old = Some(OldGeneration {
                            params: child.params,
                            effective: child.effective.clone(),
                        });
                        self.begin_stop(child, StopNext::StartCandidate(plan), poller, log);
                        EngineEvent::None
                    } else {
                        self.start_candidate(plan, spec, poller, log)
                    }
                }
            },
        }
    }

    fn start_candidate(
        &mut self,
        plan: CandidatePlan,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        match spawn(spec, &plan.candidate, plan.params) {
            Err(error) => self.begin_candidate_failure(plan, error, spec, poller, log),
            Ok(child) => match self.register_tx_child(&child, poller) {
                Ok(()) => {
                    let ready_budget = ready_deadline_for(&plan.user, spec);
                    self.enter_starting(child, StartRole::Candidate(plan), ready_budget);
                    EngineEvent::None
                }
                Err(e) => {
                    self.begin_stop(
                        child,
                        StopNext::Recover {
                            plan,
                            candidate_error: EngineError::Io(e),
                        },
                        poller,
                        log,
                    );
                    EngineEvent::None
                }
            },
        }
    }

    fn enter_starting(&mut self, child: EngineChild, role: StartRole, ready_budget: Duration) {
        self.state = EngineState::Starting {
            child,
            role,
            deadline: Instant::now() + ready_budget,
            backoff: Duration::from_millis(10),
        };
        self.timer.arm(Duration::from_millis(10));
    }

    #[allow(clippy::too_many_arguments)]
    fn advance_starting(
        &mut self,
        mut child: EngineChild,
        role: StartRole,
        deadline: Instant,
        backoff: Duration,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        if has_exited(&child.pidfd) {
            return self.finish_starting_exit(child, role, spec, poller, log);
        }
        if Instant::now() >= deadline {
            let verified = child.sockets_verified;
            self.fail_starting(child, role, EngineError::NotReady { verified }, poller, log);
            return EngineEvent::None;
        }

        match verify_process_identity(&mut child, spec) {
            Err(error) => {
                if has_exited(&child.pidfd) {
                    return self.finish_starting_exit(child, role, spec, poller, log);
                }
                self.fail_starting(child, role, EngineError::Io(error), poller, log);
                return EngineEvent::None;
            }
            Ok(false) => {
                self.rearm_starting(child, role, deadline, backoff);
                return EngineEvent::None;
            }
            Ok(true) => {}
        }

        let expectations = spec.expectations(&child.params);
        match find_verified_listeners(
            child.pid,
            child.pidfd.as_raw_fd(),
            &expectations,
            spec.require_transparent,
        ) {
            Err(error) => {
                if has_exited(&child.pidfd) {
                    return self.finish_starting_exit(child, role, spec, poller, log);
                }
                self.fail_starting(child, role, EngineError::Io(error), poller, log);
                EngineEvent::None
            }
            Ok(scan) => match scan.into_ready() {
                Ok(sockets) => {
                    child.sockets_verified = 4;
                    child.listeners = Some(sockets);
                    self.promote_ready_child(child, role, poller, log)
                }
                Err(verified) => {
                    child.sockets_verified = verified;
                    self.rearm_starting(child, role, deadline, backoff);
                    EngineEvent::None
                }
            },
        }
    }

    fn rearm_starting(
        &mut self,
        child: EngineChild,
        role: StartRole,
        deadline: Instant,
        backoff: Duration,
    ) {
        let wait = backoff.min(deadline.saturating_duration_since(Instant::now()));
        self.state = EngineState::Starting {
            child,
            role,
            deadline,
            backoff: (backoff * 2).min(Duration::from_millis(250)),
        };
        self.timer.arm(wait);
    }

    fn fail_starting(
        &mut self,
        child: EngineChild,
        role: StartRole,
        error: EngineError,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) {
        self.begin_stop(child, role.into_stop_next(error), poller, log);
    }

    fn finish_starting_exit(
        &mut self,
        mut child: EngineChild,
        role: StartRole,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        self.line_buf.flush(child.pid, log);
        let output_head = drain_output_head(&mut child);
        let exit = terminate(&child, Duration::ZERO).unwrap_or_else(|e| format!("reap-error:{e}"));
        let error = EngineError::Exited { exit, output_head };
        match role {
            StartRole::Candidate(plan) => {
                self.begin_candidate_failure(plan, error, spec, poller, log)
            }
            StartRole::Recovery { candidate_error } => {
                self.finish_transaction_error(candidate_error, Some(error))
            }
        }
    }

    fn promote_ready_child(
        &mut self,
        child: EngineChild,
        role: StartRole,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        if let Err(e) = self.retag_child(&child, self.tokens.pidfd, self.tokens.out, poller) {
            self.begin_stop(child, role.into_stop_next(EngineError::Io(e)), poller, log);
            return EngineEvent::None;
        }
        self.timer.disarm();
        log(&format!(
            "generation {}: 4/4 listeners verified via pidfd_getfd (pid {}, starttime {})",
            child.params.generation, child.pid, child.start_time
        ));
        self.state = EngineState::AwaitingRegister { child, role };
        EngineEvent::ReadyToRegister
    }

    fn begin_candidate_failure(
        &mut self,
        mut plan: CandidatePlan,
        error: EngineError,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        log(&format!(
            "generation {}: candidate failed: {}",
            plan.generation,
            error.token()
        ));
        plan.remove_candidate();
        // `plan.pending_sub` is dropped when `plan` drops at the end of this function.
        let Some(old) = plan.old.take() else {
            return self.finish_transaction_error(error, None);
        };
        if !old.effective.exists() {
            let Some(user) = self.current_user.as_ref() else {
                return self.finish_transaction_error(
                    error,
                    Some(EngineError::Io(io::Error::new(
                        io::ErrorKind::NotFound,
                        "cannot rebuild previous effective config: missing user config",
                    ))),
                );
            };
            let effective = match engine_config::build_effective(user, &old.params) {
                Ok(value) => value,
                Err(e) => {
                    return self
                        .finish_transaction_error(error, Some(EngineError::ConfigInvalid(e)));
                }
            };
            let bytes = match serde_json::to_vec_pretty(&effective) {
                Ok(bytes) => bytes,
                Err(e) => {
                    return self.finish_transaction_error(
                        error,
                        Some(EngineError::WriteEffective(io::Error::new(
                            io::ErrorKind::InvalidData,
                            e,
                        ))),
                    );
                }
            };
            if let Err(e) = crate::layout::write_private_replace(&old.effective, &bytes) {
                return self.finish_transaction_error(error, Some(EngineError::WriteEffective(e)));
            }
        }
        match spawn(spec, &old.effective, old.params) {
            Err(recovery_error) => {
                let _ = fs::remove_file(&old.effective);
                self.finish_transaction_error(error, Some(recovery_error))
            }
            Ok(child) => match self.register_tx_child(&child, poller) {
                Ok(()) => {
                    let ready_budget = self
                        .current_user
                        .as_ref()
                        .map_or(READY_DEADLINE, |user| ready_deadline_for(user, spec));
                    self.enter_starting(
                        child,
                        StartRole::Recovery {
                            candidate_error: error,
                        },
                        ready_budget,
                    );
                    EngineEvent::None
                }
                Err(e) => {
                    self.begin_stop(
                        child,
                        StopNext::FinishRecoveryFailure {
                            candidate_error: error,
                            recovery_error: EngineError::Io(e),
                        },
                        poller,
                        log,
                    );
                    EngineEvent::None
                }
            },
        }
    }

    fn begin_stop(
        &mut self,
        mut child: EngineChild,
        next: StopNext,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) {
        // Release any duplicated listener descriptors immediately so `fluxd`
        // never keeps sockets/ports alive while the engine is shutting down.
        child.listeners = None;
        if let Err(e) = self.retag_child(&child, self.tokens.tx_pidfd, self.tokens.tx_out, poller) {
            log(&format!("cannot retag engine supervision fds: {e}"));
        }
        if let Err(e) = signal(&child, libc::SIGTERM) {
            log(&format!("cannot SIGTERM engine: {e}"));
        }
        self.state = EngineState::Stopping {
            child,
            next,
            deadline: Instant::now() + TERMINATE_GRACE,
            kill_sent: false,
        };
        self.timer.arm(TERMINATE_GRACE);
    }

    fn complete_stopped(
        &mut self,
        mut child: EngineChild,
        next: StopNext,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        self.timer.disarm();
        self.line_buf.flush(child.pid, log);
        let output = drain_output_head(&mut child);
        let exit = terminate(&child, Duration::ZERO).unwrap_or_else(|e| format!("reap-error:{e}"));
        if !output.is_empty() {
            log(&format!("engine[{}] final output: {output}", child.pid));
        }
        log(&format!(
            "engine generation {} stopped ({exit})",
            child.params.generation
        ));
        match next {
            StopNext::StartCandidate(plan) => self.start_candidate(plan, spec, poller, log),
            StopNext::Recover {
                plan,
                candidate_error,
            } => {
                let _ = fs::remove_file(&child.effective);
                self.begin_candidate_failure(plan, candidate_error, spec, poller, log)
            }
            StopNext::FinishRecoveryFailure {
                candidate_error,
                recovery_error,
            } => {
                let _ = fs::remove_file(&child.effective);
                self.finish_transaction_error(candidate_error, Some(recovery_error))
            }
            StopNext::Idle => {
                let _ = fs::remove_file(&child.effective);
                self.finish_stopped(None, poller, log)
            }
        }
    }

    fn stop_confirmation_failed(
        &mut self,
        child: EngineChild,
        next: StopNext,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        cleanup_cancelled_stop_next(&next);
        log("engine survived SIGKILL confirmation window; retaining supervision");
        if let Err(e) = self.retag_child(&child, self.tokens.pidfd, self.tokens.out, poller) {
            log(&format!("cannot restore engine supervision tags: {e}"));
        }
        if child.registered {
            self.generations.commit(child.params.generation);
        }
        self.state = EngineState::Running { child };
        self.timer.disarm();
        EngineEvent::StopConfirmationFailed
    }

    fn finish_stopped(
        &mut self,
        active: Option<EngineChild>,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        self.timer.disarm();
        if let Some(child) = active {
            self.begin_stop(child, StopNext::Idle, poller, log);
            EngineEvent::None
        } else {
            self.state = EngineState::Idle;
            EngineEvent::Stopped
        }
    }

    fn restore_active(&mut self, active: Option<EngineChild>) {
        self.state = match active {
            Some(child) => EngineState::Running { child },
            None => EngineState::Idle,
        };
    }

    fn finish_transaction_error(
        &mut self,
        error: EngineError,
        recovery_error: Option<EngineError>,
    ) -> EngineEvent {
        self.timer.disarm();
        let retryable = is_retryable(&error);
        EngineEvent::TransactionFailed {
            error,
            recovery_error,
            retryable,
        }
    }

    fn reap_unexpected_exit(
        &mut self,
        mut child: EngineChild,
        log: &mut dyn FnMut(&str),
    ) -> (Duration, String, String) {
        self.line_buf.flush(child.pid, log);
        let output_head = drain_output_head(&mut child);
        let ran_for = child.spawned_at.elapsed();
        let generation = child.params.generation;
        let effective = child.effective.clone();
        let exit = match terminate(&child, Duration::ZERO) {
            Ok(exit) => exit,
            Err(e) => {
                log(&format!("reaping dead engine failed: {e}"));
                "unknown".to_string()
            }
        };
        let _ = fs::remove_file(&effective);
        log(&format!(
            "engine (generation {generation}) exited unexpectedly ({exit}) after {}s",
            ran_for.as_secs()
        ));
        (ran_for, exit, output_head)
    }

    fn register_tx_child(&self, child: &EngineChild, poller: &Poller) -> io::Result<()> {
        poller.add(child.pidfd.as_raw_fd(), self.tokens.tx_pidfd)?;
        poller.add(child.output.as_raw_fd(), self.tokens.tx_out)
    }

    fn retag_child(
        &self,
        child: &EngineChild,
        pidfd_token: u64,
        output_token: u64,
        poller: &Poller,
    ) -> io::Result<()> {
        poller.retag(child.pidfd.as_raw_fd(), pidfd_token, libc::EPOLLIN as u32)?;
        poller.retag(child.output.as_raw_fd(), output_token, libc::EPOLLIN as u32)
    }

    fn drain_child_output(&mut self, child: &EngineChild, log: &mut dyn FnMut(&str)) {
        self.line_buf.drain_child(child, log);
    }
}

fn cleanup_cancelled_stop_next(next: &StopNext) {
    match next {
        StopNext::StartCandidate(plan) => plan.remove_candidate(),
        StopNext::Recover { plan, .. } => plan.remove_old(),
        StopNext::FinishRecoveryFailure { .. } | StopNext::Idle => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn test_tokens() -> EngineTokens {
        EngineTokens {
            pidfd: 10,
            out: 11,
            tx_pidfd: 12,
            tx_out: 13,
            check_pidfd: 14,
            check_out: 15,
        }
    }

    fn write_script(path: &std::path::Path, body: &str) {
        fs::write(path, body).unwrap();
        let mut perm = fs::metadata(path).unwrap().permissions();
        perm.set_mode(0o755);
        fs::set_permissions(path, perm).unwrap();
    }

    #[test]
    fn repeated_cancel_in_stopping_preserves_deadline_and_kill_sent() {
        let mut root = std::env::temp_dir();
        // SAFETY: getpid has no preconditions and cannot fail.
        root.push(format!("flux-fsm-stop-{}", unsafe { libc::getpid() }));
        let _ = fs::remove_dir_all(&root);
        let layout = Layout::at(root.clone());
        layout.ensure().unwrap();

        let script = root.join("ignore-term.sh");
        write_script(&script, "#!/bin/sh\ntrap '' TERM\nsleep 30\n");
        let spec = EngineSpec::for_binary(script, root.clone());
        let cfg = write_effective(&layout, &serde_json::json!({ "outbounds": [] }), 1).unwrap();
        let params = EngineParams {
            generation: 1,
            port_v4: 50001,
            port_v6: 50002,
        };
        let child = spawn(&spec, &cfg, params).expect("spawn child");

        let poller = Poller::new().unwrap();
        poller.add(child.pidfd.as_raw_fd(), 10).unwrap();
        poller.add(child.output.as_raw_fd(), 11).unwrap();

        let mut fsm = EngineSupervisor::new(test_tokens()).unwrap();
        let original_deadline = Instant::now() + Duration::from_secs(1);
        let cand_path = root.join("run/sing-box.2.json");
        fs::write(&cand_path, "{}").unwrap();
        let source = RemoteSource::parse("https://example.test/sub").unwrap();
        let mut sub = PendingSubBytes::new();
        sub.insert(source, b"nodes".to_vec());

        fsm.state = EngineState::Stopping {
            child,
            next: StopNext::StartCandidate(CandidatePlan {
                generation: 2,
                params,
                candidate: cand_path.clone(),
                user: serde_json::json!({}),
                empty_groups: Vec::new(),
                old: None,
                needs_arm_before_spawn: false,
                pending_sub: Some(sub),
            }),
            deadline: original_deadline,
            kill_sent: true,
        };

        let mut logs = Vec::new();
        fsm.cancel_work(&poller, &mut |m| logs.push(m.to_string()));
        fsm.cancel_work(&poller, &mut |m| logs.push(m.to_string()));

        assert!(
            !cand_path.exists(),
            "cancel_work must clean up queued candidate effective file"
        );
        match &fsm.state {
            EngineState::Stopping {
                next: StopNext::Idle,
                deadline,
                kill_sent,
                child,
            } => {
                assert_eq!(*deadline, original_deadline, "deadline must never be reset");
                assert!(*kill_sent, "kill_sent must never be reset");
                let _ = signal(child, libc::SIGKILL);
                let _ = terminate(child, Duration::from_secs(1));
            }
            other => panic!("expected Stopping(Idle), got {other:?}"),
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn failed_check_automatically_drops_owned_pending_subscription_and_keeps_idle() {
        let mut root = std::env::temp_dir();
        // SAFETY: getpid has no preconditions and cannot fail.
        root.push(format!("flux-fsm-check-{}", unsafe { libc::getpid() }));
        let _ = fs::remove_dir_all(&root);
        let layout = Layout::at(root.clone());
        layout.ensure().unwrap();

        let script = root.join("fail-check.sh");
        write_script(&script, "#!/bin/sh\necho bad >&2\nexit 1\n");
        let spec = EngineSpec::for_binary(script, root.clone());
        let poller = Poller::new().unwrap();
        let mut fsm = EngineSupervisor::new(test_tokens()).unwrap();

        let source = RemoteSource::parse("https://example.test/sub").unwrap();
        let mut pending = PendingSubBytes::new();
        pending.insert(source, b"vmess://raw".to_vec());

        let generation = fsm.generations.allocate();
        let ev = fsm.start_generation(
            &layout,
            &spec,
            &poller,
            serde_json::json!({ "outbounds": [] }),
            Vec::new(),
            generation,
            true,
            Some(pending),
            &mut |_| {},
        );
        assert!(matches!(ev, EngineEvent::None));
        assert!(fsm.is_busy());

        // Wait for the check process to exit and drive `on_check_exit`.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut failed = false;
        while Instant::now() < deadline {
            match fsm.on_check_exit(&spec, &poller, &mut |_| {}) {
                EngineEvent::TransactionFailed {
                    error: EngineError::CheckFailed { .. },
                    retryable: false,
                    ..
                } => {
                    failed = true;
                    break;
                }
                EngineEvent::None => std::thread::sleep(Duration::from_millis(10)),
                other => panic!("unexpected event: {other:?}"),
            }
        }
        assert!(failed, "check failure must emit TransactionFailed");
        assert!(fsm.is_idle(), "FSM must return to Idle cleanly");
        assert!(
            fsm.take_pending_sub_for_commit().is_none(),
            "owned pending_sub must be dropped with CandidatePlan"
        );
        assert!(
            !layout.effective_path(generation).exists(),
            "failed candidate effective file must be removed"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn commit_unlinks_effective_config_and_rollback_rematerializes_it() {
        let mut root = std::env::temp_dir();
        // SAFETY: getpid has no preconditions and cannot fail.
        root.push(format!("flux-fsm-unlink-{}", unsafe { libc::getpid() }));
        let _ = fs::remove_dir_all(&root);
        let layout = Layout::at(root.clone());
        layout.ensure().unwrap();

        let script = root.join("fake-engine.sh");
        write_script(&script, "#!/bin/sh\nsleep 30\n");
        let spec = EngineSpec::for_binary(script, root.clone());
        let poller = Poller::new().unwrap();

        let user_v1 = serde_json::json!({ "outbounds": [{ "type": "direct", "tag": "v1" }] });
        let params_v1 = EngineParams {
            generation: 1,
            port_v4: 61_100,
            port_v6: 61_101,
        };
        let eff_v1 = engine_config::build_effective(&user_v1, &params_v1).unwrap();
        let path_v1 = write_effective(&layout, &eff_v1, 1).unwrap();
        assert!(path_v1.exists());
        let child_v1 = spawn(&spec, &path_v1, params_v1).unwrap();

        let mut fsm = EngineSupervisor::new(test_tokens()).unwrap();
        fsm.state = EngineState::AwaitingRegister {
            child: child_v1,
            role: StartRole::Candidate(CandidatePlan {
                generation: 1,
                params: params_v1,
                candidate: path_v1.clone(),
                user: user_v1.clone(),
                empty_groups: Vec::new(),
                old: None,
                needs_arm_before_spawn: false,
                pending_sub: None,
            }),
        };
        assert!(fsm.commit_activation(&mut |_| {}).is_none());
        assert!(
            !path_v1.exists(),
            "commit_activation must unlink sing-box.1.json"
        );
        if let EngineState::Running { child } = std::mem::replace(&mut fsm.state, EngineState::Idle)
        {
            let _ = signal(&child, libc::SIGKILL);
            let _ = terminate(&child, Duration::from_secs(1));
        }

        // Simulate candidate 2 failure rolling back to unlinked gen 1.
        let path_v2 = layout.effective_path(2);
        fs::write(&path_v2, "{}").unwrap();
        let plan_v2 = CandidatePlan {
            generation: 2,
            params: EngineParams {
                generation: 2,
                port_v4: 61_102,
                port_v6: 61_103,
            },
            candidate: path_v2.clone(),
            user: serde_json::json!({ "outbounds": [] }),
            empty_groups: Vec::new(),
            old: Some(OldGeneration {
                params: params_v1,
                effective: path_v1.clone(),
            }),
            needs_arm_before_spawn: false,
            pending_sub: None,
        };
        let ev = fsm.begin_candidate_failure(
            plan_v2,
            EngineError::Io(io::Error::other("boom")),
            &spec,
            &poller,
            &mut |_| {},
        );
        assert!(matches!(ev, EngineEvent::None));
        assert!(!path_v2.exists(), "failed candidate file must be removed");
        assert!(
            path_v1.exists(),
            "rollback must re-materialize missing old effective config"
        );
        let rebuilt: serde_json::Value =
            serde_json::from_slice(&fs::read(&path_v1).unwrap()).unwrap();
        assert_eq!(rebuilt["outbounds"][0]["tag"], "v1");
        if let EngineState::Starting { child, .. } =
            std::mem::replace(&mut fsm.state, EngineState::Idle)
        {
            let _ = signal(&child, libc::SIGKILL);
            let _ = terminate(&child, Duration::from_secs(1));
        }
        fs::remove_dir_all(&root).unwrap();
    }
}
