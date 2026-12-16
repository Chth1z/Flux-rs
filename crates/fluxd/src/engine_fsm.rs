//! Event-driven engine supervision FSM built as one algebraic state enum (`docs/spec/engine.md`).
//!
//! Every combination of running child, in-flight `sing-box check -c`,
//! cold-start arming pause, graceful stop, readiness wait, and listener
//! registration lives in a single [`EngineState`] variant so illegal parallel
//! combinations are unrepresentable at compile time.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use flux_core::engine_config::{self, EngineParams};
use flux_core::runtime::Generations;

use crate::engine_process::{
    drain_output_head, draw_ports, generated_bytes_equal, has_exited, is_retryable,
    ready_deadline_for, reap_exited, signal, spawn, spawn_check, verify_process_identity,
    EngineCheck, EngineChild, EngineError, EngineSpec, LineBuffer, CHECK_DEADLINE, READY_DEADLINE,
    TERMINATE_GRACE,
};
use crate::epoll::{Poller, Timer};
use crate::limits::{ENGINE_KILL_WAIT, ENGINE_POLL_INTERVAL};
use crate::listeners::find_verified_listeners;

#[derive(Debug)]
struct CandidatePlan {
    generation: u64,
    params: EngineParams,
    config_bytes: Vec<u8>,
    user: serde_json::Value,
    old: Option<EngineParams>,
    /// True on a cold-start (not yet armed) candidate so the reactor arms
    /// the data plane after `sing-box check -c` succeeds and before `run` spawns.
    needs_arm_before_spawn: bool,
    /// True when this candidate is itself a post-start rollback so committing
    /// it clears `previous_user` instead of saving the failed generation back
    /// and ping-ponging `U2 <-> U1`.
    suppress_post_start_rollback: bool,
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
        /// True when `active` died while this `check` was in flight so a
        /// subsequent check failure does not strand the daemon in `Idle`.
        active_lost: bool,
        /// When `cancel_work` already sent `SIGTERM` to `active` concurrently
        /// with killing `check`, so total stop wait stays within `5s`.
        active_term_sent_at: Option<Instant>,
        check: EngineCheck,
        plan: CandidatePlan,
        deadline: Instant,
        disposition: CheckDisposition,
    },
    AwaitingArm {
        plan: CandidatePlan,
    },
    Stopping {
        child: EngineChild,
        next: StopNext,
        deadline: Instant,
        kill_sent: bool,
        overdue: bool,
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
        /// True when an active engine died while a replacement `check` was in
        /// flight and the check then failed, leaving the FSM `Idle`.
        active_lost: bool,
    },
    /// The old engine survived SIGKILL confirmation; waiting for exit without serving traffic.
    StopConfirmationFailed,
    /// All engine work was cancelled and stopped cleanly into [`EngineState::Idle`].
    Stopped,
}

const POST_START_ROLLBACK_WINDOW: Duration = Duration::from_secs(3);

/// Owns the algebraic [`EngineState`] FSM, generation numbering, and child
/// output line buffering.
pub(crate) struct EngineSupervisor {
    state: EngineState,
    timer: Timer,
    line_buf: LineBuffer,
    pub generations: Generations,
    current_user: Option<serde_json::Value>,
    previous_user: Option<serde_json::Value>,
    committed_at: Option<Instant>,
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
            previous_user: None,
            committed_at: None,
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
            EngineState::Checking { active, .. } => active.as_ref(),
            EngineState::Idle
            | EngineState::AwaitingArm { .. }
            | EngineState::Stopping { .. }
            | EngineState::Starting { .. } => None,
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

    /// Returns the in-flight candidate user config (if any) across `Checking`,
    /// `AwaitingArm`, `Stopping` (into `StartCandidate`), `Starting`, and
    /// `AwaitingRegister`, so the reactor can guard policy edits against
    /// FakeIP overlaps before the candidate commits.
    pub fn pending_user(&self) -> Option<&serde_json::Value> {
        match &self.state {
            EngineState::Checking { plan, .. } | EngineState::AwaitingArm { plan } => {
                Some(&plan.user)
            }
            EngineState::Stopping {
                next: StopNext::StartCandidate(plan),
                ..
            } => Some(&plan.user),
            EngineState::Starting {
                role: StartRole::Candidate(plan),
                ..
            }
            | EngineState::AwaitingRegister {
                role: StartRole::Candidate(plan),
                ..
            } => Some(&plan.user),
            EngineState::Idle
            | EngineState::Running { .. }
            | EngineState::Stopping { .. }
            | EngineState::Starting { .. }
            | EngineState::AwaitingRegister { .. } => None,
        }
    }

    /// Consumes the one-shot post-start rollback config if the newly committed
    /// engine exits within 3 seconds of commit for a reason other than
    /// `SIGKILL` (`signal=9`) or `SIGTERM` (`signal=15`).
    pub fn take_post_start_rollback(&mut self, exit: &str) -> Option<serde_json::Value> {
        let previous = self.previous_user.take();
        let committed_at = self.committed_at.take();
        let within_window = committed_at.is_some_and(|t| {
            Instant::now().saturating_duration_since(t) < POST_START_ROLLBACK_WINDOW
        });
        let externally_stopped = matches!(exit, "signal=9" | "signal=15");
        if within_window && !externally_stopped {
            previous
        } else {
            None
        }
    }

    fn clear_post_start_rollback(&mut self) {
        self.previous_user = None;
        self.committed_at = None;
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
            EngineState::Checking { active, .. } => {
                active.as_mut().and_then(|child| child.listeners.take())
            }
            EngineState::Idle
            | EngineState::AwaitingArm { .. }
            | EngineState::Stopping { .. }
            | EngineState::Starting { .. } => None,
        }
    }

    pub fn mark_registered(&mut self) {
        match &mut self.state {
            EngineState::Running { child } | EngineState::AwaitingRegister { child, .. } => {
                child.registered = true
            }
            EngineState::Checking { active, .. } => {
                if let Some(child) = active.as_mut() {
                    child.registered = true;
                }
            }
            EngineState::Idle
            | EngineState::AwaitingArm { .. }
            | EngineState::Stopping { .. }
            | EngineState::Starting { .. } => {}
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
                if !self.generations.commit(generation) {
                    log(&format!(
                        "generation {generation}: commit ignored (unallocated or stale)"
                    ));
                }
                let recovered_error = match role {
                    StartRole::Candidate(plan) => {
                        let suppress = plan.suppress_post_start_rollback;
                        match self.current_user.replace(plan.user) {
                            Some(old_user)
                                if !suppress
                                    && self.current_user.as_ref().is_some_and(|new_user| {
                                        !generated_bytes_equal(&old_user, new_user)
                                    }) =>
                            {
                                self.previous_user = Some(old_user);
                                self.committed_at = Some(Instant::now());
                            }
                            _ => self.clear_post_start_rollback(),
                        }
                        log(&format!(
                            "generation {generation}: 4/4 listeners registered; selected flows are proxied"
                        ));
                        None
                    }
                    StartRole::Recovery { candidate_error } => {
                        self.clear_post_start_rollback();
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
                if !self.generations.commit(generation) {
                    log(&format!(
                        "generation {generation}: commit ignored (unallocated or stale)"
                    ));
                }
                self.clear_post_start_rollback();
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

    /// Starts step 1 of engine activation (in-memory serialize + async `sing-box check -c` via
    /// sealed memfd). Must only be called when [`is_busy`](Self::is_busy) is `false`.
    #[allow(clippy::too_many_arguments)]
    pub fn start_generation(
        &mut self,
        spec: &EngineSpec,
        poller: &Poller,
        user: serde_json::Value,
        generation: u64,
        arm_after_check: bool,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        self.start_generation_inner(spec, poller, user, generation, arm_after_check, false, log)
    }

    /// Starts a one-shot post-start rollback to the previously committed user
    /// config. Committing this generation clears the rollback slot instead of
    /// saving the failing config back (preventing `U2 <-> U1` ping-pong).
    #[allow(clippy::too_many_arguments)]
    pub fn start_rollback_generation(
        &mut self,
        spec: &EngineSpec,
        poller: &Poller,
        user: serde_json::Value,
        generation: u64,
        arm_after_check: bool,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        self.start_generation_inner(spec, poller, user, generation, arm_after_check, true, log)
    }

    #[allow(clippy::too_many_arguments)]
    fn start_generation_inner(
        &mut self,
        spec: &EngineSpec,
        poller: &Poller,
        user: serde_json::Value,
        generation: u64,
        arm_after_check: bool,
        suppress_post_start_rollback: bool,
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
        self.clear_post_start_rollback();

        let (port_v4, port_v6) = match draw_ports() {
            Ok(ports) => ports,
            Err(e) => {
                self.restore_active(active);
                return self.finish_transaction_error(EngineError::Io(e), None, false);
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
                return self.finish_transaction_error(EngineError::ConfigInvalid(e), None, false);
            }
        };
        let config_bytes = match serde_json::to_vec(&effective) {
            Ok(bytes) => bytes,
            Err(e) => {
                self.restore_active(active);
                return self.finish_transaction_error(
                    EngineError::WriteEffective(io::Error::new(io::ErrorKind::InvalidData, e)),
                    None,
                    false,
                );
            }
        };
        let mut check = match spawn_check(spec, &config_bytes) {
            Ok(check) => check,
            Err(e) => {
                self.restore_active(active);
                return self.finish_transaction_error(e, None, false);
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
        let deadline = Instant::now()
            + if normal {
                CHECK_DEADLINE
            } else {
                ENGINE_KILL_WAIT
            };
        let old = active.as_ref().map(|c| c.params);
        self.state = EngineState::Checking {
            active,
            active_lost: false,
            active_term_sent_at: None,
            check,
            plan: CandidatePlan {
                generation,
                params,
                config_bytes,
                user,
                old,
                needs_arm_before_spawn: arm_after_check,
                suppress_post_start_rollback,
            },
            deadline,
            disposition,
        };
        self.timer.arm(if normal {
            CHECK_DEADLINE
        } else {
            ENGINE_POLL_INTERVAL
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
        let EngineState::AwaitingArm { mut plan } = state else {
            self.state = state;
            return EngineEvent::None;
        };
        plan.needs_arm_before_spawn = false;
        self.start_candidate(plan, spec, poller, log)
    }

    /// Cleans up a checked cold-start candidate when arming failed or the daemon
    /// became disabled/paused before spawning.
    pub fn abort_checked(&mut self) {
        let state = std::mem::replace(&mut self.state, EngineState::Idle);
        let EngineState::AwaitingArm { plan: _ } = state else {
            self.state = state;
            return;
        };
        // `plan.config_bytes` is dropped automatically here; state is already `Idle`.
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
            active_lost,
            active_term_sent_at,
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
            active_lost,
            active_term_sent_at,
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

    pub fn on_check_output(&mut self, poller: &Poller) {
        if let EngineState::Checking { check, .. } = &mut self.state {
            if check.drain_output() {
                let _ = poller.del(check.output_fd());
            }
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
                active_lost,
                active_term_sent_at,
                check,
                plan,
                deadline,
                disposition,
            } => self.poll_checking(
                active,
                active_lost,
                active_term_sent_at,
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
                overdue,
            } => {
                if has_exited(&child.pidfd) {
                    self.complete_stopped(child, next, spec, poller, log)
                } else if overdue {
                    self.state = EngineState::Stopping {
                        child,
                        next,
                        deadline,
                        kill_sent,
                        overdue,
                    };
                    EngineEvent::None
                } else if Instant::now() < deadline {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    self.state = EngineState::Stopping {
                        child,
                        next,
                        deadline,
                        kill_sent,
                        overdue,
                    };
                    self.timer.arm(remaining);
                    EngineEvent::None
                } else if !kill_sent {
                    if let Err(e) = signal(&child, libc::SIGKILL) {
                        log(&format!("cannot SIGKILL engine: {e}"));
                    }
                    let deadline = Instant::now() + ENGINE_KILL_WAIT;
                    self.state = EngineState::Stopping {
                        child,
                        next,
                        deadline,
                        kill_sent: true,
                        overdue: false,
                    };
                    self.timer.arm(ENGINE_KILL_WAIT);
                    EngineEvent::None
                } else {
                    self.stop_confirmation_failed(child, next, deadline, poller, log)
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
            EngineState::Stopping {
                child,
                next,
                deadline,
                kill_sent,
                overdue,
            } => {
                if !has_exited(&child.pidfd) {
                    self.state = EngineState::Stopping {
                        child,
                        next,
                        deadline,
                        kill_sent,
                        overdue,
                    };
                    return EngineEvent::None;
                }
                self.complete_stopped(child, next, spec, poller, log)
            }
            other => {
                self.state = other;
                EngineEvent::None
            }
        }
    }

    pub fn on_transaction_output(&mut self, poller: &Poller, log: &mut dyn FnMut(&str)) {
        let mut state = std::mem::replace(&mut self.state, EngineState::Idle);
        match &mut state {
            EngineState::Starting { child, .. } | EngineState::Stopping { child, .. } => {
                self.drain_child_output(child, poller, log);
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
        let still_alive = match &state {
            EngineState::Running { child }
            | EngineState::AwaitingRegister { child, .. }
            | EngineState::Checking {
                active: Some(child),
                ..
            } => !has_exited(&child.pidfd),
            _ => false,
        };
        if still_alive {
            self.state = state;
            return EngineEvent::None;
        }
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
                active: Some(mut child),
                active_lost: _,
                active_term_sent_at,
                check,
                plan,
                deadline,
                disposition,
            } => {
                if disposition == CheckDisposition::Cancelled || active_term_sent_at.is_some() {
                    self.line_buf.flush(child.pid, log);
                    let output = drain_output_head(&mut child);
                    let exit = reap_exited(&child.pidfd, child.pid)
                        .unwrap_or_else(|| "unknown".to_string());
                    if !output.is_empty() {
                        log(&format!("engine[{}] final output: {output}", child.pid));
                    }
                    log(&format!(
                        "engine generation {} stopped ({exit})",
                        child.params.generation
                    ));
                    self.state = EngineState::Checking {
                        active: None,
                        active_lost: false,
                        active_term_sent_at: None,
                        check,
                        plan,
                        deadline,
                        disposition,
                    };
                    EngineEvent::None
                } else {
                    let (ran_for, exit, output_head) = self.reap_unexpected_exit(child, log);
                    self.state = EngineState::Checking {
                        active: None,
                        active_lost: true,
                        active_term_sent_at: None,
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
            }
            EngineState::AwaitingRegister { child, role } => {
                let (_, exit, output_head) = self.reap_unexpected_exit(child, log);
                let activation_error = EngineError::Exited { exit, output_head };
                match role {
                    StartRole::Candidate(plan) => {
                        self.begin_candidate_failure(plan, activation_error, spec, poller, log)
                    }
                    StartRole::Recovery { candidate_error } => self.finish_transaction_error(
                        candidate_error,
                        Some(activation_error),
                        false,
                    ),
                }
            }
            other => {
                self.state = other;
                EngineEvent::None
            }
        }
    }

    pub fn on_active_output(&mut self, poller: &Poller, log: &mut dyn FnMut(&str)) {
        let mut state = std::mem::replace(&mut self.state, EngineState::Idle);
        match &mut state {
            EngineState::Running { child }
            | EngineState::AwaitingRegister { child, .. }
            | EngineState::Checking {
                active: Some(child),
                ..
            } => {
                self.drain_child_output(child, poller, log);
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
        self.clear_post_start_rollback();
        let state = std::mem::replace(&mut self.state, EngineState::Idle);
        match state {
            EngineState::Idle => {}
            EngineState::Running { child } => {
                self.begin_stop(child, StopNext::Idle, poller, log);
            }
            EngineState::Checking {
                active,
                active_lost,
                mut active_term_sent_at,
                mut check,
                plan,
                deadline,
                disposition,
            } => {
                let next_deadline = if disposition != CheckDisposition::Cancelled {
                    let _ = check.kill();
                    if let Some(child) = &active {
                        if active_term_sent_at.is_none() {
                            if let Err(e) = signal(child, libc::SIGTERM) {
                                log(&format!("cannot SIGTERM engine: {e}"));
                            }
                            active_term_sent_at = Some(Instant::now());
                        }
                    }
                    self.timer.arm(ENGINE_POLL_INTERVAL);
                    Instant::now() + ENGINE_KILL_WAIT
                } else {
                    deadline
                };
                self.state = EngineState::Checking {
                    active,
                    active_lost,
                    active_term_sent_at,
                    check,
                    plan,
                    deadline: next_deadline,
                    disposition: CheckDisposition::Cancelled,
                };
            }
            EngineState::AwaitingArm { plan: _ } => {}
            EngineState::Stopping {
                child,
                next: _,
                deadline,
                kill_sent,
                overdue,
            } => {
                self.state = EngineState::Stopping {
                    child,
                    next: StopNext::Idle,
                    deadline,
                    kill_sent,
                    overdue,
                };
            }
            EngineState::Starting { child, .. }
            | EngineState::AwaitingRegister { child, role: _ } => {
                self.begin_stop(child, StopNext::Idle, poller, log);
            }
        }
    }

    // --------------------------------------------------------- internal steps

    #[allow(clippy::too_many_arguments)]
    fn poll_checking(
        &mut self,
        active: Option<EngineChild>,
        active_lost: bool,
        active_term_sent_at: Option<Instant>,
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
                active_lost,
                active_term_sent_at,
                check,
                plan,
                Instant::now() + ENGINE_KILL_WAIT,
                disposition,
                true,
                spec,
                poller,
                log,
            );
        }
        match check.finish() {
            Ok(Some(result)) => self.complete_check(
                active,
                active_lost,
                active_term_sent_at,
                check,
                plan,
                disposition,
                result,
                spec,
                poller,
                log,
            ),
            Ok(None) => {
                if disposition != CheckDisposition::Normal && Instant::now() >= deadline {
                    return self.complete_check(
                        active,
                        active_lost,
                        active_term_sent_at,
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
                    active_lost,
                    active_term_sent_at,
                    check,
                    plan,
                    deadline,
                    disposition,
                };
                if from_timer {
                    self.timer.arm(if is_normal {
                        deadline.saturating_duration_since(Instant::now())
                    } else {
                        ENGINE_POLL_INTERVAL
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
                        active_lost,
                        active_term_sent_at,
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
                    Instant::now() + ENGINE_KILL_WAIT
                } else {
                    deadline
                };
                self.state = EngineState::Checking {
                    active,
                    active_lost,
                    active_term_sent_at,
                    check,
                    plan,
                    deadline: next_deadline,
                    disposition: next_disposition,
                };
                self.timer.arm(ENGINE_POLL_INTERVAL);
                EngineEvent::None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn complete_check(
        &mut self,
        active: Option<EngineChild>,
        active_lost: bool,
        active_term_sent_at: Option<Instant>,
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
                self.finish_stopped(active, active_term_sent_at, poller, log)
            }
            CheckDisposition::TimedOut => {
                let error = check.timeout_error();
                let lost = active.is_none() && active_lost;
                self.restore_active(active);
                self.finish_transaction_error(error, None, lost)
            }
            CheckDisposition::SupervisionFailed(detail) => {
                let lost = active.is_none() && active_lost;
                self.restore_active(active);
                self.finish_transaction_error(EngineError::Io(io::Error::other(detail)), None, lost)
            }
            CheckDisposition::Normal => match result {
                Err(error) => {
                    let lost = active.is_none() && active_lost;
                    self.restore_active(active);
                    self.finish_transaction_error(error, None, lost)
                }
                Ok(()) => {
                    log(&format!(
                        "generation {}: candidate checked (ports {}/{})",
                        plan.generation, plan.params.port_v4, plan.params.port_v6
                    ));
                    if plan.needs_arm_before_spawn && active.is_none() {
                        self.state = EngineState::AwaitingArm { plan };
                        EngineEvent::CheckPassedNeedsArm
                    } else if let Some(child) = active {
                        plan.old = Some(child.params);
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
        match spawn(spec, &plan.config_bytes, plan.params) {
            Err(error) => self.begin_candidate_failure(plan, error, spec, poller, log),
            Ok(child) => match self.register_tx_child(&child, poller) {
                Ok(()) => {
                    let ready_budget = ready_deadline_for(&plan.user);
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
            backoff: ENGINE_POLL_INTERVAL,
        };
        self.timer.arm(ENGINE_POLL_INTERVAL);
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
        let exit = reap_exited(&child.pidfd, child.pid).unwrap_or_else(|| "unknown".to_string());
        if !output_head.is_empty() {
            log(&format!(
                "engine[{}] final output: {output_head}",
                child.pid
            ));
        }
        let error = EngineError::Exited { exit, output_head };
        match role {
            StartRole::Candidate(plan) => {
                self.begin_candidate_failure(plan, error, spec, poller, log)
            }
            StartRole::Recovery { candidate_error } => {
                self.finish_transaction_error(candidate_error, Some(error), false)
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
        // `plan.config_bytes` is dropped when `plan` drops.
        let Some(old_params) = plan.old.take() else {
            return self.finish_transaction_error(error, None, false);
        };
        let Some(user) = self.current_user.as_ref() else {
            return self.finish_transaction_error(
                error,
                Some(EngineError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    "cannot rebuild previous effective config: missing user config",
                ))),
                false,
            );
        };
        let (port_v4, port_v6) = draw_ports().unwrap_or((old_params.port_v4, old_params.port_v6));
        let recovery_params = EngineParams {
            generation: self.generations.allocate(),
            port_v4,
            port_v6,
        };
        let effective = match engine_config::build_effective(user, &recovery_params) {
            Ok(value) => value,
            Err(e) => {
                return self.finish_transaction_error(
                    error,
                    Some(EngineError::ConfigInvalid(e)),
                    false,
                );
            }
        };
        let config_bytes = match serde_json::to_vec(&effective) {
            Ok(bytes) => bytes,
            Err(e) => {
                return self.finish_transaction_error(
                    error,
                    Some(EngineError::WriteEffective(io::Error::new(
                        io::ErrorKind::InvalidData,
                        e,
                    ))),
                    false,
                );
            }
        };
        match spawn(spec, &config_bytes, recovery_params) {
            Err(recovery_error) => {
                self.finish_transaction_error(error, Some(recovery_error), false)
            }
            Ok(child) => match self.register_tx_child(&child, poller) {
                Ok(()) => {
                    let ready_budget = self
                        .current_user
                        .as_ref()
                        .map_or(READY_DEADLINE, ready_deadline_for);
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
        child: EngineChild,
        next: StopNext,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) {
        self.begin_stop_with_term(child, next, None, poller, log);
    }

    fn begin_stop_with_term(
        &mut self,
        mut child: EngineChild,
        next: StopNext,
        already_termed_at: Option<Instant>,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) {
        // Release any duplicated listener descriptors immediately so `fluxd`
        // never keeps sockets/ports alive while the engine is shutting down.
        child.listeners = None;
        child.registered = false;
        if let Err(e) = self.retag_child(&child, self.tokens.tx_pidfd, self.tokens.tx_out, poller) {
            log(&format!("cannot retag engine supervision fds: {e}"));
        }
        let now = Instant::now();
        let (deadline, kill_sent, wait) = match already_termed_at {
            Some(sent_at) => {
                let term_deadline = sent_at + TERMINATE_GRACE;
                if now >= term_deadline {
                    if let Err(e) = signal(&child, libc::SIGKILL) {
                        log(&format!("cannot SIGKILL engine: {e}"));
                    }
                    (now + ENGINE_KILL_WAIT, true, ENGINE_KILL_WAIT)
                } else {
                    (
                        term_deadline,
                        false,
                        term_deadline.saturating_duration_since(now),
                    )
                }
            }
            None => {
                if let Err(e) = signal(&child, libc::SIGTERM) {
                    log(&format!("cannot SIGTERM engine: {e}"));
                }
                (now + TERMINATE_GRACE, false, TERMINATE_GRACE)
            }
        };
        self.state = EngineState::Stopping {
            child,
            next,
            deadline,
            kill_sent,
            overdue: false,
        };
        self.timer.arm(wait);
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
        let exit = reap_exited(&child.pidfd, child.pid).unwrap_or_else(|| "unknown".to_string());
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
            } => self.begin_candidate_failure(plan, candidate_error, spec, poller, log),
            StopNext::FinishRecoveryFailure {
                candidate_error,
                recovery_error,
            } => self.finish_transaction_error(candidate_error, Some(recovery_error), false),
            StopNext::Idle => self.finish_stopped(None, None, poller, log),
        }
    }

    fn stop_confirmation_failed(
        &mut self,
        mut child: EngineChild,
        next: StopNext,
        deadline: Instant,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        log("engine survived SIGKILL confirmation window; awaiting exit without serving traffic");
        child.registered = false;
        child.listeners = None;
        if let Err(e) = self.retag_child(&child, self.tokens.tx_pidfd, self.tokens.tx_out, poller) {
            log(&format!("cannot keep engine supervision tags: {e}"));
        }
        self.state = EngineState::Stopping {
            child,
            next,
            deadline,
            kill_sent: true,
            overdue: true,
        };
        self.timer.disarm();
        EngineEvent::StopConfirmationFailed
    }

    fn finish_stopped(
        &mut self,
        active: Option<EngineChild>,
        active_term_sent_at: Option<Instant>,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        self.timer.disarm();
        if let Some(child) = active {
            self.begin_stop_with_term(child, StopNext::Idle, active_term_sent_at, poller, log);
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
        active_lost: bool,
    ) -> EngineEvent {
        self.timer.disarm();
        let retryable = is_retryable(&error);
        EngineEvent::TransactionFailed {
            error,
            recovery_error,
            retryable,
            active_lost,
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
        let exit = reap_exited(&child.pidfd, child.pid).unwrap_or_else(|| "unknown".to_string());
        if !output_head.is_empty() {
            log(&format!(
                "engine[{}] final output: {output_head}",
                child.pid
            ));
        }
        log(&format!(
            "engine (generation {generation}) exited unexpectedly ({exit}) after {}s",
            ran_for.as_secs()
        ));
        (ran_for, exit, output_head)
    }

    fn register_tx_child(&self, child: &EngineChild, poller: &Poller) -> io::Result<()> {
        poller.add(child.pidfd.as_raw_fd(), self.tokens.tx_pidfd)?;
        if child.output_closed {
            return Ok(());
        }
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
        if child.output_closed {
            return Ok(());
        }
        poller.retag(child.output.as_raw_fd(), output_token, libc::EPOLLIN as u32)
    }

    fn drain_child_output(
        &mut self,
        child: &mut EngineChild,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) {
        if self.line_buf.drain_child(child, log) {
            child.output_closed = true;
            let _ = poller.del(child.output.as_raw_fd());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine_process::terminate;
    use crate::layout::Layout;
    use std::fs;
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
        let params = EngineParams {
            generation: 1,
            port_v4: 50001,
            port_v6: 50002,
        };
        let child = spawn(
            &spec,
            br#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#,
            params,
        )
        .expect("spawn child");

        let poller = Poller::new().unwrap();
        poller.add(child.pidfd.as_raw_fd(), 10).unwrap();
        poller.add(child.output.as_raw_fd(), 11).unwrap();

        let mut fsm = EngineSupervisor::new(test_tokens()).unwrap();
        let original_deadline = Instant::now() + Duration::from_secs(1);

        fsm.state = EngineState::Stopping {
            child,
            next: StopNext::StartCandidate(CandidatePlan {
                generation: 2,
                params,
                config_bytes: b"{}".to_vec(),
                user: serde_json::json!({}),
                old: None,
                needs_arm_before_spawn: false,
                suppress_post_start_rollback: false,
            }),
            deadline: original_deadline,
            kill_sent: true,
            overdue: false,
        };

        // Spurious transaction pidfd wakeup while child is alive must be ignored.
        assert!(matches!(
            fsm.on_transaction_pidfd(&spec, &poller, &mut |_| {}),
            EngineEvent::None
        ));

        let mut logs = Vec::new();
        fsm.cancel_work(&poller, &mut |m| logs.push(m.to_string()));
        fsm.cancel_work(&poller, &mut |m| logs.push(m.to_string()));

        assert!(
            !layout.run_dir().join("sing-box.1.json").exists()
                && !layout.run_dir().join("sing-box.2.json").exists(),
            "memfd-backed engine must not create sing-box.*.json files on disk"
        );
        match &fsm.state {
            EngineState::Stopping {
                next: StopNext::Idle,
                deadline,
                kill_sent,
                child,
                ..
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
    fn failed_check_drops_candidate_and_keeps_idle() {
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

        let generation = fsm.generations.allocate();
        let ev = fsm.start_generation(
            &spec,
            &poller,
            serde_json::json!({ "outbounds": [{ "type": "direct", "tag": "DIRECT" }] }),
            generation,
            true,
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
            !layout
                .run_dir()
                .join(format!("sing-box.{generation}.json"))
                .exists(),
            "failed candidate effective file must be removed"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn memfd_commit_and_rollback_write_no_disk_configs() {
        let mut root = std::env::temp_dir();
        // SAFETY: getpid has no preconditions and cannot fail.
        root.push(format!("flux-fsm-memfd-{}", unsafe { libc::getpid() }));
        let _ = fs::remove_dir_all(&root);
        let layout = Layout::at(root.clone());
        layout.ensure().unwrap();

        let seen = root.join("seen.json");
        let seen_tmp = root.join("seen.tmp");
        let script = root.join("fake-engine.sh");
        write_script(
            &script,
            &format!(
                "#!/bin/sh\ncat \"$3\" > \"{}\" && mv \"{}\" \"{}\"\nexec sleep 30\n",
                seen_tmp.display(),
                seen_tmp.display(),
                seen.display()
            ),
        );
        let spec = EngineSpec::for_binary(script, root.clone());
        let poller = Poller::new().unwrap();

        let user_v1 = serde_json::json!({ "outbounds": [{ "type": "direct", "tag": "v1" }] });
        let params_v1 = EngineParams {
            generation: 1,
            port_v4: 61_100,
            port_v6: 61_101,
        };
        let eff_v1 = engine_config::build_effective(&user_v1, &params_v1).unwrap();
        let bytes_v1 = serde_json::to_vec(&eff_v1).unwrap();
        let child_v1 = spawn(&spec, &bytes_v1, params_v1).unwrap();

        let mut fsm = EngineSupervisor::new(test_tokens()).unwrap();
        fsm.state = EngineState::AwaitingRegister {
            child: child_v1,
            role: StartRole::Candidate(CandidatePlan {
                generation: 1,
                params: params_v1,
                config_bytes: bytes_v1,
                user: user_v1,
                old: None,
                needs_arm_before_spawn: false,
                suppress_post_start_rollback: false,
            }),
        };
        assert!(fsm.commit_activation(&mut |_| {}).is_none());
        assert!(
            !layout.run_dir().join("sing-box.1.json").exists(),
            "memfd-backed engine must not create sing-box.1.json"
        );
        // Spurious active pidfd wakeup while child is alive must be ignored.
        assert!(matches!(
            fsm.on_active_pidfd(&spec, &poller, &mut |_| {}),
            EngineEvent::None
        ));
        if let EngineState::Running { child } = std::mem::replace(&mut fsm.state, EngineState::Idle)
        {
            let _ = signal(&child, libc::SIGKILL);
            let _ = terminate(&child, Duration::from_secs(1));
        }

        let _ = fs::remove_file(&seen);
        // Simulate candidate 2 failure rolling back to gen 1 via memfd.
        let plan_v2 = CandidatePlan {
            generation: 2,
            params: EngineParams {
                generation: 2,
                port_v4: 61_102,
                port_v6: 61_103,
            },
            config_bytes: b"{}".to_vec(),
            user: serde_json::json!({ "outbounds": [{ "type": "direct", "tag": "DIRECT" }] }),
            old: Some(params_v1),
            needs_arm_before_spawn: false,
            suppress_post_start_rollback: false,
        };
        let ev = fsm.begin_candidate_failure(
            plan_v2,
            EngineError::Io(io::Error::other("boom")),
            &spec,
            &poller,
            &mut |_| {},
        );
        assert!(matches!(ev, EngineEvent::None));
        assert!(!layout.run_dir().join("sing-box.1.json").exists());
        assert!(!layout.run_dir().join("sing-box.2.json").exists());
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !seen.exists() {
            std::thread::sleep(Duration::from_millis(10));
        }
        let rebuilt: serde_json::Value = serde_json::from_slice(&fs::read(&seen).unwrap()).unwrap();
        assert_eq!(rebuilt["outbounds"][0]["tag"], "v1");
        if let EngineState::Starting { child, .. } =
            std::mem::replace(&mut fsm.state, EngineState::Idle)
        {
            let _ = signal(&child, libc::SIGKILL);
            let _ = terminate(&child, Duration::from_secs(1));
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn active_exit_during_failed_check_reports_active_lost_and_cancel_signals_active() {
        let mut root = std::env::temp_dir();
        // SAFETY: getpid has no preconditions and cannot fail.
        root.push(format!("flux-fsm-lost-{}", unsafe { libc::getpid() }));
        let _ = fs::remove_dir_all(&root);
        let layout = Layout::at(root.clone());
        layout.ensure().unwrap();

        let script = root.join("engine.sh");
        write_script(
            &script,
            "#!/bin/sh\nif [ \"$1\" = check ]; then sleep 0.2; exit 1; fi\nexec sleep 30\n",
        );
        let spec = EngineSpec::for_binary(script, root.clone());
        let poller = Poller::new().unwrap();
        let params = EngineParams {
            generation: 1,
            port_v4: 61_200,
            port_v6: 61_201,
        };
        let child = spawn(&spec, b"{}", params).unwrap();
        let mut fsm = EngineSupervisor::new(test_tokens()).unwrap();
        fsm.state = EngineState::Running { child };

        let gen1 = fsm.generations.allocate();
        assert!(matches!(
            fsm.start_generation(
                &spec,
                &poller,
                serde_json::json!({ "outbounds": [{ "type": "direct", "tag": "DIRECT" }] }),
                gen1,
                false,
                &mut |_| {},
            ),
            EngineEvent::None
        ));

        // Kill the active child while `check` is still running.
        if let EngineState::Checking {
            active: Some(child),
            ..
        } = &fsm.state
        {
            signal(child, libc::SIGKILL).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while !has_exited(&child.pidfd) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        assert!(matches!(
            fsm.on_active_pidfd(&spec, &poller, &mut |_| {}),
            EngineEvent::ActiveExited {
                during_check: true,
                ..
            }
        ));

        // Once the check fails, `active_lost` must be true.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut saw_lost = false;
        while Instant::now() < deadline {
            match fsm.on_check_exit(&spec, &poller, &mut |_| {}) {
                EngineEvent::TransactionFailed {
                    error: EngineError::CheckFailed { .. },
                    retryable: false,
                    active_lost,
                    ..
                } => {
                    saw_lost = active_lost;
                    break;
                }
                EngineEvent::None => std::thread::sleep(Duration::from_millis(10)),
                other => panic!("unexpected event: {other:?}"),
            }
        }
        assert!(
            saw_lost,
            "failed check after active crash must set active_lost"
        );

        // Verify cancel_work in Checking sends SIGTERM to active concurrently.
        let slow_script = root.join("slow.sh");
        write_script(&slow_script, "#!/bin/sh\nexec sleep 30\n");
        let slow_spec = EngineSpec::for_binary(slow_script, root.clone());
        let active = spawn(&slow_spec, b"{}", params).unwrap();
        fsm.state = EngineState::Running { child: active };
        let gen2 = fsm.generations.allocate();
        let _ = fsm.start_generation(
            &slow_spec,
            &poller,
            serde_json::json!({ "outbounds": [{ "type": "direct", "tag": "DIRECT" }] }),
            gen2,
            false,
            &mut |_| {},
        );
        fsm.cancel_work(&poller, &mut |_| {});
        let deadline = Instant::now() + Duration::from_secs(5);
        match &fsm.state {
            EngineState::Checking {
                active: Some(child),
                active_term_sent_at,
                disposition,
                ..
            } => {
                assert_eq!(*disposition, CheckDisposition::Cancelled);
                assert!(active_term_sent_at.is_some());
                while !has_exited(&child.pidfd) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert!(
                    has_exited(&child.pidfd),
                    "active child must receive SIGTERM concurrently on cancel_work"
                );
            }
            other => panic!("expected cancelled Checking with active, got {other:?}"),
        }
        // Clean up the killed check & exited active.
        while !fsm.is_idle() && Instant::now() < deadline {
            let _ = fsm.on_check_exit(&slow_spec, &poller, &mut |_| {});
            let _ = fsm.on_transaction_pidfd(&slow_spec, &poller, &mut |_| {});
            std::thread::sleep(Duration::from_millis(10));
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn active_exit_during_cancelled_check_reaps_cleanly() {
        let mut root = std::env::temp_dir();
        // SAFETY: getpid has no preconditions and cannot fail.
        root.push(format!("flux-fsm-cancel-reap-{}", unsafe {
            libc::getpid()
        }));
        let _ = fs::remove_dir_all(&root);
        let layout = Layout::at(root.clone());
        layout.ensure().unwrap();

        let script = root.join("slow.sh");
        write_script(&script, "#!/bin/sh\nexec sleep 30\n");
        let spec = EngineSpec::for_binary(script, root.clone());
        let poller = Poller::new().unwrap();
        let params = EngineParams {
            generation: 1,
            port_v4: 61_202,
            port_v6: 61_203,
        };
        let active = spawn(&spec, b"{}", params).unwrap();
        let mut fsm = EngineSupervisor::new(test_tokens()).unwrap();
        fsm.state = EngineState::Running { child: active };

        let gen1 = fsm.generations.allocate();
        assert!(matches!(
            fsm.start_generation(
                &spec,
                &poller,
                serde_json::json!({ "outbounds": [{ "type": "direct", "tag": "DIRECT" }] }),
                gen1,
                false,
                &mut |_| {},
            ),
            EngineEvent::None
        ));

        let mut logs = Vec::new();
        fsm.cancel_work(&poller, &mut |m| logs.push(m.to_string()));
        let deadline = Instant::now() + Duration::from_secs(5);
        if let EngineState::Checking {
            active: Some(child),
            ..
        } = &fsm.state
        {
            while !has_exited(&child.pidfd) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(has_exited(&child.pidfd));
        } else {
            panic!("expected cancelled Checking with active child");
        }

        // Reaping active before check completes must not emit ActiveExited or
        // mark active_lost.
        let ev = fsm.on_active_pidfd(&spec, &poller, &mut |m| logs.push(m.to_string()));
        assert!(matches!(ev, EngineEvent::None), "unexpected event: {ev:?}");
        assert!(
            logs.iter().all(|m| !m.contains("exited unexpectedly")),
            "unexpected log lines: {logs:?}"
        );
        assert!(matches!(
            fsm.state,
            EngineState::Checking {
                active: None,
                active_lost: false,
                active_term_sent_at: None,
                disposition: CheckDisposition::Cancelled,
                ..
            }
        ));

        let mut saw_stopped = false;
        while !fsm.is_idle() && Instant::now() < deadline {
            match fsm.on_check_exit(&spec, &poller, &mut |_| {}) {
                EngineEvent::Stopped => {
                    saw_stopped = true;
                    break;
                }
                EngineEvent::None => std::thread::sleep(Duration::from_millis(10)),
                other => panic!("unexpected event: {other:?}"),
            }
        }
        assert!(saw_stopped && fsm.is_idle());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn stop_confirmation_failed_stays_stopping_and_completes_on_exit() {
        let mut root = std::env::temp_dir();
        // SAFETY: getpid has no preconditions and cannot fail.
        root.push(format!("flux-fsm-stop-overdue-{}", unsafe {
            libc::getpid()
        }));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let script = root.join("ignore-term.sh");
        write_script(&script, "#!/bin/sh\ntrap '' TERM\nexec sleep 30\n");
        let spec = EngineSpec::for_binary(script, root.clone());
        let params = EngineParams {
            generation: 1,
            port_v4: 61_300,
            port_v6: 61_301,
        };
        let mut child = spawn(&spec, b"{}", params).unwrap();
        child.registered = true;
        let poller = Poller::new().unwrap();
        let mut fsm = EngineSupervisor::new(test_tokens()).unwrap();
        let _ = fsm.generations.allocate();
        let past = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        fsm.state = EngineState::Stopping {
            child,
            next: StopNext::Idle,
            deadline: past,
            kill_sent: true,
            overdue: false,
        };

        assert!(matches!(
            fsm.on_timer(&spec, &poller, &mut |_| {}),
            EngineEvent::StopConfirmationFailed
        ));
        assert!(!fsm.has_child());
        assert!(!fsm.is_idle());
        assert!(fsm.is_busy());
        assert!(fsm.is_stopping_to_idle());
        assert_eq!(fsm.generations.committed(), 0);
        // Subsequent spurious timer wakeup stays quiet without re-emitting.
        assert!(matches!(
            fsm.on_timer(&spec, &poller, &mut |_| {}),
            EngineEvent::None
        ));

        match &fsm.state {
            EngineState::Stopping {
                child,
                next: StopNext::Idle,
                overdue: true,
                ..
            } => {
                assert!(!child.registered);
                signal(child, libc::SIGKILL).unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                while !has_exited(&child.pidfd) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
                assert!(has_exited(&child.pidfd));
            }
            other => panic!("expected overdue Stopping(Idle), got {other:?}"),
        }

        assert!(matches!(
            fsm.on_transaction_pidfd(&spec, &poller, &mut |_| {}),
            EngineEvent::Stopped
        ));
        assert!(fsm.is_idle());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn post_start_rollback_is_one_shot_and_ignores_term_or_kill() {
        let mut root = std::env::temp_dir();
        // SAFETY: getpid has no preconditions and cannot fail.
        root.push(format!("flux-fsm-post-start-{}", unsafe { libc::getpid() }));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let script = root.join("sleep.sh");
        write_script(&script, "#!/bin/sh\nexec sleep 30\n");
        let spec = EngineSpec::for_binary(script, root.clone());
        let params = EngineParams {
            generation: 1,
            port_v4: 61_310,
            port_v6: 61_311,
        };
        let child = spawn(&spec, b"{}", params).unwrap();
        let poller = Poller::new().unwrap();
        let mut fsm = EngineSupervisor::new(test_tokens()).unwrap();

        let u1 = serde_json::json!({ "outbounds": [{ "type": "direct", "tag": "u1" }] });
        let u2 = serde_json::json!({ "outbounds": [{ "type": "direct", "tag": "u2" }] });
        let make_candidate = |user: &serde_json::Value| {
            StartRole::Candidate(CandidatePlan {
                generation: 1,
                params,
                config_bytes: b"{}".to_vec(),
                user: user.clone(),
                old: None,
                needs_arm_before_spawn: false,
                suppress_post_start_rollback: false,
            })
        };
        let take_running =
            |fsm: &mut EngineSupervisor| match std::mem::replace(&mut fsm.state, EngineState::Idle)
            {
                EngineState::Running { child } => child,
                other => panic!("expected Running, got {other:?}"),
            };

        // Cold start: no previous committed user.
        fsm.state = EngineState::AwaitingRegister {
            child,
            role: make_candidate(&u1),
        };
        assert!(fsm.commit_activation(&mut |_| {}).is_none());
        assert!(fsm.take_post_start_rollback("code=1").is_none());

        // Distinct replacement: triggers once on code=1 within 3s, then clears.
        let child = take_running(&mut fsm);
        fsm.state = EngineState::AwaitingRegister {
            child,
            role: make_candidate(&u2),
        };
        assert!(fsm.commit_activation(&mut |_| {}).is_none());
        assert_eq!(fsm.take_post_start_rollback("code=1"), Some(u1.clone()));
        assert!(fsm.take_post_start_rollback("code=1").is_none());

        // Committing a rollback candidate (suppress_post_start_rollback = true)
        // must clear `previous_user` instead of saving `u2` back (no ping-pong).
        let child = take_running(&mut fsm);
        fsm.state = EngineState::AwaitingRegister {
            child,
            role: StartRole::Candidate(CandidatePlan {
                generation: 2,
                params,
                config_bytes: b"{}".to_vec(),
                user: u1.clone(),
                old: None,
                needs_arm_before_spawn: false,
                suppress_post_start_rollback: true,
            }),
        };
        assert_eq!(fsm.pending_user(), Some(&u1));
        assert!(fsm.commit_activation(&mut |_| {}).is_none());
        assert!(fsm.pending_user().is_none());
        assert!(fsm.previous_user.is_none() && fsm.committed_at.is_none());
        assert!(fsm.take_post_start_rollback("code=1").is_none());

        // SIGKILL and SIGTERM are ignored and still clear the slot.
        let child = take_running(&mut fsm);
        fsm.state = EngineState::AwaitingRegister {
            child,
            role: make_candidate(&u1),
        };
        assert!(fsm.commit_activation(&mut |_| {}).is_none());
        assert!(fsm.take_post_start_rollback("signal=9").is_none());
        assert!(fsm.take_post_start_rollback("code=1").is_none());

        let child = take_running(&mut fsm);
        fsm.state = EngineState::AwaitingRegister {
            child,
            role: make_candidate(&u2),
        };
        assert!(fsm.commit_activation(&mut |_| {}).is_none());
        assert!(fsm.take_post_start_rollback("signal=15").is_none());
        assert!(fsm.take_post_start_rollback("code=1").is_none());

        // Same user and recovery commits clear any pending rollback target.
        let child = take_running(&mut fsm);
        fsm.state = EngineState::AwaitingRegister {
            child,
            role: make_candidate(&u1),
        };
        assert!(fsm.commit_activation(&mut |_| {}).is_none());
        let child = take_running(&mut fsm);
        fsm.state = EngineState::AwaitingRegister {
            child,
            role: make_candidate(&u1),
        };
        assert!(fsm.commit_activation(&mut |_| {}).is_none());
        assert!(fsm.take_post_start_rollback("code=1").is_none());

        let child = take_running(&mut fsm);
        fsm.state = EngineState::AwaitingRegister {
            child,
            role: make_candidate(&u2),
        };
        assert!(fsm.commit_activation(&mut |_| {}).is_none());
        let child = take_running(&mut fsm);
        fsm.state = EngineState::AwaitingRegister {
            child,
            role: StartRole::Recovery {
                candidate_error: EngineError::NotReady { verified: 0 },
            },
        };
        assert!(fsm.commit_activation(&mut |_| {}).is_some());
        assert!(fsm.take_post_start_rollback("code=1").is_none());

        // Expired window (>= 3s) returns None and clears.
        let child = take_running(&mut fsm);
        fsm.state = EngineState::AwaitingRegister {
            child,
            role: make_candidate(&u1),
        };
        assert!(fsm.commit_activation(&mut |_| {}).is_none());
        if let Some(past) = Instant::now().checked_sub(Duration::from_secs(4)) {
            fsm.committed_at = Some(past);
            assert!(fsm.take_post_start_rollback("code=1").is_none());
            assert!(fsm.previous_user.is_none() && fsm.committed_at.is_none());
        } else {
            let _ = fsm.take_post_start_rollback("code=1");
        }

        // cancel_work clears the slot.
        let child = take_running(&mut fsm);
        fsm.state = EngineState::AwaitingRegister {
            child,
            role: make_candidate(&u2),
        };
        assert!(fsm.commit_activation(&mut |_| {}).is_none());
        fsm.cancel_work(&poller, &mut |_| {});
        assert!(fsm.previous_user.is_none() && fsm.committed_at.is_none());

        if let EngineState::Stopping { child, .. } =
            std::mem::replace(&mut fsm.state, EngineState::Idle)
        {
            let _ = signal(&child, libc::SIGKILL);
            let _ = terminate(&child, Duration::from_secs(1));
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn eof_on_output_pipe_detaches_fd_from_poller() {
        let mut root = std::env::temp_dir();
        // SAFETY: getpid has no preconditions and cannot fail.
        root.push(format!("flux-fsm-eof-{}", unsafe { libc::getpid() }));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let script = root.join("close-stdio.sh");
        write_script(
            &script,
            "#!/bin/sh\necho hi\nexec >/dev/null 2>&1\nexec sleep 30\n",
        );
        let spec = EngineSpec::for_binary(script, root.clone());
        let params = EngineParams {
            generation: 1,
            port_v4: 61_320,
            port_v6: 61_321,
        };
        let child = spawn(&spec, b"{}", params).unwrap();
        let out_fd = child.output.as_raw_fd();
        let pid_fd = child.pidfd.as_raw_fd();
        let tokens = test_tokens();
        let poller = Poller::new().unwrap();
        poller.add(pid_fd, tokens.pidfd).unwrap();
        poller.add(out_fd, tokens.out).unwrap();

        let mut fsm = EngineSupervisor::new(tokens).unwrap();
        fsm.state = EngineState::Running { child };
        let mut logs = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !fsm.child().is_some_and(|c| c.output_closed) && Instant::now() < deadline {
            fsm.on_active_output(&poller, &mut |m| logs.push(m.to_string()));
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(fsm.child().is_some_and(|c| c.output_closed));
        assert!(logs.iter().any(|l| l.contains("hi")));
        assert_eq!(
            poller.del(out_fd).unwrap_err().raw_os_error(),
            Some(libc::ENOENT),
            "closed output fd must be removed from epoll"
        );
        // Retagging must not re-add the closed output fd.
        fsm.retag_child(
            fsm.child().unwrap(),
            tokens.tx_pidfd,
            tokens.tx_out,
            &poller,
        )
        .unwrap();
        assert_eq!(
            poller.del(out_fd).unwrap_err().raw_os_error(),
            Some(libc::ENOENT),
            "retag_child must not re-add a closed output fd"
        );

        if let EngineState::Running { child } = std::mem::replace(&mut fsm.state, EngineState::Idle)
        {
            let _ = signal(&child, libc::SIGKILL);
            let _ = terminate(&child, Duration::from_secs(1));
        }
        let _ = fs::remove_dir_all(&root);
    }
}
