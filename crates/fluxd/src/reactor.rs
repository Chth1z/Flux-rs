//! Single-threaded level-triggered epoll reconciler over
//! [`flux_core::runtime::DesiredMode`].
//!
//! See `docs/spec/control.md`: raw fd/timer/signal plumbing
//! lives in [`crate::epoll`], control peers in [`crate::control::ControlPool`],
//! engine supervision in [`crate::engine_fsm::EngineSupervisor`], pure policy
//! planning in [`crate::converge`], read-only status rendering in
//! [`crate::status_view`], and Wi-Fi monitoring in [`crate::ssid::SsidMonitor`].
//!
//! **There is no periodic polling anywhere**: every timer is one-shot and armed
//! only by an event (debounce, withdrawal retry, SSID retry, crash backoff,
//! transaction deadline, or shutdown drain deadline).

use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use flux_core::control_wire::{Counters, Request, Response, RootManagerStatus, State, Traffic};
use flux_core::runtime::{
    project, ArmDecision, ArmGate, CommittedView, DesiredMode, Observation, Phase,
};

use crate::checks::{self, CompileError, CompileErrorKind};
use crate::control::{ControlEvent, ControlPool, DispatchOutcome, TimeoutKind};
use crate::converge::{self, DirtyFlags, DomainDiagnostics, PolicyCandidate, ShutdownPhase};
use crate::engine_fsm::{EngineEvent, EngineSupervisor, EngineTokens, RecoveryTarget};
use crate::engine_process::{EngineError, EngineSpec};
use crate::epoll::{Poller, SignalFd, Timer, MAX_EVENTS};
use crate::layout::{InstanceLock, Layout, LockError};
use crate::limits::{
    DEBOUNCE_MAX_WAIT, PRUNE_RETRY_STEPS, SSID_RETRY_STEPS, WATCH_REBUILD_STEPS,
    WITHDRAW_RETRY_DELAY,
};
use crate::logger::Logger;
use crate::packages::{PackagesCache, PrivateDnsCache};
use crate::ssid::SsidMonitor;
use crate::status_view::{self, StatusInputs, StoppingReason};
use crate::supervisor::{BACKOFF_RESET_AFTER, BACKOFF_STEPS, LOCK_HELD_EXIT_CODE};
use crate::watch::{WatchEvents, WatchSet};

/// Trailing debounce for config-directory, package-database and Wi-Fi churn.
const DEBOUNCE: Duration = Duration::from_millis(1_500);

/// Bounded budget for graceful shutdown to finish engine exit and pending
/// kernel withdrawal before forcing a loud non-zero exit.
const SHUTDOWN_DRAIN_BUDGET: Duration = Duration::from_secs(6);

/// Exponential retry delays (ms) for incomplete kernel policy withdrawal outside shutdown.
const WITHDRAW_RETRY_STEPS_MS: [u64; 7] = [250, 500, 1_000, 2_000, 4_000, 8_000, 30_000];

// Stable epoll tokens (1..=20 contiguous), never raw fd numbers.
const TOK_SIGNAL: u64 = 1;
const TOK_CONTROL: u64 = 2;
const TOK_INOTIFY: u64 = 3;
const TOK_DEBOUNCE: u64 = 4;
const TOK_BACKOFF: u64 = 5;
const TOK_ENGINE_PIDFD: u64 = 6;
const TOK_ENGINE_OUT: u64 = 7;
const TOK_CONTROL_TIMEOUT: u64 = 8;
const TOK_ENGINE_TIMER: u64 = 9;
const TOK_TX_PIDFD: u64 = 10;
const TOK_TX_OUT: u64 = 11;
const TOK_CHECK_PIDFD: u64 = 12;
const TOK_CHECK_OUT: u64 = 13;
const TOK_RTNETLINK: u64 = 14;
const TOK_WITHDRAW_RETRY: u64 = 15;
const TOK_SSID_RETRY: u64 = 16;
const TOK_NL80211: u64 = 17;
const TOK_SHUTDOWN: u64 = 18;
const TOK_PRUNE_RETRY: u64 = 19;
const TOK_WATCH_REBUILD: u64 = 20;
const TOK_CONTROL_CONN_BASE: u64 = 1_024;

/// Event-loop descriptors, timers, and logging sink owned by [`Reactor`].
struct IoHandles {
    logger: Logger,
    poller: Poller,
    signals: SignalFd,
    watches: WatchSet,
    debounce_timer: Timer,
    withdraw_timer: Timer,
    backoff_timer: Timer,
    ssid_retry_timer: Timer,
    shutdown_timer: Timer,
    prune_timer: Timer,
    watch_rebuild_timer: Timer,
    controls: ControlPool,
}

/// Reconciled control/data-plane state owned by [`Reactor`].
struct RuntimeState {
    engine: EngineSupervisor,
    ssid: SsidMonitor,
    dataplane: crate::dataplane::Manager,
    packages: PackagesCache,
    private_dns: PrivateDnsCache,
    diag: DomainDiagnostics,
    current_policy: Option<PolicyCandidate>,
    counter_baseline: Counters,
    debounce_first_armed: Option<Instant>,
    /// Unified pending recovery target (`U1` + original replacement error)
    /// across immediate reload recovery, `<3s` post-start rollback, and
    /// active-lost-during-check backoff retries.
    pending_recovery: Option<RecoveryTarget>,
    ever_armed: bool,
    unconfigured_idle: bool,
    shutdown: ShutdownPhase,
    dirty: DirtyFlags,
    crash_count: u32,
    withdraw_failures: u32,
    ssid_retry_failures: u32,
    ssid_retry_armed: bool,
    prune_failures: u32,
    watch_rebuild_failures: u32,
    backoff_until: Option<Instant>,
    module_prop_status: Option<String>,
}

struct Reactor {
    layout: Layout,
    spec: EngineSpec,
    foreign_netns: bool,
    root_manager: RootManagerStatus,
    io: IoHandles,
    state: RuntimeState,
    #[cfg(test)]
    test_fail_withdraw: bool,
    #[cfg(test)]
    test_withdraw_calls: usize,
}

/// Whether this process and init are in different network namespaces (`docs/spec/contract.md`).
///
/// Debug builds honor `FLUX_TEST_ALLOW_FOREIGN_NETNS=1` so root `netns`
/// integration tests (`daemon_netns.rs`) can exercise the full real daemon and
/// kernel data plane inside an isolated `CLONE_NEWNET` namespace without
/// touching the host network. Release builds never honor it.
fn in_foreign_netns() -> bool {
    if cfg!(debug_assertions)
        && std::env::var_os("FLUX_TEST_ALLOW_FOREIGN_NETNS").as_deref()
            == Some(std::ffi::OsStr::new("1"))
    {
        return false;
    }
    use std::os::unix::fs::MetadataExt;
    match (
        fs::metadata("/proc/self/ns/net"),
        fs::metadata("/proc/1/ns/net"),
    ) {
        (Ok(own), Ok(init)) => (own.dev(), own.ino()) != (init.dev(), init.ino()),
        _ => false,
    }
}

/// Foreground daemon body. The supervisor re-execs into this function.
pub fn run_daemon() -> u8 {
    crate::epoll::close_inherited_high_fds();
    // Re-executing via `execveat(AT_EMPTY_PATH)` / `/proc/self/exe` leaves
    // `/proc/<pid>/comm` as `"exe"` or `"3"`; set the real process name once.
    // SAFETY: `PR_SET_NAME` reads a NUL-terminated <=15-byte name string.
    unsafe {
        libc::prctl(libc::PR_SET_NAME, c"fluxd".as_ptr(), 0, 0, 0);
    }

    let layout = Layout::product();
    let repairs = match layout.ensure() {
        Ok(repairs) => repairs,
        Err(e) => {
            eprintln!("fluxd: {e}");
            return 1;
        }
    };

    // Single instance BEFORE anything else is touched (`docs/spec/control.md`).
    let lock = match InstanceLock::acquire(&layout) {
        Ok(lock) => lock,
        Err(e @ LockError::Held(_)) => {
            eprintln!("fluxd: {e}");
            return LOCK_HELD_EXIT_CODE;
        }
        Err(e) => {
            eprintln!("fluxd: {e}");
            return 1;
        }
    };

    let mut logger = Logger::open(&layout);
    if let Ok(flux) = crate::configuration::load(&layout) {
        logger.configure(flux.log);
    }
    logger.info(&format!(
        "fluxd {} starting (root {})",
        flux_core::VERSION,
        layout.root().display()
    ));
    for repair in repairs {
        logger.warn(&format!("state root repaired: {repair}"));
    }

    match Reactor::new(layout, logger) {
        Ok(mut reactor) => {
            let code = reactor.run();
            drop(lock);
            code
        }
        Err(e) => {
            eprintln!("fluxd: startup failed: {e}");
            drop(lock);
            1
        }
    }
}

impl Reactor {
    fn new(layout: Layout, mut logger: Logger) -> io::Result<Self> {
        // SAFETY: signal(2) with SIG_IGN; no handler code runs.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };

        let spec = EngineSpec::product(&layout);
        let poller = Poller::new()?;
        let signals = SignalFd::new(&[libc::SIGTERM, libc::SIGINT, libc::SIGHUP])?;
        let watches = WatchSet::open(&layout)?;
        let debounce_timer = Timer::new()?;
        let withdraw_timer = Timer::new()?;
        let backoff_timer = Timer::new()?;
        let ssid_retry_timer = Timer::new()?;
        let shutdown_timer = Timer::new()?;
        let prune_timer = Timer::new()?;
        let watch_rebuild_timer = Timer::new()?;
        let controls = ControlPool::bind(&layout.control_socket(), TOK_CONTROL_CONN_BASE)?;
        let engine = EngineSupervisor::new(EngineTokens {
            pidfd: TOK_ENGINE_PIDFD,
            out: TOK_ENGINE_OUT,
            tx_pidfd: TOK_TX_PIDFD,
            tx_out: TOK_TX_OUT,
            check_pidfd: TOK_CHECK_PIDFD,
            check_out: TOK_CHECK_OUT,
        })?;
        let dataplane = crate::dataplane::Manager::open()?;
        let root_manager = status_view::root_manager_from_env();

        // Cold start: sweep any leftover effective/check or dead-PID atomic
        // temp files from an earlier version or interrupted check (`docs/spec/control.md`).
        match layout.clean_stale_effective() {
            Ok(removed) if !removed.is_empty() => logger.log(&format!(
                "removed {} stale effective config(s)",
                removed.len()
            )),
            Ok(_) => {}
            Err(e) => logger.warn(&format!("stale-file cleanup failed: {e}")),
        }
        match layout.clean_stale_atomic_temps() {
            Ok(removed) if !removed.is_empty() => logger.log(&format!(
                "removed {} stale atomic temp file(s)",
                removed.len()
            )),
            Ok(_) => {}
            Err(e) => logger.warn(&format!("stale atomic temp cleanup failed: {e}")),
        }

        let foreign_netns = in_foreign_netns();
        let ever_armed = dataplane.in_force();
        poller.add(signals.as_raw_fd(), TOK_SIGNAL)?;
        poller.add(controls.server_fd(), TOK_CONTROL)?;
        poller.add(controls.timer_fd(), TOK_CONTROL_TIMEOUT)?;
        poller.add(watches.as_raw_fd(), TOK_INOTIFY)?;
        poller.add(debounce_timer.as_raw_fd(), TOK_DEBOUNCE)?;
        poller.add(withdraw_timer.as_raw_fd(), TOK_WITHDRAW_RETRY)?;
        poller.add(backoff_timer.as_raw_fd(), TOK_BACKOFF)?;
        poller.add(ssid_retry_timer.as_raw_fd(), TOK_SSID_RETRY)?;
        poller.add(shutdown_timer.as_raw_fd(), TOK_SHUTDOWN)?;
        poller.add(prune_timer.as_raw_fd(), TOK_PRUNE_RETRY)?;
        poller.add(watch_rebuild_timer.as_raw_fd(), TOK_WATCH_REBUILD)?;
        poller.add(engine.timer_fd(), TOK_ENGINE_TIMER)?;
        poller.add(dataplane.event_fd(), TOK_RTNETLINK)?;

        Ok(Self {
            layout,
            spec,
            foreign_netns,
            root_manager,
            io: IoHandles {
                logger,
                poller,
                signals,
                watches,
                debounce_timer,
                withdraw_timer,
                backoff_timer,
                ssid_retry_timer,
                shutdown_timer,
                prune_timer,
                watch_rebuild_timer,
                controls,
            },
            state: RuntimeState {
                engine,
                ssid: SsidMonitor::default(),
                dataplane,
                packages: PackagesCache::default(),
                private_dns: PrivateDnsCache::default(),
                diag: DomainDiagnostics::default(),
                current_policy: None,
                counter_baseline: Counters::default(),
                debounce_first_armed: None,
                pending_recovery: None,
                ever_armed,
                unconfigured_idle: false,
                shutdown: ShutdownPhase::Running,
                dirty: DirtyFlags::default(),
                crash_count: 0,
                withdraw_failures: 0,
                ssid_retry_failures: 0,
                ssid_retry_armed: false,
                prune_failures: 0,
                watch_rebuild_failures: 0,
                backoff_until: None,
                module_prop_status: None,
            },
            #[cfg(test)]
            test_fail_withdraw: false,
            #[cfg(test)]
            test_withdraw_calls: 0,
        })
    }

    fn run(&mut self) -> u8 {
        self.reconcile("cold start");
        self.sync_module_prop();

        let mut events = [libc::epoll_event { events: 0, u64: 0 }; MAX_EVENTS];
        loop {
            let n = match self.io.poller.wait(&mut events) {
                Ok(n) => n,
                Err(err) => {
                    self.io.logger.error(&format!("epoll_wait failed: {err}"));
                    return 1;
                }
            };
            for event in &events[..n] {
                self.dispatch_token(event.u64, event.events);
            }
            if let Some(code) = self.shutdown_exit_code() {
                self.sync_module_prop();
                self.finish_shutdown();
                return code;
            }
            self.sync_module_prop();
        }
    }

    /// Evaluates whether bounded graceful shutdown can exit the event loop.
    ///
    /// Returns `Some(0)` ONLY once the engine is idle, kernel policy is verified
    /// withdrawn (`!withdraw_pending`), and all stopping/pending control replies
    /// have flushed. Once the drain deadline elapses with incomplete teardown or
    /// an unkillable child, replies `ok = false` and exits
    /// `Some(SHUTDOWN_INCOMPLETE_EXIT_CODE)` so the supervisor exits `4` without
    /// respawning the stopped daemon.
    fn shutdown_exit_code(&mut self) -> Option<u8> {
        let ShutdownPhase::Draining { deadline } = self.state.shutdown else {
            return None;
        };
        let now = Instant::now();
        let clean = self.state.engine.is_idle() && !self.withdraw_pending();
        let expired = now >= deadline;

        if expired && self.io.controls.has_stopping_peers() {
            self.complete_stopping_controls(false);
        }
        let controls_done =
            !self.io.controls.has_stopping_peers() && !self.io.controls.has_pending_writes();

        if clean && controls_done {
            return Some(0);
        }
        let flush_deadline = deadline + Duration::from_secs(2);
        if expired && (controls_done || now >= flush_deadline) {
            self.io.logger.log(&format!(
                "shutdown drain budget elapsed (engine_idle={}, withdraw_pending={}); exiting with SHUTDOWN_INCOMPLETE_EXIT_CODE",
                self.state.engine.is_idle(),
                self.withdraw_pending()
            ));
            return Some(crate::supervisor::SHUTDOWN_INCOMPLETE_EXIT_CODE);
        }
        if expired && !controls_done {
            self.io
                .shutdown_timer
                .arm(flush_deadline.saturating_duration_since(now));
        }
        None
    }

    fn dispatch_token(&mut self, token: u64, events: u32) {
        match token {
            TOK_SIGNAL => self.handle_signals(),
            TOK_CONTROL => self.handle_control_accept(),
            TOK_INOTIFY => self.handle_inotify(),
            TOK_DEBOUNCE => self.handle_debounce(),
            TOK_WITHDRAW_RETRY => self.handle_withdraw_retry(),
            TOK_BACKOFF => self.handle_backoff(),
            TOK_SSID_RETRY => self.handle_ssid_retry(),
            TOK_SHUTDOWN => self.handle_shutdown_timer(),
            TOK_PRUNE_RETRY => self.handle_prune_retry(),
            TOK_WATCH_REBUILD => self.handle_watch_rebuild_retry(),
            TOK_ENGINE_PIDFD => {
                let logger = &mut self.io.logger;
                let ev = self
                    .state
                    .engine
                    .on_active_pidfd(&self.spec, &self.io.poller, &mut |m| logger.log(m));
                self.handle_engine_event(ev);
            }
            TOK_ENGINE_OUT => {
                let logger = &mut self.io.logger;
                self.state
                    .engine
                    .on_active_output(&self.io.poller, &mut |m| logger.log(m));
            }
            TOK_CONTROL_TIMEOUT => self.expire_controls(),
            TOK_ENGINE_TIMER => {
                let logger = &mut self.io.logger;
                let ev = self
                    .state
                    .engine
                    .on_timer(&self.spec, &self.io.poller, &mut |m| logger.log(m));
                self.handle_engine_event(ev);
            }
            TOK_TX_PIDFD => {
                let logger = &mut self.io.logger;
                let ev =
                    self.state
                        .engine
                        .on_transaction_pidfd(&self.spec, &self.io.poller, &mut |m| logger.log(m));
                self.handle_engine_event(ev);
            }
            TOK_TX_OUT => {
                let logger = &mut self.io.logger;
                self.state
                    .engine
                    .on_transaction_output(&self.io.poller, &mut |m| logger.log(m));
            }
            TOK_CHECK_PIDFD => {
                let logger = &mut self.io.logger;
                let ev = self
                    .state
                    .engine
                    .on_check_exit(&self.spec, &self.io.poller, &mut |m| logger.log(m));
                self.handle_engine_event(ev);
            }
            TOK_CHECK_OUT => self.state.engine.on_check_output(&self.io.poller),
            TOK_RTNETLINK => self.handle_rtnetlink(),
            TOK_NL80211 => {
                let was_paused = self.state.ssid.is_paused();
                let changed = self
                    .state
                    .ssid
                    .on_event(self.layout.disabled(), &mut self.io.logger);
                self.sync_ssid_retry_timer();
                if changed {
                    if was_paused {
                        // Leaving an excluded Wi-Fi resumes immediately (0 debounce)
                        // to avoid leaking traffic on the new network.
                        self.disarm_debounce();
                        self.reconcile("nl80211 resume check");
                        if !self.state.engine.is_busy() {
                            self.complete_convergence_controls();
                        }
                    } else {
                        self.arm_debounce();
                    }
                }
            }
            token if token >= TOK_CONTROL_CONN_BASE => self.handle_control_conn(token, events),
            _ => {}
        }
    }

    // --------------------------------------------------------------- lifecycle

    fn desired_mode_with(&self, disable_present: bool) -> DesiredMode {
        DesiredMode::of(
            self.state.shutdown.is_shutting_down(),
            disable_present,
            self.state.ssid.is_paused(),
        )
    }

    fn desired_mode(&self) -> DesiredMode {
        self.desired_mode_with(self.layout.disabled())
    }

    fn stopping_reason_with(&self, disable_present: bool) -> StoppingReason {
        match self.desired_mode_with(disable_present) {
            DesiredMode::Shutdown => StoppingReason::ShuttingDown,
            DesiredMode::Disabled => StoppingReason::Disabling,
            DesiredMode::SsidPaused => StoppingReason::Pausing,
            DesiredMode::Run => StoppingReason::Reloading,
        }
    }

    #[cfg(test)]
    fn stopping_reason(&self) -> StoppingReason {
        self.stopping_reason_with(self.layout.disabled())
    }

    fn withdraw_pending_with(&self, disable_present: bool) -> bool {
        #[cfg(test)]
        if self.test_fail_withdraw {
            return true;
        }
        self.desired_mode_with(disable_present).withdraws_policy()
            && self.state.dataplane.in_force()
    }

    fn withdraw_pending(&self) -> bool {
        self.withdraw_pending_with(self.layout.disabled())
    }

    fn steering(&self) -> bool {
        self.state.dataplane.status().armed
            && self
                .state
                .engine
                .child()
                .is_some_and(|child| child.registered)
    }

    fn observation_with(&self, disable_present: bool) -> Observation {
        Observation {
            disable_present,
            shutdown: self.state.shutdown.is_shutting_down(),
            ssid_paused: self.state.ssid.is_paused(),
            stopping: self.state.engine.is_stopping_to_idle(),
            withdraw_pending: self.withdraw_pending_with(disable_present),
            engine_present: self.state.engine.has_child(),
            steering: self.steering(),
            awaiting_commit: self.state.engine.awaiting_commit(),
            convergence_busy: self.state.engine.is_busy(),
        }
    }

    fn phase_with(&self, disable_present: bool) -> Phase {
        Phase::observe(self.observation_with(disable_present))
    }

    fn committed_view_with(&self, disable_present: bool) -> CommittedView {
        project(
            self.phase_with(disable_present),
            self.state.diag.status_error(),
        )
    }

    #[cfg(test)]
    fn committed_view(&self) -> CommittedView {
        self.committed_view_with(self.layout.disabled())
    }

    fn traffic_with(&self, state: State, disable_present: bool) -> Traffic {
        let dataplane = self.state.dataplane.status();
        let pending = self.withdraw_pending_with(disable_present);
        let selected = if pending {
            None
        } else {
            dataplane.selected_coverage()
        };
        Traffic::of(
            state,
            dataplane.in_force || pending,
            selected,
            &dataplane.uplinks,
        )
    }

    #[cfg(test)]
    fn traffic(&self) -> Traffic {
        let disabled = self.layout.disabled();
        self.traffic_with(self.committed_view_with(disabled).state, disabled)
    }

    fn ssid_eval_pending(&self) -> bool {
        if self.state.ssid.wifi_changed() {
            return true;
        }
        let ssid_policy = converge::current_ssid_policy(None, self.state.current_policy.as_ref());
        ssid_policy.as_ref().is_some_and(|p| {
            !p.entries.is_empty() && self.state.ssid.needs_evaluation(Some(p), false)
        })
    }

    fn arm_debounce(&mut self) {
        if self.state.shutdown.is_shutting_down() {
            return;
        }
        let now = Instant::now();
        let urgent = self
            .state
            .dirty
            .has_reconcile_work(self.ssid_eval_pending());
        let delay = if urgent {
            let first = *self.state.debounce_first_armed.get_or_insert(now);
            let max_deadline = first + DEBOUNCE_MAX_WAIT;
            DEBOUNCE.min(max_deadline.saturating_duration_since(now))
        } else {
            match self.state.debounce_first_armed {
                Some(first) => {
                    let max_deadline = first + DEBOUNCE_MAX_WAIT;
                    DEBOUNCE.min(max_deadline.saturating_duration_since(now))
                }
                None => DEBOUNCE,
            }
        };
        // `Timer::arm` clamps zero durations to 1ns so an elapsed
        // `DEBOUNCE_MAX_WAIT` wakes `epoll_wait` immediately.
        self.io.debounce_timer.arm(delay);
    }

    fn disarm_debounce(&mut self) {
        self.state.debounce_first_armed = None;
        self.io.debounce_timer.disarm();
    }

    fn sync_primary_wifi_ifindex(&mut self) -> bool {
        let primary = self
            .state
            .dataplane
            .status()
            .uplinks
            .iter()
            .find(|uplink| uplink.class == "wifi")
            .map(|uplink| uplink.ifindex);
        self.state.ssid.set_primary_wifi_ifindex(primary)
    }

    fn sync_ssid_retry_timer(&mut self) {
        if !self.layout.disabled()
            && !self.state.shutdown.is_shutting_down()
            && (self.state.ssid.needs_retry() || self.state.ssid.event_fd_broken())
        {
            if !self.state.ssid_retry_armed {
                let idx = (self.state.ssid_retry_failures as usize).min(SSID_RETRY_STEPS.len() - 1);
                self.io.ssid_retry_timer.arm(SSID_RETRY_STEPS[idx]);
                self.state.ssid_retry_armed = true;
            }
        } else {
            self.disarm_ssid_retry();
        }
    }

    fn disarm_ssid_retry(&mut self) {
        self.state.ssid_retry_failures = 0;
        self.state.ssid_retry_armed = false;
        self.io.ssid_retry_timer.disarm();
    }

    fn sync_prune_retry_timer(&mut self) {
        if self.state.dataplane.needs_prune() && !self.state.shutdown.is_shutting_down() {
            let idx = (self.state.prune_failures as usize).min(PRUNE_RETRY_STEPS.len() - 1);
            self.io.prune_timer.arm(PRUNE_RETRY_STEPS[idx]);
        } else {
            self.state.prune_failures = 0;
            self.io.prune_timer.disarm();
        }
    }

    fn arm_watch_rebuild_retry(&mut self) {
        if self.state.shutdown.is_shutting_down() {
            return;
        }
        let idx = (self.state.watch_rebuild_failures as usize).min(WATCH_REBUILD_STEPS.len() - 1);
        self.state.watch_rebuild_failures = self.state.watch_rebuild_failures.saturating_add(1);
        self.io.watch_rebuild_timer.arm(WATCH_REBUILD_STEPS[idx]);
    }

    fn clear_watch_rebuild_retry(&mut self) {
        self.state.watch_rebuild_failures = 0;
        self.io.watch_rebuild_timer.disarm();
    }

    fn arm_withdraw_retry(&mut self) {
        if self.state.shutdown.is_shutting_down() {
            if !self.state.shutdown.is_expired() {
                self.io
                    .withdraw_timer
                    .arm(WITHDRAW_RETRY_DELAY.min(self.state.shutdown.remaining()));
            }
        } else {
            let idx =
                (self.state.withdraw_failures as usize).min(WITHDRAW_RETRY_STEPS_MS.len() - 1);
            self.state.withdraw_failures = self.state.withdraw_failures.saturating_add(1);
            self.io
                .withdraw_timer
                .arm(Duration::from_millis(WITHDRAW_RETRY_STEPS_MS[idx]));
        }
    }

    fn withdraw_policy(&mut self, context: &str) {
        #[cfg(test)]
        {
            self.test_withdraw_calls += 1;
            if self.test_fail_withdraw {
                self.record_dataplane_error(
                    context,
                    crate::dataplane::DataplaneError {
                        code: "withdraw_incomplete".to_string(),
                        detail: "simulated pending kernel floor".to_string(),
                    },
                );
                self.arm_withdraw_retry();
                return;
            }
        }
        match self.state.dataplane.withdraw() {
            Ok(()) => {
                self.io.withdraw_timer.disarm();
                self.state.withdraw_failures = 0;
                self.state.diag.dataplane_error = None;
                self.state.ever_armed = false;
                self.state.counter_baseline = Counters::default();
                self.sync_prune_retry_timer();
            }
            Err(error) => {
                if !self.state.dataplane.is_steer_attached() {
                    self.state.counter_baseline = Counters::default();
                }
                self.record_dataplane_error(context, error);
                self.arm_withdraw_retry();
            }
        }
    }

    fn apply_disable_teardown(&mut self) {
        if self.state.dataplane.in_force() || self.withdraw_pending() {
            self.withdraw_policy("data-plane teardown");
        }
        if !self.withdraw_pending() {
            self.state.ever_armed = false;
        }
        self.state
            .ssid
            .clear_pause_for_disable(&self.io.poller, &mut self.io.logger);
        self.disarm_ssid_retry();
        self.state.unconfigured_idle = false;
        self.state.crash_count = 0;
        self.state.pending_recovery = None;
        {
            let logger = &mut self.io.logger;
            self.state
                .engine
                .cancel_work(&self.io.poller, &mut |m| logger.log(m));
        }
        self.state.dirty.mark_disable_reset();
        self.cancel_backoff();
        if self.state.engine.is_idle() {
            self.state.diag.clear_on_disable(self.withdraw_pending());
        }
    }

    fn apply_ssid_pause_teardown(&mut self) {
        if self.state.dataplane.in_force() || self.withdraw_pending() {
            self.withdraw_policy("data-plane teardown");
        }
        if !self.withdraw_pending() {
            self.state.ever_armed = false;
        }
        self.state.unconfigured_idle = false;
        self.state.crash_count = 0;
        self.state.pending_recovery = None;
        {
            let logger = &mut self.io.logger;
            self.state
                .engine
                .cancel_work(&self.io.poller, &mut |m| logger.log(m));
        }
        self.state.dirty.clear_for_ssid_pause();
        self.cancel_backoff();
        self.state.diag.clear_on_ssid_pause(self.withdraw_pending());
    }

    fn request_shutdown(&mut self, why: &str) {
        if self.state.shutdown.begin(SHUTDOWN_DRAIN_BUDGET) {
            self.io.logger.log(&format!("shutting down ({why})"));
            self.io.shutdown_timer.arm(SHUTDOWN_DRAIN_BUDGET);
        }
        self.disarm_debounce();
        self.disarm_ssid_retry();
        self.clear_watch_rebuild_retry();
        self.io.prune_timer.disarm();
        self.state.prune_failures = 0;
        self.state.unconfigured_idle = false;
        self.state.pending_recovery = None;
        if self.state.dataplane.in_force() || self.withdraw_pending() {
            self.withdraw_policy("cannot take the policy out of the kernel during shutdown");
        }
        if !self.withdraw_pending() {
            self.state.ever_armed = false;
        }
        self.cancel_backoff();
        {
            let logger = &mut self.io.logger;
            self.state
                .engine
                .cancel_work(&self.io.poller, &mut |m| logger.log(m));
        }
        if self.io.controls.has_converging_peers() {
            let mut waiter_reply = self.build_status(false);
            waiter_reply.last_error = Some("daemon_stopping".to_string());
            waiter_reply
                .warnings
                .push("request cancelled because the daemon is shutting down".to_string());
            self.io.controls.reply_all_waiters(&waiter_reply);
        }
        if self.withdraw_pending() && !self.state.shutdown.is_expired() {
            self.io
                .withdraw_timer
                .arm(WITHDRAW_RETRY_DELAY.min(self.state.shutdown.remaining()));
        }
    }

    fn finish_shutdown(&mut self) {
        let _ = fs::remove_file(self.layout.control_socket());
        self.io.logger.log("exited");
    }

    // --------------------------------------------------------- event handlers

    fn handle_signals(&mut self) {
        for signo in self.io.signals.drain() {
            match signo {
                libc::SIGHUP => {
                    self.io.logger.log("SIGHUP: reload");
                    if !self.layout.disabled() && !self.state.shutdown.is_shutting_down() {
                        self.state.crash_count = 0;
                        self.state.pending_recovery = None;
                        self.state.dirty.reload = true;
                        self.state.dirty.policy_retry_available = true;
                        self.reconcile("SIGHUP");
                    }
                }
                libc::SIGTERM | libc::SIGINT => {
                    self.request_shutdown("signal");
                    if self.state.engine.is_idle() && !self.withdraw_pending() {
                        self.complete_stopping_controls(true);
                    }
                }
                _ => {}
            }
        }
    }

    fn handle_inotify(&mut self) {
        let events = match self.io.watches.drain_events() {
            Ok(events) => events,
            Err(error) => {
                self.io.logger.log(&format!(
                    "inotify read failed: {error}; treating as overflow"
                ));
                WatchEvents {
                    overflow: true,
                    ..WatchEvents::default()
                }
            }
        };
        let rebuild = events.rebuild || events.overflow;
        let switch_changed = events.switch;
        let policy_changed = events.policy || events.config || rebuild;
        let engine_config_changed = events.config || rebuild;
        if rebuild {
            if let Err(error) = self.io.watches.rebuild(&self.layout) {
                self.io
                    .logger
                    .error(&format!("inotify rebuild failed: {error}"));
                self.arm_watch_rebuild_retry();
            } else {
                self.clear_watch_rebuild_retry();
            }
        }
        if events.private_dns {
            let _ = self.state.private_dns.warning();
            self.sync_module_prop();
        }
        let disabled = self.layout.disabled();
        if switch_changed || (rebuild && (disabled || self.phase_with(disabled) == Phase::Disabled))
        {
            self.reconcile("disable-file change");
            if !self.state.engine.is_busy() {
                self.complete_convergence_controls();
            }
        }
        if policy_changed || engine_config_changed {
            if engine_config_changed {
                self.state.crash_count = 0;
                self.state.pending_recovery = None;
            }
            self.state.dirty.policy |= policy_changed;
            self.state.dirty.engine_config |= engine_config_changed;
            if policy_changed {
                self.state.dirty.policy_retry_available = true;
            }
            self.arm_debounce();
        }
    }

    fn handle_watch_rebuild_retry(&mut self) {
        self.io.watch_rebuild_timer.drain();
        if self.state.shutdown.is_shutting_down() {
            return;
        }
        match self.io.watches.rebuild(&self.layout) {
            Ok(()) => {
                self.clear_watch_rebuild_retry();
                self.state.dirty.policy = true;
                self.state.dirty.engine_config = true;
                self.arm_debounce();
            }
            Err(error) => {
                self.io
                    .logger
                    .error(&format!("inotify rebuild retry failed: {error}"));
                self.arm_watch_rebuild_retry();
            }
        }
    }

    fn handle_debounce(&mut self) {
        self.io.debounce_timer.drain();
        self.state.debounce_first_armed = None;
        if self.state.shutdown.is_shutting_down() {
            return;
        }
        let ran_reconcile = self
            .state
            .dirty
            .has_reconcile_work(self.ssid_eval_pending());
        if ran_reconcile {
            self.reconcile("debounced filesystem/Wi-Fi change");
            if !self.state.engine.is_busy() {
                self.complete_convergence_controls();
            }
        }
    }

    fn handle_shutdown_timer(&mut self) {
        self.io.shutdown_timer.drain();
        if self.state.shutdown.is_expired() && self.io.controls.has_stopping_peers() {
            self.complete_stopping_controls(false);
        }
    }

    fn handle_prune_retry(&mut self) {
        self.io.prune_timer.drain();
        if self.state.shutdown.is_shutting_down() || !self.state.dataplane.needs_prune() {
            self.state.prune_failures = 0;
            return;
        }
        match self.state.dataplane.retry_prune_vanished() {
            Ok(true) => {
                self.state.prune_failures = 0;
                self.io.prune_timer.disarm();
            }
            Ok(false) => {
                self.state.prune_failures = self.state.prune_failures.saturating_add(1);
                self.sync_prune_retry_timer();
            }
            Err(error) => {
                self.io.logger.warn(&format!(
                    "vanished-uplink table prune retry failed: {error}"
                ));
                self.state.prune_failures = self.state.prune_failures.saturating_add(1);
                self.sync_prune_retry_timer();
            }
        }
    }

    fn handle_withdraw_retry(&mut self) {
        self.io.withdraw_timer.drain();
        if self.state.shutdown.is_shutting_down() {
            if self.withdraw_pending() {
                self.withdraw_policy("retry pending data-plane teardown during shutdown");
            }
            if self.state.engine.is_idle() && !self.withdraw_pending() {
                self.complete_stopping_controls(true);
            } else if self.state.shutdown.is_expired() {
                self.complete_stopping_controls(false);
            } else if self.withdraw_pending() {
                self.io
                    .withdraw_timer
                    .arm(WITHDRAW_RETRY_DELAY.min(self.state.shutdown.remaining()));
            }
            return;
        }
        if self.withdraw_pending() && self.desired_mode().withdraws_policy() {
            self.withdraw_policy("retry pending data-plane teardown");
            if !self.withdraw_pending() {
                if self.layout.disabled() && self.state.engine.is_idle() {
                    self.state.diag.clear_on_disable(false);
                } else if self.state.ssid.is_paused() && self.state.engine.is_idle() {
                    self.state.diag.clear_on_ssid_pause(false);
                }
                if !self.state.engine.is_busy() {
                    self.complete_convergence_controls();
                }
            }
        }
    }

    fn handle_backoff(&mut self) {
        self.io.backoff_timer.drain();
        self.state.backoff_until = None;
        if let Some(target) = self.state.pending_recovery.take() {
            if self.desired_mode() == DesiredMode::Run && self.state.engine.is_idle() {
                let generation = self.state.engine.generations.allocate();
                self.io.logger.log(&format!(
                    "generation {generation}: recovering prior committed engine config"
                ));
                let logger = &mut self.io.logger;
                let ev = self.state.engine.start_recovery_generation(
                    &self.spec,
                    &self.io.poller,
                    target,
                    generation,
                    &mut |m| logger.log(m),
                );
                self.handle_engine_event(ev);
                if !self.state.engine.is_busy() {
                    self.complete_convergence_controls();
                }
                return;
            }
        }
        self.reconcile("backoff retry");
        if !self.state.engine.is_busy() {
            self.complete_convergence_controls();
        }
    }

    fn handle_ssid_retry(&mut self) {
        self.io.ssid_retry_timer.drain();
        self.state.ssid_retry_armed = false;
        self.state.ssid.clear_retry();
        if self.layout.disabled() || self.state.shutdown.is_shutting_down() {
            self.disarm_ssid_retry();
            return;
        }
        let ssid_policy = converge::current_ssid_policy(None, self.state.current_policy.as_ref());
        let outcome = self.state.ssid.evaluate(
            &self.io.poller,
            TOK_NL80211,
            ssid_policy.as_ref(),
            true,
            &mut self.io.logger,
        );
        if self.state.ssid.needs_retry() || self.state.ssid.event_fd_broken() {
            self.state.ssid_retry_failures = self.state.ssid_retry_failures.saturating_add(1);
        } else {
            self.state.ssid_retry_failures = 0;
        }
        self.sync_ssid_retry_timer();
        if outcome.follow_up {
            self.arm_debounce();
        }
        if outcome.paused_changed {
            self.reconcile("nl80211 retry");
            if !self.state.engine.is_busy() {
                self.complete_convergence_controls();
            }
        }
    }

    fn handle_rtnetlink(&mut self) {
        let changed = match self.state.dataplane.drain_network_events() {
            Ok(changed) => changed,
            Err(error) => {
                self.record_dataplane_error("network event drain", error);
                self.state.dirty.policy_retry_available = true;
                self.queue_policy_retry();
                return;
            }
        };
        if !changed {
            return;
        }
        let disabled = self.layout.disabled();
        if self.desired_mode_with(disabled).withdraws_policy() {
            if self.withdraw_pending_with(disabled) {
                self.withdraw_policy("network event during pending teardown");
                if !self.withdraw_pending_with(disabled) {
                    if disabled && self.state.engine.is_idle() {
                        self.state.diag.clear_on_disable(false);
                    } else if self.state.ssid.is_paused() && self.state.engine.is_idle() {
                        self.state.diag.clear_on_ssid_pause(false);
                    }
                    if self.state.shutdown.is_shutting_down() && self.state.engine.is_idle() {
                        self.complete_stopping_controls(true);
                    } else if !self.state.engine.is_busy() {
                        self.complete_convergence_controls();
                    }
                }
            }
            return;
        }
        match self.state.dataplane.sync_network() {
            Ok(outcome) => {
                let primary_wifi_changed = self.sync_primary_wifi_ifindex();
                self.sync_prune_retry_timer();
                if (outcome.saw_foreign || primary_wifi_changed) && self.ssid_eval_pending() {
                    self.arm_debounce();
                }
                if self.state.diag.dataplane_error.is_some() {
                    self.state.dirty.policy_retry_available = true;
                    self.queue_policy_retry();
                }
            }
            Err(error) => {
                if !self.state.dataplane.is_steer_attached() {
                    self.state.counter_baseline = Counters::default();
                }
                if self.sync_primary_wifi_ifindex() && self.ssid_eval_pending() {
                    self.arm_debounce();
                }
                self.sync_prune_retry_timer();
                self.record_dataplane_error("network sync", error);
                self.state.dirty.policy_retry_available = true;
                self.queue_policy_retry();
            }
        }
    }

    // --------------------------------------------------------------- controls

    fn handle_control_accept(&mut self) {
        let ready = self
            .io
            .controls
            .accept_ready(&self.io.poller, &mut self.io.logger);
        for (token, request) in ready {
            let outcome = self.dispatch_request(request);
            if self
                .io
                .controls
                .reply(token, outcome, &self.io.poller, &mut self.io.logger)
            {
                self.request_shutdown("stop request");
            }
        }
    }

    fn handle_control_conn(&mut self, token: u64, events: u32) {
        match self
            .io
            .controls
            .on_event(token, events, &mut self.io.logger)
        {
            ControlEvent::None => {}
            ControlEvent::StopCompleted => self.request_shutdown("stop request"),
            ControlEvent::Request { token, request } => {
                let outcome = self.dispatch_request(request);
                if self
                    .io
                    .controls
                    .reply(token, outcome, &self.io.poller, &mut self.io.logger)
                {
                    self.request_shutdown("stop request");
                }
            }
        }
    }

    fn expire_controls(&mut self) {
        let base = if self.io.controls.has_waiting_peers() {
            Some(self.build_convergence_status())
        } else {
            None
        };
        self.io
            .controls
            .expire_timeouts(&self.io.poller, &mut self.io.logger, |kind| {
                let mut response = base
                    .as_ref()
                    .expect("waiting peer implies status snapshot")
                    .clone();
                match kind {
                    TimeoutKind::Converging => {}
                    TimeoutKind::Stopping => {
                        response.ok = false;
                        response.warnings.push(
                            "daemon stop timed out waiting for engine or kernel teardown"
                                .to_string(),
                        );
                        if response.last_error.is_none() {
                            response.last_error = Some("stop_timeout".to_string());
                        }
                    }
                }
                response
            });
    }

    fn complete_convergence_controls(&mut self) {
        let complete_conv = self.io.controls.has_converging_peers()
            && !self.state.engine.is_busy()
            && (!self.desired_mode().withdraws_policy() || !self.withdraw_pending());
        if !complete_conv {
            return;
        }
        let response = self.build_convergence_status();
        self.io
            .controls
            .complete_waiting(&self.io.poller, &mut self.io.logger, || response.clone());
    }

    fn complete_stopping_controls(&mut self, ok: bool) {
        if !self.io.controls.has_stopping_peers() {
            return;
        }
        let response = self.build_status(ok);
        self.io
            .controls
            .complete_stopping(&self.io.poller, &mut self.io.logger, || response.clone());
    }

    fn check_response(&mut self) -> Response {
        let report = checks::quick_check_cached(
            &self.layout,
            &self.spec,
            self.state.dataplane.cached_probe_warnings(),
            &mut self.state.packages,
            &mut self.state.private_dns,
        );
        let mut response = self.build_status(report.ok());
        for error in &report.errors {
            response.warnings.push(format!("check error: {error}"));
        }
        for warning in report.warnings {
            if !response.warnings.contains(&warning) {
                response.warnings.push(warning);
            }
        }
        response
    }

    fn park_or_busy(&mut self, outcome: DispatchOutcome) -> DispatchOutcome {
        if self.io.controls.can_park_waiting() {
            return outcome;
        }
        let mut response = self.build_status(false);
        response.last_error = Some("control_busy".to_string());
        response
            .warnings
            .push("too many concurrent waiting control requests; try again shortly".to_string());
        DispatchOutcome::Reply {
            response: Box::new(response),
            stop_after: false,
        }
    }

    fn dispatch_request(&mut self, request: Request) -> DispatchOutcome {
        if self.state.shutdown.is_shutting_down()
            && matches!(
                request,
                Request::Enable | Request::Disable | Request::Reload
            )
        {
            let mut response = self.build_status(false);
            response.last_error = Some("daemon_stopping".to_string());
            response
                .warnings
                .push("request rejected because the daemon is shutting down".to_string());
            return DispatchOutcome::Reply {
                response: Box::new(response),
                stop_after: false,
            };
        }
        match request {
            Request::Status => DispatchOutcome::Reply {
                response: Box::new(self.build_status(true)),
                stop_after: false,
            },
            Request::Check => DispatchOutcome::Reply {
                response: Box::new(self.check_response()),
                stop_after: false,
            },
            Request::Enable => {
                let result = self.layout.set_enabled();
                if let Err(e) = &result {
                    self.io.logger.error(&format!("enable failed: {e}"));
                } else {
                    self.reconcile("enable");
                }
                if result.is_ok() && self.state.engine.is_busy() {
                    return self.park_or_busy(DispatchOutcome::WaitConverge);
                }
                let mut response = self.build_convergence_status();
                if let Err(e) = result {
                    response.ok = false;
                    response.last_error = Some("enable_failed".to_string());
                    response.warnings.push(format!("enable failed: {e}"));
                }
                DispatchOutcome::Reply {
                    response: Box::new(response),
                    stop_after: false,
                }
            }
            Request::Disable => {
                let result = self.layout.set_disabled();
                if let Err(e) = &result {
                    self.io.logger.error(&format!("disable failed: {e}"));
                } else {
                    self.reconcile("disable");
                }
                if result.is_ok() && (self.state.engine.is_busy() || self.withdraw_pending()) {
                    return self.park_or_busy(DispatchOutcome::WaitConverge);
                }
                let mut response = self.build_convergence_status();
                if let Err(e) = result {
                    response.ok = false;
                    response.last_error = Some("disable_failed".to_string());
                    response.warnings.push(format!("disable failed: {e}"));
                }
                DispatchOutcome::Reply {
                    response: Box::new(response),
                    stop_after: false,
                }
            }
            Request::Reload if self.layout.disabled() => DispatchOutcome::Reply {
                response: Box::new(self.check_response()),
                stop_after: false,
            },
            Request::Reload => {
                self.state.crash_count = 0;
                self.state.pending_recovery = None;
                self.state.dirty.reload = true;
                self.state.dirty.policy_retry_available = true;
                self.reconcile("reload");
                if self.state.engine.is_busy() {
                    return self.park_or_busy(DispatchOutcome::WaitConverge);
                }
                DispatchOutcome::Reply {
                    response: Box::new(self.build_convergence_status()),
                    stop_after: false,
                }
            }
            Request::Stop => {
                self.request_shutdown("stop request");
                if !self.state.engine.is_idle() || self.withdraw_pending() {
                    return DispatchOutcome::WaitStop;
                }
                DispatchOutcome::Reply {
                    response: Box::new(self.build_status(!self.withdraw_pending())),
                    stop_after: true,
                }
            }
        }
    }

    // --------------------------------------------------------- engine handoff

    fn handle_engine_event(&mut self, event: EngineEvent) {
        match event {
            EngineEvent::None => {}
            EngineEvent::CheckPassedNeedsArm => self.arm_and_launch_checked(),
            EngineEvent::ReadyToRegister => self.register_engine(),
            EngineEvent::ActiveExited {
                during_check,
                ran_for,
                exit,
                output_head,
            } => {
                let exit_error = (
                    format!("engine_exited:{exit}"),
                    (!output_head.is_empty()).then_some(output_head),
                );
                self.state.diag.set_engine_runtime_error(exit_error.clone());
                if ran_for >= BACKOFF_RESET_AFTER {
                    self.state.crash_count = 0;
                }
                if during_check {
                    self.io
                        .logger
                        .log("current engine exited while its replacement was being checked");
                } else if self.desired_mode() == DesiredMode::Run {
                    if self.state.engine.is_idle() {
                        if let Some(prev_user) = self.state.engine.take_post_start_rollback(exit) {
                            let policy_compatible =
                                self.state.current_policy.as_ref().is_some_and(|policy| {
                                    checks::validate_fakeip_bypass(&policy.flux, &prev_user).is_ok()
                                });
                            if policy_compatible {
                                let generation = self.state.engine.generations.allocate();
                                self.state.pending_recovery = None;
                                self.cancel_backoff();
                                self.io.logger.log(&format!(
                                    "generation {generation}: engine exited shortly after start ({exit}); rolling back to previous committed config"
                                ));
                                let target = RecoveryTarget {
                                    user: prev_user,
                                    preserved_error: exit_error,
                                };
                                let logger = &mut self.io.logger;
                                let ev = self.state.engine.start_recovery_generation(
                                    &self.spec,
                                    &self.io.poller,
                                    target,
                                    generation,
                                    &mut |m| logger.log(m),
                                );
                                self.handle_engine_event(ev);
                                return;
                            }
                            self.io.logger.log(
                                "skipping post-start rollback: previous config conflicts with current policy FakeIP rules",
                            );
                        }
                    }
                    // C15: the policy stays in force while the engine restarts.
                    self.schedule_engine_restart_backoff();
                } else {
                    self.reconcile("engine exited");
                    if self.state.shutdown.is_shutting_down()
                        && self.state.engine.is_idle()
                        && !self.withdraw_pending()
                    {
                        self.complete_stopping_controls(true);
                    } else if !self.state.engine.is_busy() {
                        self.complete_convergence_controls();
                    }
                }
            }
            EngineEvent::TransactionFailed {
                error,
                retryable,
                active_lost,
            } => {
                let err_pair = (error.token(), error.detail());
                self.state.diag.set_engine_runtime_error(err_pair.clone());
                if self.state.engine.is_idle() && self.desired_mode() == DesiredMode::Run {
                    if active_lost {
                        if let Some(user) = self.state.engine.current_user().cloned() {
                            self.state.pending_recovery = Some(RecoveryTarget {
                                user,
                                preserved_error: err_pair,
                            });
                            self.schedule_engine_restart_backoff();
                        }
                    } else if retryable {
                        self.schedule_engine_restart_backoff();
                    }
                }
                if !self.state.engine.is_busy() {
                    self.redirty_policy_if_fakeip_overlap();
                }
                self.run_queued_convergence();
                if !self.state.engine.is_busy() {
                    self.complete_convergence_controls();
                }
            }
            EngineEvent::RecoveryFailed {
                target,
                recovery_error,
                retryable,
            } => {
                let (token, mut detail) = target.preserved_error.clone();
                let note = format!("recovery also failed: {}", recovery_error.token());
                detail = Some(match detail {
                    Some(existing) => format!("{existing}; {note}"),
                    None => note,
                });
                self.state.diag.set_engine_runtime_error((token, detail));
                if self.state.engine.is_idle() && self.desired_mode() == DesiredMode::Run {
                    if retryable {
                        self.state.pending_recovery = Some(target);
                        self.schedule_engine_restart_backoff();
                    } else {
                        self.state.pending_recovery = None;
                    }
                }
                if !self.state.engine.is_busy() {
                    self.redirty_policy_if_fakeip_overlap();
                }
                self.run_queued_convergence();
                if !self.state.engine.is_busy() {
                    self.complete_convergence_controls();
                }
            }
            EngineEvent::StopConfirmationFailed => {
                self.state.diag.set_engine_runtime_error((
                    "engine_stop_failed".to_string(),
                    Some(
                        "engine survived SIGKILL confirmation window; no replacement was started"
                            .to_string(),
                    ),
                ));
                if self.state.shutdown.is_shutting_down() {
                    self.complete_stopping_controls(false);
                } else {
                    self.complete_convergence_controls();
                    self.schedule_backoff(1);
                }
            }
            EngineEvent::Stopped => {
                if self.state.shutdown.is_shutting_down() {
                    if self.withdraw_pending() && !self.state.shutdown.is_expired() {
                        self.withdraw_policy("retry pending data-plane teardown on engine stop");
                    }
                    if !self.withdraw_pending() || self.state.shutdown.is_expired() {
                        self.complete_stopping_controls(!self.withdraw_pending());
                    }
                } else {
                    self.reconcile("engine stopped");
                    if !self.state.engine.is_busy() {
                        self.complete_convergence_controls();
                    }
                }
            }
        }
    }

    /// Decision 1A cold-start arming point: `sing-box check -c` just passed,
    /// so enforce the data-plane policy BEFORE spawning `sing-box run`.
    fn arm_and_launch_checked(&mut self) {
        if self.desired_mode().withdraws_policy() {
            self.state.engine.abort_checked();
            if !self.state.engine.is_busy() {
                self.complete_convergence_controls();
            }
            return;
        }
        if self.state.dirty.has_queued_convergence() {
            self.state.engine.abort_checked();
            self.redirty_policy_if_fakeip_overlap();
            self.reconcile("re-check after config edit");
            if !self.state.engine.is_busy() {
                self.complete_convergence_controls();
            }
            return;
        }
        if self.state.diag.policy_error.is_some() {
            self.state.engine.abort_checked();
            if !self.state.engine.is_busy() {
                self.complete_convergence_controls();
            }
            return;
        }
        let Some(desired) = self
            .state
            .current_policy
            .as_ref()
            .map(|policy| policy.desired.clone())
        else {
            self.state.engine.abort_checked();
            self.complete_convergence_controls();
            return;
        };
        if !self.enforce_policy(&desired) || !self.state.dataplane.status().armed {
            self.state.engine.abort_checked();
            self.complete_convergence_controls();
            return;
        }
        let logger = &mut self.io.logger;
        let ev = self
            .state
            .engine
            .launch_checked(&self.spec, &self.io.poller, &mut |m| logger.log(m));
        self.handle_engine_event(ev);
    }

    fn enforce_policy(&mut self, desired: &crate::dataplane::Policy) -> bool {
        let result = self.state.dataplane.enforce(desired);
        let primary_wifi_changed = self.sync_primary_wifi_ifindex();
        self.sync_prune_retry_timer();
        match result {
            Ok(outcome) => {
                if (outcome.saw_foreign || primary_wifi_changed) && self.ssid_eval_pending() {
                    self.arm_debounce();
                }
                self.io.withdraw_timer.disarm();
                self.state.withdraw_failures = 0;
                self.state.ever_armed = true;
                self.state.dirty.policy_retry_available = true;
                self.state.diag.dataplane_error = None;
                true
            }
            Err(error) => {
                if primary_wifi_changed && self.ssid_eval_pending() {
                    self.arm_debounce();
                }
                if self.state.dataplane.in_force() {
                    self.state.ever_armed = true;
                }
                if !self.state.dataplane.is_steer_attached() {
                    self.state.counter_baseline = Counters::default();
                }
                self.queue_policy_retry();
                self.record_dataplane_error("putting the policy in force", error);
                false
            }
        }
    }

    fn register_engine(&mut self) {
        let Some(child) = self.state.engine.child() else {
            return;
        };
        if !self.state.engine.awaiting_commit() && child.registered {
            return;
        }
        let child_pid = child.pid;
        let child_pidfd = child.pidfd.as_raw_fd();
        let expectations = self.spec.expectations(&child.params);
        let listeners_result = match self.state.engine.take_listeners() {
            Some(listeners) => Ok(listeners),
            None => crate::listeners::find_verified_listeners(
                child_pid,
                child_pidfd,
                &expectations,
                self.spec.require_transparent,
            )
            .map_err(|error| crate::dataplane::DataplaneError {
                code: "listener_take".to_string(),
                detail: format!("listener inspection failed: {error}"),
            })
            .and_then(|scan| {
                scan.into_ready()
                    .map_err(|verified| crate::dataplane::DataplaneError {
                        code: "engine_not_ready".to_string(),
                        detail: format!(
                            "only {verified}/4 verified listeners are held by the engine"
                        ),
                    })
            }),
        };
        // Sample the pre-registration counter baseline before installing the
        // new generation's listener fds into SOCKMAP so the very first steered
        // lookup of this generation is counted in `delta`.
        let sampled_baseline = self
            .state
            .engine
            .awaiting_commit()
            .then(|| self.state.dataplane.counters().unwrap_or_default());
        // Hot switch is sequential (`docs/spec/engine.md`: old sing-box exits before the new one
        // spawns so `cache/sing-box.db` never contends), so `register_listeners`
        // replaces listeners directly without a fallback socket set.
        let result = listeners_result
            .and_then(|listeners| self.state.dataplane.register_listeners(&listeners));
        match result {
            Ok(()) => {
                self.state.engine.mark_registered();
                self.finish_activation(sampled_baseline);
            }
            Err(error) => {
                let engine_error = EngineError::Io(io::Error::other(format!(
                    "listener registration failed: {error}"
                )));
                self.record_dataplane_error("listener registration", error);
                let ev = {
                    let logger = &mut self.io.logger;
                    self.state
                        .engine
                        .fail_activation(engine_error, &self.io.poller, &mut |m| logger.log(m))
                };
                if let Some(ev) = ev {
                    self.handle_engine_event(ev);
                } else {
                    self.queue_policy_retry();
                }
            }
        }
    }

    fn finish_activation(&mut self, sampled_baseline: Option<Counters>) {
        if !self.state.engine.has_child() {
            let error = crate::dataplane::DataplaneError {
                code: "engine_not_ready".to_string(),
                detail: "listeners were registered without a supervised engine child".to_string(),
            };
            self.record_dataplane_error("activation commit", error);
            return;
        }
        let recovered_error = {
            let logger = &mut self.io.logger;
            self.state.engine.commit_activation(&mut |m| logger.log(m))
        };
        if let Some(baseline) = sampled_baseline {
            self.state.counter_baseline = baseline;
        }
        match recovered_error {
            Some(recovered) => {
                self.state.diag.set_engine_runtime_error(recovered);
            }
            None => {
                self.state.diag.clear_engine_errors();
            }
        }
        // Coupled FakeIP/CIDR edit: once the new engine generation commits,
        // re-evaluate a policy previously rejected for conflicting with the
        // old engine's FakeIP range.
        self.redirty_policy_if_fakeip_overlap();
        self.refresh_config_warnings();
        self.run_queued_convergence();
        if !self.state.engine.is_busy() {
            self.complete_convergence_controls();
        }
    }

    fn redirty_policy_if_fakeip_overlap(&mut self) {
        if self.state.diag.policy_has_fakeip_overlap() {
            self.state.dirty.policy = true;
        }
    }

    // --------------------------------------------------- level-triggered reconcile

    fn adopt_policy_in_memory(&mut self, policy: PolicyCandidate) {
        self.io.logger.configure(policy.flux.log);
        self.state.current_policy = Some(policy);
        self.state.diag.clear_policy_error();
        self.refresh_config_warnings();
    }

    fn reconcile(&mut self, reason: &str) {
        if self.state.shutdown.is_shutting_down() {
            self.request_shutdown(reason);
            return;
        }
        let disabled = self.layout.disabled();
        if disabled {
            self.apply_disable_teardown();
            return;
        }
        // If a previous disable/pause cancellation stop is still mid-exit,
        // wait for `EngineEvent::Stopped` before starting a new generation.
        if self.state.engine.is_stopping_to_idle() {
            return;
        }
        self.state.unconfigured_idle = false;

        // Gate 1: initial network namespace (`docs/spec/contract.md`) and state root integrity.
        if self.foreign_netns {
            self.state.diag.capability_error = Some((
                "netns_mismatch".to_string(),
                Some(
                    "fluxd is not in the initial network namespace; a mount namespace is not one"
                        .to_string(),
                ),
            ));
            return;
        }
        match self.layout.ensure() {
            Ok(repairs) => {
                for repair in repairs {
                    self.io
                        .logger
                        .warn(&format!("state root repaired: {repair}"));
                }
            }
            Err(error) => {
                self.io
                    .logger
                    .error(&format!("state root unusable: {error}"));
                self.state.diag.capability_error = Some((error.token(), Some(error.to_string())));
                return;
            }
        }

        // Gate 2: engine binary exists and passes dynamic page-size ELF check (Decision 6A).
        let engine_binary_ready = match checks::check_engine_binary(&self.spec.binary) {
            Ok(()) => {
                self.state.diag.capability_error = None;
                true
            }
            Err((token, detail)) => {
                self.io
                    .logger
                    .log(&format!("engine binary check failed: {token} ({detail})"));
                self.state.diag.capability_error = Some((token, Some(detail)));
                false
            }
        };

        let engine_busy = self.state.engine.is_busy();
        let want_policy = self.state.current_policy.is_none()
            || self.state.dirty.reload
            || self.state.dirty.policy;
        let retry_ssid_setup = self.state.dirty.policy || self.state.dirty.reload;
        let ssid_only_change =
            self.ssid_eval_pending() && !self.state.dirty.has_queued_convergence();
        let was_active =
            self.steering() && !self.state.engine.awaiting_commit() && !self.state.ssid.is_paused();

        // Gate 3: policy config + multi-user app range resolution (Decisions 2A & 4A).
        let mut candidate_policy = if want_policy {
            match converge::read_policy_config(&self.layout, &mut self.state.packages) {
                Ok(candidate) => Some(candidate),
                Err((token, detail)) => {
                    self.io
                        .logger
                        .log(&format!("policy candidate rejected: {token}"));
                    self.state.diag.set_policy_error(token, detail, false);
                    None
                }
            }
        } else {
            None
        };
        self.state.dirty.policy = false;

        {
            let logger = &mut self.io.logger;
            converge::guard_policy_against_active_engine(
                &mut candidate_policy,
                self.state.engine.current_user(),
                &mut self.state.diag,
                &mut |m| logger.log(m),
            );
            converge::guard_policy_against_active_engine(
                &mut candidate_policy,
                self.state.engine.pending_user(),
                &mut self.state.diag,
                &mut |m| logger.log(m),
            );
        }

        // Conditional `[ssid]` evaluation (`docs/spec/control.md`) before engine work.
        let was_ssid_paused = self.state.ssid.is_paused();
        let ssid_policy = converge::current_ssid_policy(
            candidate_policy.as_ref(),
            self.state.current_policy.as_ref(),
        );
        if self
            .state
            .ssid
            .needs_evaluation(ssid_policy.as_ref(), retry_ssid_setup)
        {
            let outcome = self.state.ssid.evaluate(
                &self.io.poller,
                TOK_NL80211,
                ssid_policy.as_ref(),
                retry_ssid_setup,
                &mut self.io.logger,
            );
            if retry_ssid_setup {
                self.state.ssid_retry_failures = 0;
                self.state.ssid_retry_armed = false;
            }
            self.sync_ssid_retry_timer();
            if outcome.follow_up {
                self.arm_debounce();
            }
        }
        if self.desired_mode_with(disabled) == DesiredMode::SsidPaused {
            // Adopt the validated policy BEFORE returning so `current_policy`
            // holds the updated `[ssid]` list (preventing `EngineEvent::Stopped`
            // from re-evaluating stale empty `[ssid]` and unpausing) and so
            // fixing a `flux.toml` typo while paused clears `diag.policy_error`.
            if let Some(policy) = candidate_policy {
                self.adopt_policy_in_memory(policy);
            }
            self.apply_ssid_pause_teardown();
            return;
        }
        if was_ssid_paused && !self.state.ssid.is_paused() && candidate_policy.is_none() {
            // Resumed from `[ssid]` pause: refresh packages/policy before arming.
            match converge::read_policy_config(&self.layout, &mut self.state.packages) {
                Ok(candidate) => candidate_policy = Some(candidate),
                Err((token, detail)) => {
                    self.io
                        .logger
                        .log(&format!("policy candidate rejected: {token}"));
                    self.state.diag.set_policy_error(token, detail, false);
                }
            }
            self.state.dirty.reload = true;
            self.state.dirty.engine_config = true;
        }
        if ssid_only_change && was_active && !engine_busy {
            return;
        }

        let recover_pending = self.state.pending_recovery.is_some()
            && !self.state.dirty.engine_config
            && !self.state.dirty.reload;
        let need_start = !engine_busy && !self.state.engine.has_child() && !recover_pending;
        let want_engine = engine_binary_ready
            && !engine_busy
            && !recover_pending
            && (need_start || self.state.dirty.reload || self.state.dirty.engine_config);

        let engine_flux = candidate_policy
            .as_ref()
            .map(|policy| policy.flux.clone())
            .or_else(|| {
                self.state
                    .current_policy
                    .as_ref()
                    .map(|policy| policy.flux.clone())
            });

        // Gate 4: read and validate `config/sing-box.json` (incl.
        // FakeIP/bypass non-overlap against `engine_flux`). On a never-armed
        // cold start, an absent `sing-box.json` is clean unconfigured idle
        // (`last_error: None`, `Direct`, `docs/spec/interaction.md`); once armed or with
        // a running engine child, deleting `sing-box.json` fails closed.
        let candidate_user = if want_engine {
            match engine_flux.as_ref() {
                Some(flux) => match converge::compile_engine_config(&self.layout, flux) {
                    Ok(user) => {
                        self.state.unconfigured_idle = false;
                        self.state.diag.clear_engine_compile_errors();
                        Some(user)
                    }
                    Err(CompileError {
                        kind: CompileErrorKind::Missing,
                        ..
                    }) if !self.state.ever_armed && !self.state.engine.has_child() => {
                        self.state.diag.clear_engine_errors();
                        self.state.unconfigured_idle = true;
                        self.cancel_backoff();
                        None
                    }
                    Err(CompileError {
                        kind: CompileErrorKind::FakeIpOverlap,
                        token,
                        detail,
                    }) => {
                        self.state.unconfigured_idle = false;
                        self.io
                            .logger
                            .log(&format!("engine candidate rejected: {token}"));
                        if self.state.engine.current_user().is_none() && candidate_policy.is_some()
                        {
                            self.state
                                .diag
                                .set_policy_error(token.clone(), detail.clone(), true);
                            candidate_policy = None;
                        }
                        self.state.diag.engine_compile_error = Some((token, detail));
                        None
                    }
                    Err(CompileError { token, detail, .. }) => {
                        self.state.unconfigured_idle = false;
                        self.io
                            .logger
                            .log(&format!("engine candidate rejected: {token}"));
                        self.state.diag.engine_compile_error = Some((token, detail));
                        None
                    }
                },
                None => {
                    self.state.unconfigured_idle = false;
                    self.state.diag.engine_compile_error = Some((
                        "flux_config_invalid".to_string(),
                        Some("no valid policy exists for the engine candidate".to_string()),
                    ));
                    None
                }
            }
        } else {
            None
        };

        // Adopt valid policy candidate into memory (kernel write is gated below).
        let adopted = candidate_policy.is_some();
        if let Some(policy) = candidate_policy {
            self.adopt_policy_in_memory(policy);
        }
        let Some(desired) = self
            .state
            .current_policy
            .as_ref()
            .map(|policy| policy.desired.clone())
        else {
            // In DesiredMode::Run, a missing/invalid policy candidate (e.g.
            // after SIGKILL into Orphaned state) must never withdraw an
            // existing kernel policy or clear `ever_armed`.
            self.io.withdraw_timer.disarm();
            self.state.withdraw_failures = 0;
            self.state.dirty.clear_engine_triggers();
            return;
        };

        // Gate 5 + Decision 1A ArmGate boundary.
        let engine_candidate_ready =
            candidate_user.is_some() || self.state.engine.has_child() || recover_pending;
        let policy_valid = self.state.diag.policy_error.is_none();
        let dataplane_capable = if !self.state.ever_armed
            && engine_binary_ready
            && policy_valid
            && engine_candidate_ready
        {
            match self.state.dataplane.ensure_capable() {
                Ok(warnings) => {
                    self.state.diag.probe_warnings = warnings;
                    self.state.diag.dataplane_error = None;
                    true
                }
                Err(error) => {
                    self.record_dataplane_error("data-plane capability probe", error);
                    false
                }
            }
        } else {
            self.state.ever_armed
        };

        let gate = if self.state.ever_armed {
            ArmGate::Armed {
                in_init_netns: !self.foreign_netns,
                policy_valid,
            }
        } else {
            ArmGate::Cold {
                in_init_netns: !self.foreign_netns,
                policy_valid,
                engine_binary_ready,
                engine_candidate_ready,
                engine_checked: self.state.engine.has_child(),
                dataplane_capable,
            }
        };
        let defer_cold_arm_until_checked = match gate.decide() {
            ArmDecision::StayDirect => {
                if !engine_busy {
                    self.state.dirty.clear_engine_triggers();
                }
                return;
            }
            ArmDecision::HoldExistingPolicy => {
                self.io.withdraw_timer.disarm();
                self.state.withdraw_failures = 0;
                false
            }
            ArmDecision::DeferUntilChecked => true,
            ArmDecision::EnforcePolicy => {
                if adopted || !self.state.dataplane.in_force() {
                    self.enforce_policy(&desired);
                }
                false
            }
        };

        if recover_pending {
            return;
        }
        if !engine_binary_ready {
            return;
        }
        if !defer_cold_arm_until_checked
            && !self.state.dataplane.status().armed
            && !self.state.engine.has_child()
            && !engine_busy
        {
            return;
        }
        if engine_busy {
            self.io.logger.log(&format!(
                "{reason}: engine transaction already in progress; queued"
            ));
            return;
        }

        self.state.dirty.clear_engine_triggers();
        let need_switch = candidate_user
            .as_ref()
            .is_some_and(|user| self.state.engine.needs_switch(user));
        if !need_start && !need_switch {
            if candidate_user.is_some() {
                self.refresh_config_warnings();
                if self.state.engine.has_child() {
                    self.state.diag.clear_engine_errors();
                }
            }
            self.register_engine();
            return;
        }
        let Some(user) = candidate_user else {
            return;
        };

        let generation = self.state.engine.generations.allocate();
        self.state.pending_recovery = None;
        self.cancel_backoff();
        self.io.logger.log(&format!(
            "generation {generation}: transaction start ({reason})"
        ));
        let logger = &mut self.io.logger;
        let ev = self.state.engine.start_generation(
            &self.spec,
            &self.io.poller,
            user,
            generation,
            defer_cold_arm_until_checked,
            &mut |m| logger.log(m),
        );
        self.handle_engine_event(ev);
    }

    fn run_queued_convergence(&mut self) {
        if self.desired_mode() == DesiredMode::Run && self.state.dirty.has_queued_convergence() {
            self.reconcile("queued change");
        }
    }

    // --------------------------------------------------- helpers & projections

    fn refresh_config_warnings(&mut self) {
        converge::refresh_config_warnings(
            &mut self.state.diag,
            self.state.current_policy.as_ref(),
            self.state.engine.current_user(),
        );
    }

    fn record_dataplane_error(&mut self, operation: &str, error: crate::dataplane::DataplaneError) {
        self.io
            .logger
            .error(&format!("{operation} failed: {error}"));
        self.state.diag.dataplane_error = Some((error.code, Some(error.detail)));
    }

    fn queue_policy_retry(&mut self) {
        if !self.state.dirty.policy_retry_available || self.state.shutdown.is_shutting_down() {
            return;
        }
        self.state.dirty.policy_retry_available = false;
        self.state.dirty.policy = true;
        self.arm_debounce();
    }

    fn schedule_engine_restart_backoff(&mut self) {
        let wait = BACKOFF_STEPS[(self.state.crash_count as usize).min(BACKOFF_STEPS.len() - 1)];
        self.state.crash_count = self.state.crash_count.saturating_add(1);
        self.io.logger.log(&format!(
            "restart in {wait}s (crash {})",
            self.state.crash_count
        ));
        self.schedule_backoff(wait);
    }

    fn schedule_backoff(&mut self, seconds: u64) {
        let delay = Duration::from_secs(seconds);
        self.state.backoff_until = Some(Instant::now() + delay);
        self.io.backoff_timer.arm(delay);
    }

    fn cancel_backoff(&mut self) {
        self.state.backoff_until = None;
        self.io.backoff_timer.disarm();
    }

    fn backoff_seconds(&self) -> u64 {
        let Some(deadline) = self.state.backoff_until else {
            return 0;
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        remaining
            .as_secs()
            .saturating_add(u64::from(remaining.subsec_nanos() != 0))
    }

    fn sync_module_prop(&mut self) {
        let disable_presence = self.layout.disable_presence();
        let disabled = !matches!(disable_presence, flux_core::snapshot::Presence::Absent);
        let view = self.committed_view_with(disabled);
        let traffic = self.traffic_with(view.state, disabled);
        let dp = self.state.dataplane.status();
        let warning_count = status_view::active_warning_count(
            disabled,
            dp.warnings.len(),
            &self.state.diag,
            self.state.ssid.warnings(disabled).len(),
            !disabled && self.state.private_dns.warning().is_some(),
        );
        let status = status_view::module_prop_line(
            view,
            traffic,
            disable_presence,
            self.stopping_reason_with(disabled),
            self.state.ssid.mode_is_whitelist(),
            self.withdraw_pending_with(disabled),
            self.state.unconfigured_idle,
            &self.state.diag,
            dp.selection,
            dp.network,
            &dp.uplinks,
            warning_count,
        );
        status_view::sync_module_prop(&self.layout, &mut self.state.module_prop_status, status);
    }

    fn build_convergence_status(&mut self) -> Response {
        let disable_presence = self.layout.disable_presence();
        let disabled = !matches!(disable_presence, flux_core::snapshot::Presence::Absent);
        let mut response = self.build_status_with(true, disable_presence, disabled);
        response.ok = response.last_error.is_none()
            && (!self.desired_mode_with(disabled).withdraws_policy()
                || !self.withdraw_pending_with(disabled));
        response
    }

    fn build_status(&mut self, ok: bool) -> Response {
        let disable_presence = self.layout.disable_presence();
        let disabled = !matches!(disable_presence, flux_core::snapshot::Presence::Absent);
        self.build_status_with(ok, disable_presence, disabled)
    }

    fn build_status_with(
        &mut self,
        ok: bool,
        disable_presence: flux_core::snapshot::Presence,
        disabled: bool,
    ) -> Response {
        let view = self.committed_view_with(disabled);
        let traffic = self.traffic_with(view.state, disabled);
        let counter_baseline = self.state.counter_baseline;
        let backoff_seconds = self.backoff_seconds();
        let withdraw_pending = self.withdraw_pending_with(disabled);
        status_view::build_status(
            StatusInputs {
                layout: &self.layout,
                disable_presence,
                engine: &self.state.engine,
                dataplane: &self.state.dataplane,
                ssid: &self.state.ssid,
                diag: &self.state.diag,
                root_manager: &self.root_manager,
                view,
                traffic,
                counter_baseline,
                backoff_seconds,
                withdraw_pending,
            },
            &mut self.state.private_dns,
            ok,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine_process::{generated_bytes_equal, is_retryable};

    static REACTOR_TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct ReactorFixture {
        _guard: std::sync::MutexGuard<'static, ()>,
        root: std::path::PathBuf,
        reactor: Reactor,
    }

    impl ReactorFixture {
        fn new(tag: &str, flux_toml: &str, sing_box_json: Option<&str>) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let guard = REACTOR_TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let root = std::env::temp_dir().join(format!(
                "flux-reactor-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let _ = fs::remove_dir_all(&root);
            let layout = Layout::at(root.clone());
            layout.ensure().expect("layout");
            fs::write(layout.flux_toml(), flux_toml).expect("flux.toml");
            if let Some(sing_box_json) = sing_box_json {
                fs::write(layout.sing_box_json(), sing_box_json).expect("sing-box.json");
            }
            let pkgs = root.join("packages.list");
            fs::write(
                &pkgs,
                "com.example.app 10100 0 /data/user/0/com.example.app default 3003 0 0 1 @null\n",
            )
            .expect("packages.list");
            let bin = root.join("fake-engine");
            fs::copy("/bin/true", &bin).expect("copy /bin/true for valid host ELF");
            let mut perm = fs::metadata(&bin).unwrap().permissions();
            perm.set_mode(0o755);
            fs::set_permissions(&bin, perm).unwrap();

            // SAFETY: serialized by `REACTOR_TEST_ENV_LOCK`.
            unsafe {
                std::env::set_var("FLUX_TEST_SKIP_DATAPLANE", "1");
                std::env::set_var("FLUX_TEST_ALLOW_FOREIGN_NETNS", "1");
                std::env::set_var("FLUX_TEST_PACKAGES_LIST", &pkgs);
                std::env::set_var("FLUX_TEST_USERS", "0");
                std::env::set_var("FLUX_ENGINE_BIN", &bin);
            }
            let logger = Logger::open(&layout);
            let reactor = Reactor::new(layout, logger).expect("Reactor::new");
            Self {
                _guard: guard,
                root,
                reactor,
            }
        }

        fn drain_engine_until_idle(&mut self) {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !self.reactor.state.engine.is_idle() {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for cancelled engine check to reach Idle"
                );
                let ev = {
                    let logger = &mut self.reactor.io.logger;
                    self.reactor.state.engine.on_check_exit(
                        &self.reactor.spec,
                        &self.reactor.io.poller,
                        &mut |m| logger.log(m),
                    )
                };
                self.reactor.handle_engine_event(ev);
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    impl Drop for ReactorFixture {
        fn drop(&mut self) {
            // SAFETY: `_guard` is still held until after `Drop::drop` returns.
            unsafe {
                std::env::remove_var("FLUX_TEST_SKIP_DATAPLANE");
                std::env::remove_var("FLUX_TEST_ALLOW_FOREIGN_NETNS");
                std::env::remove_var("FLUX_TEST_PACKAGES_LIST");
                std::env::remove_var("FLUX_TEST_USERS");
                std::env::remove_var("FLUX_ENGINE_BIN");
            }
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn backoff_schedule_is_capped() {
        assert_eq!(BACKOFF_STEPS[BACKOFF_STEPS.len() - 1], 30);
        let step = |count: usize| BACKOFF_STEPS[count.min(BACKOFF_STEPS.len() - 1)];
        assert_eq!(step(0), 1);
        assert_eq!(step(4), 30);
        assert_eq!(step(100), 30);
    }

    #[test]
    fn equal_generated_bytes_skip_rotation() {
        let generated: serde_json::Value =
            serde_json::from_str(r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#).unwrap();
        assert!(generated_bytes_equal(&generated, &generated.clone()));
    }

    #[test]
    fn different_generated_key_order_requires_rotation() {
        let left: serde_json::Value = serde_json::from_str(r#"{"a":1,"b":2}"#).unwrap();
        let right: serde_json::Value = serde_json::from_str(r#"{"b":2,"a":1}"#).unwrap();
        assert!(!generated_bytes_equal(&left, &right));
    }

    #[test]
    fn retryability_split_matches_the_design() {
        use crate::engine_process::EngineExit;
        assert!(is_retryable(&EngineError::NotReady { verified: 2 }));
        assert!(is_retryable(&EngineError::CheckTimedOut {
            output_head: String::new(),
        }));
        assert!(is_retryable(&EngineError::Exited {
            exit: EngineExit::Code(1),
            output_head: String::new(),
        }));
        assert!(!is_retryable(&EngineError::BinaryMissing("x".into())));
        assert!(!is_retryable(&EngineError::CheckFailed {
            exit: EngineExit::Code(1),
            output_head: String::new(),
        }));
    }

    #[test]
    fn adding_current_wifi_to_ssid_blacklist_while_active_stays_paused_after_engine_stop() {
        let mut fx = ReactorFixture::new(
            "ssid-add-blacklist",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n",
            Some(r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#),
        );
        fx.reactor
            .state
            .ssid
            .set_simulated_ssids(vec![b"OfficeWiFi".to_vec()]);
        fx.reactor.reconcile("cold start");
        assert!(!fx.reactor.state.ssid.is_paused());
        assert!(fx.reactor.state.current_policy.is_some());

        // User edits `flux.toml` while active/checking to blacklist the current Wi-Fi.
        fs::write(
            fx.reactor.layout.flux_toml(),
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n\
             [ssid]\nmode = 'blacklist'\nlist = ['OfficeWiFi']\n",
        )
        .expect("update flux.toml");
        fx.reactor.state.dirty.policy = true;
        fx.reactor.state.dirty.engine_config = true;
        fx.reactor.reconcile("debounced filesystem/Wi-Fi change");
        assert!(
            fx.reactor.state.ssid.is_paused(),
            "must enter SsidPaused when adding current Wi-Fi to blacklist"
        );

        // Drain the cancelled check cleanly through `EngineEvent::Stopped`.
        fx.drain_engine_until_idle();
        assert!(
            fx.reactor.state.ssid.is_paused(),
            "Counterexample #1: EngineEvent::Stopped must NOT unpause and restart engine on blacklisted Wi-Fi"
        );
        assert_eq!(fx.reactor.desired_mode(), DesiredMode::SsidPaused);
        assert!(!fx.reactor.state.engine.is_busy());
        assert!(fx.reactor.state.engine.is_idle());
    }

    #[test]
    fn fixing_flux_toml_typo_while_ssid_paused_clears_policy_error() {
        let mut fx = ReactorFixture::new(
            "ssid-clear-policy-err",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n\
             [ssid]\nmode = 'blacklist'\nlist = ['OfficeWiFi']\n",
            Some(r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#),
        );
        fx.reactor
            .state
            .ssid
            .set_simulated_ssids(vec![b"OfficeWiFi".to_vec()]);
        fx.reactor.reconcile("cold start");
        assert!(fx.reactor.state.ssid.is_paused());

        // Introduce a typo while paused -> sets `diag.policy_error`.
        fs::write(fx.reactor.layout.flux_toml(), "not valid toml ====\n").expect("break toml");
        fx.reactor.state.dirty.policy = true;
        fx.reactor.reconcile("bad edit while paused");
        assert!(fx.reactor.state.diag.policy_error.is_some());

        // Reload while SSID-paused suppresses stale/non-teardown last_error on the wire
        // and never emits `ok: false` alongside `last_error: null`.
        if let DispatchOutcome::Reply { response, .. } =
            fx.reactor.dispatch_request(Request::Reload)
        {
            assert!(
                response.ok || response.last_error.is_some(),
                "wire reply must never have ok=false with last_error=None"
            );
        }

        // Fix the typo while still paused -> must adopt policy and clear error.
        fs::write(
            fx.reactor.layout.flux_toml(),
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n\
             [ssid]\nmode = 'blacklist'\nlist = ['OfficeWiFi']\n",
        )
        .expect("fix toml");
        fx.reactor.state.dirty.policy = true;
        fx.reactor.reconcile("fixed edit while paused");
        assert!(fx.reactor.state.ssid.is_paused());
        assert!(
            fx.reactor.state.diag.policy_error.is_none(),
            "fixing flux.toml while SsidPaused must clear stale policy_error"
        );
    }

    #[test]
    fn stop_with_withdraw_pending_drains_and_exits_nonzero_on_deadline() {
        let mut fx = ReactorFixture::new(
            "stop-withdraw-pending",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n",
            Some(r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#),
        );
        fx.reactor.test_fail_withdraw = true;
        match fx.reactor.dispatch_request(Request::Stop) {
            DispatchOutcome::WaitStop => {}
            DispatchOutcome::Reply { response, .. } => {
                assert!(
                    !response.ok,
                    "Counterexample #2: Request::Stop must NOT reply ok=true while withdraw_pending is true"
                );
            }
            _ => panic!("unexpected outcome for Request::Stop"),
        }
        // Before deadline: must keep draining (not exit 0!).
        assert_eq!(fx.reactor.shutdown_exit_code(), None);

        // Once drain deadline expires with floors still held: must exit with
        // SHUTDOWN_INCOMPLETE_EXIT_CODE (`4`) so the supervisor exits 4 without respawning.
        fx.reactor.state.shutdown = ShutdownPhase::Draining {
            deadline: Instant::now() - Duration::from_secs(1),
        };
        assert_eq!(
            fx.reactor.shutdown_exit_code(),
            Some(crate::supervisor::SHUTDOWN_INCOMPLETE_EXIT_CODE),
            "incomplete teardown at shutdown deadline must exit with SHUTDOWN_INCOMPLETE_EXIT_CODE"
        );
    }

    #[test]
    fn debounce_never_withdraws_during_run_and_disable_with_withdraw_pending_is_not_ok_true() {
        let mut fx = ReactorFixture::new(
            "debounce-run-and-disable-ok",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n",
            Some(r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#),
        );
        fx.reactor.test_fail_withdraw = true;
        fx.reactor.test_withdraw_calls = 0;
        fx.reactor.state.dirty.policy = true;
        assert_eq!(fx.reactor.desired_mode(), DesiredMode::Run);
        fx.reactor.handle_debounce();
        assert_eq!(
            fx.reactor.test_withdraw_calls, 0,
            "Counterexample #3a: handle_debounce must NEVER call withdraw_policy() while in DesiredMode::Run"
        );

        // Now user runs Disable while engine is idle and withdraw fails.
        match fx.reactor.dispatch_request(Request::Disable) {
            DispatchOutcome::WaitConverge => {}
            DispatchOutcome::Reply { response, .. } => {
                assert!(
                    !response.ok,
                    "Counterexample #3b: Request::Disable must NOT reply ok=true while withdraw_pending is true"
                );
            }
            _ => panic!("unexpected outcome for Request::Disable"),
        }
    }

    #[test]
    fn enable_with_invalid_config_reports_response_ok_false() {
        let mut fx = ReactorFixture::new(
            "enable-invalid",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n",
            Some("{ invalid json"),
        );
        fx.reactor.layout.set_disabled().expect("disable");
        match fx.reactor.dispatch_request(Request::Enable) {
            DispatchOutcome::Reply { response, .. } => {
                assert!(
                    !response.ok,
                    "Counterexample #3b: Request::Enable on broken sing-box.json must report response.ok=false"
                );
            }
            _ => panic!("broken sing-box.json fails synchronously before spawning engine"),
        }
    }

    #[test]
    fn parked_disable_with_stale_policy_error_replies_ok_true() {
        use std::os::fd::FromRawFd;

        let mut fx = ReactorFixture::new(
            "parked-disable-stale-diag",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n",
            Some(r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#),
        );
        // Simulate an in-flight engine check (busy) PLUS a pre-existing policy
        // error that `clear_on_disable()` cleans on idle.
        fx.reactor.reconcile("start engine");
        assert!(fx.reactor.state.engine.is_busy());
        fx.reactor.state.diag.policy_error =
            Some(("config_invalid".to_string(), Some("typo".into())));

        // Send a real Request::Disable over the SEQPACKET socket so it parks in WaitConverge.
        let socket_path = fx.reactor.layout.control_socket();
        let (addr, len) = crate::control::sockaddr_un(&socket_path).expect("sockaddr");
        // SAFETY: creating a valid AF_UNIX SOCK_SEQPACKET socket.
        let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0) };
        assert!(raw_fd >= 0);
        // SAFETY: fresh socket fd owned immediately.
        let client_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw_fd) };
        // SAFETY: valid sockaddr for connect.
        let rc =
            unsafe { libc::connect(client_fd.as_raw_fd(), std::ptr::addr_of!(addr).cast(), len) };
        assert_eq!(rc, 0);
        let req_bytes = br#"{"op":"disable"}"#;
        // SAFETY: valid connected SEQPACKET socket and byte slice.
        let sent = unsafe {
            libc::send(
                client_fd.as_raw_fd(),
                req_bytes.as_ptr().cast(),
                req_bytes.len(),
                0,
            )
        };
        assert_eq!(sent as usize, req_bytes.len());

        // Accept and dispatch Request::Disable -> must park while engine stops.
        fx.reactor.handle_control_accept();
        assert!(
            fx.reactor.io.controls.has_converging_peers(),
            "Disable while engine is busy must park in converging pool"
        );

        // Drain engine stop to Idle -> complete_convergence_controls must reply ok=true!
        fx.drain_engine_until_idle();
        assert!(!fx.reactor.io.controls.has_converging_peers());

        let mut buf = vec![0u8; crate::control::MAX_RESPONSE_BYTES];
        // SAFETY: valid connected socket and buffer.
        let n = unsafe { libc::recv(client_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert!(n > 0, "parked Disable client must receive reply");
        let reply: Response =
            flux_core::control_wire::from_line(std::str::from_utf8(&buf[..n as usize]).unwrap())
                .expect("decode disable response");
        assert!(
            reply.ok,
            "clean Disabled/Direct teardown must reply ok=true"
        );
        assert_eq!(reply.last_error, None);
        assert_eq!(reply.state, State::Disabled);
        assert_eq!(reply.traffic, Traffic::Direct);
    }

    #[test]
    fn active_lost_during_non_retryable_check_failure_schedules_recovery_backoff() {
        use crate::engine_process::EngineExit;
        let mut fx = ReactorFixture::new(
            "active-lost-check-fail",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n",
            Some(r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#),
        );
        // Non-retryable check failure without active_lost must not schedule backoff.
        fx.reactor
            .handle_engine_event(EngineEvent::TransactionFailed {
                error: EngineError::CheckFailed {
                    exit: EngineExit::Code(1),
                    output_head: "bad field".into(),
                },
                retryable: false,
                active_lost: false,
            });
        assert!(
            fx.reactor.state.backoff_until.is_none(),
            "non-retryable check failure without active_lost must not schedule backoff"
        );

        // Verify `debounce_first_armed` bounds repeated re-arms and resets on drain.
        fx.reactor.state.dirty.policy = true;
        let past = Instant::now() - DEBOUNCE_MAX_WAIT - Duration::from_millis(50);
        fx.reactor.state.debounce_first_armed = Some(past);
        fx.reactor.arm_debounce();
        assert_eq!(fx.reactor.state.debounce_first_armed, Some(past));
        fx.reactor.handle_debounce();
        assert!(fx.reactor.state.debounce_first_armed.is_none());
    }

    #[test]
    fn recovery_failed_retains_target_u1_across_policy_reconcile() {
        let mut fx = ReactorFixture::new(
            "recovery-target-u1",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n",
            Some(r#"{"outbounds":[{"type":"direct","tag":"U2"}]}"#),
        );
        // When a pending recovery target (`U1`) is armed, a retryable
        // `RecoveryFailed` event must retain `U1` (never reverting to a broken
        // `U2` in `current_user`), and an unrelated policy-only `reconcile`
        // must preserve `pending_recovery` and its backoff timer.
        assert!(fx.reactor.state.engine.is_idle());
        let u1 = serde_json::json!({"outbounds":[{"type":"direct","tag":"U1"}]});
        let target = RecoveryTarget {
            user: u1,
            preserved_error: ("engine_exited:code=1".into(), Some("v2 crashed".into())),
        };
        fx.reactor.state.ever_armed = true;
        fx.reactor.state.dirty.engine_config = false;
        fx.reactor.handle_engine_event(EngineEvent::RecoveryFailed {
            target: target.clone(),
            recovery_error: EngineError::NotReady { verified: 0 },
            retryable: true,
        });
        assert_eq!(fx.reactor.state.pending_recovery, Some(target.clone()));
        assert!(fx.reactor.state.backoff_until.is_some());
        fx.reactor.state.dirty.policy = true;
        fx.reactor.reconcile("unrelated policy edit");
        assert_eq!(
            fx.reactor.state.pending_recovery,
            Some(target),
            "policy-only reconcile must preserve pending_recovery target U1"
        );
        assert!(
            fx.reactor.state.backoff_until.is_some(),
            "policy-only reconcile must not cancel recovery backoff"
        );
    }

    #[test]
    fn shutdown_timer_remains_armed_when_withdraw_completes_during_overdue_stop() {
        let mut fx = ReactorFixture::new(
            "shutdown-timer-independent",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n",
            None,
        );
        fx.reactor.test_fail_withdraw = true;
        fx.reactor.request_shutdown("test");

        // Complete withdrawal (disarms `withdraw_timer`), then verify the
        // dedicated `shutdown_timer` is still armed on its own timerfd.
        fx.reactor.test_fail_withdraw = false;
        fx.reactor.withdraw_policy("test complete withdraw");

        // SAFETY: `libc::itimerspec` is a plain C struct of integer fields
        // for which all-zero is a valid representation.
        let mut cur: libc::itimerspec = unsafe { std::mem::zeroed() };
        // SAFETY: `shutdown_timer` owns a valid timerfd and `&mut cur` points
        // to valid writable memory for `timerfd_gettime`.
        let rc =
            unsafe { libc::timerfd_gettime(fx.reactor.io.shutdown_timer.as_raw_fd(), &mut cur) };
        assert_eq!(rc, 0);
        assert!(
            cur.it_value.tv_sec > 0 || cur.it_value.tv_nsec > 0,
            "shutdown_timer must stay armed after withdraw_policy disarms withdraw_timer"
        );
    }

    #[test]
    fn unconfigured_absent_vs_armed_deleted_sing_box_json() {
        let valid_cfg = r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#;
        let mut fx = ReactorFixture::new(
            "unconfigured-absent-vs-armed",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n",
            None,
        );
        // 1. Fresh cold start without sing-box.json: clean unconfigured idle
        //    (and any pending retryable cold-start backoff is cancelled).
        fx.reactor.schedule_backoff(5);
        fx.reactor.reconcile("cold start");
        assert!(fx.reactor.state.unconfigured_idle);
        assert!(fx.reactor.state.backoff_until.is_none());
        assert!(!fx.reactor.state.ever_armed);
        assert!(fx.reactor.state.engine.is_idle());
        let status = fx.reactor.build_convergence_status();
        assert!(status.ok);
        assert_eq!(status.state, State::Inactive);
        assert_eq!(status.traffic, Traffic::Direct);
        assert_eq!(status.last_error, None);
        let dp = fx.reactor.state.dataplane.status();
        let line = status_view::module_prop_line(
            fx.reactor.committed_view(),
            fx.reactor.traffic(),
            fx.reactor.layout.disable_presence(),
            fx.reactor.stopping_reason(),
            false,
            fx.reactor.withdraw_pending(),
            fx.reactor.state.unconfigured_idle,
            &fx.reactor.state.diag,
            dp.selection,
            dp.network,
            &dp.uplinks,
            0,
        );
        assert_eq!(line, "🥱 [IDLE] direct · not configured");
        // `fluxd check` still fails when sing-box.json is absent.
        let check = fx.reactor.check_response();
        assert!(!check.ok);

        // 2. Writing valid sing-box.json clears unconfigured_idle and starts check.
        fs::write(fx.reactor.layout.sing_box_json(), valid_cfg).expect("write sing-box.json");
        fx.reactor.state.dirty.engine_config = true;
        fx.reactor.reconcile("config added");
        assert!(!fx.reactor.state.unconfigured_idle);
        assert!(fx.reactor.state.engine.is_busy());
        assert!(fx.reactor.state.diag.engine_compile_error.is_none());
        assert!(fx.reactor.state.diag.engine_runtime_error.is_none());
        // Disable to cancel the fake check cleanly back to Idle before re-enabling.
        fx.reactor.layout.set_disabled().expect("disable");
        fx.reactor.reconcile("disable");
        fx.drain_engine_until_idle();
        fx.reactor.layout.set_enabled().expect("enable");

        // 3. Once armed, deleting sing-box.json fails closed with engine_config_missing.
        fx.reactor.state.ever_armed = true;
        fs::remove_file(fx.reactor.layout.sing_box_json()).expect("remove sing-box.json");
        fx.reactor.state.dirty.reload = true;
        fx.reactor.reconcile("deleted while armed");
        assert!(!fx.reactor.state.unconfigured_idle);
        assert!(fx.reactor.state.ever_armed);
        let err_status = fx.reactor.build_convergence_status();
        assert!(!err_status.ok);
        assert_eq!(
            err_status.last_error.as_deref(),
            Some("engine_config_missing")
        );

        // 4. Restoring sing-box.json clears engine_config_missing and starts check.
        fs::write(fx.reactor.layout.sing_box_json(), valid_cfg).expect("restore sing-box.json");
        fx.reactor.state.dirty.reload = true;
        fx.reactor.reconcile("restored");
        assert!(fx.reactor.state.diag.engine_compile_error.is_none());
        assert!(fx.reactor.state.diag.engine_runtime_error.is_none());
        assert!(!fx.reactor.state.unconfigured_idle);
        assert!(fx.reactor.state.engine.is_busy());
        fx.reactor.layout.set_disabled().expect("disable cleanup");
        fx.reactor.reconcile("disable cleanup");
        fx.drain_engine_until_idle();
    }

    #[test]
    fn draining_rejects_mutating_requests_without_touching_disable_file() {
        let mut fx = ReactorFixture::new(
            "draining-rejects",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n",
            None,
        );
        assert!(!fx.reactor.layout.disable_file().exists());
        fx.reactor.request_shutdown("test");
        for req in [Request::Disable, Request::Enable, Request::Reload] {
            match fx.reactor.dispatch_request(req) {
                DispatchOutcome::Reply {
                    response,
                    stop_after,
                } => {
                    assert!(!response.ok);
                    assert!(!stop_after);
                    assert_eq!(response.last_error.as_deref(), Some("daemon_stopping"));
                }
                _ => panic!("draining reactor must reject {req:?} synchronously"),
            }
            assert!(!fx.reactor.io.controls.has_waiting_peers());
            assert!(
                !fx.reactor.layout.disable_file().exists(),
                "{req:?} must not mutate disable file while draining"
            );
        }
    }

    #[test]
    fn broken_policy_while_armed_or_withdrawing_never_withdraws_in_run_mode() {
        let mut fx = ReactorFixture::new(
            "p0a-no-withdraw-on-bad-policy",
            "not valid toml ====\n",
            Some(r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#),
        );
        fx.reactor.state.ever_armed = true;
        fx.reactor.test_fail_withdraw = true;
        fx.reactor.test_withdraw_calls = 0;
        fx.reactor.reconcile("respawn with broken flux.toml");
        assert!(fx.reactor.state.ever_armed, "ever_armed must stay set");
        assert_eq!(
            fx.reactor.test_withdraw_calls, 0,
            "broken flux.toml in Run mode must never withdraw existing policy"
        );
        let status = fx.reactor.build_status(true);
        assert_eq!(status.traffic, Traffic::Held);
        assert_eq!(status.last_error.as_deref(), Some("flux_config_invalid"));
    }

    #[test]
    fn withdraw_retry_and_crash_count_saturate_cleanly() {
        let mut fx = ReactorFixture::new(
            "saturate-counters",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n",
            None,
        );
        fx.reactor.state.withdraw_failures = u32::MAX;
        fx.reactor.arm_withdraw_retry();
        assert_eq!(fx.reactor.state.withdraw_failures, u32::MAX);

        fx.reactor.state.crash_count = u32::MAX;
        fx.reactor.schedule_engine_restart_backoff();
        assert_eq!(fx.reactor.state.crash_count, u32::MAX);

        fx.reactor.apply_disable_teardown();
        assert_eq!(fx.reactor.state.crash_count, 0);
    }

    #[test]
    fn policy_edit_overlapping_inflight_checking_fakeip_is_rejected() {
        let mut fx = ReactorFixture::new(
            "fakeip-inflight-check",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n",
            Some(
                r#"{"dns":{"servers":[{"type":"fakeip","tag":"f","inet4_range":"198.18.0.0/15"}]},"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#,
            ),
        );
        // Use a slow fake engine check so `engine` stays in `Checking` while we edit flux.toml.
        use std::os::unix::fs::PermissionsExt;
        let slow = fx.root.join("slow-engine.sh");
        fs::write(&slow, "#!/bin/sh\nsleep 10\n").expect("write slow engine");
        fs::set_permissions(&slow, fs::Permissions::from_mode(0o755)).expect("chmod slow engine");
        fx.reactor.spec = EngineSpec::for_binary(slow, fx.root.clone());

        fx.reactor.reconcile("cold start");
        assert!(fx.reactor.state.engine.is_busy());
        assert!(fx.reactor.state.engine.pending_user().is_some());

        // Edit only flux.toml to bypass the pending engine's FakeIP range while `Checking`.
        fs::write(
            fx.reactor.layout.flux_toml(),
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n\
             [cidr]\nmode = 'blacklist'\nlist = ['198.18.0.0/15']\n",
        )
        .expect("write overlapping flux.toml");
        fx.reactor.state.dirty.policy = true;
        fx.reactor.reconcile("policy edit during check");

        assert_eq!(
            fx.reactor
                .state
                .diag
                .policy_error
                .as_ref()
                .map(|(t, _)| t.as_str()),
            Some("fakeip_bypass_overlap"),
            "policy overlapping pending_user FakeIP must be rejected while Checking"
        );
        assert!(
            fx.reactor
                .state
                .current_policy
                .as_ref()
                .expect("previous policy retained")
                .flux
                .bypass_v4
                .is_empty(),
            "overlapping policy must not overwrite current_policy"
        );

        fx.reactor.layout.set_disabled().expect("disable cleanup");
        fx.reactor.reconcile("disable cleanup");
        fx.drain_engine_until_idle();
    }

    #[test]
    fn failed_inflight_check_clears_stale_fakeip_overlap_on_policy_retry() {
        let mut fx = ReactorFixture::new(
            "fakeip-stale-after-fail",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n",
            Some(
                r#"{"dns":{"servers":[{"type":"fakeip","tag":"f","inet4_range":"198.18.0.0/15"}]},"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#,
            ),
        );
        use std::os::unix::fs::PermissionsExt;
        let flag = fx.root.join("release-fail");
        let gated = fx.root.join("gated-fail-engine.sh");
        fs::write(
            &gated,
            format!(
                "#!/bin/sh\nwhile [ ! -f \"{}\" ]; do sleep 0.01; done\nexit 1\n",
                flag.display()
            ),
        )
        .expect("write gated engine");
        fs::set_permissions(&gated, fs::Permissions::from_mode(0o755)).expect("chmod gated engine");
        fx.reactor.spec = EngineSpec::for_binary(gated, fx.root.clone());

        fx.reactor.reconcile("cold start");
        assert!(fx.reactor.state.engine.is_busy());

        // Edit flux.toml to overlap the in-flight FakeIP check; rejected against pending_user.
        fs::write(
            fx.reactor.layout.flux_toml(),
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n\
             [cidr]\nmode = 'blacklist'\nlist = ['198.18.0.0/15']\n",
        )
        .expect("write overlapping flux.toml");
        fx.reactor.state.dirty.policy = true;
        fx.reactor.reconcile("policy edit during check");
        assert_eq!(
            fx.reactor
                .state
                .diag
                .policy_error
                .as_ref()
                .map(|(t, _)| t.as_str()),
            Some("fakeip_bypass_overlap")
        );
        assert!(!fx.reactor.state.dirty.policy);

        // Remove the failing candidate's sing-box.json so after TransactionFailed the
        // queued policy retry can adopt flux.toml cleanly without restarting a check.
        fs::remove_file(fx.reactor.layout.sing_box_json()).expect("remove sing-box.json");
        fs::write(&flag, b"go").expect("release failing check");
        fx.drain_engine_until_idle();

        assert!(
            fx.reactor.state.diag.policy_error.is_none(),
            "stale fakeip_bypass_overlap must clear once the failing check exits: {:?}",
            fx.reactor.state.diag.policy_error
        );
        assert_eq!(
            fx.reactor
                .state
                .current_policy
                .as_ref()
                .expect("policy adopted")
                .flux
                .bypass_v4
                .len(),
            1
        );
    }

    #[test]
    fn reactor_run_epoll_drains_overdue_shutdown_timer_and_exits_incomplete() {
        let mut fx = ReactorFixture::new(
            "run-epoll-shutdown-overdue",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n",
            Some(r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#),
        );
        fx.reactor.test_fail_withdraw = true;
        fx.reactor.test_withdraw_calls = 0;

        // Pre-enter Draining with a short bounded deadline so `Reactor::run()`
        // exercises real `epoll_wait` + `timerfd` dispatch on both
        // `TOK_WITHDRAW_RETRY` (250 ms) and `TOK_SHUTDOWN` (350 ms).
        let budget = Duration::from_millis(350);
        fx.reactor.state.shutdown = ShutdownPhase::Draining {
            deadline: Instant::now() + budget,
        };
        fx.reactor.io.shutdown_timer.arm(budget);

        let exit_code = fx.reactor.run();
        assert_eq!(
            exit_code,
            crate::supervisor::SHUTDOWN_INCOMPLETE_EXIT_CODE,
            "real epoll loop must dispatch TOK_SHUTDOWN and exit 4 on overdue incomplete teardown"
        );
        assert!(
            fx.reactor.test_withdraw_calls >= 2,
            "expected initial shutdown withdraw plus at least one TOK_WITHDRAW_RETRY tick, got {}",
            fx.reactor.test_withdraw_calls
        );
    }
}
