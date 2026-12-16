//! Single-threaded level-triggered epoll reconciler over
//! [`flux_core::runtime::DesiredMode`].
//!
//! Implements blueprint §10.1, §10.4 and §26: raw fd/timer/signal plumbing
//! lives in [`crate::epoll`], control peers in [`crate::control::ControlPool`],
//! engine supervision in [`crate::engine_fsm::EngineSupervisor`], pure policy
//! planning in [`crate::converge`], read-only status rendering in
//! [`crate::status_view`], Wi-Fi monitoring in [`crate::ssid::SsidMonitor`],
//! and subscription fetches in [`crate::subscription::SubscriptionManager`].
//!
//! **There is no periodic polling anywhere**: every timer is one-shot and armed
//! only by an event (debounce, crash backoff, transaction deadline, shutdown
//! drain deadline, or the configured subscription refresh interval).

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use flux_core::control_wire::{Request, Response, RootManagerStatus, State, Traffic};
use flux_core::runtime::{
    project, ArmDecision, ArmGate, CommittedView, DesiredMode, Observation, Phase,
};
use flux_core::subscription::RemoteSource;

use crate::checks;
use crate::control::{ControlEvent, ControlPool, DispatchOutcome, TimeoutKind};
use crate::converge::{self, DirtyFlags, DomainDiagnostics, PolicyCandidate, ShutdownPhase};
use crate::engine_fsm::{EngineEvent, EngineSupervisor, EngineTokens};
use crate::engine_process::{EngineError, EngineSpec};
use crate::epoll::{Poller, SignalFd, Timer, MAX_EVENTS};
use crate::layout::{InstanceLock, Layout, LockError};
use crate::logger::Logger;
use crate::packages::{PackagesCache, PrivateDnsCache};
use crate::ssid::SsidMonitor;
use crate::status_view::{self, StatusInputs};
use crate::subscription::{FetchCompletion, SubscriptionManager};
use crate::supervisor::{BACKOFF_RESET_AFTER, BACKOFF_STEPS, LOCK_HELD_EXIT_CODE};
use crate::watch::{WatchAction, WatchSet};

/// Trailing debounce for config-directory, package-database and Wi-Fi churn.
const DEBOUNCE: Duration = Duration::from_millis(1_500);

/// Bounded budget for graceful shutdown to finish engine exit and pending
/// kernel withdrawal before forcing a loud non-zero exit.
const SHUTDOWN_DRAIN_BUDGET: Duration = Duration::from_secs(6);

/// Retry cadence for `withdraw_policy()` while draining during shutdown.
const SHUTDOWN_WITHDRAW_RETRY: Duration = Duration::from_millis(250);

// Stable epoll tokens, never raw fd numbers.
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
const TOK_SUBSCRIPTION_RESULT: u64 = 17;
const TOK_SUBSCRIPTION_TIMER: u64 = 18;
const TOK_NL80211: u64 = 19;
const TOK_CONTROL_CONN_BASE: u64 = 1_024;

struct Reactor {
    layout: Layout,
    spec: EngineSpec,
    logger: Logger,
    poller: Poller,
    signals: SignalFd,
    watches: WatchSet,
    debounce_timer: Timer,
    backoff_timer: Timer,
    controls: ControlPool,
    engine: EngineSupervisor,
    subscription: SubscriptionManager,
    ssid: SsidMonitor,
    dataplane: crate::dataplane::Manager,
    packages: PackagesCache,
    private_dns: PrivateDnsCache,
    diag: DomainDiagnostics,
    current_policy: Option<PolicyCandidate>,
    ever_armed: bool,
    disable_swept: bool,
    shutdown: ShutdownPhase,
    dirty: DirtyFlags,
    crash_count: u32,
    backoff_until: Option<Instant>,
    foreign_netns: bool,
    root_manager: RootManagerStatus,
    module_prop_status: Option<String>,
    #[cfg(test)]
    test_fail_withdraw: bool,
    #[cfg(test)]
    test_withdraw_calls: usize,
}

/// Whether this process and init are in different network namespaces (§3.9).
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

    // Single instance BEFORE anything else is touched (§10.3).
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
    logger.log(&format!(
        "fluxd {} starting (root {})",
        flux_core::VERSION,
        layout.root().display()
    ));
    for repair in repairs {
        logger.log(&format!("state root repaired: {repair}"));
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
        let backoff_timer = Timer::new()?;
        let controls = ControlPool::bind(&layout.control_socket(), TOK_CONTROL_CONN_BASE)?;
        let engine = EngineSupervisor::new(EngineTokens {
            pidfd: TOK_ENGINE_PIDFD,
            out: TOK_ENGINE_OUT,
            tx_pidfd: TOK_TX_PIDFD,
            tx_out: TOK_TX_OUT,
            check_pidfd: TOK_CHECK_PIDFD,
            check_out: TOK_CHECK_OUT,
        })?;
        let subscription = SubscriptionManager::new()?;
        let dataplane = crate::dataplane::Manager::open()?;
        let root_manager = status_view::root_manager_from_env();

        // Cold start: any effective or dead-PID atomic temp file is a leftover
        // of a previous instance (§11.1).
        match layout.clean_stale_effective() {
            Ok(removed) if !removed.is_empty() => logger.log(&format!(
                "removed {} stale effective config(s)",
                removed.len()
            )),
            Ok(_) => {}
            Err(e) => logger.log(&format!("stale-file cleanup failed: {e}")),
        }
        match layout.clean_stale_atomic_temps() {
            Ok(removed) if !removed.is_empty() => logger.log(&format!(
                "removed {} stale atomic temp file(s)",
                removed.len()
            )),
            Ok(_) => {}
            Err(e) => logger.log(&format!("stale atomic temp cleanup failed: {e}")),
        }

        let foreign_netns = in_foreign_netns();
        poller.add(signals.as_raw_fd(), TOK_SIGNAL)?;
        poller.add(controls.server_fd(), TOK_CONTROL)?;
        poller.add(controls.timer_fd(), TOK_CONTROL_TIMEOUT)?;
        poller.add(watches.as_raw_fd(), TOK_INOTIFY)?;
        poller.add(debounce_timer.as_raw_fd(), TOK_DEBOUNCE)?;
        poller.add(backoff_timer.as_raw_fd(), TOK_BACKOFF)?;
        poller.add(engine.timer_fd(), TOK_ENGINE_TIMER)?;
        poller.add(dataplane.event_fd(), TOK_RTNETLINK)?;
        poller.add(subscription.event_fd(), TOK_SUBSCRIPTION_RESULT)?;
        poller.add(subscription.timer_fd(), TOK_SUBSCRIPTION_TIMER)?;

        Ok(Self {
            layout,
            spec,
            logger,
            poller,
            signals,
            watches,
            debounce_timer,
            backoff_timer,
            controls,
            engine,
            subscription,
            ssid: SsidMonitor::default(),
            dataplane,
            packages: PackagesCache::default(),
            private_dns: PrivateDnsCache::default(),
            diag: DomainDiagnostics::default(),
            current_policy: None,
            ever_armed: false,
            disable_swept: false,
            shutdown: ShutdownPhase::Running,
            dirty: DirtyFlags::default(),
            crash_count: 0,
            backoff_until: None,
            foreign_netns,
            root_manager,
            module_prop_status: None,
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
            let n = match self.poller.wait(&mut events) {
                Ok(n) => n,
                Err(err) => {
                    self.logger.log(&format!("epoll_wait failed: {err}"));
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
    /// `Some(SHUTDOWN_INCOMPLETE_EXIT_CODE)` so the supervisor exits `1` without
    /// respawning the stopped daemon.
    fn shutdown_exit_code(&mut self) -> Option<u8> {
        let ShutdownPhase::Draining { deadline } = self.shutdown else {
            return None;
        };
        let now = Instant::now();
        let clean = self.engine.is_idle() && !self.withdraw_pending();
        let expired = now >= deadline;

        if expired && self.controls.has_stopping_peers() {
            self.complete_stopping_controls(false);
        }
        let controls_done =
            !self.controls.has_stopping_peers() && !self.controls.has_pending_writes();

        if clean && controls_done {
            return Some(0);
        }
        if expired && (controls_done || now >= deadline + Duration::from_secs(2)) {
            self.logger.log(&format!(
                "shutdown drain budget elapsed (engine_idle={}, withdraw_pending={}); exiting with SHUTDOWN_INCOMPLETE_EXIT_CODE",
                self.engine.is_idle(),
                self.withdraw_pending()
            ));
            return Some(crate::supervisor::SHUTDOWN_INCOMPLETE_EXIT_CODE);
        }
        None
    }

    fn dispatch_token(&mut self, token: u64, events: u32) {
        match token {
            TOK_SIGNAL => self.handle_signals(),
            TOK_CONTROL => self.handle_control_accept(),
            TOK_INOTIFY => self.handle_inotify(),
            TOK_DEBOUNCE => self.handle_debounce(),
            TOK_BACKOFF => self.handle_backoff(),
            TOK_ENGINE_PIDFD => {
                let ev = self
                    .engine
                    .on_active_pidfd(&self.spec, &self.poller, &mut |m| self.logger.log(m));
                self.handle_engine_event(ev);
            }
            TOK_ENGINE_OUT => self.engine.on_active_output(&mut |m| self.logger.log(m)),
            TOK_CONTROL_TIMEOUT => self.expire_controls(),
            TOK_ENGINE_TIMER => {
                let ev = self
                    .engine
                    .on_timer(&self.spec, &self.poller, &mut |m| self.logger.log(m));
                self.handle_engine_event(ev);
            }
            TOK_TX_PIDFD => {
                let ev = self
                    .engine
                    .on_transaction_pidfd(&self.spec, &self.poller, &mut |m| self.logger.log(m));
                self.handle_engine_event(ev);
            }
            TOK_TX_OUT => self
                .engine
                .on_transaction_output(&mut |m| self.logger.log(m)),
            TOK_CHECK_PIDFD => {
                let ev = self
                    .engine
                    .on_check_exit(&self.spec, &self.poller, &mut |m| self.logger.log(m));
                self.handle_engine_event(ev);
            }
            TOK_CHECK_OUT => self.engine.on_check_output(),
            TOK_RTNETLINK => self.handle_rtnetlink(),
            TOK_NL80211 => {
                if self.ssid.on_event(self.layout.disabled(), &mut self.logger) {
                    self.debounce_timer.arm(DEBOUNCE);
                }
            }
            TOK_SUBSCRIPTION_RESULT => self.handle_subscription_result(),
            TOK_SUBSCRIPTION_TIMER => {
                self.subscription.drain_timer();
                self.subscription.rearm_timer(self.subscription_active());
                self.start_scheduled_subscription_fetch("scheduled refresh");
            }
            token if token >= TOK_CONTROL_CONN_BASE => self.handle_control_conn(token, events),
            _ => {}
        }
    }

    // --------------------------------------------------------- lifecycle / §26

    fn subscription_active(&self) -> bool {
        !self.shutdown.is_shutting_down() && !self.layout.disabled()
    }

    fn desired_mode(&self) -> DesiredMode {
        DesiredMode::of(
            self.shutdown.is_shutting_down(),
            self.layout.disabled(),
            self.ssid.is_paused(),
        )
    }

    fn withdraw_pending(&self) -> bool {
        #[cfg(test)]
        if self.test_fail_withdraw {
            return true;
        }
        self.dataplane.withdraw_pending()
    }

    fn steering(&self) -> bool {
        self.dataplane.status().armed && self.engine.child().is_some_and(|child| child.registered)
    }

    /// Ordered non-root app UID candidates available for
    /// `[nodes.fetch] proxy = "auto"` when Flux is actively steering traffic.
    fn subscription_fallback_uids(&self) -> Vec<u32> {
        if !self.steering() {
            return Vec::new();
        }
        self.current_policy
            .as_ref()
            .map(|policy| policy.fallback_uids.clone())
            .unwrap_or_default()
    }

    fn observation(&self) -> Observation {
        Observation {
            disable_present: self.layout.disabled(),
            shutdown: self.shutdown.is_shutting_down(),
            ssid_paused: self.ssid.is_paused(),
            stopping: self.engine.is_stopping_to_idle(),
            withdraw_pending: self.withdraw_pending(),
            engine_present: self.engine.has_child(),
            steering: self.steering(),
            awaiting_commit: self.engine.awaiting_commit(),
            convergence_busy: self.engine.is_busy(),
        }
    }

    fn phase(&self) -> Phase {
        Phase::observe(self.observation())
    }

    fn committed_view(&self) -> CommittedView {
        let mut view = project(self.phase(), self.diag.status_error());
        // SIGTERM without the disable file stays Inactive on the wire and STOPPED in module.prop.
        if !self.layout.disabled() && view.state == State::Disabled {
            view.state = State::Inactive;
        }
        view
    }

    fn traffic(&self) -> Traffic {
        let dataplane = self.dataplane.status();
        Traffic::of(
            self.committed_view().state,
            dataplane.in_force || self.withdraw_pending(),
            dataplane.selected.max(u32::from(self.withdraw_pending())),
            &dataplane.uplinks,
        )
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
                if self.shutdown.is_shutting_down() {
                    if !self.shutdown.is_expired() {
                        self.debounce_timer
                            .arm(SHUTDOWN_WITHDRAW_RETRY.min(self.shutdown.remaining()));
                    }
                } else {
                    self.debounce_timer.arm(DEBOUNCE);
                }
                return;
            }
        }
        match self.dataplane.withdraw() {
            Ok(()) => {
                self.diag.dataplane_error = None;
                self.disable_swept = true;
                self.ever_armed = false;
            }
            Err(error) => {
                self.record_dataplane_error(context, error);
                if self.shutdown.is_shutting_down() {
                    if !self.shutdown.is_expired() {
                        self.debounce_timer
                            .arm(SHUTDOWN_WITHDRAW_RETRY.min(self.shutdown.remaining()));
                    }
                } else {
                    // Retry directly via debounce even in Disabled/Stopping/Paused.
                    self.debounce_timer.arm(DEBOUNCE);
                }
            }
        }
    }

    fn apply_disable_teardown(&mut self) {
        if self.dataplane.status().in_force || self.withdraw_pending() || !self.disable_swept {
            self.withdraw_policy("data-plane teardown");
        }
        if !self.withdraw_pending() {
            self.ever_armed = false;
        }
        self.ssid
            .clear_pause_for_disable(&self.poller, &mut self.logger);
        self.complete_waiting_controls_with_error(
            true,
            "subscription_fetch_failed:disabled",
            "subscription refresh was cancelled because Flux was disabled",
        );
        self.subscription.reset_on_disable();
        self.engine
            .cancel_work(&self.poller, &mut |m| self.logger.log(m));
        self.dirty.mark_disable_reset();
        self.cancel_backoff();
        if self.engine.is_idle() {
            self.diag.clear_on_disable(self.withdraw_pending());
        }
    }

    fn apply_ssid_pause_teardown(&mut self) {
        if self.dataplane.status().in_force || self.withdraw_pending() {
            self.withdraw_policy("data-plane teardown");
        }
        if !self.withdraw_pending() {
            self.ever_armed = false;
        }
        self.subscription.state.fetch_queued = false;
        self.engine
            .cancel_work(&self.poller, &mut |m| self.logger.log(m));
        self.dirty.clear_for_ssid_pause();
        self.cancel_backoff();
    }

    fn request_shutdown(&mut self, why: &str) {
        if self.shutdown.begin(SHUTDOWN_DRAIN_BUDGET) {
            self.logger.log(&format!("shutting down ({why})"));
        }
        self.subscription.disarm_timer();
        if self.dataplane.status().in_force || self.withdraw_pending() {
            self.withdraw_policy("cannot take the policy out of the kernel during shutdown");
        }
        if !self.withdraw_pending() {
            self.ever_armed = false;
        }
        self.cancel_backoff();
        self.engine
            .cancel_work(&self.poller, &mut |m| self.logger.log(m));
        if self.withdraw_pending() && !self.shutdown.is_expired() {
            self.debounce_timer
                .arm(SHUTDOWN_WITHDRAW_RETRY.min(self.shutdown.remaining()));
        } else if !self.engine.is_idle() && !self.shutdown.is_expired() {
            // Guarantees wakeup at the shutdown drain deadline even if the
            // engine survives `SIGKILL` (`StopConfirmationFailed`).
            self.debounce_timer.arm(self.shutdown.remaining());
        }
    }

    fn finish_shutdown(&mut self) {
        let _ = fs::remove_file(self.layout.control_socket());
        self.logger.log("exited");
    }

    // --------------------------------------------------------- event handlers

    fn handle_signals(&mut self) {
        for signo in self.signals.drain() {
            match signo {
                libc::SIGHUP => {
                    self.logger.log("SIGHUP: reload");
                    if !self.layout.disabled() && !self.shutdown.is_shutting_down() {
                        self.dirty.reload = true;
                        self.dirty.policy_retry_available = true;
                        self.reconcile("SIGHUP");
                    }
                }
                libc::SIGTERM | libc::SIGINT => {
                    self.request_shutdown("signal");
                    if self.engine.is_idle() && !self.withdraw_pending() {
                        self.complete_stopping_controls(true);
                    }
                }
                _ => {}
            }
        }
    }

    fn handle_inotify(&mut self) {
        let actions = match self.watches.drain() {
            Ok(actions) => actions,
            Err(error) => {
                self.logger.log(&format!(
                    "inotify read failed: {error}; treating as overflow"
                ));
                vec![WatchAction::Overflow]
            }
        };
        let mut switch_changed = false;
        let mut policy_changed = false;
        let mut engine_config_changed = false;
        let mut rebuild = false;
        for action in actions {
            match action {
                WatchAction::Switch => switch_changed = true,
                WatchAction::Config => {
                    policy_changed = true;
                    engine_config_changed = true;
                }
                WatchAction::Policy => policy_changed = true,
                WatchAction::Rebuild | WatchAction::Overflow => {
                    rebuild = true;
                    policy_changed = true;
                    engine_config_changed = true;
                }
            }
        }
        if rebuild {
            if let Err(error) = self.watches.rebuild(&self.layout) {
                self.logger.log(&format!("inotify rebuild failed: {error}"));
            }
        }
        if switch_changed
            || (rebuild && (self.layout.disabled() || self.phase() == Phase::Disabled))
        {
            self.reconcile("disable-file change");
            if !self.engine.is_busy() {
                self.complete_convergence_controls();
            }
        }
        if policy_changed || engine_config_changed {
            self.dirty.policy |= policy_changed;
            self.dirty.engine_config |= engine_config_changed;
            if policy_changed {
                self.dirty.policy_retry_available = true;
            }
            if !self.shutdown.is_shutting_down() {
                self.debounce_timer.arm(DEBOUNCE);
            }
        }
    }

    fn handle_debounce(&mut self) {
        self.debounce_timer.drain();
        if self.shutdown.is_shutting_down() {
            if self.withdraw_pending() {
                self.withdraw_policy("retry pending data-plane teardown during shutdown");
            }
            if self.engine.is_idle() && !self.withdraw_pending() {
                self.complete_stopping_controls(true);
            } else if self.shutdown.is_expired() {
                self.complete_stopping_controls(false);
            } else if self.withdraw_pending() {
                self.debounce_timer
                    .arm(SHUTDOWN_WITHDRAW_RETRY.min(self.shutdown.remaining()));
            } else {
                self.debounce_timer.arm(self.shutdown.remaining());
            }
            return;
        }
        let route_changed = std::mem::take(&mut self.dirty.route);
        let ran_reconcile = self.dirty.has_reconcile_work(self.ssid.wifi_changed());
        if ran_reconcile {
            self.reconcile("debounced filesystem/Wi-Fi change");
            if !self.engine.is_busy() {
                self.complete_convergence_controls();
            }
        }
        if !ran_reconcile && self.withdraw_pending() && self.desired_mode().withdraws_policy() {
            self.withdraw_policy("retry pending data-plane teardown");
            if !self.withdraw_pending() {
                if self.layout.disabled() && self.engine.is_idle() {
                    self.diag.clear_on_disable(false);
                }
                if !self.engine.is_busy() {
                    self.complete_convergence_controls();
                }
            }
        } else if ran_reconcile && self.withdraw_pending() && self.desired_mode().withdraws_policy()
        {
            // Ensure pending teardown keeps retrying even if `reconcile` returned
            // early (e.g. while `is_stopping_to_idle` or on state-root error).
            self.debounce_timer.arm(DEBOUNCE);
        }
        if route_changed
            && self
                .subscription
                .should_retry_on_route(&mut self.dataplane, &mut self.logger)
        {
            self.start_scheduled_subscription_fetch("default route recovered");
        }
    }

    fn handle_backoff(&mut self) {
        self.backoff_timer.drain();
        self.backoff_until = None;
        self.reconcile("backoff retry");
        if !self.engine.is_busy() {
            self.complete_convergence_controls();
        }
    }

    fn handle_rtnetlink(&mut self) {
        let was_withdraw_pending = self.withdraw_pending();
        match self.dataplane.on_network_event() {
            Ok(false) => {}
            Ok(true) if was_withdraw_pending && !self.withdraw_pending() => {
                self.diag.dataplane_error = None;
                self.disable_swept = true;
                self.ever_armed = false;
                if self.layout.disabled() && self.engine.is_idle() {
                    self.diag.clear_on_disable(false);
                }
                if self.shutdown.is_shutting_down() && self.engine.is_idle() {
                    self.complete_stopping_controls(true);
                } else if !self.engine.is_busy() {
                    self.complete_convergence_controls();
                }
            }
            Ok(true) if self.diag.dataplane_error.is_some() => {
                self.dirty.route = true;
                self.dirty.policy_retry_available = true;
                self.queue_policy_retry();
            }
            Ok(true) => {
                self.dirty.route = true;
                if !self.shutdown.is_shutting_down() {
                    self.debounce_timer.arm(DEBOUNCE);
                }
            }
            Err(error) => {
                self.record_dataplane_error("network sync", error);
                self.dirty.route = true;
                self.dirty.policy_retry_available = true;
                self.queue_policy_retry();
            }
        }
    }

    // --------------------------------------------------------------- controls

    fn handle_control_accept(&mut self) {
        let ready = self.controls.accept_ready(&self.poller, &mut self.logger);
        for (token, request) in ready {
            let outcome = self.dispatch_request(request);
            if self
                .controls
                .reply(token, outcome, &self.poller, &mut self.logger)
            {
                self.request_shutdown("stop request");
            }
        }
    }

    fn handle_control_conn(&mut self, token: u64, events: u32) {
        match self.controls.on_event(token, events, &mut self.logger) {
            ControlEvent::None => {}
            ControlEvent::StopCompleted => self.request_shutdown("stop request"),
            ControlEvent::Request { token, request } => {
                let outcome = self.dispatch_request(request);
                if self
                    .controls
                    .reply(token, outcome, &self.poller, &mut self.logger)
                {
                    self.request_shutdown("stop request");
                }
            }
        }
    }

    fn expire_controls(&mut self) {
        let base = if self.controls.has_waiting_peers() {
            let ok = if self.layout.disabled() {
                !self.withdraw_pending()
            } else {
                self.diag.overall_ok()
            };
            Some(self.build_status(ok))
        } else {
            None
        };
        self.controls
            .expire_timeouts(&self.poller, &mut self.logger, |kind| {
                let mut response = base
                    .as_ref()
                    .expect("waiting peer implies status snapshot")
                    .clone();
                match kind {
                    TimeoutKind::Converging => {}
                    TimeoutKind::Subscribing => {
                        response.ok = false;
                        response
                            .warnings
                            .push("subscription refresh is still in progress".to_string());
                        if response.last_error.is_none() {
                            response.last_error =
                                Some("subscription_refresh_in_progress".to_string());
                        }
                    }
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
        let ok = if self.layout.disabled() {
            !self.withdraw_pending()
        } else {
            self.diag.overall_ok()
                && (!self.desired_mode().withdraws_policy() || !self.withdraw_pending())
        };
        let complete_conv = self.controls.has_converging_peers()
            && !self.engine.is_busy()
            && (!self.desired_mode().withdraws_policy() || !self.withdraw_pending());
        let complete_sub = self.controls.has_subscribing_peers()
            && !self.subscription.is_busy()
            && !self.engine.is_busy()
            && (!self.subscription.has_pending() || !ok || self.ssid.is_paused());
        if !complete_conv && !complete_sub {
            return;
        }
        let response = self.build_status(ok);
        if complete_conv {
            self.controls
                .complete_waiting(false, &self.poller, &mut self.logger, || response.clone());
        }
        if complete_sub {
            self.controls
                .complete_waiting(true, &self.poller, &mut self.logger, || response.clone());
        }
    }

    fn complete_stopping_controls(&mut self, ok: bool) {
        if !self.controls.has_stopping_peers() {
            return;
        }
        let response = self.build_status(ok);
        self.controls
            .complete_stopping(&self.poller, &mut self.logger, || response.clone());
    }

    fn complete_waiting_controls_with_error(
        &mut self,
        subscription: bool,
        token: &str,
        warning: &str,
    ) {
        let has_peers = if subscription {
            self.controls.has_subscribing_peers()
        } else {
            self.controls.has_converging_peers()
        };
        if !has_peers {
            return;
        }
        let mut response = self.build_status(false);
        response.last_error = Some(token.to_string());
        response.warnings.push(warning.to_string());
        self.controls
            .complete_waiting(subscription, &self.poller, &mut self.logger, || {
                response.clone()
            });
    }

    fn check_response(&mut self) -> Response {
        let report = checks::quick_check(&self.layout, &self.spec);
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
        if self.controls.can_park_waiting() {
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
                    self.logger.log(&format!("enable failed: {e}"));
                } else {
                    self.reconcile("enable");
                }
                if result.is_ok() && self.engine.is_busy() {
                    return self.park_or_busy(DispatchOutcome::WaitConverge);
                }
                let ok = result.is_ok() && self.diag.overall_ok();
                let mut response = self.build_status(ok);
                if let Err(e) = result {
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
                    self.logger.log(&format!("disable failed: {e}"));
                } else {
                    self.reconcile("disable");
                }
                if result.is_ok() && (self.engine.is_busy() || self.withdraw_pending()) {
                    return self.park_or_busy(DispatchOutcome::WaitConverge);
                }
                let ok = result.is_ok() && !self.withdraw_pending();
                let mut response = self.build_status(ok);
                if let Err(e) = result {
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
                self.dirty.reload = true;
                self.dirty.policy_retry_available = true;
                self.reconcile("reload");
                if self.engine.is_busy() {
                    return self.park_or_busy(DispatchOutcome::WaitConverge);
                }
                DispatchOutcome::Reply {
                    response: Box::new(self.build_status(self.diag.overall_ok())),
                    stop_after: false,
                }
            }
            Request::Subscribe => match self.start_manual_subscription_fetch() {
                Ok(()) if self.subscription.is_busy() || self.engine.is_busy() => {
                    self.park_or_busy(DispatchOutcome::WaitSubscribe)
                }
                Ok(()) => DispatchOutcome::Reply {
                    response: Box::new(self.build_status(self.diag.overall_ok())),
                    stop_after: false,
                },
                Err((token, detail)) => {
                    let mut response = self.build_status(false);
                    response.last_error = Some(token);
                    if let Some(detail) = detail {
                        response.warnings.push(detail);
                    }
                    DispatchOutcome::Reply {
                        response: Box::new(response),
                        stop_after: false,
                    }
                }
            },
            Request::Stop => {
                self.request_shutdown("stop request");
                if !self.engine.is_idle() || self.withdraw_pending() {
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
                self.diag.engine_error = Some((
                    format!("engine_exited:{exit}"),
                    (!output_head.is_empty()).then_some(output_head),
                ));
                if ran_for >= BACKOFF_RESET_AFTER {
                    self.crash_count = 0;
                }
                if during_check {
                    self.logger
                        .log("current engine exited while its replacement was being checked");
                } else if self.desired_mode() == DesiredMode::Run {
                    // C15: the policy stays in force while the engine restarts.
                    self.schedule_engine_restart_backoff();
                } else {
                    self.reconcile("engine exited");
                    if self.shutdown.is_shutting_down()
                        && self.engine.is_idle()
                        && !self.withdraw_pending()
                    {
                        self.complete_stopping_controls(true);
                    } else if !self.engine.is_busy() {
                        self.complete_convergence_controls();
                    }
                }
            }
            EngineEvent::TransactionFailed {
                error,
                recovery_error,
                retryable,
            } => {
                let mut detail = error.detail();
                if let Some(recovery_error) = recovery_error {
                    let note = format!("recovery also failed: {}", recovery_error.token());
                    detail = Some(match detail {
                        Some(existing) => format!("{existing}; {note}"),
                        None => note,
                    });
                }
                self.diag.engine_error = Some((error.token(), detail));
                if self.engine.is_idle() && self.desired_mode() == DesiredMode::Run && retryable {
                    let wait =
                        BACKOFF_STEPS[(self.crash_count as usize).min(BACKOFF_STEPS.len() - 1)];
                    self.crash_count += 1;
                    self.logger.log(&format!("retry in {wait}s"));
                    self.schedule_backoff(wait);
                }
                self.resume_queued_subscription_work();
                self.run_queued_convergence();
                if !self.engine.is_busy() {
                    self.complete_convergence_controls();
                }
            }
            EngineEvent::StopConfirmationFailed => {
                self.diag.engine_error = Some((
                    "engine_stop_failed".to_string(),
                    Some(
                        "engine survived SIGKILL confirmation window; no replacement was started"
                            .to_string(),
                    ),
                ));
                if self.shutdown.is_shutting_down() {
                    self.complete_stopping_controls(false);
                    // Ensure the event loop wakes at the shutdown drain deadline
                    // rather than hanging forever with an unkillable child.
                    self.debounce_timer.arm(self.shutdown.remaining());
                } else {
                    self.resume_queued_subscription_work();
                    self.complete_convergence_controls();
                    self.schedule_backoff(1);
                }
            }
            EngineEvent::Stopped => {
                if self.shutdown.is_shutting_down() {
                    if self.withdraw_pending() && !self.shutdown.is_expired() {
                        self.withdraw_policy("retry pending data-plane teardown on engine stop");
                    }
                    if !self.withdraw_pending() || self.shutdown.is_expired() {
                        self.complete_stopping_controls(!self.withdraw_pending());
                    }
                } else {
                    self.reconcile("engine stopped");
                    if !self.engine.is_busy() {
                        self.complete_convergence_controls();
                    }
                }
            }
        }
    }

    /// Decision 1A cold-start arming point: `sing-box check -c` just passed,
    /// so enforce the data-plane policy BEFORE spawning `sing-box run`.
    fn arm_and_launch_checked(&mut self) {
        if self.desired_mode().withdraws_policy() || self.diag.policy_error.is_some() {
            self.engine.abort_checked();
            if !self.engine.is_busy() {
                self.complete_convergence_controls();
            }
            return;
        }
        let Some(desired) = self
            .current_policy
            .as_ref()
            .map(|policy| policy.desired.clone())
        else {
            self.engine.abort_checked();
            self.complete_convergence_controls();
            return;
        };
        if !self.enforce_policy(&desired) || !self.dataplane.status().armed {
            self.engine.abort_checked();
            self.resume_queued_subscription_work();
            self.complete_convergence_controls();
            return;
        }
        let ev = self
            .engine
            .launch_checked(&self.spec, &self.poller, &mut |m| self.logger.log(m));
        self.handle_engine_event(ev);
    }

    fn enforce_policy(&mut self, desired: &crate::dataplane::Policy) -> bool {
        self.disable_swept = false;
        let result = self.dataplane.enforce(desired);
        // Preserve Wave 1's foreign-event handoff whenever mid-burst echo
        // draining observed a foreign RTNL notification.
        if self.dataplane.take_pending_foreign_event() {
            self.dirty.route = true;
            if !self.shutdown.is_shutting_down() {
                self.debounce_timer.arm(DEBOUNCE);
            }
        }
        match result {
            Ok(()) => {
                self.ever_armed = true;
                self.dirty.policy_retry_available = true;
                self.diag.dataplane_error = None;
                true
            }
            Err(error) => {
                if self.dataplane.status().in_force {
                    self.ever_armed = true;
                }
                self.queue_policy_retry();
                self.record_dataplane_error("putting the policy in force", error);
                false
            }
        }
    }

    fn register_engine(&mut self) {
        let Some(child) = self.engine.child() else {
            return;
        };
        if !self.engine.awaiting_commit() && child.registered {
            return;
        }
        let child_pid = child.pid;
        let child_pidfd = child.pidfd.as_raw_fd();
        let expectations = self.spec.expectations(&child.params);
        let listeners_result = match self.engine.take_listeners() {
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
        // §9.4 hot switch is sequential (old sing-box exits before the new one
        // spawns so `cache/sing-box.db` never contends), so `register_listeners`
        // delegates to `replace_listeners(&listeners, None)`.
        let result =
            listeners_result.and_then(|listeners| self.dataplane.register_listeners(&listeners));
        match result {
            Ok(()) => {
                self.engine.mark_registered();
                self.finish_activation();
            }
            Err(error) => {
                let rollback_broken = error.code == "listener_rollback_failed";
                let engine_error = EngineError::Io(io::Error::other(format!(
                    "listener registration failed: {error}"
                )));
                self.record_dataplane_error("listener registration", error);
                if rollback_broken {
                    self.engine.mark_unregistered();
                }
                if let Some(ev) =
                    self.engine
                        .fail_activation(engine_error, &self.poller, &mut |m| self.logger.log(m))
                {
                    self.handle_engine_event(ev);
                } else {
                    self.queue_policy_retry();
                }
            }
        }
    }

    fn finish_activation(&mut self) {
        if let Some(pending_raw) = self.engine.take_pending_sub_for_commit() {
            if !self.commit_subscription_raw(pending_raw) {
                let error = EngineError::Io(io::Error::other(
                    "subscription cache could not be committed",
                ));
                if let Some(ev) = self
                    .engine
                    .fail_activation(error, &self.poller, &mut |m| self.logger.log(m))
                {
                    self.handle_engine_event(ev);
                }
                return;
            }
        }
        if !self.engine.has_child() {
            let error = crate::dataplane::DataplaneError {
                code: "engine_not_ready".to_string(),
                detail: "listeners were registered without a supervised engine child".to_string(),
            };
            self.record_dataplane_error("activation commit", error);
            return;
        }
        match self.engine.commit_activation(&mut |m| self.logger.log(m)) {
            Some(recovered_error) => self.diag.engine_error = Some(recovered_error),
            None => self.diag.engine_error = None,
        }
        self.refresh_config_warnings();
        self.resume_queued_subscription_work();
        self.run_queued_convergence();
        if !self.engine.is_busy() {
            self.complete_convergence_controls();
        }
    }

    // --------------------------------------------------- level-triggered reconcile

    fn adopt_policy_in_memory(&mut self, policy: PolicyCandidate) {
        self.logger.configure(policy.flux.log);
        self.current_policy = Some(policy);
        self.diag.policy_error = None;
        self.refresh_config_warnings();
    }

    fn reconcile(&mut self, reason: &str) {
        if self.shutdown.is_shutting_down() {
            self.request_shutdown(reason);
            return;
        }
        if self.layout.disabled() {
            self.apply_disable_teardown();
            return;
        }
        // If a previous disable/pause cancellation stop is still mid-exit,
        // wait for `EngineEvent::Stopped` before starting a new generation.
        if self.engine.is_stopping_to_idle() {
            return;
        }

        // Gate 1: initial network namespace (§3.9) and state root integrity.
        if self.foreign_netns {
            self.diag.capability_error = Some((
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
                    self.logger.log(&format!("state root repaired: {repair}"));
                }
            }
            Err(error) => {
                self.logger.log(&format!("state root unusable: {error}"));
                self.diag.capability_error = Some((error.token(), Some(error.to_string())));
                return;
            }
        }

        // Gate 2: engine binary exists and passes dynamic page-size ELF check (Decision 6A).
        let engine_binary_ready = match checks::check_engine_binary(&self.spec.binary) {
            Ok(()) => {
                self.diag.capability_error = None;
                true
            }
            Err((token, detail)) => {
                self.logger
                    .log(&format!("engine binary check failed: {token} ({detail})"));
                self.diag.capability_error = Some((token, Some(detail)));
                false
            }
        };

        let engine_busy = self.engine.is_busy();
        let want_policy = self.current_policy.is_none() || self.dirty.reload || self.dirty.policy;
        let retry_ssid_setup = self.dirty.policy || self.dirty.reload;
        let ssid_only_change = self.ssid.wifi_changed() && !self.dirty.has_queued_convergence();
        let was_active =
            self.steering() && !self.engine.awaiting_commit() && !self.ssid.is_paused();

        // Gate 3: policy config + multi-user app range resolution (Decisions 2A & 4A).
        let mut candidate_policy = if want_policy {
            match converge::read_policy_config(&self.layout, &mut self.packages) {
                Ok(candidate) => Some(candidate),
                Err((token, detail)) => {
                    self.logger
                        .log(&format!("policy candidate rejected: {token}"));
                    self.diag.policy_error = Some((token, detail));
                    None
                }
            }
        } else {
            None
        };
        self.dirty.policy = false;

        converge::guard_policy_against_active_engine(
            &mut candidate_policy,
            self.engine.current_user(),
            &mut self.diag,
            &mut |m| self.logger.log(m),
        );

        // Conditional `[ssid]` evaluation (§29.5) before subscription fetch/engine work.
        let was_ssid_paused = self.ssid.is_paused();
        let ssid_policy =
            converge::current_ssid_policy(candidate_policy.as_ref(), self.current_policy.as_ref());
        if self
            .ssid
            .needs_evaluation(ssid_policy.as_ref(), retry_ssid_setup)
        {
            let (_, follow_up) = self.ssid.evaluate(
                &self.poller,
                TOK_NL80211,
                ssid_policy.as_ref(),
                retry_ssid_setup,
                &mut self.logger,
            );
            if follow_up {
                self.debounce_timer.arm(DEBOUNCE);
            }
        }
        if self.desired_mode() == DesiredMode::SsidPaused {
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
        if was_ssid_paused && !self.ssid.is_paused() && candidate_policy.is_none() {
            // Resumed from `[ssid]` pause: refresh packages/policy before arming.
            match converge::read_policy_config(&self.layout, &mut self.packages) {
                Ok(candidate) => candidate_policy = Some(candidate),
                Err((token, detail)) => {
                    self.logger
                        .log(&format!("policy candidate rejected: {token}"));
                    self.diag.policy_error = Some((token, detail));
                }
            }
            self.dirty.reload = true;
            self.dirty.engine_config = true;
        }
        if ssid_only_change && was_active && !engine_busy {
            return;
        }

        let need_start = !engine_busy && !self.engine.has_child();
        let want_engine = engine_binary_ready
            && !engine_busy
            && (need_start || self.dirty.reload || self.dirty.engine_config);

        let subscription_url_changed = candidate_policy.as_ref().is_some_and(|candidate| {
            self.current_policy.as_ref().is_some_and(|current| {
                !current
                    .flux
                    .nodes
                    .remote_sources()
                    .eq(candidate.flux.nodes.remote_sources())
            })
        });
        let engine_flux = candidate_policy
            .as_ref()
            .map(|policy| policy.flux.clone())
            .or_else(|| {
                self.current_policy
                    .as_ref()
                    .map(|policy| policy.flux.clone())
            });

        // Gate 4: schedule bootstrap subscription fetch BEFORE Decision 1A gate
        // so fresh installs with remote URLs stay Direct while downloading.
        // `checks::compile_engine_candidate` performs the single canonical
        // FakeIP/bypass validation against `engine_flux`.
        let fallback_uids = self.subscription_fallback_uids();
        let candidate_generated = if want_engine {
            match engine_flux.as_ref() {
                Some(flux) => {
                    if let Err((token, detail)) = self.subscription.ensure_schedule(
                        &self.layout,
                        &flux.nodes,
                        self.subscription_active(),
                        engine_busy,
                        &fallback_uids,
                        &mut self.dataplane,
                        &mut self.logger,
                    ) {
                        self.diag.subscription_error = Some((token, detail));
                    }
                    match converge::compile_engine_config(
                        &self.layout,
                        flux,
                        self.subscription.pending_raw(),
                        &mut self.diag,
                    ) {
                        Ok(generated) => {
                            self.diag.clear_engine_compile_errors();
                            Some(generated)
                        }
                        Err((token, detail)) if token == "subscription_cache_missing" => {
                            if self.diag.subscription_error.is_none() {
                                self.diag.subscription_error = Some((token, detail));
                            }
                            self.logger
                                .log("engine generation is waiting for a source response");
                            None
                        }
                        Err((token, detail)) if token == "fakeip_bypass_overlap" => {
                            self.logger
                                .log(&format!("engine candidate rejected: {token}"));
                            if self.engine.current_user().is_none() && candidate_policy.is_some() {
                                self.diag.policy_error = Some((token.clone(), detail.clone()));
                                candidate_policy = None;
                            }
                            self.diag.engine_error = Some((token, detail));
                            None
                        }
                        Err((token, detail)) => {
                            self.logger
                                .log(&format!("engine candidate rejected: {token}"));
                            if token.starts_with("subscription_") {
                                self.diag.subscription_error = Some((token, detail));
                            } else {
                                self.diag.engine_error = Some((token, detail));
                            }
                            None
                        }
                    }
                }
                None => {
                    self.diag.engine_error = Some((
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
            if engine_binary_ready {
                self.configure_subscription(subscription_url_changed);
            } else {
                self.subscription.disarm_timer();
            }
        }
        let Some(desired) = self
            .current_policy
            .as_ref()
            .map(|policy| policy.desired.clone())
        else {
            if self.dataplane.status().in_force || self.withdraw_pending() {
                self.withdraw_policy("data-plane teardown");
            }
            if !self.withdraw_pending() {
                self.ever_armed = false;
            }
            self.dirty.clear_engine_triggers();
            return;
        };
        if engine_binary_ready && !self.subscription.has_schedule() {
            self.configure_subscription(false);
        } else if !engine_binary_ready {
            self.subscription.disarm_timer();
        }

        // Gate 5 + Decision 1A ArmGate boundary.
        let engine_candidate_ready = candidate_generated.is_some() || self.engine.has_child();
        let policy_valid = self.diag.policy_error.is_none();
        let dataplane_capable =
            if !self.ever_armed && engine_binary_ready && policy_valid && engine_candidate_ready {
                match self.dataplane.ensure_capable() {
                    Ok(warnings) => {
                        self.diag.probe_warnings = warnings;
                        self.diag.dataplane_error = None;
                        true
                    }
                    Err(error) => {
                        self.record_dataplane_error("data-plane capability probe", error);
                        false
                    }
                }
            } else {
                self.ever_armed
            };

        let gate = ArmGate {
            ever_armed: self.ever_armed,
            in_init_netns: !self.foreign_netns,
            policy_valid,
            engine_binary_ready,
            engine_candidate_ready,
            dataplane_capable,
        };
        let mut defer_cold_arm_until_checked = false;
        match gate.decide() {
            ArmDecision::StayDirect => {
                if want_engine && candidate_generated.is_none() {
                    self.subscription.clear_pending();
                }
                if !engine_busy {
                    self.dirty.clear_engine_triggers();
                }
                return;
            }
            ArmDecision::HoldExistingPolicy => {}
            ArmDecision::EnforcePolicy => {
                // On cold start (`!self.ever_armed`), verify `sing-box check -c`
                // BEFORE arming C15 (`docs/spec/failures.md`).
                if !self.ever_armed && candidate_generated.is_some() && !self.engine.has_child() {
                    defer_cold_arm_until_checked = true;
                } else if adopted || !self.dataplane.status().in_force {
                    self.enforce_policy(&desired);
                }
            }
        }

        if want_engine && candidate_generated.is_none() {
            self.subscription.clear_pending();
        }
        if !engine_binary_ready {
            return;
        }
        if !defer_cold_arm_until_checked
            && !self.dataplane.status().armed
            && !self.engine.has_child()
            && !engine_busy
        {
            return;
        }
        if engine_busy {
            self.logger.log(&format!(
                "{reason}: engine transaction already in progress; queued"
            ));
            return;
        }

        self.dirty.clear_engine_triggers();
        let need_switch = candidate_generated
            .as_ref()
            .is_some_and(|generated| self.engine.needs_switch(&generated.value));
        if !need_start && !need_switch {
            if let Some(generated) = candidate_generated {
                self.engine.set_current_empty_groups(generated.empty_groups);
                self.refresh_config_warnings();
                let committed = match self.subscription.take_pending() {
                    Some(raw) => self.commit_subscription_raw(raw),
                    None => true,
                };
                if committed && self.diag.overall_ok() {
                    self.diag.engine_error = None;
                }
            } else {
                self.subscription.clear_pending();
            }
            self.register_engine();
            return;
        }
        let Some(generated) = candidate_generated else {
            return;
        };

        let generation = self.engine.generations.allocate();
        let pending_sub = self
            .current_policy
            .as_ref()
            .and_then(|policy| self.subscription.take_pending_for(&policy.flux.nodes));
        self.cancel_backoff();
        self.logger.log(&format!(
            "generation {generation}: transaction start ({reason})"
        ));
        let ev = self.engine.start_generation(
            &self.layout,
            &self.spec,
            &self.poller,
            generated.value,
            generated.empty_groups,
            generation,
            defer_cold_arm_until_checked,
            pending_sub,
            &mut |m| self.logger.log(m),
        );
        self.handle_engine_event(ev);
    }

    // --------------------------------------------------------- subscriptions

    fn start_manual_subscription_fetch(&mut self) -> Result<(), (String, Option<String>)> {
        if self.layout.disabled() {
            return Err((
                "subscription_fetch_failed:disabled".to_string(),
                Some("subscription refresh is unavailable while Flux is disabled".to_string()),
            ));
        }
        let flux = crate::configuration::load(&self.layout)?;
        let fallback_uids = self.subscription_fallback_uids();
        self.subscription.start_fetch(
            &flux.nodes,
            false,
            self.engine.is_busy(),
            &fallback_uids,
            "manual refresh",
            &mut self.dataplane,
            &mut self.logger,
        )
    }

    fn start_scheduled_subscription_fetch(&mut self, reason: &str) {
        let config = self
            .current_policy
            .as_ref()
            .map(|policy| policy.flux.nodes.clone())
            .or_else(|| {
                crate::configuration::load(&self.layout)
                    .ok()
                    .map(|flux| flux.nodes)
            });
        let Some(config) = config else {
            return;
        };
        if config.remote_sources().next().is_none() {
            return;
        }
        let fallback_uids = self.subscription_fallback_uids();
        if let Err((token, detail)) = self.subscription.start_fetch(
            &config,
            self.layout.disabled(),
            self.engine.is_busy(),
            &fallback_uids,
            reason,
            &mut self.dataplane,
            &mut self.logger,
        ) {
            self.diag.subscription_error = Some((token, detail));
            self.complete_convergence_controls();
        }
    }

    fn handle_subscription_result(&mut self) {
        let authority = crate::configuration::load(&self.layout);
        let fallback_uids = self.subscription_fallback_uids();
        match self.subscription.on_worker_result(
            &self.layout,
            authority,
            self.subscription_active(),
            self.engine.is_busy(),
            &fallback_uids,
            &mut self.dataplane,
            &mut self.logger,
        ) {
            FetchCompletion::Ignored => {}
            FetchCompletion::Stale => self.complete_convergence_controls(),
            FetchCompletion::AuthorityError { token, detail } => {
                self.diag.subscription_error = Some((token, detail));
                self.complete_convergence_controls();
            }
            FetchCompletion::DiscardedDisabled => {
                self.complete_waiting_controls_with_error(
                    true,
                    "subscription_fetch_failed:disabled",
                    "subscription refresh was discarded because remote acquisition is disabled",
                );
            }
            FetchCompletion::Processed {
                error,
                needs_converge,
            } => {
                self.diag.subscription_error = error;
                if !needs_converge {
                    self.resume_queued_subscription_work();
                    self.complete_convergence_controls();
                    return;
                }
                self.dirty.policy = true;
                self.dirty.policy_retry_available = true;
                self.dirty.engine_config = true;
                self.reconcile("subscription refresh");
                if !self.engine.is_busy() {
                    self.complete_convergence_controls();
                }
            }
        }
    }

    fn configure_subscription(&mut self, sources_changed: bool) {
        let Some(config) = self
            .current_policy
            .as_ref()
            .map(|policy| policy.flux.nodes.clone())
        else {
            return;
        };
        let fallback_uids = self.subscription_fallback_uids();
        let outcome = self.subscription.configure(
            &self.layout,
            &config,
            sources_changed,
            self.subscription_active(),
            self.engine.is_busy(),
            &fallback_uids,
            &mut self.dataplane,
            &mut self.logger,
        );
        if let Some(error) = outcome.error {
            self.diag.subscription_error = Some(error);
        }
        if outcome.cleared_remote_sources {
            self.diag.subscription_error = None;
            self.complete_waiting_controls_with_error(
                true,
                "subscription_fetch_failed:disabled",
                "nodes.sources has no remote subscription",
            );
        }
    }

    fn resume_queued_subscription_work(&mut self) {
        if self.engine.is_busy() {
            return;
        }
        if self.subscription.state.reconfigure_queued {
            self.subscription.state.reconfigure_queued = false;
            self.subscription.state.fetch_queued = false;
            self.dirty.engine_config = true;
            self.configure_subscription(true);
            return;
        }
        if self.subscription.state.fetch_queued {
            self.subscription.state.fetch_queued = false;
            if let Err((token, detail)) = self.start_manual_subscription_fetch() {
                self.diag.subscription_error = Some((token, detail));
            }
        }
    }

    fn commit_subscription_raw(&mut self, raw: BTreeMap<RemoteSource, Vec<u8>>) -> bool {
        let Some(policy) = self.current_policy.as_ref() else {
            return true;
        };
        match self
            .subscription
            .commit_raw(&self.layout, &policy.flux.nodes, raw, &mut self.logger)
        {
            Ok(_) => true,
            Err((token, detail)) => {
                self.diag.subscription_error = Some((token, Some(detail)));
                false
            }
        }
    }

    fn run_queued_convergence(&mut self) {
        if self.desired_mode() == DesiredMode::Run && self.dirty.has_queued_convergence() {
            self.reconcile("queued change");
        }
    }

    // --------------------------------------------------- helpers & projections

    fn refresh_config_warnings(&mut self) {
        converge::refresh_config_warnings(
            &mut self.diag,
            self.current_policy.as_ref(),
            self.engine.current_user(),
            self.engine.current_empty_groups(),
        );
    }

    fn record_dataplane_error(&mut self, operation: &str, error: crate::dataplane::DataplaneError) {
        self.logger.log(&format!("{operation} failed: {error}"));
        self.diag.dataplane_error = Some((error.code, Some(error.detail)));
    }

    fn queue_policy_retry(&mut self) {
        if !self.dirty.policy_retry_available || self.shutdown.is_shutting_down() {
            return;
        }
        self.dirty.policy_retry_available = false;
        self.dirty.policy = true;
        self.debounce_timer.arm(DEBOUNCE);
    }

    fn schedule_engine_restart_backoff(&mut self) {
        let wait = BACKOFF_STEPS[(self.crash_count as usize).min(BACKOFF_STEPS.len() - 1)];
        self.crash_count += 1;
        self.logger
            .log(&format!("restart in {wait}s (crash {})", self.crash_count));
        self.schedule_backoff(wait);
    }

    fn schedule_backoff(&mut self, seconds: u64) {
        let delay = Duration::from_secs(seconds);
        self.backoff_until = Some(Instant::now() + delay);
        self.backoff_timer.arm(delay);
    }

    fn cancel_backoff(&mut self) {
        self.backoff_until = None;
        self.backoff_timer.disarm();
    }

    fn backoff_seconds(&self) -> u64 {
        let Some(deadline) = self.backoff_until else {
            return 0;
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        remaining
            .as_secs()
            .saturating_add(u64::from(remaining.subsec_nanos() != 0))
    }

    fn sync_module_prop(&mut self) {
        let status = status_view::module_prop_line(
            self.committed_view(),
            self.traffic(),
            self.withdraw_pending(),
            &self.diag,
            &self.engine,
            self.current_policy.as_ref(),
        );
        status_view::sync_module_prop(&self.layout, &mut self.module_prop_status, status);
    }

    fn build_status(&mut self, ok: bool) -> Response {
        let view = self.committed_view();
        let traffic = self.traffic();
        let backoff_seconds = self.backoff_seconds();
        let withdraw_pending = self.withdraw_pending();
        status_view::build_status(
            StatusInputs {
                layout: &self.layout,
                engine: &self.engine,
                dataplane: &self.dataplane,
                ssid: &self.ssid,
                diag: &self.diag,
                current_policy: self.current_policy.as_ref(),
                root_manager: &self.root_manager,
                view,
                traffic,
                backoff_seconds,
                withdraw_pending,
            },
            &mut self.private_dns,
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
        fn new(tag: &str, flux_toml: &str, template_json: &str) -> Self {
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
            fs::write(layout.template_json(), template_json).expect("template.json");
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
            while !self.reactor.engine.is_idle() {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for cancelled engine check to reach Idle"
                );
                let ev = self.reactor.engine.on_check_exit(
                    &self.reactor.spec,
                    &self.reactor.poller,
                    &mut |m| self.reactor.logger.log(m),
                );
                self.reactor.handle_engine_event(ev);
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    impl Drop for ReactorFixture {
        fn drop(&mut self) {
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
        assert!(is_retryable(&EngineError::NotReady { verified: 2 }));
        assert!(is_retryable(&EngineError::CheckTimedOut {
            output_head: String::new(),
        }));
        assert!(is_retryable(&EngineError::Exited {
            exit: "code=1".into(),
            output_head: String::new(),
        }));
        assert!(!is_retryable(&EngineError::BinaryMissing("x".into())));
        assert!(!is_retryable(&EngineError::CheckFailed {
            exit: "code=1".into(),
            output_head: String::new(),
        }));
    }

    #[test]
    fn adding_current_wifi_to_ssid_blacklist_while_active_stays_paused_after_engine_stop() {
        let mut fx = ReactorFixture::new(
            "ssid-add-blacklist",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n",
            r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#,
        );
        fx.reactor
            .ssid
            .set_simulated_ssids(vec![b"OfficeWiFi".to_vec()]);
        fx.reactor.reconcile("cold start");
        assert!(!fx.reactor.ssid.is_paused());
        assert!(fx.reactor.current_policy.is_some());

        // User edits `flux.toml` while active/checking to blacklist the current Wi-Fi.
        fs::write(
            fx.reactor.layout.flux_toml(),
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n\
             [ssid]\nmode = 'blacklist'\nlist = ['OfficeWiFi']\n",
        )
        .expect("update flux.toml");
        fx.reactor.dirty.policy = true;
        fx.reactor.dirty.engine_config = true;
        fx.reactor.reconcile("debounced filesystem/Wi-Fi change");
        assert!(
            fx.reactor.ssid.is_paused(),
            "must enter SsidPaused when adding current Wi-Fi to blacklist"
        );

        // Drain the cancelled check cleanly through `EngineEvent::Stopped`.
        fx.drain_engine_until_idle();
        assert!(
            fx.reactor.ssid.is_paused(),
            "Counterexample #1: EngineEvent::Stopped must NOT unpause and restart engine on blacklisted Wi-Fi"
        );
        assert_eq!(fx.reactor.desired_mode(), DesiredMode::SsidPaused);
        assert!(!fx.reactor.engine.is_busy());
        assert!(fx.reactor.engine.is_idle());
    }

    #[test]
    fn fixing_flux_toml_typo_while_ssid_paused_clears_policy_error() {
        let mut fx = ReactorFixture::new(
            "ssid-clear-policy-err",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n\
             [ssid]\nmode = 'blacklist'\nlist = ['OfficeWiFi']\n",
            r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#,
        );
        fx.reactor
            .ssid
            .set_simulated_ssids(vec![b"OfficeWiFi".to_vec()]);
        fx.reactor.reconcile("cold start");
        assert!(fx.reactor.ssid.is_paused());

        // Introduce a typo while paused -> sets `diag.policy_error`.
        fs::write(fx.reactor.layout.flux_toml(), "not valid toml ====\n").expect("break toml");
        fx.reactor.dirty.policy = true;
        fx.reactor.reconcile("bad edit while paused");
        assert!(fx.reactor.diag.policy_error.is_some());

        // Fix the typo while still paused -> must adopt policy and clear error.
        fs::write(
            fx.reactor.layout.flux_toml(),
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n\
             [ssid]\nmode = 'blacklist'\nlist = ['OfficeWiFi']\n",
        )
        .expect("fix toml");
        fx.reactor.dirty.policy = true;
        fx.reactor.reconcile("fixed edit while paused");
        assert!(fx.reactor.ssid.is_paused());
        assert!(
            fx.reactor.diag.policy_error.is_none(),
            "fixing flux.toml while SsidPaused must clear stale policy_error"
        );
    }

    #[test]
    fn stop_with_withdraw_pending_drains_and_exits_nonzero_on_deadline() {
        let mut fx = ReactorFixture::new(
            "stop-withdraw-pending",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n",
            r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#,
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
        // SHUTDOWN_INCOMPLETE_EXIT_CODE so the supervisor exits 1 without respawning.
        fx.reactor.shutdown = ShutdownPhase::Draining {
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
            r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#,
        );
        fx.reactor.test_fail_withdraw = true;
        fx.reactor.test_withdraw_calls = 0;
        fx.reactor.dirty.policy = true;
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
            "{ invalid json",
        );
        fx.reactor.layout.set_disabled().expect("disable");
        match fx.reactor.dispatch_request(Request::Enable) {
            DispatchOutcome::Reply { response, .. } => {
                assert!(
                    !response.ok,
                    "Counterexample #3b: Request::Enable on broken template must report response.ok=false"
                );
            }
            _ => panic!("broken template fails synchronously before spawning engine"),
        }
    }

    #[test]
    fn parked_disable_with_stale_policy_and_subscription_errors_replies_ok_true() {
        use std::os::fd::FromRawFd;

        let mut fx = ReactorFixture::new(
            "parked-disable-stale-diag",
            "[apps]\nmode = 'whitelist'\nlist = ['com.example.app']\n",
            r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#,
        );
        // Simulate an in-flight engine check (busy) PLUS pre-existing policy
        // and subscription errors that `clear_on_disable()` intentionally preserves.
        fx.reactor.reconcile("start engine");
        assert!(fx.reactor.engine.is_busy());
        fx.reactor.diag.policy_error = Some(("config_invalid".to_string(), Some("typo".into())));
        fx.reactor.diag.subscription_error = Some((
            "subscription_fetch_failed:timeout".to_string(),
            Some("offline".into()),
        ));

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
            fx.reactor.controls.has_converging_peers(),
            "Disable while engine is busy must park in converging pool"
        );

        // Drain engine stop to Idle -> complete_convergence_controls must reply ok=true!
        fx.drain_engine_until_idle();
        assert!(!fx.reactor.controls.has_converging_peers());

        let mut buf = vec![0u8; crate::control::MAX_RESPONSE_BYTES];
        // SAFETY: valid connected socket and buffer.
        let n = unsafe { libc::recv(client_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert!(n > 0, "parked Disable client must receive reply");
        let reply: Response =
            flux_core::control_wire::from_line(std::str::from_utf8(&buf[..n as usize]).unwrap())
                .expect("decode disable response");
        assert!(
            reply.ok,
            "clean Disabled/Direct teardown must reply ok=true even with preserved policy/subscription errors"
        );
        assert_eq!(reply.state, State::Disabled);
        assert_eq!(reply.traffic, Traffic::Direct);
    }
}
