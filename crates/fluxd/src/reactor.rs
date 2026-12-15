//! Single-threaded level-triggered epoll reconciler over
//! [`flux_core::runtime::DesiredMode`].
//!
//! Implements blueprint §10.1, §10.4 and §26: raw fd/timer/signal plumbing
//! lives in [`crate::epoll`], control peers in [`crate::control::ControlPool`],
//! engine supervision in [`crate::engine_fsm::EngineSupervisor`], Wi-Fi
//! monitoring in [`crate::ssid::SsidMonitor`], and subscription fetches in
//! [`crate::subscription::SubscriptionManager`]. Every external change drives
//! the single level-triggered [`Reactor::reconcile`] path, enforces the
//! Decision 1A [`ArmGate`] boundary, and projects committed runtime facts
//! directly through [`Phase::observe`] into `status` and `module.prop`.
//!
//! **There is no periodic polling anywhere**: every timer is one-shot and armed
//! only by an event (debounce, crash backoff, transaction deadline, or the
//! configured subscription refresh interval). The network is not a lifecycle
//! mode: the data plane reconciles itself on every rtnetlink event.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};

use flux_core::config::{FluxConfig, ListMode};
use flux_core::control_wire::{
    counter_hints, Counters, EngineStatus, PolicyCounts, Request, Response, RootManagerStatus,
    State, Traffic,
};
use flux_core::engine_config::{self, GeneratedConfig, MAX_ENGINE_CONFIG_BYTES};
use flux_core::runtime::{
    project, ArmDecision, ArmGate, CommittedView, DesiredMode, DisplayKind, Observation, Phase,
};
use flux_core::snapshot::Presence;
use flux_core::subscription::RemoteSource;

use crate::checks;
use crate::control::{ControlEvent, ControlPool, DispatchOutcome};
use crate::engine_fsm::{EngineEvent, EngineSupervisor, EngineTokens};
use crate::engine_process::{self, EngineError, EngineSpec};
use crate::epoll::{Poller, SignalFd, Timer, MAX_EVENTS};
use crate::layout::{InstanceLock, Layout, LockError};
use crate::logger::Logger;
use crate::packages::PrivateDnsCache;
use crate::ssid::{SsidMonitor, SsidPolicy};
use crate::subscription::{FetchCompletion, SubscriptionManager};
use crate::supervisor::{BACKOFF_RESET_AFTER, BACKOFF_STEPS, LOCK_HELD_EXIT_CODE};
use crate::watch::{WatchAction, WatchSet};

/// Trailing debounce for config-directory, package-database and Wi-Fi churn.
const DEBOUNCE: Duration = Duration::from_millis(1_500);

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

#[derive(Debug, Clone)]
struct PolicyCandidate {
    flux: FluxConfig,
    desired: crate::dataplane::Policy,
    warnings: Vec<String>,
}

/// Unified per-domain diagnostics replacing scattered error/warning fields.
#[derive(Debug, Default)]
struct DomainDiagnostics {
    capability_error: Option<(String, Option<String>)>,
    policy_error: Option<(String, Option<String>)>,
    dataplane_error: Option<(String, Option<String>)>,
    subscription_error: Option<(String, Option<String>)>,
    engine_error: Option<(String, Option<String>)>,
    probe_warnings: Vec<String>,
    config_warnings: Vec<String>,
    source_warnings: Vec<String>,
}

impl DomainDiagnostics {
    fn status_error(&self) -> Option<&str> {
        [
            &self.capability_error,
            &self.policy_error,
            &self.dataplane_error,
            &self.subscription_error,
            &self.engine_error,
        ]
        .into_iter()
        .find_map(|slot| slot.as_ref().map(|(token, _)| token.as_str()))
    }

    fn overall_ok(&self) -> bool {
        self.status_error().is_none()
    }

    fn clear_on_disable(&mut self, preserve_dataplane: bool) {
        self.capability_error = None;
        if !preserve_dataplane {
            self.dataplane_error = None;
        }
        self.engine_error = None;
    }

    fn push_error_details(&self, out: &mut Vec<String>) {
        for slot in [
            &self.capability_error,
            &self.policy_error,
            &self.dataplane_error,
            &self.subscription_error,
            &self.engine_error,
        ] {
            if let Some((_, Some(detail))) = slot {
                if !out.iter().any(|existing| existing == detail) {
                    out.push(detail.clone());
                }
            }
        }
    }
}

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
    private_dns: PrivateDnsCache,
    diag: DomainDiagnostics,
    current_policy: Option<PolicyCandidate>,
    ever_armed: bool,
    disable_swept: bool,
    shutdown_requested: bool,
    crash_count: u32,
    backoff_until: Option<Instant>,
    reload_requested: bool,
    policy_changed: bool,
    engine_config_changed: bool,
    route_changed: bool,
    policy_retry_available: bool,
    foreign_netns: bool,
    root_manager: RootManagerStatus,
    module_prop_status: Option<String>,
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
        let root_manager = root_manager_from_env();

        // Cold start: any effective file is a leftover of a previous instance (§11.1).
        match layout.clean_stale_effective() {
            Ok(removed) if !removed.is_empty() => logger.log(&format!(
                "removed {} stale effective config(s)",
                removed.len()
            )),
            Ok(_) => {}
            Err(e) => logger.log(&format!("stale-file cleanup failed: {e}")),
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
            private_dns: PrivateDnsCache::default(),
            diag: DomainDiagnostics::default(),
            current_policy: None,
            ever_armed: false,
            disable_swept: false,
            shutdown_requested: false,
            crash_count: 0,
            backoff_until: None,
            reload_requested: false,
            policy_changed: false,
            engine_config_changed: false,
            route_changed: false,
            policy_retry_available: true,
            foreign_netns,
            root_manager,
            module_prop_status: None,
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
            if self.shutdown_requested
                && self.engine.is_idle()
                && !self.controls.has_stopping_peers()
                && !self.controls.has_pending_writes()
            {
                self.sync_module_prop();
                self.finish_shutdown();
                return 0;
            }
            self.sync_module_prop();
        }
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
        !self.shutdown_requested && !self.layout.disabled()
    }

    fn desired_mode(&self) -> DesiredMode {
        DesiredMode::of(
            self.shutdown_requested,
            self.layout.disabled(),
            self.ssid.is_paused(),
        )
    }

    fn steering(&self) -> bool {
        self.dataplane.status().armed && self.engine.child().is_some_and(|child| child.registered)
    }

    fn observation(&self) -> Observation {
        Observation {
            disable_present: self.layout.disabled(),
            shutdown: self.shutdown_requested,
            ssid_paused: self.ssid.is_paused(),
            stopping: self.engine.is_stopping_to_idle(),
            withdraw_pending: self.dataplane.withdraw_pending(),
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
            dataplane.in_force,
            dataplane.selected,
            &dataplane.uplinks,
        )
    }

    fn withdraw_policy(&mut self, context: &str) {
        match self.dataplane.withdraw() {
            Ok(()) => {
                self.diag.dataplane_error = None;
                self.disable_swept = true;
            }
            Err(error) => {
                self.record_dataplane_error(context, error);
                if !self.shutdown_requested {
                    // Retry directly via debounce even in Disabled/Stopping/Paused.
                    self.debounce_timer.arm(DEBOUNCE);
                }
            }
        }
    }

    fn apply_disable_teardown(&mut self) {
        if self.dataplane.status().in_force
            || self.dataplane.withdraw_pending()
            || !self.disable_swept
        {
            self.withdraw_policy("data-plane teardown");
        }
        self.ever_armed = false;
        self.ssid.clear_pause_for_disable();
        self.complete_waiting_controls_with_error(
            true,
            "subscription_fetch_failed:disabled",
            "subscription refresh was cancelled because Flux was disabled",
        );
        self.subscription.reset_on_disable();
        self.engine
            .cancel_work(&self.poller, &mut |m| self.logger.log(m));
        self.reload_requested = true;
        self.policy_changed = true;
        self.engine_config_changed = true;
        self.cancel_backoff();
        if self.engine.is_idle() {
            self.diag
                .clear_on_disable(self.dataplane.withdraw_pending());
        }
    }

    fn apply_ssid_pause_teardown(&mut self) {
        if self.dataplane.status().in_force || self.dataplane.withdraw_pending() {
            self.withdraw_policy("data-plane teardown");
        }
        self.ever_armed = false;
        self.engine
            .cancel_work(&self.poller, &mut |m| self.logger.log(m));
        self.reload_requested = false;
        self.policy_changed = false;
        self.engine_config_changed = false;
        self.cancel_backoff();
    }

    fn request_shutdown(&mut self, why: &str) {
        if !self.shutdown_requested {
            self.logger.log(&format!("shutting down ({why})"));
            self.shutdown_requested = true;
        }
        self.subscription.disarm_timer();
        if self.dataplane.status().in_force || self.dataplane.withdraw_pending() {
            self.withdraw_policy("cannot take the policy out of the kernel during shutdown");
        }
        self.ever_armed = false;
        self.cancel_backoff();
        self.engine
            .cancel_work(&self.poller, &mut |m| self.logger.log(m));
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
                    if !self.layout.disabled() && !self.shutdown_requested {
                        self.reload_requested = true;
                        self.policy_retry_available = true;
                        self.reconcile("SIGHUP");
                    }
                }
                libc::SIGTERM | libc::SIGINT => {
                    self.request_shutdown("signal");
                    if self.engine.is_idle() {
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
            self.policy_changed |= policy_changed;
            self.engine_config_changed |= engine_config_changed;
            if policy_changed {
                self.policy_retry_available = true;
            }
            self.debounce_timer.arm(DEBOUNCE);
        }
    }

    fn handle_debounce(&mut self) {
        self.debounce_timer.drain();
        if self.dataplane.withdraw_pending() && !self.shutdown_requested {
            self.withdraw_policy("retry pending data-plane teardown");
            if self.dataplane.withdraw_pending() {
                return;
            }
            if self.layout.disabled() && self.engine.is_idle() {
                self.diag.clear_on_disable(false);
            }
        }
        let route_changed = std::mem::take(&mut self.route_changed);
        if self.policy_changed
            || self.engine_config_changed
            || self.reload_requested
            || self.ssid.wifi_changed()
        {
            self.reconcile("debounced filesystem/Wi-Fi change");
            if !self.engine.is_busy() {
                self.complete_convergence_controls();
            }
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
        let was_withdraw_pending = self.dataplane.withdraw_pending();
        match self.dataplane.on_network_event() {
            Ok(false) => {}
            Ok(true) if was_withdraw_pending && !self.dataplane.withdraw_pending() => {
                self.diag.dataplane_error = None;
                self.disable_swept = true;
                if self.layout.disabled() && self.engine.is_idle() {
                    self.diag.clear_on_disable(false);
                }
            }
            Ok(true) if self.diag.dataplane_error.is_some() => {
                self.route_changed = true;
                self.policy_retry_available = true;
                self.queue_policy_retry();
            }
            Ok(true) => {
                self.route_changed = true;
                self.debounce_timer.arm(DEBOUNCE);
            }
            Err(error) => {
                self.record_dataplane_error("network sync", error);
                self.route_changed = true;
                self.policy_retry_available = true;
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
        match self.controls.on_event(token, events) {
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
            let ok = self.diag.overall_ok();
            Some(self.build_status(ok))
        } else {
            None
        };
        self.controls
            .expire_timeouts(&self.poller, &mut self.logger, |subscribing| {
                let mut response = base
                    .as_ref()
                    .expect("waiting peer implies status snapshot")
                    .clone();
                if subscribing {
                    response.ok = false;
                    response
                        .warnings
                        .push("subscription refresh is still in progress".to_string());
                    if response.last_error.is_none() {
                        response.last_error = Some("subscription_refresh_in_progress".to_string());
                    }
                }
                response
            });
    }

    fn complete_convergence_controls(&mut self) {
        let ok = self.diag.overall_ok();
        let complete_conv = self.controls.has_converging_peers();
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
                    return DispatchOutcome::WaitConverge;
                }
                let mut response = self.build_status(result.is_ok());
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
                if result.is_ok() && self.engine.is_busy() {
                    return DispatchOutcome::WaitConverge;
                }
                let mut response = self.build_status(result.is_ok());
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
                self.reload_requested = true;
                self.policy_retry_available = true;
                self.reconcile("reload");
                if self.engine.is_busy() {
                    return DispatchOutcome::WaitConverge;
                }
                DispatchOutcome::Reply {
                    response: Box::new(self.build_status(self.diag.overall_ok())),
                    stop_after: false,
                }
            }
            Request::Subscribe => match self.start_manual_subscription_fetch() {
                Ok(()) if self.subscription.is_busy() || self.engine.is_busy() => {
                    DispatchOutcome::WaitSubscribe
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
                if !self.engine.is_idle() {
                    return DispatchOutcome::WaitStop;
                }
                DispatchOutcome::Reply {
                    response: Box::new(self.build_status(true)),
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
                    if self.shutdown_requested && self.engine.is_idle() {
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
                if self.shutdown_requested {
                    self.complete_stopping_controls(false);
                } else {
                    self.resume_queued_subscription_work();
                    self.complete_convergence_controls();
                    self.schedule_backoff(1);
                }
            }
            EngineEvent::Stopped => {
                if self.shutdown_requested {
                    self.complete_stopping_controls(true);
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
        match self.dataplane.enforce(desired) {
            Ok(()) => {
                self.ever_armed = true;
                self.policy_retry_available = true;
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
        let result =
            listeners_result.and_then(|listeners| self.dataplane.register_listeners(&listeners));
        match result {
            Ok(()) => {
                self.engine.mark_registered();
                self.finish_activation();
            }
            Err(error) => {
                let engine_error = EngineError::Io(io::Error::other(format!(
                    "listener registration failed: {error}"
                )));
                self.record_dataplane_error("listener registration", error);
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

    fn reconcile(&mut self, reason: &str) {
        if self.shutdown_requested {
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
        let want_policy =
            self.current_policy.is_none() || self.reload_requested || self.policy_changed;
        let retry_ssid_setup = self.policy_changed || self.reload_requested;
        let ssid_only_change = self.ssid.wifi_changed()
            && !self.reload_requested
            && !self.policy_changed
            && !self.engine_config_changed;
        let was_active =
            self.steering() && !self.engine.awaiting_commit() && !self.ssid.is_paused();

        // Gate 3: policy config + multi-user app range resolution (Decisions 2A & 4A).
        let mut candidate_policy = if want_policy {
            match self.read_policy_config() {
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
        self.policy_changed = false;

        // Pre-check candidate policy against the currently active engine (if any)
        // before evaluating `[ssid]`, so a paused Wi-Fi SSID never triggers an
        // unnecessary bootstrap subscription fetch.
        if let (Some(policy), Some(user)) = (candidate_policy.as_ref(), self.engine.current_user())
        {
            if let Err(error) = checks::validate_fakeip_bypass(&policy.flux, user) {
                self.logger
                    .log(&format!("policy candidate rejected: {error}"));
                self.diag.policy_error = Some(("fakeip_bypass_overlap".to_string(), Some(error)));
                candidate_policy = None;
            }
        }

        // Conditional `[ssid]` evaluation (§29.5) before subscription fetch/engine work.
        // Skipped when neither Wi-Fi nor `[ssid]` policy changed (prevents bounce
        // on `EngineEvent::Stopped` after `SsidPause`).
        let was_ssid_paused = self.ssid.is_paused();
        let ssid_policy = self.current_ssid_policy(candidate_policy.as_ref());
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
            self.apply_ssid_pause_teardown();
            return;
        }
        if was_ssid_paused && !self.ssid.is_paused() && candidate_policy.is_none() {
            // Resumed from `[ssid]` pause: refresh packages/policy before arming.
            match self.read_policy_config() {
                Ok(candidate) => candidate_policy = Some(candidate),
                Err((token, detail)) => {
                    self.logger
                        .log(&format!("policy candidate rejected: {token}"));
                    self.diag.policy_error = Some((token, detail));
                }
            }
            self.reload_requested = true;
            self.engine_config_changed = true;
        }
        if ssid_only_change && was_active && !engine_busy {
            return;
        }

        let need_start = !engine_busy && !self.engine.has_child();
        let want_engine = engine_binary_ready
            && !engine_busy
            && (need_start || self.reload_requested || self.engine_config_changed);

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
        let mut candidate_generated = if want_engine {
            match engine_flux.as_ref() {
                Some(flux) => {
                    if let Err((token, detail)) = self.subscription.ensure_schedule(
                        &self.layout,
                        &flux.nodes,
                        self.subscription_active(),
                        engine_busy,
                        &mut self.dataplane,
                        &mut self.logger,
                    ) {
                        self.diag.subscription_error = Some((token, detail));
                    }
                    match self.read_engine_config(flux) {
                        Ok(generated) => {
                            if self.diag.subscription_error.as_ref().is_some_and(|(t, _)| {
                                t == "flux_config_invalid" || t == "subscription_cache_missing"
                            }) {
                                self.diag.subscription_error = None;
                            }
                            if self.diag.engine_error.as_ref().is_some_and(|(t, _)| {
                                matches!(
                                    t.as_str(),
                                    "flux_config_invalid"
                                        | "engine_config_invalid"
                                        | "engine_config_unfilled"
                                        | "engine_config_missing"
                                        | "engine_config_too_large"
                                        | "fakeip_bypass_overlap"
                                ) || t.starts_with("engine_config_unreadable:")
                            }) {
                                self.diag.engine_error = None;
                            }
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

        // Cross-domain fakeip/bypass safety check against the generated candidate (§10.5).
        if let (Some(policy), None, Some(generated)) = (
            candidate_policy.as_ref(),
            self.engine.current_user(),
            candidate_generated.as_ref(),
        ) {
            if let Err(error) = checks::validate_fakeip_bypass(&policy.flux, &generated.value) {
                self.logger
                    .log(&format!("policy candidate rejected: {error}"));
                self.diag.policy_error = Some(("fakeip_bypass_overlap".to_string(), Some(error)));
                candidate_policy = None;
            }
        }
        if let Some(generated) = candidate_generated.as_ref() {
            let flux = candidate_policy
                .as_ref()
                .map(|policy| &policy.flux)
                .or_else(|| self.current_policy.as_ref().map(|policy| &policy.flux));
            match flux {
                Some(flux) => {
                    if let Err(error) = checks::validate_fakeip_bypass(flux, &generated.value) {
                        self.logger
                            .log(&format!("engine candidate rejected: {error}"));
                        self.diag.engine_error =
                            Some(("fakeip_bypass_overlap".to_string(), Some(error)));
                        candidate_generated = None;
                    }
                }
                None => {
                    self.diag.engine_error = Some((
                        "flux_config_invalid".to_string(),
                        Some("no valid policy exists for the engine candidate".to_string()),
                    ));
                    candidate_generated = None;
                }
            }
        }

        // Adopt valid policy candidate into memory (kernel write is gated below).
        let adopted = candidate_policy.is_some();
        if let Some(policy) = candidate_policy {
            self.logger.configure(policy.flux.log);
            self.current_policy = Some(policy);
            self.diag.policy_error = None;
            if engine_binary_ready {
                self.configure_subscription(subscription_url_changed);
            } else {
                self.subscription.disarm_timer();
            }
            self.refresh_config_warnings();
        }
        let Some(desired) = self
            .current_policy
            .as_ref()
            .map(|policy| policy.desired.clone())
        else {
            if self.dataplane.status().in_force || self.dataplane.withdraw_pending() {
                self.withdraw_policy("data-plane teardown");
            }
            self.ever_armed = false;
            self.reload_requested = false;
            self.engine_config_changed = false;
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
                    self.reload_requested = false;
                    self.engine_config_changed = false;
                }
                return;
            }
            ArmDecision::HoldExistingPolicy => {}
            ArmDecision::EnforcePolicy => {
                // On cold start (`!self.ever_armed`), verify `sing-box check -c`
                // BEFORE arming C15 (`docs/spec/failures.md`): a schema typo
                // in `template.json` stays Direct, while a valid checked config
                // arms C15 right before `sing-box run` spawns.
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

        self.reload_requested = false;
        self.engine_config_changed = false;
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
        self.subscription.start_fetch(
            &flux.nodes,
            false,
            self.engine.is_busy(),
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
        if let Err((token, detail)) = self.subscription.start_fetch(
            &config,
            self.layout.disabled(),
            self.engine.is_busy(),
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
        match self.subscription.on_worker_result(
            &self.layout,
            authority,
            self.subscription_active(),
            self.engine.is_busy(),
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
                self.policy_changed = true;
                self.policy_retry_available = true;
                self.engine_config_changed = true;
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
        let outcome = self.subscription.configure(
            &self.layout,
            &config,
            sources_changed,
            self.subscription_active(),
            self.engine.is_busy(),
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
            self.engine_config_changed = true;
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
        if self.desired_mode() == DesiredMode::Run
            && (self.reload_requested || self.policy_changed || self.engine_config_changed)
        {
            self.reconcile("queued change");
        }
    }

    // --------------------------------------------------- config & diagnostics

    fn read_policy_config(&self) -> Result<PolicyCandidate, (String, Option<String>)> {
        let flux = crate::configuration::load(&self.layout)?;
        let (uid_ranges, mut warnings) = checks::resolve_app_policy(&flux)?;
        if !flux.capture.wifi && !flux.capture.cellular {
            warnings.push(
                "capture_all_off: [capture] wifi and cellular are both false; selected apps are never proxied"
                    .to_string(),
            );
        }
        let desired = crate::dataplane::Policy {
            uid_ranges,
            cidr_mode: flux.cidr_mode,
            cidrs_v4: flux.bypass_v4.clone(),
            cidrs_v6: flux.bypass_v6.clone(),
            capture: flux.capture,
        };
        Ok(PolicyCandidate {
            flux,
            desired,
            warnings,
        })
    }

    fn read_engine_config(
        &mut self,
        flux: &FluxConfig,
    ) -> Result<GeneratedConfig, (String, Option<String>)> {
        let path = self.layout.template_json();
        let bytes = match crate::layout::read_capped(&path, MAX_ENGINE_CONFIG_BYTES + 1) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err((
                    "engine_config_missing".to_string(),
                    Some(format!("{} does not exist", path.display())),
                ));
            }
            Err(e) => {
                return Err((
                    format!(
                        "engine_config_unreadable:{}",
                        e.raw_os_error()
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| format!("{:?}", e.kind()))
                    ),
                    Some(e.to_string()),
                ));
            }
        };
        if bytes.len() > MAX_ENGINE_CONFIG_BYTES {
            return Err((
                "engine_config_too_large".to_string(),
                Some(format!("{} exceeds the 8 MiB limit", path.display())),
            ));
        }
        let text = String::from_utf8(bytes).map_err(|_| {
            (
                "engine_config_invalid".to_string(),
                Some("template.json is not UTF-8".to_string()),
            )
        })?;
        let template = engine_config::parse_jsonc(&text)
            .map_err(|e| ("engine_config_invalid".to_string(), Some(e.to_string())))?;

        let snapshots = crate::subscription::source_snapshots(
            &self.layout,
            &flux.nodes,
            self.subscription.pending_raw(),
        );
        self.diag.source_warnings = snapshots.warnings;
        let nodes = flux_core::subscription::assemble_nodes(&flux.nodes, |source| {
            snapshots.raw.get(source).map(|raw| raw.as_ref())
        })
        .map_err(|error| {
            let (token, detail) = crate::subscription::subscription_error_status(&error);
            (token, Some(detail))
        })?;

        engine_config::generate_from_template(&template, &nodes)
            .map(|mut generated| {
                engine_config::complete_cache_path(
                    &mut generated.value,
                    &self.layout.engine_cache().to_string_lossy(),
                );
                generated
            })
            .map_err(|error| {
                if matches!(error, engine_config::EngineConfigError::UnfilledGroups(_))
                    && snapshots.raw.len() < flux.nodes.remote_sources().count()
                {
                    return (
                        "subscription_cache_missing".to_string(),
                        Some(
                            "no available input fills the template groups; waiting for the configured subscription"
                                .to_string(),
                        ),
                    );
                }
                let token = match error {
                    engine_config::EngineConfigError::UnfilledGroups(_) => "engine_config_unfilled",
                    _ => "engine_config_invalid",
                };
                (
                    token.to_string(),
                    Some(engine_process::describe_config_error(&error)),
                )
            })
    }

    fn current_ssid_policy(&self, candidate: Option<&PolicyCandidate>) -> Option<SsidPolicy> {
        candidate
            .map(|policy| &policy.flux)
            .or_else(|| self.current_policy.as_ref().map(|policy| &policy.flux))
            .map(|flux| SsidPolicy {
                mode: flux.ssid_mode,
                entries: flux.ssids.clone(),
            })
    }

    fn refresh_config_warnings(&mut self) {
        self.diag.config_warnings = self
            .current_policy
            .as_ref()
            .map(|policy| policy.warnings.clone())
            .unwrap_or_default();
        for tag in self.engine.current_empty_groups() {
            self.diag.config_warnings.push(format!(
                "region_empty:{tag}: no nodes matched regional group `{tag}`; pruned from parent selectors or bound to block"
            ));
        }
        if let Some(user) = self.engine.current_user() {
            self.diag
                .config_warnings
                .extend(checks::sing_box_warnings(user));
            if !engine_config::has_dns_hijack_rule(user) {
                self.diag.config_warnings.push(
                    "no hijack-dns rule; selected apps' DNS will be forwarded verbatim and domain rules will not apply"
                        .to_string(),
                );
            }
            if let Some(policy) = self.current_policy.as_ref() {
                self.diag
                    .config_warnings
                    .extend(checks::private_space_warning(&policy.flux, user));
            }
        }
    }

    fn record_dataplane_error(&mut self, operation: &str, error: crate::dataplane::DataplaneError) {
        self.logger.log(&format!("{operation} failed: {error}"));
        self.diag.dataplane_error = Some((error.code, Some(error.detail)));
    }

    fn queue_policy_retry(&mut self) {
        if !self.policy_retry_available {
            return;
        }
        self.policy_retry_available = false;
        self.policy_changed = true;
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

    // --------------------------------------------------- status & module.prop

    fn sync_module_prop(&mut self) {
        let status = self.module_prop_line();
        if self.module_prop_status.as_deref() == Some(status.as_str()) {
            return;
        }
        let path = self.layout.module_prop();
        let Ok(current) = fs::read_to_string(&path) else {
            return;
        };
        let updated = flux_core::version::module_prop_with_status(&current, &status);
        if updated != current && write_replace(&path, updated.as_bytes()).is_err() {
            return;
        }
        self.module_prop_status = Some(status);
    }

    fn module_prop_line(&self) -> String {
        let view = self.committed_view();
        let error = self.diag.status_error();
        match view.display {
            // The wording is §27.1.3's, character for character.
            DisplayKind::Stopping => {
                if self.dataplane.withdraw_pending() && self.traffic() == Traffic::Held {
                    let token = error.unwrap_or("withdraw_incomplete");
                    format!("🤯 [FAILED] {token} · 选中的应用已断网")
                } else {
                    "🤔 [STOPPING] 正在停止".into()
                }
            }
            DisplayKind::Stopped => "😴 [STOPPED] 已停用".into(),
            DisplayKind::Paused => "😴 [PAUSED] 当前 Wi-Fi 不符合启用条件".into(),
            DisplayKind::Failed => {
                let token = error.expect("Failed implies token");
                if self.traffic() == Traffic::Held {
                    format!("🤯 [FAILED] {token} · 选中的应用已断网")
                } else {
                    format!("🤯 [FAILED] {token}")
                }
            }
            DisplayKind::Starting => "🤔 [STARTING] 正在应用配置".into(),
            DisplayKind::Running => {
                let child = self.engine.child().expect("Running implies engine");
                let selection = self
                    .current_policy
                    .as_ref()
                    .map(|policy| {
                        let (mode, list) = match policy.flux.apps_mode {
                            ListMode::Whitelist => ("白名单", "选择清单"),
                            ListMode::Blacklist => ("黑名单", "排除清单"),
                        };
                        format!("{mode} · {list} {} 项", policy.flux.apps.len())
                    })
                    .unwrap_or_default();
                let mut line = format!("🥰 [RUNNING] PID: {} · {selection}", child.pid);
                if let Some(error) = error {
                    line.push_str(&format!(" · 上次更新: {error}"));
                }
                line
            }
        }
    }

    /// Builds the §24.1 status response from committed runtime state.
    fn build_status(&mut self, ok: bool) -> Response {
        let disabled = self.layout.disabled();
        let view = self.committed_view();
        let state = view.state;
        let engine_status = if view.engine_running {
            let child = self.engine.child().expect("engine_running implies child");
            EngineStatus {
                running: true,
                pid: Some(child.pid as u32),
                sockets_verified: child.sockets_verified,
                effective_config: Some(child.effective.display().to_string()),
            }
        } else {
            EngineStatus {
                running: false,
                pid: None,
                sockets_verified: 0,
                effective_config: None,
            }
        };

        let mut warnings = Vec::new();
        match self.layout.disable_presence() {
            Presence::Present => {
                warnings.push(format!(
                    "disabled: the switch file {} exists; `fluxd enable` removes it",
                    self.layout.disable_file().display()
                ));
                if !self.engine.is_idle() {
                    warnings.push(
                        "disable is pending: the engine has not confirmed termination".to_string(),
                    );
                }
                if self.dataplane.withdraw_pending() {
                    warnings.extend(self.dataplane.status().warnings.iter().cloned());
                }
            }
            Presence::Unreadable => {
                warnings.push(format!(
                    "switch unreadable: {} could not be observed; capture is not enabled",
                    self.layout.disable_file().display()
                ));
            }
            Presence::Absent => {
                warnings.extend(self.dataplane.status().warnings.iter().cloned());
                warnings.extend(self.diag.probe_warnings.iter().cloned());
            }
        }
        self.diag.push_error_details(&mut warnings);
        warnings.extend(self.ssid.warnings(disabled));
        warnings.extend(self.diag.config_warnings.iter().cloned());
        warnings.extend(self.diag.source_warnings.iter().cloned());
        if let Some(warning) = self.private_dns.warning() {
            warnings.push(warning);
        }

        let counters = match self.dataplane.counters() {
            Ok(counters) => counters,
            Err(error) => {
                warnings.push(format!("counter read failed: {error}"));
                Counters::default()
            }
        };
        let hints = counter_hints(state, &counters);
        let traffic = self.traffic();

        let dataplane = self.dataplane.status();
        let policy = PolicyCounts {
            apps_mode: self
                .current_policy
                .as_ref()
                .map_or(ListMode::Blacklist, |policy| policy.flux.apps_mode),
            cidr_mode: dataplane.cidr_mode,
            selected: dataplane.selected,
            uid_ranges: dataplane.uid_ranges,
            cidrs_v4: dataplane.cidrs_v4,
            cidrs_v6: dataplane.cidrs_v6,
            self_addresses: dataplane.self_addresses,
        };

        Response {
            ok,
            version: flux_core::VERSION.to_string(),
            state,
            traffic,
            generation: self.engine.generations.committed(),
            backoff_seconds: self.backoff_seconds(),
            root_manager: self.root_manager.clone(),
            engine: engine_status,
            policy,
            ssid: self.ssid.status(),
            capture: dataplane.capture,
            uplinks: dataplane.uplinks.clone(),
            counters,
            warnings,
            hints,
            last_error: if self.ssid.is_paused() && !self.dataplane.withdraw_pending() {
                None
            } else {
                self.diag.status_error().map(str::to_string)
            },
        }
    }
}

fn root_manager_from_env() -> RootManagerStatus {
    let name = clean_manager_value(std::env::var("FLUX_ROOT_MANAGER").ok(), "unknown");
    let name = match name.as_str() {
        "magisk" | "kernelsu" | "apatch" => name,
        _ => "unknown".to_string(),
    };
    let version = clean_manager_value(std::env::var("FLUX_ROOT_MANAGER_VERSION").ok(), "unknown");
    let runtime_mode = if name == "kernelsu" {
        let mode = clean_manager_value(std::env::var("FLUX_ROOT_MANAGER_MODE").ok(), "unknown");
        match mode.as_str() {
            "built-in" | "lkm" | "late-load" => mode,
            _ => "unknown".to_string(),
        }
    } else {
        "n/a".to_string()
    };
    RootManagerStatus {
        name,
        version,
        runtime_mode,
    }
}

fn clean_manager_value(value: Option<String>, fallback: &str) -> String {
    value
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 64
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-')
                })
        })
        .unwrap_or_else(|| fallback.to_string())
}

/// Replaces a file's contents through a same-directory temporary and a rename,
/// so a reader (the manager parsing `module.prop`) never observes a half-written
/// file and a failed write leaves the original intact.
fn write_replace(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().unwrap_or(Path::new("."));
    // SAFETY: getpid has no preconditions and cannot fail.
    let pid = unsafe { libc::getpid() };
    let tmp = dir.join(format!(
        ".{}.flux.{pid}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp")
    ));
    let result = (|| -> io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o644)
            .open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine_process::{generated_bytes_equal, is_retryable};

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
    fn manager_metadata_rejects_control_characters_and_unbounded_values() {
        assert_eq!(
            clean_manager_value(Some("1.2.3".into()), "unknown"),
            "1.2.3"
        );
        assert_eq!(
            clean_manager_value(Some("bad\nvalue".into()), "unknown"),
            "unknown"
        );
        assert_eq!(
            clean_manager_value(Some("x".repeat(65)), "unknown"),
            "unknown"
        );
    }
}
