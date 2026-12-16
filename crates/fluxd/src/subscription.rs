//! Blocking subscription transport kept outside the single-threaded reactor.
//!
//! The worker owns no daemon state. It reads Android's certificate stores,
//! performs one bounded ureq transaction (including configured retries), sends
//! the result through an in-process channel, and wakes epoll through eventfd.
//! The coordinator owns schedule, pending batch and epoch state. The reactor
//! is notified when a candidate should open (blueprint §28.3–§28.7).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{mpsc, Arc};
use std::time::Duration;

use ureq::tls::{Certificate, RootCerts, TlsConfig};

use crate::epoll::Timer;
use crate::layout::{read_capped, write_private_replace, Layout};
use crate::logger::Logger;
use flux_core::config::{
    FetchConfig, FluxConfig, NodeConfig, DEFAULT_FETCH_RETRIES, DEFAULT_FETCH_TIMEOUT_SECS,
};
use flux_core::subscription::{NodeSource, RemoteSource};

/// Accepted input snapshots for one immutable candidate. Missing/unreadable
/// sources are visible while independently available sources remain usable.
pub struct Snapshots<'a> {
    pub raw: BTreeMap<RemoteSource, Cow<'a, [u8]>>,
    pub warnings: Vec<String>,
}

pub fn source_snapshots<'a>(
    layout: &Layout,
    nodes: &NodeConfig,
    pending: Option<&'a BTreeMap<RemoteSource, Vec<u8>>>,
) -> Snapshots<'a> {
    let mut snapshots = Snapshots {
        raw: BTreeMap::new(),
        warnings: Vec::new(),
    };
    for input in &nodes.sources {
        let NodeSource::Remote { source, position } = input else {
            continue;
        };
        if let Some(raw) = pending.and_then(|pending| pending.get(source)) {
            snapshots.raw.insert(source.clone(), Cow::Borrowed(raw));
            continue;
        }
        match read_capped(&layout.source_cache(source), MAX_SUBSCRIPTION_BYTES + 1) {
            Ok(raw) if raw.len() <= MAX_SUBSCRIPTION_BYTES => {
                snapshots.raw.insert(source.clone(), Cow::Owned(raw));
            }
            Ok(_) => snapshots
                .warnings
                .push(format!("{position}: subscription_fetch_failed:too_large")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => snapshots
                .warnings
                .push(format!("{position}: subscription_cache_missing")),
            Err(error) => snapshots.warnings.push(format!(
                "{position}: subscription_fetch_failed:cache_read ({error})"
            )),
        }
    }
    snapshots
}

/// Remove only private, source-shaped regular files that are no longer inputs.
/// The reactor alone writes this cache, so no writer is concurrent with pruning.
/// Interrupted atomic writes (`*.flux.<pid>.tmp`) are cleaned by
/// [`Layout::clean_stale_atomic_temps`].
/// Call after configuration activation; cleanup never decides activation.
pub fn prune_cache(layout: &Layout, nodes: &NodeConfig) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let entries = match fs::read_dir(layout.source_cache_dir()) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(id) = name.strip_suffix(".raw") else {
            continue;
        };
        if id.len() != 64
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || nodes.remote_sources().any(|source| source.id() == id)
        {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        // SAFETY: geteuid has no preconditions and cannot fail.
        let own_uid = unsafe { libc::geteuid() };
        if metadata.is_file() && metadata.uid() == own_uid {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

pub fn subscription_error_status(
    error: &flux_core::subscription::SubscriptionError,
) -> (String, String) {
    use flux_core::subscription::SubscriptionError;
    if let SubscriptionError::Source { error: inner, .. } = error {
        return (subscription_error_status(inner).0, error.to_string());
    }
    let token = match error {
        SubscriptionError::ZeroNodes => "subscription_empty",
        SubscriptionError::InvalidExcludePattern(_)
        | SubscriptionError::InvalidRenamePattern { .. }
        | SubscriptionError::InvalidGroupPattern(_) => "flux_config_invalid",
        _ => "subscription_fetch_failed:invalid_content",
    };
    (token.to_string(), error.to_string())
}

/// Android trust stores, in the order required by the Batch C contract.
const ANDROID_CERT_DIRS: [&str; 3] = [
    "/system/etc/security/cacerts/",
    "/apex/com.android.conscrypt/cacerts/",
    "/data/misc/user/0/cacerts-added/",
];

/// A subscription is configuration input, so use the same defensive ceiling
/// as the engine template rather than letting a server exhaust daemon memory.
pub const MAX_SUBSCRIPTION_BYTES: usize = 8 * 1024 * 1024;
/// Total raw bytes across one fetch batch, not `8 MiB × source count`.
pub const MAX_SUBSCRIPTION_BATCH_BYTES: usize = MAX_SUBSCRIPTION_BYTES;
/// Maximum HTTP redirect hops followed manually per source request.
const MAX_REDIRECT_HOPS: usize = 5;

/// Immutable request handed to a blocking worker thread.
#[derive(Debug, Clone)]
pub struct FetchRequest {
    pub sources: Vec<RemoteSource>,
    pub policy: FetchConfig,
    /// Coordinator epoch; a late result with a different epoch is discarded.
    pub epoch: u64,
}

/// One completed request, including the URL whose result it represents.
#[derive(Debug)]
pub struct FetchResult {
    pub sources: Vec<(RemoteSource, Result<Vec<u8>, FetchError>)>,
    pub epoch: u64,
}

/// Stable fetch failure exposed through daemon status.
#[derive(Debug, Clone)]
pub struct FetchError {
    pub token: String,
    pub detail: String,
}

/// Lifecycle state of the subscription fetch and staging pipeline.
#[derive(Debug, Default)]
pub enum SubState {
    /// No fetch running, queued, or staged.
    #[default]
    Idle,
    /// A worker thread is executing a fetch for `epoch` started at `route_epoch`.
    Fetching {
        epoch: u64,
        route_epoch: u64,
        queued: bool,
    },
    /// A fetch was requested while the engine was busy and waits for it to idle.
    QueuedForEngine,
    /// Validated raw responses are staged and await engine adoption.
    Staged {
        #[allow(dead_code)]
        epoch: u64,
        raw: BTreeMap<RemoteSource, Vec<u8>>,
    },
}

/// Schedule, staged remote bytes and route-recovery epochs. The reactor does
/// not keep a second copy of these fields; once a candidate generation opens,
/// staged bytes move **by ownership** into `EngineSupervisor` so orphaned
/// generation locks are unrepresentable.
#[derive(Debug, Default)]
pub struct Coordinator {
    pub schedule: Option<(Vec<RemoteSource>, u64)>,
    pub phase: SubState,
    pub reconfigure_queued: bool,
    /// Preserves a re-fetch request when a completed fetch enters [`SubState::Staged`]
    /// or `start_fetch` arrives while the engine is busy with staged bytes.
    refetch_pending: bool,
    pub retry_on_route: bool,
    pub default_route_was_ready: bool,
    pub route_recovery_epoch: u64,
    pub fetch_epoch: u64,
}

impl Coordinator {
    pub fn reset_on_disable(&mut self) {
        self.schedule = None;
        self.retry_on_route = false;
        self.default_route_was_ready = false;
        self.reconfigure_queued = false;
        self.refetch_pending = false;
        match &mut self.phase {
            SubState::Fetching { queued, .. } => *queued = false,
            phase => *phase = SubState::Idle,
        }
    }

    /// Clears any queued follow-up fetch without disturbing staged bytes or an
    /// active worker's lifecycle slot.
    pub fn clear_queued_fetch(&mut self) {
        self.refetch_pending = false;
        match &mut self.phase {
            SubState::QueuedForEngine => self.phase = SubState::Idle,
            SubState::Fetching { queued, .. } => *queued = false,
            SubState::Idle | SubState::Staged { .. } => {}
        }
    }

    /// Consumes a queued fetch request when no worker is currently running.
    pub fn take_queued_fetch(&mut self) -> bool {
        if matches!(self.phase, SubState::Fetching { .. }) {
            return false;
        }
        let queued = matches!(self.phase, SubState::QueuedForEngine);
        if queued {
            self.phase = SubState::Idle;
        }
        queued || std::mem::take(&mut self.refetch_pending)
    }
}

/// At most one blocking fetch in flight, with eventfd completion notification.
pub struct Worker {
    event: Arc<OwnedFd>,
    sender: mpsc::Sender<FetchResult>,
    receiver: mpsc::Receiver<FetchResult>,
    busy: bool,
}

impl Worker {
    pub fn new() -> io::Result<Self> {
        // SAFETY: eventfd has no pointer arguments; the returned fd is owned
        // immediately and remains alive through the Arc cloned by a worker.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just returned and has no other owner.
        let event = Arc::new(unsafe { OwnedFd::from_raw_fd(fd) });
        let (sender, receiver) = mpsc::channel();
        Ok(Self {
            event,
            sender,
            receiver,
            busy: false,
        })
    }

    pub fn event_fd(&self) -> RawFd {
        self.event.as_raw_fd()
    }

    pub fn is_busy(&self) -> bool {
        self.busy
    }

    /// Starts one blocking request. `Ok(false)` means an existing request is
    /// already serving the trigger, preserving idempotence without a queue.
    pub fn start(&mut self, request: FetchRequest) -> io::Result<bool> {
        if self.busy {
            return Ok(false);
        }
        let sender = self.sender.clone();
        let event = Arc::clone(&self.event);
        std::thread::Builder::new()
            .name("flux-subscription".to_string())
            .spawn(move || {
                let result = fetch(request);
                if sender.send(result).is_ok() {
                    signal(&event);
                }
            })?;
        self.busy = true;
        Ok(true)
    }

    /// Drains the event counter and takes the single completed result.
    pub fn take_result(&mut self) -> Option<FetchResult> {
        drain(self.event.as_raw_fd());
        let result = self.receiver.try_recv().ok();
        if result.is_some() {
            self.busy = false;
        }
        result
    }
}

/// Result of [`SubscriptionManager::configure`].
pub(crate) struct ConfigureOutcome {
    /// Non-empty when a bootstrap fetch failed to launch.
    pub error: Option<(String, Option<String>)>,
    /// True when remote sources became empty and waiting `subscribe` peers must
    /// be answered with `subscription_fetch_failed:disabled`.
    pub cleared_remote_sources: bool,
}

/// Result of [`SubscriptionManager::on_worker_result`].
pub(crate) enum FetchCompletion {
    /// No result was queued or a pending generation still owns the batch.
    Ignored,
    /// Stale epoch: complete any waiting controls.
    Stale,
    /// Authority `flux.toml` could not be parsed on completion.
    AuthorityError {
        token: String,
        detail: Option<String>,
    },
    /// Disabled or remote sources removed while in flight.
    DiscardedDisabled,
    /// Fetch batch processed cleanly.
    Processed {
        /// First failure summary if any source failed, or `None` to clear.
        error: Option<(String, Option<String>)>,
        /// True when at least one valid remote response is staged in `pending`
        /// and the reactor should converge.
        needs_converge: bool,
    },
}

/// Owns the subscription worker, refresh timer, pending batch and route-recovery
/// epoch state so the reactor stays free of fetch-lifecycle bookkeeping.
pub(crate) struct SubscriptionManager {
    worker: Worker,
    timer: Timer,
    pub state: Coordinator,
}

impl SubscriptionManager {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            worker: Worker::new()?,
            timer: Timer::new()?,
            state: Coordinator::default(),
        })
    }

    pub fn event_fd(&self) -> RawFd {
        self.worker.event_fd()
    }

    pub fn timer_fd(&self) -> RawFd {
        self.timer.as_raw_fd()
    }

    pub fn is_busy(&self) -> bool {
        self.worker.is_busy()
    }

    pub fn has_pending(&self) -> bool {
        matches!(self.state.phase, SubState::Staged { .. })
    }

    pub fn has_schedule(&self) -> bool {
        self.state.schedule.is_some()
    }

    pub fn pending_raw(&self) -> Option<&BTreeMap<RemoteSource, Vec<u8>>> {
        match &self.state.phase {
            SubState::Staged { raw, .. } => Some(raw),
            _ => None,
        }
    }

    /// Takes ownership of staged remote bytes, filtering to `nodes.remote_sources()`.
    pub fn take_pending_for(
        &mut self,
        nodes: &NodeConfig,
    ) -> Option<BTreeMap<RemoteSource, Vec<u8>>> {
        let mut raw = self.take_pending()?;
        raw.retain(|source, _| nodes.remote_sources().any(|current| current == source));
        (!raw.is_empty()).then_some(raw)
    }

    /// Takes ownership of all currently staged remote bytes.
    pub fn take_pending(&mut self) -> Option<BTreeMap<RemoteSource, Vec<u8>>> {
        if !matches!(self.state.phase, SubState::Staged { .. }) {
            return None;
        }
        let next = if std::mem::take(&mut self.state.refetch_pending) {
            SubState::QueuedForEngine
        } else {
            SubState::Idle
        };
        match std::mem::replace(&mut self.state.phase, next) {
            SubState::Staged { raw, .. } => Some(raw),
            _ => unreachable!("checked Staged above"),
        }
    }

    pub fn clear_queued_fetch(&mut self) {
        self.state.clear_queued_fetch();
    }

    pub fn take_queued_fetch(&mut self) -> bool {
        self.state.take_queued_fetch()
    }

    pub fn drain_timer(&self) {
        self.timer.drain();
    }

    pub fn disarm_timer(&self) {
        self.timer.disarm();
    }

    pub fn reset_on_disable(&mut self) {
        self.timer.disarm();
        self.state.reset_on_disable();
    }

    pub fn clear_pending(&mut self) {
        let _ = self.take_pending();
    }

    pub fn rearm_timer(&self, active: bool) {
        let Some((sources, interval)) = self.state.schedule.as_ref() else {
            self.timer.disarm();
            return;
        };
        if !active || sources.is_empty() || *interval == 0 {
            self.timer.disarm();
        } else {
            self.timer.arm(Duration::from_secs(*interval));
        }
    }

    pub fn refresh_default_route(
        &mut self,
        dataplane: &mut crate::dataplane::Manager,
        context: &str,
        logger: &mut Logger,
    ) {
        let route_ready = match dataplane.refresh_default_route_ready() {
            Ok(ready) => ready,
            Err(error) => {
                logger.log(&format!(
                    "cannot evaluate the default route during {context}: {error}"
                ));
                return;
            }
        };
        if !self.state.default_route_was_ready && route_ready {
            self.state.route_recovery_epoch = self.state.route_recovery_epoch.wrapping_add(1);
        }
        self.state.default_route_was_ready = route_ready;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_fetch(
        &mut self,
        config: &NodeConfig,
        disabled: bool,
        engine_busy: bool,
        reason: &str,
        dataplane: &mut crate::dataplane::Manager,
        logger: &mut Logger,
    ) -> Result<(), (String, Option<String>)> {
        if disabled {
            return Err((
                "subscription_fetch_failed:disabled".to_string(),
                Some("subscription refresh is unavailable while Flux is disabled".to_string()),
            ));
        }
        if config.remote_sources().next().is_none() {
            return Err((
                "subscription_fetch_failed:disabled".to_string(),
                Some("nodes.subscriptions has no remote subscription".to_string()),
            ));
        }
        if let SubState::Fetching { queued, .. } = &mut self.state.phase {
            *queued = true;
            return Ok(());
        }
        if engine_busy {
            match self.state.phase {
                SubState::Staged { .. } => self.state.refetch_pending = true,
                _ => self.state.phase = SubState::QueuedForEngine,
            }
            return Ok(());
        }
        if self.worker.is_busy() {
            self.state.refetch_pending = true;
            return Ok(());
        }
        self.state.phase = SubState::Idle;
        self.state.refetch_pending = false;
        self.refresh_default_route(dataplane, "subscription fetch start", logger);
        let route_epoch = self.state.route_recovery_epoch;
        self.state.fetch_epoch = self.state.fetch_epoch.saturating_add(1);
        let epoch = self.state.fetch_epoch;
        let request = FetchRequest {
            sources: config.remote_sources().cloned().collect(),
            policy: config.fetch.clone(),
            epoch,
        };
        match self.worker.start(request) {
            Ok(true) => {
                self.state.phase = SubState::Fetching {
                    epoch,
                    route_epoch,
                    queued: false,
                };
                logger.log(&format!("subscription fetch started ({reason})"));
                Ok(())
            }
            Ok(false) => {
                self.state.refetch_pending = true;
                Ok(())
            }
            Err(error) => Err((
                "subscription_fetch_failed:worker".into(),
                Some(format!("cannot start subscription worker: {error}")),
            )),
        }
    }

    /// Reconciles the refresh timer schedule and immediately launches a
    /// bootstrap fetch when a newly introduced remote source has no cache yet.
    #[allow(clippy::too_many_arguments)]
    pub fn ensure_schedule(
        &mut self,
        layout: &Layout,
        config: &NodeConfig,
        active: bool,
        engine_busy: bool,
        dataplane: &mut crate::dataplane::Manager,
        logger: &mut Logger,
    ) -> Result<(), (String, Option<String>)> {
        let sources: Vec<_> = config.remote_sources().cloned().collect();
        if sources.is_empty() {
            self.state.schedule = None;
            self.timer.disarm();
            return Ok(());
        }
        let introduced_source = sources.iter().any(|source| {
            self.state
                .schedule
                .as_ref()
                .is_none_or(|(previous, _)| !previous.contains(source))
        });
        let schedule = (sources, config.fetch.interval);
        if self.state.schedule.as_ref() != Some(&schedule) {
            self.state.schedule = Some(schedule);
            self.rearm_timer(active);
        }
        if introduced_source {
            let snapshots = source_snapshots(layout, config, self.pending_raw());
            if snapshots.raw.len() < config.remote_sources().count() {
                self.start_fetch(
                    config,
                    !active,
                    engine_busy,
                    "new source configuration",
                    dataplane,
                    logger,
                )?;
            }
        }
        Ok(())
    }

    /// Updates schedule and prunes obsolete cache files after a policy adoption.
    #[allow(clippy::too_many_arguments)]
    pub fn configure(
        &mut self,
        layout: &Layout,
        config: &NodeConfig,
        sources_changed: bool,
        active: bool,
        engine_busy: bool,
        dataplane: &mut crate::dataplane::Manager,
        logger: &mut Logger,
    ) -> ConfigureOutcome {
        if sources_changed && engine_busy {
            self.state.reconfigure_queued = true;
            return ConfigureOutcome {
                error: None,
                cleared_remote_sources: false,
            };
        }
        let error = self
            .ensure_schedule(layout, config, active, engine_busy, dataplane, logger)
            .err();
        if let Err(err) = prune_cache(layout, config) {
            logger.warn(&format!("source cache cleanup: {err}"));
        }
        if config.remote_sources().next().is_none() {
            self.state.retry_on_route = false;
            self.state.reconfigure_queued = false;
            self.state.clear_queued_fetch();
            self.clear_pending();
            return ConfigureOutcome {
                error,
                cleared_remote_sources: true,
            };
        }
        ConfigureOutcome {
            error,
            cleared_remote_sources: false,
        }
    }

    /// Processes a completed worker fetch when epoll signals `event_fd`.
    #[allow(clippy::too_many_arguments)]
    pub fn on_worker_result(
        &mut self,
        layout: &Layout,
        authority: Result<FluxConfig, (String, Option<String>)>,
        active: bool,
        engine_busy: bool,
        dataplane: &mut crate::dataplane::Manager,
        logger: &mut Logger,
    ) -> FetchCompletion {
        let Some(completed) = self.worker.take_result() else {
            return FetchCompletion::Ignored;
        };
        let (expected_epoch, fetch_route_epoch, mut was_queued) =
            match std::mem::replace(&mut self.state.phase, SubState::Idle) {
                SubState::Fetching {
                    epoch,
                    route_epoch,
                    queued,
                } => (epoch, route_epoch, queued),
                other => {
                    self.state.phase = other;
                    (
                        self.state.fetch_epoch,
                        self.state.route_recovery_epoch,
                        false,
                    )
                }
            };
        was_queued |= std::mem::take(&mut self.state.refetch_pending);
        if completed.epoch != expected_epoch || completed.epoch != self.state.fetch_epoch {
            logger.debug("discarded a late subscription fetch result");
            if was_queued && active && !matches!(self.state.phase, SubState::Fetching { .. }) {
                self.state.phase = SubState::QueuedForEngine;
            }
            self.rearm_timer(active);
            return FetchCompletion::Stale;
        }
        let flux = match authority {
            Ok(config) => config,
            Err((token, detail)) => {
                if was_queued && active {
                    self.state.phase = SubState::QueuedForEngine;
                }
                self.rearm_timer(active);
                return FetchCompletion::AuthorityError { token, detail };
            }
        };
        let config = &flux.nodes;
        let _ = self.ensure_schedule(layout, config, active, engine_busy, dataplane, logger);
        if !active || config.remote_sources().next().is_none() {
            self.state.clear_queued_fetch();
            self.clear_pending();
            return FetchCompletion::DiscardedDisabled;
        }

        let mut raw = BTreeMap::new();
        let mut failures = Vec::new();
        let mut transport_failed = false;
        let requested: BTreeSet<_> = completed
            .sources
            .iter()
            .map(|(source, _)| source.clone())
            .collect();
        was_queued |= config
            .remote_sources()
            .any(|source| !requested.contains(source));

        for (source, result) in completed.sources {
            let position = config.sources.iter().find_map(|input| match input {
                NodeSource::Remote {
                    source: current,
                    position,
                } if current == &source => Some(position),
                _ => None,
            });
            let Some(position) = position else { continue };
            match result {
                Ok(bytes) => match config.policy.remote_with_warnings(&bytes) {
                    Ok((_, warnings)) => {
                        for warning in warnings {
                            logger.log(&format!("{position}: {warning}"));
                        }
                        raw.insert(source, bytes);
                    }
                    Err(error) => {
                        let (token, detail) = subscription_error_status(&error);
                        failures.push((token, format!("{position}: {detail}")));
                    }
                },
                Err(error) => {
                    transport_failed = true;
                    failures.push((error.token, format!("{position}: {}", error.detail)));
                }
            }
        }
        self.state.retry_on_route = transport_failed;
        if transport_failed {
            self.refresh_default_route(dataplane, "subscription fetch failure", logger);
            if self.state.route_recovery_epoch != fetch_route_epoch {
                self.state.retry_on_route = false;
                was_queued = true;
            }
        }
        self.rearm_timer(active);
        let error = failures.first().map(|(token, _)| {
            (
                token.clone(),
                Some(
                    failures
                        .iter()
                        .map(|(token, detail)| format!("{token}: {detail}"))
                        .collect::<Vec<_>>()
                        .join("; "),
                ),
            )
        });
        if raw.is_empty() {
            if matches!(self.state.phase, SubState::Staged { .. }) {
                self.state.phase = SubState::Idle;
            }
            if was_queued {
                match &mut self.state.phase {
                    SubState::Fetching { queued, .. } => *queued = true,
                    phase => *phase = SubState::QueuedForEngine,
                }
            }
            return FetchCompletion::Processed {
                error,
                needs_converge: false,
            };
        }
        let needs_converge = if let SubState::Fetching { queued, .. } = &mut self.state.phase {
            *queued |= was_queued;
            false
        } else {
            self.state.refetch_pending |= was_queued;
            self.state.phase = SubState::Staged {
                epoch: completed.epoch,
                raw,
            };
            true
        };
        FetchCompletion::Processed {
            error,
            needs_converge,
        }
    }

    /// Evaluates whether a debounced route change recovered default egress
    /// after a transport-failed fetch.
    pub fn should_retry_on_route(
        &mut self,
        dataplane: &mut crate::dataplane::Manager,
        logger: &mut Logger,
    ) -> bool {
        let recovery_epoch = self.state.route_recovery_epoch;
        self.refresh_default_route(dataplane, "subscription route recovery", logger);
        if !self.state.retry_on_route || self.state.route_recovery_epoch == recovery_epoch {
            return false;
        }
        self.state.retry_on_route = false;
        true
    }

    /// Atomically persists validated remote bytes to the source cache.
    pub fn commit_raw(
        &mut self,
        layout: &Layout,
        nodes: &NodeConfig,
        raw_map: BTreeMap<RemoteSource, Vec<u8>>,
        logger: &mut Logger,
    ) -> Result<bool, (String, String)> {
        let mut failures = Vec::new();
        for (source, raw) in raw_map {
            if !nodes.remote_sources().any(|current| current == &source) {
                continue;
            }
            let path = layout.source_cache(&source);
            let unchanged =
                read_capped(&path, MAX_SUBSCRIPTION_BYTES + 1).is_ok_and(|current| current == raw);
            if !unchanged {
                if let Err(error) = layout
                    .ensure_source_cache()
                    .and_then(|()| write_private_replace(&path, &raw))
                {
                    failures.push(format!("source {}: {error}", source.id()));
                }
            }
        }
        if failures.is_empty() {
            logger.log("accepted source responses committed atomically");
            Ok(true)
        } else {
            Err((
                "subscription_fetch_failed:cache_write".into(),
                failures.join("; "),
            ))
        }
    }
}

/// ureq is built with `rustls-no-provider`, so the crypto provider is a choice
/// made here rather than a feature flag's side effect. Installing it as the
/// process default is what ureq consults; a second install attempt only
/// reports that one is already in place, which is the state we want.
fn ensure_crypto_provider() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        // `rustls` 0.23.49 deprecated `ring` in favour of `aws-lc-rs`, which
        // would drag CMake/NASM into NDK cross-compilation; keep `ring`.
        #[allow(deprecated)]
        let _already_installed = rustls::crypto::ring::default_provider().install_default();
    });
}

fn fetch(request: FetchRequest) -> FetchResult {
    let epoch = request.epoch;
    let deadline = std::time::Instant::now() + crate::limits::MAX_FETCH_BATCH;
    let roots = load_android_roots();
    let empty_certs: Vec<Certificate<'static>> = Vec::new();
    let mut used = 0usize;
    let sources = request
        .sources
        .into_iter()
        .map(|source| {
            if std::time::Instant::now() >= deadline {
                return (
                    source,
                    Err(FetchError {
                        token: "subscription_fetch_failed:deadline_exceeded".into(),
                        detail: "the fetch batch reached its wall-clock limit".into(),
                    }),
                );
            }
            let remaining = MAX_SUBSCRIPTION_BATCH_BYTES.saturating_sub(used);
            if remaining == 0 {
                return (
                    source,
                    Err(FetchError {
                        token: "subscription_fetch_failed:too_large".into(),
                        detail: "the fetch batch exceeded the total body budget".into(),
                    }),
                );
            }
            let is_https = source
                .url()
                .split_once(':')
                .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https"));
            let result = match &roots {
                Err(error) if is_https => Err(error.clone()),
                Ok(certs) => fetch_source(
                    &request.policy,
                    certs,
                    &source,
                    is_https,
                    remaining,
                    deadline,
                ),
                Err(_) => fetch_source(
                    &request.policy,
                    &empty_certs,
                    &source,
                    false,
                    remaining,
                    deadline,
                ),
            };
            if let Ok(bytes) = &result {
                used = used.saturating_add(bytes.len());
            }
            (source, result)
        })
        .collect();
    FetchResult { sources, epoch }
}

fn fetch_agent(
    policy: &FetchConfig,
    certs: &[Certificate<'static>],
    https_only: bool,
    timeout: Duration,
) -> ureq::Agent {
    ensure_crypto_provider();
    let tls = TlsConfig::builder()
        .root_certs(RootCerts::new_with_certs(certs))
        .build();
    let user_agent = if policy.user_agent.is_empty() {
        format!("Flux/{} (sing-box; Android)", flux_core::VERSION)
    } else {
        policy.user_agent.clone()
    };
    ureq::Agent::config_builder()
        .proxy(None)
        .https_only(https_only)
        .max_redirects(0)
        .timeout_global(Some(timeout))
        .user_agent(user_agent)
        .tls_config(tls)
        .build()
        .new_agent()
}

fn fetch_source(
    policy: &FetchConfig,
    certs: &[Certificate<'static>],
    source: &RemoteSource,
    is_https: bool,
    remaining_batch: usize,
    deadline: std::time::Instant,
) -> Result<Vec<u8>, FetchError> {
    let attempts = u64::from(DEFAULT_FETCH_RETRIES) + 1;
    let mut last_failure: Option<(u64, &'static str, String)> = None;
    for attempt in 1..=attempts {
        let remaining_time = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining_time.is_zero() {
            return Err(FetchError {
                token: "subscription_fetch_failed:deadline_exceeded".into(),
                detail: "the fetch batch reached its wall-clock limit".into(),
            });
        }
        let timeout = Duration::from_secs(DEFAULT_FETCH_TIMEOUT_SECS).min(remaining_time);
        let agent = fetch_agent(policy, certs, is_https, timeout);
        match fetch_once(&agent, source.url(), is_https, remaining_batch, deadline) {
            Ok(bytes) => return Ok(bytes),
            Err((reason, detail)) if !retryable_fetch(reason, &detail) => {
                return Err(FetchError {
                    token: format!("subscription_fetch_failed:{reason}"),
                    detail: format!("attempt {attempt}/{attempts}: {detail}"),
                });
            }
            Err((reason, detail)) => {
                last_failure = Some((attempt, reason, detail));
            }
        }
    }

    let (attempt, reason, detail) = last_failure.expect("at least one attempt ran");
    Err(FetchError {
        token: format!("subscription_fetch_failed:{reason}"),
        detail: format!("attempt {attempt}/{attempts}: {detail}"),
    })
}

fn retryable_fetch(reason: &str, detail: &str) -> bool {
    match reason {
        "too_large" | "url" | "tls_downgrade" | "redirect" => false,
        "http" if detail.contains("HTTP status 4") => false,
        _ => true,
    }
}

/// Names the cause of a failed request (§23.1: `subscription_fetch_failed:<reason>`
/// distinguishes DNS, TLS, HTTP status and timeout) without echoing the URL,
/// which carries the provider token. ureq's own `Display` is safe for every
/// variant kept here; `BadUri` is the one that would repeat the URL, so it is
/// described rather than printed.
fn classify(error: &ureq::Error) -> (&'static str, String) {
    match error {
        ureq::Error::StatusCode(code) => ("http", format!("HTTP status {code}")),
        ureq::Error::HostNotFound => ("dns", "host name did not resolve".to_string()),
        ureq::Error::Timeout(phase) => ("timeout", format!("timed out during {phase}")),
        ureq::Error::ConnectionFailed => ("connect", "connection failed".to_string()),
        ureq::Error::Rustls(inner) => ("tls", format!("TLS handshake failed: {inner}")),
        ureq::Error::Tls(inner) => ("tls", format!("TLS failed: {inner}")),
        ureq::Error::Pem(inner) => ("tls", format!("root certificate PEM: {inner:?}")),
        ureq::Error::Io(inner) => classify_io(inner),
        ureq::Error::BadUri(_) => ("url", "the subscription URL is malformed".to_string()),
        ureq::Error::RequireHttpsOnly(_) => (
            "tls_downgrade",
            "https subscription refused non-https redirect or scheme".to_string(),
        ),
        ureq::Error::TooManyRedirects | ureq::Error::RedirectFailed => {
            ("redirect", format!("{error}"))
        }
        ureq::Error::BodyExceedsLimit(_) => ("too_large", format!("{error}")),
        other => ("request", format!("{other}")),
    }
}

/// Bionic's getaddrinfo surfaces as `Error::Io` rather than `HostNotFound`
/// when the lookup itself fails. The message is the only stable discriminator
/// and never contains the URL.
fn classify_io(error: &io::Error) -> (&'static str, String) {
    let detail = error.to_string();
    let lower = detail.to_ascii_lowercase();
    if lower.contains("failed to lookup address")
        || lower.contains("no address associated")
        || lower.contains("name or service not known")
        || lower.contains("temporary failure in name resolution")
        || lower.contains("nodename nor servname")
    {
        ("dns", detail)
    } else {
        ("io", format!("I/O error: {detail}"))
    }
}

fn fetch_once(
    agent: &ureq::Agent,
    url: &str,
    is_https: bool,
    remaining_batch: usize,
    deadline: std::time::Instant,
) -> Result<Vec<u8>, (&'static str, String)> {
    let cap = remaining_batch.min(MAX_SUBSCRIPTION_BYTES);
    let mut current = url.to_string();
    let mut require_https = is_https;
    for hop in 0..=MAX_REDIRECT_HOPS {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err((
                "timeout",
                "the fetch batch reached its wall-clock limit".to_string(),
            ));
        }
        let per_hop = Duration::from_secs(DEFAULT_FETCH_TIMEOUT_SECS).min(remaining);
        let mut response = agent
            .get(&current)
            .config()
            .timeout_global(Some(per_hop))
            .build()
            .call()
            .map_err(|error| classify(&error))?;
        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop == MAX_REDIRECT_HOPS {
                return Err((
                    "redirect",
                    format!("too many redirects (limit {MAX_REDIRECT_HOPS})"),
                ));
            }
            let Some(location) = response
                .headers()
                .get(ureq::http::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|value| !value.is_empty())
            else {
                return Err((
                    "redirect",
                    format!("HTTP status {status} missing Location header"),
                ));
            };
            let (next_url, next_require_https) =
                resolve_redirect_target(&current, location, require_https)?;
            current = next_url;
            require_https = next_require_https;
            continue;
        }
        if (300..400).contains(&status) {
            return Err(("http", format!("HTTP status {status}")));
        }
        return response
            .body_mut()
            .with_config()
            .limit(u64::try_from(cap).expect("the subscription limit fits in u64"))
            .read_to_vec()
            .map_err(|error| classify(&error));
    }
    Err((
        "redirect",
        format!("too many redirects (limit {MAX_REDIRECT_HOPS})"),
    ))
}

fn has_scheme_prefix(location: &str) -> bool {
    let mut bytes = location.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    for byte in bytes {
        if byte == b':' {
            return true;
        }
        if !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')) {
            return false;
        }
    }
    false
}

fn resolve_redirect_target(
    base: &str,
    location: &str,
    require_https: bool,
) -> Result<(String, bool), (&'static str, String)> {
    let base_uri: ureq::http::Uri = base
        .parse()
        .map_err(|_| ("url", "the subscription URL is malformed".to_string()))?;
    let base_scheme = base_uri
        .scheme_str()
        .ok_or_else(|| ("url", "the subscription URL is malformed".to_string()))?;
    let base_authority = base_uri
        .authority()
        .map(|authority| authority.as_str())
        .ok_or_else(|| ("url", "the subscription URL is malformed".to_string()))?;

    let location = location
        .split_once('#')
        .map_or(location, |(without_fragment, _)| without_fragment);
    if location.is_empty() {
        return Err(("redirect", "redirect target URL is empty".to_string()));
    }

    let candidate = if location.starts_with("//") {
        format!("{base_scheme}:{location}")
    } else if has_scheme_prefix(location) {
        location.to_string()
    } else if location.starts_with('/') {
        format!("{base_scheme}://{base_authority}{location}")
    } else if location.starts_with('?') {
        let base_path = base_uri.path();
        format!("{base_scheme}://{base_authority}{base_path}{location}")
    } else {
        let base_path = base_uri.path();
        let dir = match base_path.rfind('/') {
            Some(pos) => &base_path[..=pos],
            None => "/",
        };
        format!("{base_scheme}://{base_authority}{dir}{location}")
    };

    let target: ureq::http::Uri = candidate
        .parse()
        .map_err(|_| ("redirect", "redirect target URL is malformed".to_string()))?;
    let scheme = target.scheme_str().ok_or_else(|| {
        (
            "redirect",
            "redirect target URL is missing scheme".to_string(),
        )
    })?;
    let next_is_https = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return Err((
            "redirect",
            "redirect target used an unsupported scheme".to_string(),
        ));
    };
    if require_https && !next_is_https {
        return Err((
            "tls_downgrade",
            "https subscription refused non-https redirect".to_string(),
        ));
    }
    let host = target
        .host()
        .filter(|host| !host.is_empty())
        .ok_or_else(|| {
            (
                "redirect",
                "redirect target URL is missing host".to_string(),
            )
        })?;
    if is_forbidden_redirect_host(host) {
        return Err((
            "redirect",
            "redirect target host is loopback, link-local, or unspecified".to_string(),
        ));
    }
    Ok((candidate, require_https || next_is_https))
}

fn is_forbidden_redirect_host(raw_host: &str) -> bool {
    let unbracketed = raw_host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(raw_host);
    let without_zone = unbracketed
        .split_once('%')
        .map_or(unbracketed, |(addr, _)| addr);
    let normalized = without_zone.trim_end_matches('.').to_ascii_lowercase();
    if normalized == "localhost" || normalized.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local() || v4.is_unspecified(),
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    || v6.to_ipv4_mapped().is_some_and(|v4| {
                        v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
                    })
            }
        };
    }
    // Reject non-canonical numeric IP literals (e.g. `0x7f000001`, `2130706433`,
    // `127.1`, `0177.0.0.1`) that some libc resolvers accept.
    !normalized.is_empty()
        && normalized
            .split('.')
            .all(|label| label.as_bytes().first().is_some_and(u8::is_ascii_digit))
}

fn load_android_roots() -> Result<Vec<Certificate<'static>>, FetchError> {
    let dirs: Vec<&Path> = ANDROID_CERT_DIRS.iter().map(Path::new).collect();
    load_roots_from_dirs(&dirs)
}

fn load_roots_from_dirs(dirs: &[&Path]) -> Result<Vec<Certificate<'static>>, FetchError> {
    let mut certs = Vec::new();
    let mut total_bytes = 0usize;
    'dirs: for directory in dirs {
        let Ok(entries) = fs::read_dir(directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let remaining = crate::limits::MAX_ANDROID_CERTS_TOTAL.saturating_sub(total_bytes);
            if remaining == 0 {
                break 'dirs;
            }
            let Ok(file) = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(entry.path())
            else {
                continue;
            };
            let Ok(metadata) = file.metadata() else {
                continue;
            };
            if !metadata.is_file() {
                continue;
            }
            let cap = crate::limits::MAX_ANDROID_CERT_BYTES.min(remaining);
            let mut bytes = Vec::new();
            if file.take((cap + 1) as u64).read_to_end(&mut bytes).is_err() {
                continue;
            }
            if bytes.len() > crate::limits::MAX_ANDROID_CERT_BYTES {
                continue;
            }
            if bytes.len() > remaining {
                continue;
            }
            total_bytes = total_bytes.saturating_add(bytes.len());
            parse_certificates(&bytes, &mut certs);
        }
    }
    if certs.is_empty() {
        return Err(FetchError {
            token: "subscription_fetch_failed:no_root_certificates".to_string(),
            detail: format!(
                "no root certificate could be read; tried {}",
                ANDROID_CERT_DIRS.join(", ")
            ),
        });
    }
    Ok(certs)
}

/// Loads all PEM certificate blocks from `bytes`, or falls back to parsing
/// `bytes` as a single DER-encoded X.509 certificate (Android user CAs under
/// `/data/misc/user/0/cacerts-added/` may be stored in DER or PEM).
fn parse_certificates(bytes: &[u8], out: &mut Vec<Certificate<'static>>) {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let mut found_pem = false;
    let mut offset = 0usize;
    while let Some(rel_start) = find_subslice(&bytes[offset..], BEGIN) {
        let start = offset + rel_start;
        let Some(rel_end) = find_subslice(&bytes[start..], END) else {
            break;
        };
        let end = start + rel_end + END.len();
        if let Ok(cert) = Certificate::from_pem(&bytes[start..end]) {
            out.push(cert.to_owned());
            found_pem = true;
        }
        offset = end;
    }
    if !found_pem {
        if let Ok(cert) = Certificate::from_pem(bytes) {
            out.push(cert.to_owned());
        } else if is_der_sequence(bytes) {
            out.push(Certificate::from_der(bytes).to_owned());
        }
    }
}

/// Checks whether `bytes` is a single definite-length ASN.1 DER SEQUENCE TLV
/// spanning the entire buffer (avoiding mistaking plain text starting with
/// ASCII `'0'` (`0x30`) for a DER-encoded X.509 certificate).
fn is_der_sequence(bytes: &[u8]) -> bool {
    if bytes.len() < 2 || bytes[0] != 0x30 {
        return false;
    }
    let len_byte = bytes[1];
    let (header_len, body_len) = if len_byte & 0x80 == 0 {
        (2usize, len_byte as usize)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 || bytes.len() < 2 + count {
            return false;
        }
        // DER requires minimal-length encoding: leading length byte cannot be 0,
        // and long form must represent a length >= 128.
        if bytes[2] == 0 {
            return false;
        }
        let mut len = 0usize;
        for &b in &bytes[2..2 + count] {
            len = (len << 8) | (b as usize);
        }
        if len < 0x80 {
            return false;
        }
        (2 + count, len)
    };
    body_len > 0 && header_len.checked_add(body_len) == Some(bytes.len())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn signal(event: &OwnedFd) {
    let value = 1u64.to_ne_bytes();
    // SAFETY: event is a live eventfd and value is the required eight bytes.
    unsafe {
        libc::write(event.as_raw_fd(), value.as_ptr().cast(), value.len());
    }
}

fn drain(fd: RawFd) {
    let mut value = [0u8; 8];
    // SAFETY: fd is a non-blocking eventfd and value is an eight-byte buffer.
    unsafe {
        libc::read(fd, value.as_mut_ptr().cast(), value.len());
    }
}

#[cfg(test)]
mod tests {
    use super::classify_io;
    use std::io;

    #[test]
    fn pruning_keeps_inputs_and_unrelated_files() {
        use flux_core::config::FluxConfig;
        use std::{fs, os::unix::fs::symlink};

        let root = std::env::temp_dir().join(format!("flux-source-pruning-{}", std::process::id()));
        let layout = crate::layout::Layout::at(root.clone());
        layout.ensure().unwrap();
        layout.ensure_source_cache().unwrap();
        let config =
            FluxConfig::parse(b"[nodes]\nsubscriptions = ['https://example.invalid/sub']").unwrap();
        let active = config.nodes.remote_sources().next().unwrap();
        let cache = layout.source_cache_dir();
        let active_name = format!("{}.raw", active.id());
        let stale_name = format!("{}.raw", "a".repeat(64));
        let directory = format!("{}.raw", "b".repeat(64));
        let link = format!("{}.raw", "c".repeat(64));
        for name in [&active_name, &stale_name, "daemon.lock", ".other.tmp"] {
            fs::write(cache.join(name), b"keep unless owned and obsolete").unwrap();
        }
        fs::create_dir(cache.join(&directory)).unwrap();
        symlink(cache.join(&active_name), cache.join(&link)).unwrap();

        super::prune_cache(&layout, &config.nodes).unwrap();
        assert!(!cache.join(stale_name).exists());
        for name in [&active_name, &directory, &link, "daemon.lock", ".other.tmp"] {
            assert!(cache.join(name).exists(), "{name} must survive");
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn redirect_validation_blocks_downgrade_and_local_hosts_without_echoing_url() {
        assert_eq!(
            super::resolve_redirect_target("https://a.example/dir/1", "2?t=x", true).unwrap(),
            ("https://a.example/dir/2?t=x".to_string(), true)
        );
        assert_eq!(
            super::resolve_redirect_target("https://a.example/dir/1", "/root", true).unwrap(),
            ("https://a.example/root".to_string(), true)
        );
        assert_eq!(
            super::resolve_redirect_target(
                "https://a.example/dir/1?old=1",
                "?token=new#frag",
                true
            )
            .unwrap(),
            ("https://a.example/dir/1?token=new".to_string(), true)
        );
        assert_eq!(
            super::resolve_redirect_target("https://a.example/dir/1", "2#frag", true).unwrap(),
            ("https://a.example/dir/2".to_string(), true)
        );
        assert_eq!(
            super::resolve_redirect_target("https://a.example/1", "https://1.1.1.1/sub", true)
                .unwrap(),
            ("https://1.1.1.1/sub".to_string(), true)
        );
        assert_eq!(
            super::resolve_redirect_target(
                "https://a.example/1",
                "https://0.example.com/sub",
                true
            )
            .unwrap(),
            ("https://0.example.com/sub".to_string(), true)
        );
        assert_eq!(
            super::resolve_redirect_target("http://a.example/1", "https://b.example/2", false)
                .unwrap(),
            ("https://b.example/2".to_string(), true)
        );

        let (reason, detail) = super::resolve_redirect_target(
            "https://a.example/secret-token",
            "http://b.example/secret-token",
            true,
        )
        .unwrap_err();
        assert_eq!(reason, "tls_downgrade");
        assert!(!detail.contains("secret-token"));

        for bad in [
            "https://localhost/secret",
            "https://sub.localhost./secret",
            "http://127.0.0.1:9090/secret",
            "https://127.0.1.1/secret",
            "https://0.0.0.0/secret",
            "https://169.254.169.254/secret",
            "https://[::1]/secret",
            "https://[::]/secret",
            "https://[fe80::1]/secret",
            "https://[::ffff:127.0.0.1]/secret",
            "https://0x7f000001/secret",
            "https://2130706433/secret",
            "https://127.1/secret",
            "https://0177.0.0.1/secret",
            "#secret-only",
            "file:///etc/passwd",
        ] {
            let (reason, detail) =
                super::resolve_redirect_target("http://a.example/1", bad, false).unwrap_err();
            assert_eq!(reason, "redirect", "{bad}");
            assert!(!detail.contains("secret"), "{bad}");
        }
    }

    #[test]
    fn fetch_once_fails_immediately_when_deadline_expired() {
        let policy = flux_core::config::FetchConfig::default();
        let agent = super::fetch_agent(&policy, &[], false, std::time::Duration::from_secs(10));
        let expired = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_millis(1))
            .unwrap_or_else(std::time::Instant::now);
        let (reason, _) =
            super::fetch_once(&agent, "http://127.0.0.1:1/sub", false, 1024, expired).unwrap_err();
        assert_eq!(reason, "timeout");
    }

    #[test]
    fn coordinator_substate_tracks_queued_and_staged_refetch() {
        let mut mgr = super::SubscriptionManager::new().unwrap();
        mgr.state.phase = super::SubState::Fetching {
            epoch: 1,
            route_epoch: 0,
            queued: true,
        };
        // Never consume while a worker is actively fetching.
        assert!(!mgr.take_queued_fetch());
        mgr.clear_queued_fetch();
        assert!(matches!(
            mgr.state.phase,
            super::SubState::Fetching { queued: false, .. }
        ));

        let src =
            flux_core::subscription::RemoteSource::parse("https://example.invalid/sub").unwrap();
        let mut raw = std::collections::BTreeMap::new();
        raw.insert(src, b"data".to_vec());
        mgr.state.phase = super::SubState::Staged { epoch: 2, raw };
        mgr.state.refetch_pending = true;
        assert!(mgr.take_pending().is_some());
        assert!(matches!(mgr.state.phase, super::SubState::QueuedForEngine));
        assert!(mgr.take_queued_fetch());
        assert!(matches!(mgr.state.phase, super::SubState::Idle));
    }

    #[test]
    fn load_roots_skips_symlinks_and_oversize_files() {
        use std::{fs, os::unix::fs::symlink};
        let dir = std::env::temp_dir().join(format!("flux-roots-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let outside = dir.join("outside.der");
        fs::write(&outside, [0x30u8, 0x03, 0x02, 0x01, 0x01]).unwrap();
        let store = dir.join("store");
        fs::create_dir_all(&store).unwrap();
        symlink(&outside, store.join("link.0")).unwrap();
        fs::write(
            store.join("huge.0"),
            vec![b'A'; crate::limits::MAX_ANDROID_CERT_BYTES + 16],
        )
        .unwrap();
        assert!(super::load_roots_from_dirs(&[store.as_path()]).is_err());

        fs::write(store.join("ok.0"), [0x30u8, 0x03, 0x02, 0x01, 0x01]).unwrap();
        let certs = super::load_roots_from_dirs(&[store.as_path()]).unwrap();
        assert_eq!(certs.len(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn lookup_failures_are_dns() {
        let error = io::Error::other(
            "failed to lookup address information: No address associated with hostname",
        );
        let (token, detail) = classify_io(&error);
        assert_eq!(token, "dns");
        assert!(detail.contains("failed to lookup address information"));
    }

    #[test]
    fn four_xx_and_oversize_are_not_retried() {
        assert!(!super::retryable_fetch("http", "HTTP status 404"));
        assert!(!super::retryable_fetch("too_large", "limit"));
        assert!(!super::retryable_fetch("tls_downgrade", "downgrade"));
        assert!(super::retryable_fetch("http", "HTTP status 503"));
        assert!(super::retryable_fetch("timeout", "timed out during send"));
    }

    #[test]
    fn oversize_body_returns_too_large_and_is_not_retried() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hits_srv = Arc::clone(&hits);
        let done_srv = Arc::clone(&done);
        let server = std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                if done_srv.load(Ordering::SeqCst) {
                    break;
                }
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut req = [0u8; 512];
                let _ = stream.read(&mut req);
                let body = vec![b'A'; 200];
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
            }
        });

        let source =
            flux_core::subscription::RemoteSource::parse(&format!("http://127.0.0.1:{port}/sub"))
                .unwrap();
        let policy = flux_core::config::FetchConfig::default();
        let err = super::fetch_source(
            &policy,
            &[],
            &source,
            false,
            64,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .unwrap_err();
        done.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        let _ = server.join();
        assert_eq!(err.token, "subscription_fetch_failed:too_large");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "oversize response must never be retried"
        );
    }

    #[test]
    fn der_sequence_validation_rejects_ascii_zero_and_accepts_tlv() {
        assert!(!super::is_der_sequence(b"0000-not-a-cert"));
        assert!(!super::is_der_sequence(b"0"));
        assert!(!super::is_der_sequence(&[0x30, 0x00]));
        assert!(!super::is_der_sequence(&[0x30, 0x80, 0x01]));
        assert!(!super::is_der_sequence(&[0x30, 0x81, 0x05, 1, 2, 3, 4, 5]));
        assert!(super::is_der_sequence(&[0x30, 0x03, 0x02, 0x01, 0x01]));
        let mut long = vec![0x30, 0x81, 0x80];
        long.extend(std::iter::repeat_n(0x01u8, 0x80));
        assert!(super::is_der_sequence(&long));
        long.push(0x00);
        assert!(!super::is_der_sequence(&long));
    }
}
