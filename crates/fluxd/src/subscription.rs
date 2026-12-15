//! Blocking subscription transport kept outside the single-threaded reactor.
//!
//! The worker owns no daemon state. It reads Android's certificate stores,
//! performs one bounded ureq transaction (including configured retries), sends
//! the result through an in-process channel, and wakes epoll through eventfd.
//! The coordinator owns schedule, pending batch and epoch state. The reactor
//! is notified when a candidate should open (blueprint §28.3–§28.7).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use ureq::tls::{Certificate, RootCerts, TlsConfig};

use crate::epoll::Timer;
use crate::layout::{read_capped, write_private_replace, Layout};
use crate::logger::Logger;
use flux_core::config::{FetchConfig, FluxConfig, NodeConfig};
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

/// Remove only private, source-shaped regular files that are no longer inputs
/// and interrupted atomic writes. The reactor alone writes this cache, so no
/// writer is concurrent with pruning.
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
        let interrupted = name
            .strip_prefix('.')
            .and_then(|name| name.strip_suffix(".raw.write.tmp"));
        let Some(id) = interrupted.or_else(|| name.strip_suffix(".raw")) else {
            continue;
        };
        if id.len() != 64
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || (interrupted.is_none() && nodes.remote_sources().any(|source| source.id() == id))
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
/// Whole-batch wall clock. Per-source `timeout` still applies inside ureq.
pub const MAX_FETCH_BATCH: Duration = Duration::from_secs(60);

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

/// Accepted remote bytes waiting for the engine transaction that used them.
#[derive(Debug)]
pub struct Pending {
    pub raw: BTreeMap<RemoteSource, Vec<u8>>,
    /// Engine generation that began validating this batch, if any.
    pub generation: Option<u64>,
}

/// Schedule, pending batch and route-recovery epochs. The reactor does not
/// keep a second copy of these fields.
#[derive(Debug, Default)]
pub struct Coordinator {
    pub schedule: Option<(Vec<RemoteSource>, u64)>,
    pub pending: Option<Pending>,
    pub fetch_queued: bool,
    pub reconfigure_queued: bool,
    pub retry_on_route: bool,
    pub default_route_was_ready: bool,
    pub route_recovery_epoch: u64,
    pub fetch_route_epoch: u64,
    pub fetch_epoch: u64,
}

impl Coordinator {
    pub fn reset_on_disable(&mut self) {
        self.schedule = None;
        self.retry_on_route = false;
        self.default_route_was_ready = false;
        self.pending = None;
        self.fetch_queued = false;
        self.reconfigure_queued = false;
    }

    pub fn discard_generation(&mut self, generation: u64) {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.generation == Some(generation))
        {
            self.pending = None;
        }
    }

    pub fn take_pending_if_generation(&mut self, generation: Option<u64>) -> Option<Pending> {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.generation == generation)
        {
            self.pending.take()
        } else {
            None
        }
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
        self.state.pending.is_some()
    }

    pub fn has_schedule(&self) -> bool {
        self.state.schedule.is_some()
    }

    pub fn pending_raw(&self) -> Option<&BTreeMap<RemoteSource, Vec<u8>>> {
        self.state.pending.as_ref().map(|pending| &pending.raw)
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

    pub fn discard_generation(&mut self, generation: u64) {
        self.state.discard_generation(generation);
    }

    pub fn bind_pending_to_generation(&mut self, nodes: &NodeConfig, generation: u64) {
        if let Some(pending) = self.state.pending.as_mut() {
            pending
                .raw
                .retain(|source, _| nodes.remote_sources().any(|current| current == source));
            pending.generation = Some(generation);
        }
    }

    pub fn drop_unbound_pending(&mut self) {
        if self
            .state
            .pending
            .as_ref()
            .is_some_and(|pending| pending.generation.is_none())
        {
            self.state.pending = None;
        }
    }

    pub fn drop_bound_pending(&mut self) {
        if self
            .state
            .pending
            .as_ref()
            .is_some_and(|pending| pending.generation.is_some())
        {
            self.state.pending = None;
        }
    }

    pub fn clear_pending(&mut self) {
        self.state.pending = None;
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

    pub fn start_fetch(
        &mut self,
        config: &NodeConfig,
        disabled: bool,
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
                Some("nodes.sources has no remote subscription".to_string()),
            ));
        }
        if self
            .state
            .pending
            .as_ref()
            .is_some_and(|pending| pending.generation.is_some())
        {
            self.state.fetch_queued = true;
            return Ok(());
        }
        if self.worker.is_busy() {
            return Ok(());
        }
        self.state.pending = None;
        self.refresh_default_route(dataplane, "subscription fetch start", logger);
        self.state.fetch_route_epoch = self.state.route_recovery_epoch;
        self.state.fetch_epoch = self.state.fetch_epoch.saturating_add(1);
        let request = FetchRequest {
            sources: config.remote_sources().cloned().collect(),
            policy: config.fetch.clone(),
            epoch: self.state.fetch_epoch,
        };
        match self.worker.start(request) {
            Ok(true) => {
                logger.log(&format!("subscription fetch started ({reason})"));
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(error) => Err((
                "subscription_fetch_failed:worker".into(),
                Some(format!("cannot start subscription worker: {error}")),
            )),
        }
    }

    /// Reconciles the refresh timer schedule and immediately launches a
    /// bootstrap fetch when a newly introduced remote source has no cache yet.
    pub fn ensure_schedule(
        &mut self,
        layout: &Layout,
        config: &NodeConfig,
        active: bool,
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
                    "new source configuration",
                    dataplane,
                    logger,
                )?;
            }
        }
        Ok(())
    }

    /// Updates schedule and prunes obsolete cache files after a policy adoption.
    pub fn configure(
        &mut self,
        layout: &Layout,
        config: &NodeConfig,
        sources_changed: bool,
        active: bool,
        dataplane: &mut crate::dataplane::Manager,
        logger: &mut Logger,
    ) -> ConfigureOutcome {
        if sources_changed
            && self
                .state
                .pending
                .as_ref()
                .is_some_and(|pending| pending.generation.is_some())
        {
            self.state.reconfigure_queued = true;
            return ConfigureOutcome {
                error: None,
                cleared_remote_sources: false,
            };
        }
        let error = self
            .ensure_schedule(layout, config, active, dataplane, logger)
            .err();
        if let Err(err) = prune_cache(layout, config) {
            logger.log(&format!("source cache cleanup: {err}"));
        }
        if config.remote_sources().next().is_none() {
            self.state.retry_on_route = false;
            self.state.pending = None;
            self.state.fetch_queued = false;
            self.state.reconfigure_queued = false;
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
    pub fn on_worker_result(
        &mut self,
        layout: &Layout,
        authority: Result<FluxConfig, (String, Option<String>)>,
        active: bool,
        dataplane: &mut crate::dataplane::Manager,
        logger: &mut Logger,
    ) -> FetchCompletion {
        let Some(completed) = self.worker.take_result() else {
            return FetchCompletion::Ignored;
        };
        if completed.epoch != self.state.fetch_epoch {
            logger.log("discarded a late subscription fetch result");
            self.rearm_timer(active);
            return FetchCompletion::Stale;
        }
        let flux = match authority {
            Ok(config) => config,
            Err((token, detail)) => {
                self.rearm_timer(active);
                return FetchCompletion::AuthorityError { token, detail };
            }
        };
        let config = &flux.nodes;
        let _ = self.ensure_schedule(layout, config, active, dataplane, logger);
        if !active || config.remote_sources().next().is_none() {
            self.state.pending = None;
            return FetchCompletion::DiscardedDisabled;
        }
        if self
            .state
            .pending
            .as_ref()
            .is_some_and(|pending| pending.generation.is_some())
        {
            self.state.fetch_queued = true;
            self.rearm_timer(active);
            return FetchCompletion::Ignored;
        }

        let mut raw = BTreeMap::new();
        let mut failures = Vec::new();
        let mut transport_failed = false;
        let requested: BTreeSet<_> = completed
            .sources
            .iter()
            .map(|(source, _)| source.clone())
            .collect();
        self.state.fetch_queued |= config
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
                Ok(bytes) => match config.policy.remote(&bytes) {
                    Ok(_) => {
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
            if self.state.route_recovery_epoch != self.state.fetch_route_epoch {
                self.state.retry_on_route = false;
                self.state.fetch_queued = true;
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
            self.state.pending = None;
            return FetchCompletion::Processed {
                error,
                needs_converge: false,
            };
        }
        self.state.pending = Some(Pending {
            raw,
            generation: None,
        });
        FetchCompletion::Processed {
            error,
            needs_converge: true,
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

    /// Atomically persists accepted remote bytes for `generation` to the source
    /// cache. Returns `Ok(true)` if bytes were written or already up-to-date.
    pub fn commit_pending(
        &mut self,
        layout: &Layout,
        nodes: &NodeConfig,
        generation: Option<u64>,
        logger: &mut Logger,
    ) -> Result<bool, (String, String)> {
        let Some(pending) = self.state.take_pending_if_generation(generation) else {
            return Ok(true);
        };
        let mut failures = Vec::new();
        for (source, raw) in pending.raw {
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
    let deadline = std::time::Instant::now() + MAX_FETCH_BATCH;
    let roots = load_android_roots();
    let agent = fetch_agent(
        &request.policy,
        roots.as_ref().map(Vec::as_slice).unwrap_or(&[]),
    );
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
            let result = match &roots {
                Err(error)
                    if source
                        .url()
                        .split_once(':')
                        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https")) =>
                {
                    Err(error.clone())
                }
                _ => fetch_source(&agent, &source, request.policy.retries, remaining),
            };
            if let Ok(bytes) = &result {
                used = used.saturating_add(bytes.len());
            }
            (source, result)
        })
        .collect();
    FetchResult { sources, epoch }
}

fn fetch_agent(policy: &FetchConfig, certs: &[Certificate<'static>]) -> ureq::Agent {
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
        .timeout_global(Some(Duration::from_secs(policy.timeout)))
        .user_agent(user_agent)
        .tls_config(tls)
        .build()
        .new_agent()
}

fn fetch_source(
    agent: &ureq::Agent,
    source: &RemoteSource,
    retries: u32,
    remaining_batch: usize,
) -> Result<Vec<u8>, FetchError> {
    let attempts = u64::from(retries) + 1;
    for attempt in 1..=attempts {
        match fetch_once(agent, source.url(), remaining_batch) {
            Ok(bytes) => return Ok(bytes),
            Err((reason, detail)) if !retryable_fetch(reason, &detail) || attempt == attempts => {
                return Err(FetchError {
                    token: format!("subscription_fetch_failed:{reason}"),
                    detail: format!("attempt {attempt}/{attempts}: {detail}"),
                })
            }
            Err(_) => {}
        }
    }
    unreachable!("there is always at least one attempt")
}

fn retryable_fetch(reason: &str, detail: &str) -> bool {
    match reason {
        "too_large" | "url" => false,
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
        ureq::Error::RequireHttpsOnly(_) => {
            ("url", "the subscription URL is not https".to_string())
        }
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
    remaining_batch: usize,
) -> Result<Vec<u8>, (&'static str, String)> {
    let cap = remaining_batch.min(MAX_SUBSCRIPTION_BYTES);
    let mut response = agent.get(url).call().map_err(|error| classify(&error))?;
    let bytes = response
        .body_mut()
        .with_config()
        .limit(u64::try_from(cap.saturating_add(1)).expect("the subscription limit fits in u64"))
        .read_to_vec()
        .map_err(|_| {
            (
                "body",
                "subscription response body could not be read".to_string(),
            )
        })?;
    if bytes.len() > cap {
        Err((
            "too_large",
            format!("subscription response exceeds the {cap}-byte remaining batch limit"),
        ))
    } else {
        Ok(bytes)
    }
}

fn load_android_roots() -> Result<Vec<Certificate<'static>>, FetchError> {
    let mut certs = Vec::new();
    for directory in ANDROID_CERT_DIRS {
        let Ok(entries) = fs::read_dir(directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if !metadata.is_file() {
                continue;
            }
            let Ok(pem) = fs::read(entry.path()) else {
                continue;
            };
            if let Ok(certificate) = Certificate::from_pem(&pem) {
                certs.push(certificate);
            }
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
    fn pruning_keeps_inputs_and_unrelated_files_but_removes_interrupted_writes() {
        use flux_core::config::FluxConfig;
        use std::{fs, os::unix::fs::symlink};

        let root = std::env::temp_dir().join(format!("flux-source-pruning-{}", std::process::id()));
        let layout = crate::layout::Layout::at(root.clone());
        layout.ensure().unwrap();
        layout.ensure_source_cache().unwrap();
        let config =
            FluxConfig::parse(b"[nodes]\nsources = ['https://example.invalid/sub']").unwrap();
        let active = config.nodes.remote_sources().next().unwrap();
        let cache = layout.source_cache_dir();
        let active_name = format!("{}.raw", active.id());
        let stale_name = format!("{}.raw", "a".repeat(64));
        let interrupted = format!(".{}.raw.write.tmp", active.id());
        let directory = format!("{}.raw", "b".repeat(64));
        let link = format!("{}.raw", "c".repeat(64));
        for name in [
            &active_name,
            &stale_name,
            &interrupted,
            "daemon.lock",
            ".other.raw.write.tmp",
        ] {
            fs::write(cache.join(name), b"keep unless owned and obsolete").unwrap();
        }
        fs::create_dir(cache.join(&directory)).unwrap();
        symlink(cache.join(&active_name), cache.join(&link)).unwrap();

        super::prune_cache(&layout, &config.nodes).unwrap();
        assert!(!cache.join(stale_name).exists());
        assert!(!cache.join(interrupted).exists());
        for name in [
            &active_name,
            &directory,
            &link,
            "daemon.lock",
            ".other.raw.write.tmp",
        ] {
            assert!(cache.join(name).exists(), "{name} must survive");
        }
        fs::remove_dir_all(root).unwrap();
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
        assert!(super::retryable_fetch("http", "HTTP status 503"));
        assert!(super::retryable_fetch("timeout", "timed out during send"));
    }
}
