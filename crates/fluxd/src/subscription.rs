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
use flux_core::config::{FetchConfig, FetchProxy, FluxConfig, NodeConfig};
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
    /// When `policy.proxy == FetchProxy::Auto` and Flux is actively steering
    /// traffic, ordered non-root app UID candidates used on short-lived
    /// fallback threads via raw `SYS_setresgid(AID_INET)` + `SYS_setresuid`
    /// so retryable direct failures transparently ride Flux's existing
    /// `sk_lookup` plane with zero extra ports or inbounds.
    pub fallback_uids: Vec<u32>,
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

/// Schedule, staged remote bytes and route-recovery epochs. The reactor does
/// not keep a second copy of these fields; once a candidate generation opens,
/// `pending_raw` moves **by ownership** into `EngineSupervisor` so orphaned
/// generation locks are unrepresentable.
#[derive(Debug, Default)]
pub struct Coordinator {
    pub schedule: Option<(Vec<RemoteSource>, u64)>,
    pub pending_raw: Option<BTreeMap<RemoteSource, Vec<u8>>>,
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
        self.pending_raw = None;
        self.fetch_queued = false;
        self.reconfigure_queued = false;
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
        self.state.pending_raw.is_some()
    }

    pub fn has_schedule(&self) -> bool {
        self.state.schedule.is_some()
    }

    pub fn pending_raw(&self) -> Option<&BTreeMap<RemoteSource, Vec<u8>>> {
        self.state.pending_raw.as_ref()
    }

    /// Takes ownership of staged remote bytes, filtering to `nodes.remote_sources()`.
    pub fn take_pending_for(
        &mut self,
        nodes: &NodeConfig,
    ) -> Option<BTreeMap<RemoteSource, Vec<u8>>> {
        let mut raw = self.state.pending_raw.take()?;
        raw.retain(|source, _| nodes.remote_sources().any(|current| current == source));
        (!raw.is_empty()).then_some(raw)
    }

    /// Takes ownership of all currently staged remote bytes.
    pub fn take_pending(&mut self) -> Option<BTreeMap<RemoteSource, Vec<u8>>> {
        self.state.pending_raw.take()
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
        self.state.pending_raw = None;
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
        fallback_uids: &[u32],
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
        if engine_busy {
            self.state.fetch_queued = true;
            return Ok(());
        }
        if self.worker.is_busy() {
            return Ok(());
        }
        self.state.pending_raw = None;
        self.refresh_default_route(dataplane, "subscription fetch start", logger);
        self.state.fetch_route_epoch = self.state.route_recovery_epoch;
        self.state.fetch_epoch = self.state.fetch_epoch.saturating_add(1);
        let request = FetchRequest {
            sources: config.remote_sources().cloned().collect(),
            policy: config.fetch.clone(),
            epoch: self.state.fetch_epoch,
            fallback_uids: if config.fetch.proxy == FetchProxy::Auto {
                fallback_uids.to_vec()
            } else {
                Vec::new()
            },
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
    #[allow(clippy::too_many_arguments)]
    pub fn ensure_schedule(
        &mut self,
        layout: &Layout,
        config: &NodeConfig,
        active: bool,
        engine_busy: bool,
        fallback_uids: &[u32],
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
                    fallback_uids,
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
        fallback_uids: &[u32],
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
            .ensure_schedule(
                layout,
                config,
                active,
                engine_busy,
                fallback_uids,
                dataplane,
                logger,
            )
            .err();
        if let Err(err) = prune_cache(layout, config) {
            logger.log(&format!("source cache cleanup: {err}"));
        }
        if config.remote_sources().next().is_none() {
            self.state.retry_on_route = false;
            self.state.pending_raw = None;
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
    #[allow(clippy::too_many_arguments)]
    pub fn on_worker_result(
        &mut self,
        layout: &Layout,
        authority: Result<FluxConfig, (String, Option<String>)>,
        active: bool,
        engine_busy: bool,
        fallback_uids: &[u32],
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
        let _ = self.ensure_schedule(
            layout,
            config,
            active,
            engine_busy,
            fallback_uids,
            dataplane,
            logger,
        );
        if !active || config.remote_sources().next().is_none() {
            self.state.pending_raw = None;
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
            self.state.pending_raw = None;
            return FetchCompletion::Processed {
                error,
                needs_converge: false,
            };
        }
        self.state.pending_raw = Some(raw);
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
    let deadline = std::time::Instant::now() + MAX_FETCH_BATCH;
    let roots = load_android_roots().map(Arc::new);
    let empty_certs: Arc<Vec<Certificate<'static>>> = Arc::new(Vec::new());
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
                    &request.fallback_uids,
                ),
                Err(_) => fetch_source(
                    &request.policy,
                    &empty_certs,
                    &source,
                    false,
                    remaining,
                    deadline,
                    &request.fallback_uids,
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
        .timeout_global(Some(timeout))
        .user_agent(user_agent)
        .tls_config(tls)
        .build()
        .new_agent()
}

/// Android `AID_INET` group (`3003`) required on Android so the short-lived
/// `flux-sub-proxy` thread can connect to `netd` (`dnsproxyd`/`fwmarkd` are
/// `0660 root inet`) and pass `CONFIG_ANDROID_PARANOID_NETWORK` checks after
/// dropping UID to a selected app UID.
const AID_INET: u32 = 3003;

/// Maximum distinct fallback UID candidates tried when `[nodes.fetch] proxy = "auto"`
/// recovers from a retryable direct fetch failure.
const MAX_FALLBACK_UID_ATTEMPTS: usize = 4;

/// Scans `/proc/<pid>` numeric entries via `stat(2)` only (zero file opens) to
/// collect UIDs that currently own at least one live process. Invoked strictly
/// when `proxy = "auto"` fallback actually executes (zero idle/startup cost).
fn running_process_uids() -> BTreeSet<u32> {
    use std::os::unix::fs::MetadataExt;
    let mut uids = BTreeSet::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return uids;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name
            .to_str()
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            uids.insert(meta.uid());
        }
    }
    uids
}

/// Stably partitions `candidates` so UIDs with a currently live process appear
/// first while preserving tier order within both groups.
fn order_fallback_uids(candidates: &[u32], running: &BTreeSet<u32>) -> Vec<u32> {
    let mut ordered = Vec::with_capacity(candidates.len());
    for &uid in candidates {
        if running.contains(&uid) && !ordered.contains(&uid) {
            ordered.push(uid);
        }
    }
    for &uid in candidates {
        if !running.contains(&uid) && !ordered.contains(&uid) {
            ordered.push(uid);
        }
    }
    ordered
}

/// Whether a fallback-UID failure could be caused by local UID-level blocking
/// (e.g. OEM app freezer / `semUidBPF` / `dnsproxyd` refusal) rather than the
/// remote server or TLS verification.
fn retryable_fallback_uid_error(reason: &str, detail: &str) -> bool {
    retryable_fetch(reason, detail) && !matches!(reason, "tls" | "http" | "redirect" | "worker")
}

fn try_fallback_uids<F>(
    ordered_uids: &[u32],
    per_attempt_timeout: Duration,
    deadline: std::time::Instant,
    mut attempt_fn: F,
) -> Option<Result<Vec<u8>, (&'static str, String)>>
where
    F: FnMut(u32, Duration) -> Result<Vec<u8>, (&'static str, String)>,
{
    let total = ordered_uids.len().min(MAX_FALLBACK_UID_ATTEMPTS);
    let mut last_err: Option<(&'static str, String)> = None;
    for (idx, uid) in ordered_uids.iter().copied().take(total).enumerate() {
        let remaining_time = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining_time.is_zero() {
            break;
        }
        let remaining_slots = (total - idx) as u32;
        let slice = (remaining_time / remaining_slots)
            .max(Duration::from_millis(250))
            .min(remaining_time);
        let timeout = per_attempt_timeout.min(slice);
        match attempt_fn(uid, timeout) {
            Ok(bytes) => return Some(Ok(bytes)),
            Err((r, d)) if !retryable_fallback_uid_error(r, &d) => {
                return Some(Err((r, format!("uid {uid}: {d}"))));
            }
            Err((r, d)) => {
                last_err = Some((r, format!("uid {uid}: {d}")));
            }
        }
    }
    last_err.map(Err)
}

fn fetch_source(
    policy: &FetchConfig,
    certs: &Arc<Vec<Certificate<'static>>>,
    source: &RemoteSource,
    is_https: bool,
    remaining_batch: usize,
    deadline: std::time::Instant,
    fallback_uids: &[u32],
) -> Result<Vec<u8>, FetchError> {
    // When `[nodes.fetch] proxy = "auto"` has active selected-UID fallbacks,
    // probe direct transport once while reserving wall-clock budget for the
    // proxied retry instead of burning `retries + 1` direct timeouts and
    // starving `MAX_FETCH_BATCH`.
    let use_proxy_fallback = policy.proxy == FetchProxy::Auto && !fallback_uids.is_empty();
    let attempts = if use_proxy_fallback {
        1
    } else {
        u64::from(policy.retries) + 1
    };
    let mut last_failure: Option<(u64, &'static str, String)> = None;
    for attempt in 1..=attempts {
        let remaining_time = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining_time.is_zero() {
            return Err(FetchError {
                token: "subscription_fetch_failed:deadline_exceeded".into(),
                detail: "the fetch batch reached its wall-clock limit".into(),
            });
        }
        let timeout = if use_proxy_fallback {
            let proxy_reserve = Duration::from_secs(policy.timeout).min(remaining_time / 2);
            Duration::from_secs(policy.timeout)
                .min(remaining_time.saturating_sub(proxy_reserve))
                .max(Duration::from_nanos(1))
        } else {
            Duration::from_secs(policy.timeout).min(remaining_time)
        };
        let agent = fetch_agent(policy, certs, is_https, timeout);
        match fetch_once(&agent, source.url(), remaining_batch) {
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

    // Optional `[nodes.fetch] proxy = "auto"`: when direct transport failed
    // with a retryable error while Flux is actively steering traffic, stably
    // promote UIDs with a currently live process in `/proc` and try up to
    // `MAX_FALLBACK_UID_ATTEMPTS` candidates via raw `SYS_setresgid(AID_INET)`
    // + `SYS_setresuid(uid)` (zero extra ports/inbounds, zero idle cost).
    if policy.proxy == FetchProxy::Auto && !fallback_uids.is_empty() {
        let running = running_process_uids();
        let ordered = order_fallback_uids(fallback_uids, &running);
        let per_attempt = Duration::from_secs(policy.timeout);
        if let Some(outcome) = try_fallback_uids(&ordered, per_attempt, deadline, |uid, timeout| {
            fetch_via_selected_uid(
                uid,
                policy.clone(),
                Arc::clone(certs),
                source.url().to_string(),
                is_https,
                remaining_batch,
                timeout,
            )
        }) {
            match outcome {
                Ok(bytes) => return Ok(bytes),
                Err((proxy_reason, proxy_detail)) => {
                    return Err(FetchError {
                        token: format!("subscription_fetch_failed:{reason}"),
                        detail: format!(
                            "attempt {attempt}/{attempts}: {detail}; proxy fallback ({proxy_reason}): {proxy_detail}"
                        ),
                    });
                }
            }
        }
    }

    Err(FetchError {
        token: format!("subscription_fetch_failed:{reason}"),
        detail: format!("attempt {attempt}/{attempts}: {detail}"),
    })
}

/// Runs one HTTP(S) fetch on a dedicated OS thread whose kernel task `cred`
/// GID/UID are switched with raw `SYS_setresgid` + `SYS_setresuid` (never
/// glibc/bionic `setresgid(2)`/`setresuid(2)`, which broadcast `SIGSETXID`
/// process-wide). The thread inherits the already-loaded root certificates in
/// memory and exits immediately after returning its result.
fn fetch_via_selected_uid(
    uid: u32,
    policy: FetchConfig,
    certs: Arc<Vec<Certificate<'static>>>,
    url: String,
    is_https: bool,
    remaining_batch: usize,
    timeout: Duration,
) -> Result<Vec<u8>, (&'static str, String)> {
    let (tx, rx) = mpsc::sync_channel(1);
    let handle = std::thread::Builder::new()
        .name("flux-sub-proxy".to_string())
        .spawn(move || {
            // SAFETY: `geteuid` has no preconditions. Raw `SYS_setresgid` and
            // `SYS_setresuid` change ONLY the calling Linux task's credentials
            // without affecting any other thread in `fluxd`. When running as
            // root (`euid == 0`) and dropping to a non-root app UID, set GID
            // to `AID_INET` (`3003`) BEFORE `SYS_setresuid` while `CAP_SETGID`
            // is still held so Android `dnsproxyd`/`fwmarkd` (`0660 root inet`)
            // and `CONFIG_ANDROID_PARANOID_NETWORK` allow socket & DNS access.
            // Variadic `syscall(2)` arguments are cast to `c_long` for ABI safety.
            let cred_result = unsafe {
                let caller_euid = libc::geteuid();
                let gid_rc = if caller_euid == 0 && uid != 0 {
                    let inet = AID_INET as libc::c_long;
                    libc::syscall(libc::SYS_setresgid, inet, inet, inet)
                } else {
                    0
                };
                if gid_rc != 0 {
                    Err((
                        "proxy_uid",
                        format!(
                            "SYS_setresgid({AID_INET}) failed: {}",
                            io::Error::last_os_error()
                        ),
                    ))
                } else {
                    let target = uid as libc::c_long;
                    let uid_rc = libc::syscall(libc::SYS_setresuid, target, target, target);
                    if uid_rc != 0 {
                        Err((
                            "proxy_uid",
                            format!(
                                "SYS_setresuid({uid}) failed: {}",
                                io::Error::last_os_error()
                            ),
                        ))
                    } else {
                        Ok(())
                    }
                }
            };
            let outcome = match cred_result {
                Ok(()) => {
                    let agent = fetch_agent(&policy, &certs, is_https, timeout);
                    fetch_once(&agent, &url, remaining_batch)
                }
                Err(error) => Err(error),
            };
            let _ = tx.send(outcome);
        })
        .map_err(|error| ("worker", format!("spawn proxy fetch thread: {error}")))?;
    let outcome = rx
        .recv()
        .map_err(|_| ("worker", "proxy fetch thread exited without result".into()))?;
    let _ = handle.join();
    outcome
}

fn retryable_fetch(reason: &str, detail: &str) -> bool {
    match reason {
        "too_large" | "url" | "tls_downgrade" => false,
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
    remaining_batch: usize,
) -> Result<Vec<u8>, (&'static str, String)> {
    let cap = remaining_batch.min(MAX_SUBSCRIPTION_BYTES);
    let mut response = agent.get(url).call().map_err(|error| classify(&error))?;
    response
        .body_mut()
        .with_config()
        .limit(u64::try_from(cap).expect("the subscription limit fits in u64"))
        .read_to_vec()
        .map_err(|error| classify(&error))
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
            let Ok(bytes) = fs::read(entry.path()) else {
                continue;
            };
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
        let policy = flux_core::config::FetchConfig {
            retries: 2,
            timeout: 5,
            ..Default::default()
        };
        let err = super::fetch_source(
            &policy,
            &Arc::new(Vec::new()),
            &source,
            false,
            64,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
            &[],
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
    fn w3_2_proxy_auto_reserves_deadline_budget_for_proxy_fallback() {
        use std::io::Read;
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        // Server stalls longer than a single attempt timeout so direct transport
        // times out; with `retries = 3`, `timeout = 1s`, and a `1500ms` total batch
        // deadline, burning `retries + 1` (4) direct timeouts would exhaust the
        // batch deadline before `proxy = "auto"` ever runs!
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
                let _ = hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut req = [0u8; 256];
                let _ = stream.read(&mut req);
                std::thread::sleep(Duration::from_millis(1200));
            }
        });

        let source =
            flux_core::subscription::RemoteSource::parse(&format!("http://127.0.0.1:{port}/sub"))
                .unwrap();
        let policy = flux_core::config::FetchConfig {
            retries: 3,
            timeout: 1,
            proxy: flux_core::config::FetchProxy::Auto,
            ..Default::default()
        };
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        let caller_euid = unsafe { libc::geteuid() };
        let err = super::fetch_source(
            &policy,
            &Arc::new(Vec::new()),
            &source,
            false,
            1024,
            Instant::now() + Duration::from_millis(2500),
            &[caller_euid],
        )
        .unwrap_err();
        done.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        let _ = server.join();
        assert!(
            err.detail.contains("proxy fallback"),
            "direct retries starved the batch deadline before proxy fallback ran: {} ({})",
            err.token,
            err.detail
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "proxy=auto with active fallback_uid must probe direct once then try proxy fallback"
        );

        // Also prove the proxy fallback thread succeeds end-to-end when the
        // second request returns HTTP 200 after the first direct probe fails.
        let ok_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ok_port = ok_listener.local_addr().unwrap().port();
        let ok_server = std::thread::spawn(move || {
            use std::io::Write;
            for (idx, mut stream) in ok_listener.incoming().flatten().take(2).enumerate() {
                let mut req = [0u8; 256];
                let _ = stream.read(&mut req);
                if idx == 0 {
                    // First (direct) attempt: HTTP 503 retryable failure.
                    let _ = stream.write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                } else {
                    // Second (`flux-sub-proxy` thread) attempt: HTTP 200 payload.
                    let body = b"trojan://pw@example.com:443#OK\n";
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(body);
                }
            }
        });
        let ok_source = flux_core::subscription::RemoteSource::parse(&format!(
            "http://127.0.0.1:{ok_port}/sub"
        ))
        .unwrap();
        let bytes = super::fetch_source(
            &policy,
            &Arc::new(Vec::new()),
            &ok_source,
            false,
            1024,
            Instant::now() + Duration::from_secs(5),
            &[caller_euid],
        )
        .expect("proxy fallback must recover after direct 503");
        let _ = ok_server.join();
        assert_eq!(bytes, b"trojan://pw@example.com:443#OK\n");
    }

    #[test]
    fn fallback_uids_stably_promote_running_processes_and_retry_local_uid_blocks() {
        use std::collections::BTreeSet;
        use std::time::{Duration, Instant};

        let running = BTreeSet::from([10_047, 10_390]);
        let candidates = [10_045, 10_047, 10_048, 10_390, 10_047, 10_411];
        assert_eq!(
            super::order_fallback_uids(&candidates, &running),
            vec![10_047, 10_390, 10_045, 10_048, 10_411]
        );

        let deadline = Instant::now() + Duration::from_secs(10);
        // Retries across local UID-block errors (`dns`, `io`, `timeout`) up to candidate #4.
        let mut tried = Vec::new();
        let ok = super::try_fallback_uids(
            &[10_045, 10_048, 10_049, 10_047, 10_390],
            Duration::from_secs(2),
            deadline,
            |uid, _| {
                tried.push(uid);
                match tried.len() {
                    1 => Err(("dns", "dnsproxyd refused".into())),
                    2 => Err(("io", "EPERM".into())),
                    3 => Err(("timeout", "timed out".into())),
                    _ => Ok(b"ok".to_vec()),
                }
            },
        );
        assert_eq!(tried, vec![10_045, 10_048, 10_049, 10_047]);
        assert_eq!(ok.unwrap().unwrap(), b"ok");

        // Caps at MAX_FALLBACK_UID_ATTEMPTS (4) even when 6 candidates are supplied.
        let mut cap_tried = Vec::new();
        let exhausted = super::try_fallback_uids(
            &[1, 2, 3, 4, 5, 6],
            Duration::from_secs(2),
            deadline,
            |uid, _| {
                cap_tried.push(uid);
                Err(("dns", "blocked".into()))
            },
        );
        assert_eq!(cap_tried.len(), super::MAX_FALLBACK_UID_ATTEMPTS);
        assert!(exhausted.unwrap().is_err());

        // Stops immediately on non-UID errors (`tls`, `http` 404, `too_large`).
        for (reason, detail) in [
            ("tls", "cert invalid"),
            ("http", "HTTP status 404"),
            ("too_large", "body limit"),
        ] {
            let mut stop_tried = Vec::new();
            let res = super::try_fallback_uids(
                &[10_047, 10_390, 10_265],
                Duration::from_secs(2),
                deadline,
                |uid, _| {
                    stop_tried.push(uid);
                    Err((reason, detail.into()))
                },
            );
            assert_eq!(
                stop_tried,
                vec![10_047],
                "{reason} must stop immediately without rotating UIDs"
            );
            assert!(res.unwrap().is_err());
        }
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
