//! Conditional `[ssid]` Wi-Fi monitor over `nl80211` generic netlink (`docs/spec/control.md`).
//!
//! Zero overhead when `[ssid]` is empty: no `NETLINK_GENERIC` socket is opened
//! until a non-empty `[ssid]` list is configured, and removing the list closes
//! the socket immediately. Raw SSID bytes never leave [`SsidMonitor::evaluate`]
//! and are never written to logs or status responses.

use std::io;
use std::os::fd::RawFd;

use flux_core::config::ListMode;
use flux_core::control_wire::SsidStatus;
use flux_core::ssid::ssid_verdict;

use crate::epoll::Poller;
use crate::logger::Logger;
use crate::netlink::{DrainResult, GenlEvents, GenlRequest, Nl80211Family, NL80211_IFTYPE_STATION};

/// Snapshot of the `[ssid]` configuration fields relevant to monitoring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsidPolicy {
    pub mode: ListMode,
    pub entries: Vec<String>,
}

struct SsidTransport {
    events: Option<GenlEvents>,
    requests: GenlRequest,
    family: Nl80211Family,
}

/// Outcome of one [`SsidMonitor::evaluate`] pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalOutcome {
    pub paused: bool,
    pub follow_up: bool,
    pub paused_changed: bool,
}

/// Returns `true` for kernel/permission errors that will not clear on a blind
/// timer retry (only on a policy edit, module re-enable, or device reboot).
fn is_permanent_nl80211_error(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(
            libc::EPERM
                | libc::EACCES
                | libc::EPROTONOSUPPORT
                | libc::EAFNOSUPPORT
                | libc::ENOENT
                | libc::EOPNOTSUPP
        )
    )
}

/// Lifecycle owner for the optional `nl80211` socket and `[ssid]` pause verdict.
#[derive(Default)]
pub struct SsidMonitor {
    transport: Option<SsidTransport>,
    setup_failure: Option<SsidPolicy>,
    permanent_failure: bool,
    last_policy: Option<SsidPolicy>,
    primary_wifi_ifindex: Option<u32>,
    evaluated: bool,
    status: Option<SsidStatus>,
    wifi_changed: bool,
    retry_needed: bool,
    #[cfg(test)]
    simulated_ssids: Option<Vec<Vec<u8>>>,
}

impl SsidMonitor {
    #[cfg(test)]
    pub fn set_simulated_ssids(&mut self, ssids: Vec<Vec<u8>>) {
        self.simulated_ssids = Some(ssids);
    }

    /// Whether `[ssid]` currently holds Flux paused.
    pub fn is_paused(&self) -> bool {
        self.status.is_some_and(|status| status.paused)
    }

    /// Last projected privacy-preserving status, or `None` when `[ssid]` is empty.
    pub fn status(&self) -> Option<SsidStatus> {
        self.status
    }

    /// Whether a Wi-Fi MLME event arrived since the last snapshot.
    pub fn wifi_changed(&self) -> bool {
        self.wifi_changed
    }

    /// Raw fd of the active `nl80211` multicast event socket, or `None` when
    /// closed (including after [`Self::event_fd_broken`] dropped it).
    #[allow(dead_code)]
    pub fn event_fd(&self) -> Option<RawFd> {
        self.transport
            .as_ref()
            .and_then(|transport| transport.events.as_ref())
            .map(GenlEvents::as_raw_fd)
    }

    /// Whether a transient `nl80211` error requires a delayed retry.
    pub fn needs_retry(&self) -> bool {
        self.retry_needed
    }

    /// Clears the pending delayed-retry flag after the caller arms its timer.
    pub fn clear_retry(&mut self) {
        self.retry_needed = false;
    }

    /// Whether the `nl80211` event socket failed and was dropped (`event_fd()`
    /// is now `None`; closing the sole fd detaches it from epoll automatically)
    /// and can be retried (not a permanent kernel/permission failure).
    pub fn event_fd_broken(&self) -> bool {
        !self.permanent_failure
            && self
                .transport
                .as_ref()
                .is_some_and(|transport| transport.events.is_none())
    }

    /// Pins matching strictly to the primary Wi-Fi uplink's interface index
    /// when set, preventing a secondary STA connection (e.g. an IoT companion
    /// link) from toggling pause state even while the primary link is
    /// disassociated. Returns `true` when the stored interface index changed.
    pub fn set_primary_wifi_ifindex(&mut self, ifindex: Option<u32>) -> bool {
        if self.primary_wifi_ifindex != ifindex {
            self.primary_wifi_ifindex = ifindex;
            if self.last_policy.is_some() {
                self.evaluated = false;
            }
            true
        } else {
            false
        }
    }

    /// Whether the currently configured `[ssid]` policy is a whitelist.
    pub fn mode_is_whitelist(&self) -> bool {
        self.last_policy
            .as_ref()
            .is_some_and(|policy| policy.mode == ListMode::Whitelist)
    }

    /// Whether [`evaluate`](Self::evaluate) must run for `policy`.
    ///
    /// Skips redundant `nl80211` dumps (for example right after an engine exits
    /// following `SsidPause`) when neither Wi-Fi nor the `[ssid]` policy
    /// changed and an evaluation already ran since startup or the last disable.
    pub fn needs_evaluation(&self, policy: Option<&SsidPolicy>, retry_setup: bool) -> bool {
        let normalized = policy.filter(|p| !p.entries.is_empty());
        if self.wifi_changed || !self.evaluated {
            return true;
        }
        if self.last_policy.as_ref() != normalized {
            return true;
        }
        retry_setup
            && normalized.is_some()
            && (self.transport.is_none()
                || self.event_fd_broken()
                || self.retry_needed
                || self
                    .status
                    .as_ref()
                    .is_some_and(|status| status.connected.is_none()))
    }

    /// Clears the paused flag and closes the `nl80211` multicast socket when
    /// the module switch disables Flux so a disabled daemon wakes zero times
    /// on Wi-Fi roams.
    pub fn clear_pause_for_disable(&mut self, poller: &Poller, logger: &mut Logger) {
        self.close_transport(poller, logger);
        self.permanent_failure = false;
        self.evaluated = false;
        self.wifi_changed = false;
        self.retry_needed = false;
        if let Some(status) = self.status.as_mut() {
            status.paused = false;
            status.matched_entry = None;
        }
    }

    /// Drains the `nl80211` socket on epoll readiness. Returns `true` when the
    /// daemon is enabled and the debounce timer should be armed for a fresh dump.
    ///
    /// On a read error, the multicast socket is dropped immediately so closing
    /// its sole descriptor detaches it from epoll (preventing a spin loop),
    /// `event_fd()` returns `None`, and both `event_fd_broken()` and
    /// `needs_retry()` become `true`.
    pub fn on_event(&mut self, disabled: bool, logger: &mut Logger) -> bool {
        let Some(transport) = self.transport.as_mut() else {
            return false;
        };
        let Some(events) = transport.events.as_mut() else {
            return false;
        };
        let changed = match events.drain(transport.family.id) {
            Ok(DrainResult::Quiet) => false,
            Ok(DrainResult::Changed) => true,
            Ok(DrainResult::Resync) => {
                logger.warn("nl80211 overrun: scheduling a fresh interface dump");
                true
            }
            Err(error) => {
                let permanent = is_permanent_nl80211_error(&error);
                if permanent {
                    logger.warn(&format!(
                        "nl80211 event read failed permanently: {error}; dropping event socket until policy change"
                    ));
                } else {
                    logger.error(&format!(
                        "nl80211 event read failed: {error}; dropping event socket for delayed retry"
                    ));
                }
                transport.events = None;
                self.permanent_failure = permanent;
                self.retry_needed = !permanent;
                return false;
            }
        };
        // The Disabled state ignores Wi-Fi changes. The socket is still
        // drained so a subscribed descriptor can never spin epoll.
        if changed && !disabled {
            self.wifi_changed = true;
            true
        } else {
            false
        }
    }

    /// Reconciles the generic-netlink lifetime and evaluates whether `[ssid]`
    /// currently pauses activation.
    ///
    /// Raw SSID bytes stay inside this stack frame.
    pub fn evaluate(
        &mut self,
        poller: &Poller,
        token: u64,
        policy: Option<&SsidPolicy>,
        retry_setup: bool,
        logger: &mut Logger,
    ) -> EvalOutcome {
        let prev_paused = self.is_paused();
        let Some(policy) = policy.filter(|policy| !policy.entries.is_empty()) else {
            self.close_transport(poller, logger);
            self.setup_failure = None;
            self.permanent_failure = false;
            self.last_policy = None;
            self.evaluated = true;
            self.status = None;
            self.wifi_changed = false;
            self.retry_needed = false;
            return EvalOutcome {
                paused: false,
                follow_up: false,
                paused_changed: prev_paused,
            };
        };
        let policy_changed = self.last_policy.as_ref() != Some(policy);
        self.last_policy = Some(policy.clone());
        self.evaluated = true;

        #[cfg(test)]
        if let Some(connected) = self.simulated_ssids.clone() {
            let verdict = ssid_verdict(policy.mode, &policy.entries, &connected);
            self.status = Some(SsidStatus {
                connected: Some(!connected.is_empty()),
                paused: verdict.paused,
                matched_entry: verdict.matched_entry,
            });
            self.wifi_changed = false;
            return EvalOutcome {
                paused: verdict.paused,
                follow_up: false,
                paused_changed: verdict.paused != prev_paused,
            };
        }

        // A remembered setup failure is retried when the policy that failed
        // changes, or when a policy edit / transient retry asks for another
        // attempt; permanent kernel/permission failures stay remembered until
        // the policy changes or the caller explicitly requests `retry_setup`.
        let retry_after_failure = (retry_setup && self.transport.is_none())
            || policy_changed
            || self
                .setup_failure
                .as_ref()
                .is_some_and(|failed| failed != policy);
        if retry_after_failure {
            self.setup_failure = None;
            self.permanent_failure = false;
        }

        if self.transport.is_none() && self.setup_failure.as_ref() != Some(policy) {
            let mut requests = match GenlRequest::open() {
                Ok(requests) => requests,
                Err(error) => {
                    self.mark_setup_failed(policy, "cannot open NETLINK_GENERIC", &error, logger);
                    return EvalOutcome {
                        paused: false,
                        follow_up: false,
                        paused_changed: prev_paused,
                    };
                }
            };
            let family = match requests.resolve_nl80211() {
                Ok(Some(family)) => family,
                Ok(None) => {
                    logger.warn("nl80211 is unavailable; the [ssid] list is not applied");
                    self.setup_failure = Some(policy.clone());
                    self.permanent_failure = true;
                    self.retry_needed = false;
                    self.mark_unreadable();
                    return EvalOutcome {
                        paused: false,
                        follow_up: false,
                        paused_changed: prev_paused,
                    };
                }
                Err(error) => {
                    self.mark_setup_failed(policy, "cannot resolve nl80211", &error, logger);
                    return EvalOutcome {
                        paused: false,
                        follow_up: false,
                        paused_changed: prev_paused,
                    };
                }
            };
            let events = match GenlEvents::open(family.mlme_group) {
                Ok(events) => events,
                Err(error) => {
                    self.mark_setup_failed(policy, "cannot join nl80211 mlme", &error, logger);
                    return EvalOutcome {
                        paused: false,
                        follow_up: false,
                        paused_changed: prev_paused,
                    };
                }
            };
            if let Err(error) = poller.add(events.as_raw_fd(), token) {
                self.mark_setup_failed(policy, "cannot watch nl80211", &error, logger);
                return EvalOutcome {
                    paused: false,
                    follow_up: false,
                    paused_changed: prev_paused,
                };
            }
            logger.debug("nl80211 SSID event source joined before the initial dump");
            self.transport = Some(SsidTransport {
                events: Some(events),
                requests,
                family,
            });
            self.setup_failure = None;
            self.permanent_failure = false;
        } else if retry_setup || policy_changed {
            if let Some(transport) = self.transport.as_mut() {
                if transport.events.is_none() {
                    match GenlEvents::open(transport.family.mlme_group) {
                        Ok(events) => match poller.add(events.as_raw_fd(), token) {
                            Ok(()) => {
                                logger.debug("re-opened nl80211 SSID event socket");
                                transport.events = Some(events);
                                self.permanent_failure = false;
                            }
                            Err(error) => {
                                let permanent = is_permanent_nl80211_error(&error);
                                logger.warn(&format!("cannot re-watch nl80211: {error}"));
                                self.permanent_failure = permanent;
                                self.retry_needed = !permanent;
                            }
                        },
                        Err(error) => {
                            let permanent = is_permanent_nl80211_error(&error);
                            logger.warn(&format!("cannot re-open nl80211 mlme: {error}"));
                            self.permanent_failure = permanent;
                            self.retry_needed = !permanent;
                        }
                    }
                }
            }
        }

        let Some(transport) = self.transport.as_mut() else {
            self.mark_unreadable();
            return EvalOutcome {
                paused: false,
                follow_up: false,
                paused_changed: prev_paused,
            };
        };
        let interfaces = match transport.requests.dump_interfaces(transport.family.id) {
            Ok(interfaces) => interfaces,
            Err(error) => {
                let paused = self.is_paused();
                let permanent = is_permanent_nl80211_error(&error);
                if permanent {
                    logger.warn(&format!(
                        "nl80211 interface dump failed permanently: {error}; preserving paused={paused} until policy change"
                    ));
                } else {
                    logger.error(&format!(
                        "nl80211 interface dump failed: {error}; preserving paused={paused}"
                    ));
                }
                let matched_entry = self.status.and_then(|status| status.matched_entry);
                self.status = Some(SsidStatus {
                    connected: None,
                    paused,
                    matched_entry,
                });
                self.wifi_changed = false;
                self.permanent_failure = permanent;
                self.retry_needed = !permanent;
                return EvalOutcome {
                    paused,
                    follow_up: false,
                    paused_changed: false,
                };
            }
        };
        let follow_up = match transport.events.as_mut() {
            Some(events) => match events.drain(transport.family.id) {
                Ok(DrainResult::Quiet) => false,
                Ok(DrainResult::Changed) => true,
                Ok(DrainResult::Resync) => {
                    logger.debug("nl80211 changed during the dump; scheduling a fresh snapshot");
                    true
                }
                Err(error) => {
                    let permanent = is_permanent_nl80211_error(&error);
                    logger.error(&format!(
                        "nl80211 post-dump drain failed: {error}; dropping event socket"
                    ));
                    transport.events = None;
                    self.permanent_failure = permanent;
                    false
                }
            },
            None => false,
        };
        let events_missing = transport.events.is_none();
        let stations: Vec<(Option<u32>, Vec<u8>)> = interfaces
            .into_iter()
            .filter(|interface| interface.iftype == NL80211_IFTYPE_STATION)
            .filter_map(|interface| interface.ssid.map(|ssid| (interface.ifindex, ssid)))
            .collect();
        let connected = select_station_ssids(stations, self.primary_wifi_ifindex);
        let connected_count = connected.len();
        let verdict = ssid_verdict(policy.mode, &policy.entries, &connected);
        self.status = Some(SsidStatus {
            connected: Some(!connected.is_empty()),
            paused: verdict.paused,
            matched_entry: verdict.matched_entry,
        });
        self.wifi_changed = follow_up;
        self.retry_needed = events_missing && !self.permanent_failure;

        if verdict.paused {
            match verdict.matched_entry {
                Some(entry) => logger.log(&format!(
                    "{connected_count} associated station interface(s); [ssid] blacklist matched entry {entry}; paused"
                )),
                None => logger.log(&format!(
                    "{connected_count} associated station interface(s); [ssid] whitelist has no match; paused"
                )),
            }
        } else {
            logger.log(&format!(
                "{connected_count} associated station interface(s); [ssid] does not pause activation"
            ));
        }
        EvalOutcome {
            paused: verdict.paused,
            follow_up,
            paused_changed: verdict.paused != prev_paused,
        }
    }

    /// Warnings to surface in `status` while Flux is enabled.
    pub fn warnings(&self, disabled: bool) -> Vec<String> {
        let mut out = Vec::new();
        if disabled {
            return out;
        }
        if self
            .status
            .as_ref()
            .is_some_and(|status| status.connected.is_none())
        {
            out.push(
                "ssid_unreadable: Wi-Fi state cannot be read; the [ssid] list is not applied"
                    .to_string(),
            );
        }
        if self.is_paused() {
            out.push(
                "ssid_paused: the connected Wi-Fi network is excluded by [ssid]; Flux resumes when it changes"
                    .to_string(),
            );
        }
        out
    }

    fn mark_setup_failed(
        &mut self,
        policy: &SsidPolicy,
        context: &str,
        error: &io::Error,
        logger: &mut Logger,
    ) {
        let permanent = is_permanent_nl80211_error(error);
        if permanent {
            logger.warn(&format!(
                "{context}: {error}; permanent error — [ssid] will wait for policy change"
            ));
        } else {
            logger.error(&format!("{context}: {error}"));
        }
        self.setup_failure = Some(policy.clone());
        self.permanent_failure = permanent;
        self.retry_needed = !permanent;
        self.mark_unreadable();
    }

    fn mark_unreadable(&mut self) {
        self.status = Some(SsidStatus {
            connected: None,
            paused: false,
            matched_entry: None,
        });
        self.wifi_changed = false;
    }

    fn close_transport(&mut self, poller: &Poller, logger: &mut Logger) {
        let Some(transport) = self.transport.take() else {
            return;
        };
        if let Some(events) = transport.events {
            if let Err(error) = poller.del(events.as_raw_fd()) {
                logger.warn(&format!("cannot remove nl80211 from epoll: {error}"));
            }
        }
    }
}

fn select_station_ssids(
    stations: Vec<(Option<u32>, Vec<u8>)>,
    primary: Option<u32>,
) -> Vec<Vec<u8>> {
    if let Some(target) = primary {
        return stations
            .into_iter()
            .filter(|(ifindex, _)| *ifindex == Some(target))
            .map(|(_, ssid)| ssid)
            .collect();
    }
    stations.into_iter().map(|(_, ssid)| ssid).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_station_ssids_prefers_primary_wifi_ifindex_when_present() {
        let stations = vec![
            (Some(10), b"Home-WiFi".to_vec()),
            (Some(11), b"IoT-Link".to_vec()),
        ];
        assert_eq!(
            select_station_ssids(stations.clone(), Some(10)),
            vec![b"Home-WiFi".to_vec()]
        );
        assert!(select_station_ssids(stations.clone(), Some(99)).is_empty());
        assert_eq!(
            select_station_ssids(stations, None),
            vec![b"Home-WiFi".to_vec(), b"IoT-Link".to_vec()]
        );
    }

    #[test]
    fn monitor_flags_and_mode_helpers_behave_consistently() {
        let mut monitor = SsidMonitor::default();
        assert!(!monitor.mode_is_whitelist());
        assert!(!monitor.needs_retry());
        assert!(!monitor.event_fd_broken());
        assert_eq!(monitor.event_fd(), None);

        monitor.last_policy = Some(SsidPolicy {
            mode: ListMode::Whitelist,
            entries: vec!["Office".into()],
        });
        monitor.evaluated = true;
        assert!(monitor.mode_is_whitelist());

        assert!(monitor.set_primary_wifi_ifindex(Some(7)));
        assert!(!monitor.evaluated);
        monitor.evaluated = true;
        assert!(!monitor.set_primary_wifi_ifindex(Some(7)));
        assert!(monitor.evaluated);

        monitor.retry_needed = true;
        assert!(monitor.needs_retry());
        monitor.clear_retry();
        assert!(!monitor.needs_retry());
    }

    #[test]
    fn permanent_vs_transient_nl80211_errors_control_retry_flag() {
        for errno in [
            libc::EPERM,
            libc::EACCES,
            libc::EPROTONOSUPPORT,
            libc::EAFNOSUPPORT,
            libc::ENOENT,
            libc::EOPNOTSUPP,
        ] {
            let err = io::Error::from_raw_os_error(errno);
            assert!(
                is_permanent_nl80211_error(&err),
                "errno {errno} must be permanent"
            );
        }
        for errno in [libc::EAGAIN, libc::ENOBUFS, libc::ETIMEDOUT, libc::EINTR] {
            let err = io::Error::from_raw_os_error(errno);
            assert!(
                !is_permanent_nl80211_error(&err),
                "errno {errno} must be transient"
            );
        }

        let mut monitor = SsidMonitor::default();
        let policy = SsidPolicy {
            mode: ListMode::Blacklist,
            entries: vec!["Office".into()],
        };
        let layout = crate::layout::Layout::at(std::env::temp_dir().join("flux-ssid-test-unused"));
        let mut logger = Logger::open(&layout);
        logger.configure(flux_core::config::LogConfig {
            level: flux_core::config::LogLevel::Off,
        });
        monitor.mark_setup_failed(
            &policy,
            "open",
            &io::Error::from_raw_os_error(libc::EPERM),
            &mut logger,
        );
        assert!(monitor.permanent_failure);
        assert!(
            !monitor.needs_retry(),
            "permanent error must not schedule a retry timer"
        );

        monitor.mark_setup_failed(
            &policy,
            "open",
            &io::Error::from_raw_os_error(libc::ENOBUFS),
            &mut logger,
        );
        assert!(!monitor.permanent_failure);
        assert!(
            monitor.needs_retry(),
            "transient error must schedule a retry timer"
        );
    }
}
