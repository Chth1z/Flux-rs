//! Conditional `[ssid]` Wi-Fi monitor over `nl80211` generic netlink (§29.5).
//!
//! Zero overhead when `[ssid]` is empty: no `NETLINK_GENERIC` socket is opened
//! until a non-empty `[ssid]` list is configured, and removing the list closes
//! the socket immediately. Raw SSID bytes never leave [`SsidMonitor::evaluate`]
//! and are never written to logs or status responses.

use std::io;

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
    events: GenlEvents,
    requests: GenlRequest,
    family: Nl80211Family,
}

/// Lifecycle owner for the optional `nl80211` socket and `[ssid]` pause verdict.
#[derive(Default)]
pub struct SsidMonitor {
    transport: Option<SsidTransport>,
    setup_failure: Option<SsidPolicy>,
    last_policy: Option<SsidPolicy>,
    evaluated: bool,
    status: Option<SsidStatus>,
    paused: bool,
    wifi_changed: bool,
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
        self.paused
    }

    /// Last projected privacy-preserving status, or `None` when `[ssid]` is empty.
    pub fn status(&self) -> Option<SsidStatus> {
        self.status
    }

    /// Whether a Wi-Fi MLME event arrived since the last snapshot.
    pub fn wifi_changed(&self) -> bool {
        self.wifi_changed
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
                || self
                    .status
                    .as_ref()
                    .is_some_and(|status| status.connected.is_none()))
    }

    /// Clears the paused flag and closes the `nl80211` multicast socket when
    /// the module switch disables Flux so a disabled daemon wakes zero times
    /// on Wi-Fi roams (ENG-3).
    pub fn clear_pause_for_disable(&mut self, poller: &Poller, logger: &mut Logger) {
        self.close_transport(poller, logger);
        self.paused = false;
        self.evaluated = false;
        self.wifi_changed = false;
        if let Some(status) = self.status.as_mut() {
            status.paused = false;
            status.matched_entry = None;
        }
    }

    /// Drains the `nl80211` socket on epoll readiness. Returns `true` when the
    /// daemon is enabled and the debounce timer should be armed for a fresh dump.
    pub fn on_event(&mut self, disabled: bool, logger: &mut Logger) -> bool {
        let Some(transport) = self.transport.as_mut() else {
            return false;
        };
        let changed = match transport.events.drain(transport.family.id) {
            Ok(DrainResult::Quiet) => false,
            Ok(DrainResult::Changed) => true,
            Ok(DrainResult::Resync) => {
                logger.warn("nl80211 overrun: scheduling a fresh interface dump");
                true
            }
            Err(error) => {
                logger.error(&format!("nl80211 event read failed: {error}"));
                true
            }
        };
        // The §26 Disabled row ignores Wi-Fi changes. The socket is still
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
    /// Returns `(paused, follow_up_debounce)`. Raw SSID bytes stay inside this
    /// stack frame.
    pub fn evaluate(
        &mut self,
        poller: &Poller,
        token: u64,
        policy: Option<&SsidPolicy>,
        retry_setup: bool,
        logger: &mut Logger,
    ) -> (bool, bool) {
        let Some(policy) = policy.filter(|policy| !policy.entries.is_empty()) else {
            self.close_transport(poller, logger);
            self.setup_failure = None;
            self.last_policy = None;
            self.evaluated = true;
            self.status = None;
            self.paused = false;
            self.wifi_changed = false;
            return (false, false);
        };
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
            self.paused = verdict.paused;
            self.wifi_changed = false;
            return (verdict.paused, false);
        }

        // A remembered setup failure is retried when the policy that failed
        // changes, or when a policy edit asks for another attempt; otherwise
        // it stays remembered, so a device without cfg80211 is not probed on
        // every convergence.
        let retry_after_failure = (retry_setup && self.transport.is_none())
            || self
                .setup_failure
                .as_ref()
                .is_some_and(|failed| failed != policy);
        if retry_after_failure {
            self.setup_failure = None;
        }

        if self.transport.is_none() && self.setup_failure.as_ref() != Some(policy) {
            let mut requests = match GenlRequest::open() {
                Ok(requests) => requests,
                Err(error) => {
                    self.mark_setup_failed(policy, "cannot open NETLINK_GENERIC", &error, logger);
                    return (false, false);
                }
            };
            let family = match requests.resolve_nl80211() {
                Ok(Some(family)) => family,
                Ok(None) => {
                    logger.warn("nl80211 is unavailable; the [ssid] list is not applied");
                    self.setup_failure = Some(policy.clone());
                    self.mark_unreadable();
                    return (false, false);
                }
                Err(error) => {
                    self.mark_setup_failed(policy, "cannot resolve nl80211", &error, logger);
                    return (false, false);
                }
            };
            let events = match GenlEvents::open(family.mlme_group) {
                Ok(events) => events,
                Err(error) => {
                    self.mark_setup_failed(policy, "cannot join nl80211 mlme", &error, logger);
                    return (false, false);
                }
            };
            if let Err(error) = poller.add(events.as_raw_fd(), token) {
                self.mark_setup_failed(policy, "cannot watch nl80211", &error, logger);
                return (false, false);
            }
            logger.debug("nl80211 SSID event source joined before the initial dump");
            self.transport = Some(SsidTransport {
                events,
                requests,
                family,
            });
            self.setup_failure = None;
        }

        let Some(transport) = self.transport.as_mut() else {
            self.mark_unreadable();
            return (false, false);
        };
        let interfaces = match transport.requests.dump_interfaces(transport.family.id) {
            Ok(interfaces) => interfaces,
            Err(error) => {
                logger.error(&format!("nl80211 interface dump failed: {error}"));
                self.mark_unreadable();
                return (false, false);
            }
        };
        let follow_up = match transport.events.drain(transport.family.id) {
            Ok(DrainResult::Quiet) => false,
            Ok(DrainResult::Changed) => true,
            Ok(DrainResult::Resync) => {
                logger.debug("nl80211 changed during the dump; scheduling a fresh snapshot");
                true
            }
            Err(error) => {
                logger.error(&format!("nl80211 post-dump drain failed: {error}"));
                true
            }
        };
        let connected: Vec<Vec<u8>> = interfaces
            .into_iter()
            .filter(|interface| interface.iftype == NL80211_IFTYPE_STATION)
            .filter_map(|interface| interface.ssid)
            .collect();
        let connected_count = connected.len();
        let verdict = ssid_verdict(policy.mode, &policy.entries, &connected);
        self.status = Some(SsidStatus {
            connected: Some(!connected.is_empty()),
            paused: verdict.paused,
            matched_entry: verdict.matched_entry,
        });
        self.paused = verdict.paused;
        self.wifi_changed = follow_up;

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
        (verdict.paused, follow_up)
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
        if self.paused {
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
        logger.error(&format!("{context}: {error}"));
        self.setup_failure = Some(policy.clone());
        self.mark_unreadable();
    }

    fn mark_unreadable(&mut self) {
        self.status = Some(SsidStatus {
            connected: None,
            paused: false,
            matched_entry: None,
        });
        self.paused = false;
        self.wifi_changed = false;
    }

    fn close_transport(&mut self, poller: &Poller, logger: &mut Logger) {
        let Some(transport) = self.transport.take() else {
            return;
        };
        if let Err(error) = poller.del(transport.events.as_raw_fd()) {
            logger.warn(&format!("cannot remove nl80211 from epoll: {error}"));
        }
        drop(transport);
    }
}
