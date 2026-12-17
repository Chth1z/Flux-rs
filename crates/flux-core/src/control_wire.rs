//! Control-protocol wire types (`docs/spec/control.md`, `docs/spec/interaction.md`).
//!
//! The transport is `SOCK_SEQPACKET` with a root-only peer check and one
//! single-line JSON message per packet; this module owns only the encoding, so
//! it is fully testable on any host.
//!
//! The CLI is currently the only real adapter. The JSON shape stays stable to
//! avoid gratuitous breakage, without pretending that an independent
//! wire-version or migration framework already exists.

use serde::{Deserialize, Serialize};

use crate::config::{ListMode, NetworkPolicy};
use crate::selector::AppSelectionSummary;
use crate::steer::{Outcome, Slot};

/// Maximum accepted request size. Larger requests close the connection.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// Top-level daemon state (`docs/spec/control.md`, `docs/spec/interaction.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    /// The `disable` file is present; nothing of Flux is in the kernel and
    /// the engine is stopped.
    Disabled,
    /// Enabled and no engine generation is committed: starting up, switching,
    /// blocked by an error, paused by `[ssid]` or stopping. [`Traffic`] says
    /// what that means for the selected apps.
    Inactive,
    /// The engine generation is committed: its listeners are registered and
    /// the capture routes are installed.
    Active,
}

/// What becomes of the selected apps' traffic right now (`docs/spec/interaction.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Traffic {
    /// Flux is not in the path: Android answers, as if it were not installed.
    #[default]
    Direct,
    /// A policy is in force and no engine is receiving. What the policy
    /// sends to the proxy has no route until one is.
    Held,
    /// A committed engine generation is receiving it.
    Proxied,
}

impl Traffic {
    /// The projection from the lifecycle state, whether a policy is in
    /// force, the known selected UID count (`None` when coverage is orphaned,
    /// partially withdrawn, or unverified), and the uplinks the kernel
    /// reported.
    ///
    /// Unknown coverage while a policy is in force always reports
    /// [`Self::Held`], never [`Self::Direct`] or [`Self::Proxied`]. A known
    /// empty policy (`Some(0)`) sends nothing to the proxy, and `[network]`
    /// can switch every network the device is on off; both are direct by
    /// configuration whatever the lifecycle says. When no uplink is present at
    /// all (e.g. airplane mode), no capture routes are installed and only the
    /// unreachable floor remains, so an active policy reports [`Self::Held`].
    pub fn of(
        state: State,
        in_force: bool,
        selected: Option<u32>,
        uplinks: &[UplinkStatus],
    ) -> Self {
        if !in_force {
            return Self::Direct;
        }
        match selected {
            None => Self::Held,
            Some(0) => Self::Direct,
            Some(_) => {
                let switched_off =
                    !uplinks.is_empty() && uplinks.iter().all(|uplink| !uplink.admitted);
                if switched_off {
                    Self::Direct
                } else if state == State::Active && !uplinks.is_empty() {
                    Self::Proxied
                } else {
                    Self::Held
                }
            }
        }
    }

    /// The wire spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Held => "held",
            Self::Proxied => "proxied",
        }
    }
}

/// A command from a client to the daemon.
///
/// All six commands are idempotent by construction (`docs/spec/control.md`), so the
/// protocol needs no request-id de-duplication. New commands must preserve that
/// property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum Request {
    /// Report state without changing anything.
    Status,
    /// Re-validate configuration and capability without changing anything.
    Check,
    /// Persist enabled and try to activate.
    Enable,
    /// Persist disabled, take the policy out of the kernel, and stop the
    /// engine.
    Disable,
    /// Re-read configuration and converge.
    Reload,
    /// Take the policy out of the kernel, stop the engine, and exit zero.
    Stop,
}

/// The engine child's status (`docs/spec/interaction.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum EngineStatus {
    /// No sing-box child is running.
    #[default]
    Stopped,
    /// A sing-box child is running.
    Running {
        /// The child pid.
        pid: u32,
        /// How many of the four expected listener sockets were verified; fewer than
        /// four means readiness did not close (`docs/spec/engine.md`).
        sockets_verified: u8,
    },
}

/// Policy population counts (`docs/spec/interaction.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyCounts {
    /// Resolved app selection mode, distinct app count, and UID-slot count.
    pub selection: AppSelectionSummary,
    /// Destination CIDR list direction currently in force.
    pub cidr_mode: ListMode,
    /// Number of canonical kernel UID ranges (`uidrange` rules per family).
    pub uid_ranges: u32,
    /// The user's IPv4 prefixes. The reserved set is not counted.
    pub cidrs_v4: u32,
    /// The user's IPv6 prefixes. The reserved set is not counted.
    pub cidrs_v6: u32,
    /// Addresses of this device known to the steering program.
    pub self_addresses: u32,
}

impl Default for PolicyCounts {
    fn default() -> Self {
        Self {
            selection: AppSelectionSummary::default(),
            cidr_mode: ListMode::Blacklist,
            uid_ranges: 0,
            cidrs_v4: 0,
            cidrs_v6: 0,
            self_addresses: 0,
        }
    }
}

impl PolicyCounts {
    /// App list direction currently in force.
    pub const fn apps_mode(self) -> ListMode {
        self.selection.mode()
    }

    /// Selected UIDs covered by the active ranges.
    pub const fn selected(self) -> u32 {
        self.selection.uid_slots()
    }
}

/// Root-module manager identity exported by `service.sh` (`docs/spec/engine.md`).
///
/// Keeping this structured avoids burying the first support question in a
/// free-text warning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RootManagerStatus {
    /// `magisk`, `kernelsu`, `apatch`, or `unknown` for a manual launch.
    pub name: String,
    /// Manager version as supplied by its documented environment.
    pub version: String,
    /// KernelSU `built-in` / `lkm` / `late-load`; `n/a` otherwise.
    pub runtime_mode: String,
}

impl Default for RootManagerStatus {
    fn default() -> Self {
        Self {
            name: "unknown".to_string(),
            version: "unknown".to_string(),
            runtime_mode: "n/a".to_string(),
        }
    }
}

/// Privacy-preserving status for the conditional `[ssid]` dimension (`docs/spec/interaction.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsidStatus {
    /// Whether at least one station interface is associated. `None` means the
    /// nl80211 state could not be read.
    pub connected: Option<bool>,
    /// Whether this dimension is holding Flux inactive.
    pub paused: bool,
    /// One-based expanded-list position that caused a blacklist pause.
    pub matched_entry: Option<usize>,
}

/// How the engine leaves the device in one family, as the kernel answered.
///
/// A family with no row has no route: no capture route exists for it either,
/// exactly as an app has no route there without Flux. The source address is
/// deliberately not reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UplinkStatus {
    /// `ipv4` or `ipv6`.
    pub family: String,
    /// Kernel ifindex of the outgoing interface.
    pub ifindex: u32,
    /// Its name. Diagnostic only; not a writable policy key.
    pub name: String,
    /// `wifi` / `cellular` / `downstream` / `other`.
    pub class: String,
    /// Whether `[network]` proxies while the default network is of this class.
    pub admitted: bool,
}

/// One count per listener slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SlotCounts {
    /// IPv4 TCP.
    pub tcp4: u64,
    /// IPv4 UDP.
    pub udp4: u64,
    /// IPv6 TCP.
    pub tcp6: u64,
    /// IPv6 UDP.
    pub udp6: u64,
}

impl SlotCounts {
    /// Sum over the four slots, saturating at `u64::MAX`.
    pub const fn total(self) -> u64 {
        self.tcp4
            .saturating_add(self.udp4)
            .saturating_add(self.tcp6)
            .saturating_add(self.udp6)
    }

    /// Whether any of the four slots is non-zero.
    const fn any(self) -> bool {
        (self.tcp4 | self.udp4 | self.tcp6 | self.udp6) != 0
    }

    /// Component-wise saturating subtraction (`self - rhs`).
    pub const fn saturating_sub(self, rhs: Self) -> Self {
        Self {
            tcp4: self.tcp4.saturating_sub(rhs.tcp4),
            udp4: self.udp4.saturating_sub(rhs.udp4),
            tcp6: self.tcp6.saturating_sub(rhs.tcp6),
            udp6: self.udp6.saturating_sub(rhs.udp6),
        }
    }

    fn set(&mut self, slot: Slot, value: u64) {
        match slot {
            Slot::Tcp4 => self.tcp4 = value,
            Slot::Udp4 => self.udp4 = value,
            Slot::Tcp6 => self.tcp6 = value,
            Slot::Udp6 => self.udp6 = value,
        }
    }
}

/// The steering program's counters, summed over CPUs (`docs/spec/interaction.md`).
///
/// They count socket lookups, not flows: every UDP datagram is a lookup, and
/// Android's own loopback accounting looks a new flow up a second time. They
/// answer "is anything arriving, and where does it go", nothing finer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Counters {
    /// Lookups handed to an engine listener.
    pub steered: SlotCounts,
    /// Lookups that found the listener slot empty.
    pub miss: SlotCounts,
    /// Lookups the kernel refused to hand over.
    pub error: SlotCounts,
}

impl Counters {
    /// Builds the projection from the per-counter sums, indexed as
    /// [`Outcome::counter`].
    pub fn from_sums(sums: &[u64]) -> Self {
        let mut counters = Self::default();
        for slot in Slot::ALL {
            let read = |outcome: Outcome| {
                sums.get(outcome.counter(slot) as usize)
                    .copied()
                    .unwrap_or_default()
            };
            counters.steered.set(slot, read(Outcome::Steered));
            counters.miss.set(slot, read(Outcome::Miss));
            counters.error.set(slot, read(Outcome::Error));
        }
        counters
    }

    /// Whether any admitted flow has reached socket lookup.
    pub const fn observed(self) -> bool {
        self.steered.any() || self.miss.any() || self.error.any()
    }

    /// Component-wise saturating subtraction (`self - rhs`).
    pub const fn saturating_sub(self, rhs: Self) -> Self {
        Self {
            steered: self.steered.saturating_sub(rhs.steered),
            miss: self.miss.saturating_sub(rhs.miss),
            error: self.error.saturating_sub(rhs.error),
        }
    }
}

/// One sentence per counter class (`docs/spec/interaction.md`).
/// Combinations of counters MUST NOT be used to infer a second cause.
pub fn counter_hints(traffic: Traffic, counters: &Counters) -> Vec<String> {
    let mut hints = Vec::new();
    if counters.miss.total() > 0 {
        hints.push(
            "admitted flows found no engine listener and were dropped; the engine was restarting or had just exited"
                .to_string(),
        );
    }
    if counters.error.total() > 0 {
        hints.push(
            "the kernel refused to hand admitted flows to the engine; another sk_lookup program may have chosen first"
                .to_string(),
        );
    }
    if traffic == Traffic::Proxied && !counters.observed() {
        hints.push(
            "no selected traffic observed; verify the app list resolves to the UIDs you expect"
                .to_string(),
        );
    }
    hints
}

/// The daemon's reply to a [`Request`] (`docs/spec/interaction.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    /// Whether the request succeeded.
    pub ok: bool,
    /// Product version derived from the workspace manifest.
    pub version: String,
    /// Top-level state.
    pub state: State,
    /// What becomes of the selected apps' traffic in that state.
    #[serde(default)]
    pub traffic: Traffic,
    /// Current generation, 0 before the first activation.
    pub generation: u64,
    /// Whole seconds remaining before the next crash-recovery attempt; zero
    /// when no one-shot backoff is armed (`docs/spec/control.md`).
    #[serde(default)]
    pub backoff_seconds: u64,
    /// Root manager and, for KernelSU, its runtime mode.
    #[serde(default)]
    pub root_manager: RootManagerStatus,
    /// Engine child status.
    pub engine: EngineStatus,
    /// Whether `fluxd open-ui` can open a local Clash API dashboard right now
    /// (engine running with a verified loopback `clash_api.external_controller`).
    #[serde(default)]
    pub ui_available: bool,
    /// Policy population counts.
    pub policy: PolicyCounts,
    /// Conditional Wi-Fi activation status; null when `[ssid]` is empty.
    #[serde(default)]
    pub ssid: Option<SsidStatus>,
    /// `[network]` roles currently in the candidate. Defaults are on/on.
    #[serde(default)]
    pub network: NetworkPolicy,
    /// The engine's uplink per family. Derivative of a kernel route query.
    #[serde(default)]
    pub uplinks: Vec<UplinkStatus>,
    /// Summed steering counters.
    pub counters: Counters,
    /// Free-text warnings (`docs/spec/interaction.md`).
    pub warnings: Vec<String>,
    /// One sentence per counter class.
    pub hints: Vec<String>,
    /// A stable error token, or null when there is no error (`docs/spec/failures.md`).
    pub last_error: Option<String>,
}

/// Encodes a value as a single-line JSON string, ready for one SEQPACKET frame.
pub fn to_line<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    serde_json::to_string(value)
}

/// Decodes a single-line JSON frame.
pub fn from_line<T: for<'de> Deserialize<'de>>(line: &str) -> Result<T, serde_json::Error> {
    serde_json::from_str(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Control-protocol request/response round-trip.

    #[test]
    fn request_round_trips_over_the_op_tag() {
        for request in [
            Request::Status,
            Request::Check,
            Request::Enable,
            Request::Disable,
            Request::Reload,
            Request::Stop,
        ] {
            let line = to_line(&request).expect("serialise");
            let back: Request = from_line(&line).expect("deserialise");
            assert_eq!(request, back);
        }
        // The wire form uses the "op" tag defined in `docs/spec/control.md`.
        assert_eq!(to_line(&Request::Status).unwrap(), r#"{"op":"status"}"#);
    }

    #[test]
    fn unknown_request_op_is_rejected() {
        assert!(from_line::<Request>(r#"{"op":"nuke"}"#).is_err());
        assert!(from_line::<Request>(r#"{"op":"subscribe"}"#).is_err());
    }

    #[test]
    fn state_serialises_in_the_blueprint_casing() {
        assert_eq!(to_line(&State::Active).unwrap(), r#""Active""#);
        assert_eq!(to_line(&State::Disabled).unwrap(), r#""Disabled""#);
        assert_eq!(to_line(&State::Inactive).unwrap(), r#""Inactive""#);
    }

    #[test]
    fn response_round_trips() {
        let response = Response {
            ok: true,
            version: "0.9.0".to_string(),
            state: State::Active,
            traffic: Traffic::Proxied,
            generation: 7,
            backoff_seconds: 0,
            root_manager: RootManagerStatus {
                name: "kernelsu".to_string(),
                version: "1.0.5".to_string(),
                runtime_mode: "lkm".to_string(),
            },
            engine: EngineStatus::Running {
                pid: 1234,
                sockets_verified: 4,
            },
            ui_available: true,
            policy: PolicyCounts {
                selection: AppSelectionSummary::Whitelist {
                    matched_apps: 2,
                    uid_slots: 3,
                },
                cidr_mode: ListMode::Blacklist,
                uid_ranges: 2,
                cidrs_v4: 12,
                cidrs_v6: 6,
                self_addresses: 4,
            },
            ssid: Some(SsidStatus {
                connected: Some(true),
                paused: false,
                matched_entry: None,
            }),
            network: NetworkPolicy::default(),
            uplinks: vec![UplinkStatus {
                family: "ipv4".to_string(),
                ifindex: 22,
                name: "wlan0".to_string(),
                class: "wifi".to_string(),
                admitted: true,
            }],
            counters: Counters {
                steered: SlotCounts {
                    tcp4: 41,
                    udp4: 38,
                    ..SlotCounts::default()
                },
                miss: SlotCounts {
                    tcp4: 2,
                    ..SlotCounts::default()
                },
                error: SlotCounts::default(),
            },
            warnings: vec!["system private DNS is on; name resolution bypasses Flux".to_string()],
            hints: vec![],
            last_error: None,
        };

        let line = to_line(&response).expect("serialise");
        assert!(!line.contains('\n'), "a frame must be a single line");
        let back: Response = from_line(&line).expect("deserialise");
        assert_eq!(response, back);
        assert!(back.ui_available);
        // Older payloads omitting `ui_available` default to `false`.
        let legacy_line = line.replace(r#""ui_available":true,"#, "");
        assert_ne!(legacy_line, line);
        let legacy: Response = from_line(&legacy_line).expect("deserialise legacy");
        assert!(!legacy.ui_available);
        assert_eq!(back.policy.apps_mode(), ListMode::Whitelist);
        assert_eq!(back.policy.selected(), 3);
        assert_eq!(
            to_line(&EngineStatus::default()).unwrap(),
            r#"{"state":"stopped"}"#
        );
        assert_eq!(
            to_line(&EngineStatus::Running {
                pid: 1234,
                sockets_verified: 4,
            })
            .unwrap(),
            r#"{"state":"running","pid":1234,"sockets_verified":4}"#
        );
    }

    #[test]
    fn traffic_is_what_the_lifecycle_and_the_kernel_facts_add_up_to() {
        let uplink = |admitted| UplinkStatus {
            family: "ipv4".to_string(),
            ifindex: 22,
            name: "wlan0".to_string(),
            class: "wifi".to_string(),
            admitted,
        };
        // Nothing in force is direct, whatever the state or coverage.
        for state in [State::Disabled, State::Inactive, State::Active] {
            for selected in [None, Some(0), Some(3)] {
                assert_eq!(
                    Traffic::of(state, false, selected, &[uplink(true)]),
                    Traffic::Direct
                );
            }
            // A known empty policy has nothing to proxy or to hold.
            assert_eq!(
                Traffic::of(state, true, Some(0), &[uplink(true)]),
                Traffic::Direct
            );
            // Unknown / orphaned / unverified coverage in force always holds,
            // never Direct or Proxied regardless of state or uplink flags.
            assert_eq!(Traffic::of(state, true, None, &[]), Traffic::Held);
            assert_eq!(
                Traffic::of(state, true, None, &[uplink(true)]),
                Traffic::Held
            );
            assert_eq!(
                Traffic::of(state, true, None, &[uplink(false)]),
                Traffic::Held
            );
        }
        // In force: proxied with a committed engine and at least one uplink,
        // held without one (including airplane mode where only floors exist).
        assert_eq!(
            Traffic::of(State::Active, true, Some(3), &[uplink(true)]),
            Traffic::Proxied
        );
        assert_eq!(
            Traffic::of(State::Active, true, Some(3), &[]),
            Traffic::Held
        );
        assert_eq!(
            Traffic::of(State::Inactive, true, Some(3), &[uplink(true)]),
            Traffic::Held
        );
        assert_eq!(
            Traffic::of(State::Inactive, true, Some(3), &[]),
            Traffic::Held
        );
        // `[network]` switched off every network the device is on.
        assert_eq!(
            Traffic::of(
                State::Active,
                true,
                Some(3),
                &[uplink(false), uplink(false)]
            ),
            Traffic::Direct
        );
        assert_eq!(
            Traffic::of(State::Inactive, true, Some(3), &[uplink(false)]),
            Traffic::Direct
        );
        assert_eq!(
            Traffic::of(State::Active, true, Some(3), &[uplink(false), uplink(true)]),
            Traffic::Proxied
        );

        assert_eq!(to_line(&Traffic::Held).unwrap(), r#""held""#);
        assert_eq!(Traffic::Proxied.as_str(), "proxied");
        // A reply from a daemon that does not know the field reads as the
        // one value that promises nothing.
        assert_eq!(Traffic::default(), Traffic::Direct);
    }

    #[test]
    fn counters_default_to_zero_when_absent() {
        let counters: Counters = from_line(r#"{"steered":{"tcp4":5}}"#).expect("partial decode");
        assert_eq!(counters.steered.tcp4, 5);
        assert_eq!(counters.steered.udp6, 0);
        assert_eq!(counters.miss, SlotCounts::default());
        assert_eq!(counters.error, SlotCounts::default());
    }

    #[test]
    fn counters_are_projected_by_outcome_and_slot() {
        // Twelve distinct sums, in the order the kernel map holds them.
        let sums: Vec<u64> = (1..=12).collect();
        let counters = Counters::from_sums(&sums);
        assert_eq!(
            counters.steered,
            SlotCounts {
                tcp4: 1,
                udp4: 2,
                tcp6: 3,
                udp6: 4
            }
        );
        assert_eq!(
            counters.miss,
            SlotCounts {
                tcp4: 5,
                udp4: 6,
                tcp6: 7,
                udp6: 8
            }
        );
        assert_eq!(
            counters.error,
            SlotCounts {
                tcp4: 9,
                udp4: 10,
                tcp6: 11,
                udp6: 12
            }
        );
        assert_eq!(counters.steered.total(), 10);
        // A short read leaves the missing counters at zero instead of
        // shifting the rest.
        assert_eq!(Counters::from_sums(&[7]).steered.tcp4, 7);
        assert!(!Counters::from_sums(&[]).observed());
    }

    #[test]
    fn counters_saturating_sub_clamps_underflow_to_zero() {
        let a = Counters {
            steered: SlotCounts {
                tcp4: 10,
                udp4: 2,
                tcp6: 0,
                udp6: 5,
            },
            miss: SlotCounts {
                tcp4: 3,
                ..SlotCounts::default()
            },
            error: SlotCounts {
                udp6: 1,
                ..SlotCounts::default()
            },
        };
        let b = Counters {
            steered: SlotCounts {
                tcp4: 4,
                udp4: 9,
                tcp6: 1,
                udp6: 5,
            },
            miss: SlotCounts {
                tcp4: 10,
                ..SlotCounts::default()
            },
            error: SlotCounts::default(),
        };
        assert_eq!(
            a.saturating_sub(b),
            Counters {
                steered: SlotCounts {
                    tcp4: 6,
                    udp4: 0,
                    tcp6: 0,
                    udp6: 0,
                },
                miss: SlotCounts::default(),
                error: SlotCounts {
                    udp6: 1,
                    ..SlotCounts::default()
                },
            }
        );
    }

    #[test]
    fn status_hints_are_one_sentence_per_counter_class() {
        let empty = counter_hints(Traffic::Proxied, &Counters::default());
        assert_eq!(empty.len(), 1);
        assert!(empty[0].starts_with("no selected traffic observed"));
        // Silence while held or direct says nothing about the app list.
        assert!(counter_hints(Traffic::Held, &Counters::default()).is_empty());
        assert!(counter_hints(Traffic::Direct, &Counters::default()).is_empty());

        let steering = Counters {
            steered: SlotCounts {
                tcp4: 20,
                ..SlotCounts::default()
            },
            ..Counters::default()
        };
        assert!(counter_hints(Traffic::Proxied, &steering).is_empty());

        let missing = Counters {
            miss: SlotCounts {
                udp6: 2,
                ..SlotCounts::default()
            },
            ..steering
        };
        let hints = counter_hints(Traffic::Proxied, &missing);
        assert_eq!(hints.len(), 1);
        assert!(hints[0].contains("found no engine listener"));

        let refused = Counters {
            error: SlotCounts {
                tcp6: 1,
                ..SlotCounts::default()
            },
            ..steering
        };
        let hints = counter_hints(Traffic::Proxied, &refused);
        assert_eq!(hints.len(), 1);
        assert!(hints[0].contains("refused"));
    }

    #[test]
    fn slot_counts_total_saturates_and_observed_never_overflows() {
        let max = SlotCounts {
            tcp4: u64::MAX,
            udp4: 1,
            tcp6: 0,
            udp6: 0,
        };
        assert_eq!(max.total(), u64::MAX);
        let counters = Counters {
            steered: max,
            miss: max,
            error: max,
        };
        assert!(counters.observed());
        assert!(!Counters::default().observed());
    }
}
