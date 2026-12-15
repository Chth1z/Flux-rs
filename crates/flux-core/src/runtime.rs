//! Pure §26 lifecycle: desired operating mode, observed phases, arming gate,
//! and the shared status projection.
//!
//! The daemon's epoll loop is a level-triggered reconciler over [`DesiredMode`]:
//! every external change (disable switch, signal, config/package edit, Wi-Fi
//! change, engine exit, or backoff expiry) re-evaluates what mode the daemon
//! should be in and drives the data plane and engine toward it. Illegal
//! combinations of switch / engine / capture flags are not representable as a
//! [`Phase`]. The JSON `State` and the `module.prop` line are both projections
//! of one [`CommittedView`] (blueprint §10.1, §26, §27.1.3).
//!
//! The network is not in this lifecycle. A route, an address or a link changing
//! never changes the desired mode: the data plane reconciles itself against the
//! kernel on every such event (§8.7).
//!
//! Neither is the engine's health a reason to let a policy go. From the
//! first valid configuration until the switch, `stop` or `[ssid]` says
//! otherwise, the policy is in force: what it sends to the proxy is proxied
//! in `Active` and held everywhere else.

use crate::control_wire::State;

/// Level-triggered desired operating mode derived solely from the three
/// authoritative deactivation/activation inputs (§26):
/// `shutdown > disable_present > ssid_paused > Run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesiredMode {
    /// Graceful daemon shutdown (`SIGTERM`, `SIGINT`, or control `stop`).
    Shutdown,
    /// Manager `disable` file is present or unreadable (fail-closed off).
    Disabled,
    /// Enabled, but `[ssid]` keeps Flux out of the kernel (§29.5).
    SsidPaused,
    /// Enabled and eligible to hold policy and supervise an engine.
    Run,
}

impl DesiredMode {
    /// Computes the desired operating mode with strict precedence:
    /// `shutdown` overrides `disable_present`, which overrides `ssid_paused`.
    pub const fn of(shutdown: bool, disable_present: bool, ssid_paused: bool) -> Self {
        if shutdown {
            Self::Shutdown
        } else if disable_present {
            Self::Disabled
        } else if ssid_paused {
            Self::SsidPaused
        } else {
            Self::Run
        }
    }

    /// Whether this mode requires withdrawing kernel policy and stopping any
    /// supervised engine (§26 invariant 1: only `disable`, `stop`, and `[ssid]`
    /// ever withdraw policy).
    pub const fn withdraws_policy(self) -> bool {
        !matches!(self, Self::Run)
    }
}

/// Internal lifecycle phase. Distinct from the three-value wire [`State`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// The manager switch is off and no engine work or pending teardown remains.
    Disabled,
    /// Disable, shutdown, or `[ssid]` pause is withdrawing policy or stopping
    /// the engine (or a cancellation stop has not yet reaped the old child).
    Stopping,
    /// Enabled, `[ssid]` keeps Flux out of the kernel cleanly (§29.5).
    Paused,
    /// Enabled, no committed generation, no in-flight activation. A policy
    /// that is in force holds what it would have proxied.
    Inactive,
    /// An engine candidate or hot switch is in flight.
    Activating,
    /// A verified engine generation is receiving the selected flows.
    Active,
}

/// Observable runtime facts used to compute [`Phase`] from committed state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observation {
    /// Manager `disable` file is present **or unreadable**. Unreadable is
    /// not enabled: capture must not start from this observation.
    pub disable_present: bool,
    /// SIGTERM/SIGINT/stop has been accepted.
    pub shutdown: bool,
    /// `[ssid]` is keeping Flux out of the kernel.
    pub ssid_paused: bool,
    /// A cancellation stop (`SIGTERM`/`SIGKILL` toward idle) is in flight.
    /// Distinct from a hot-reload switch stop while in [`DesiredMode::Run`].
    pub stopping: bool,
    /// A kernel policy withdrawal did not yet verify clean and is retrying.
    pub withdraw_pending: bool,
    /// A supervised engine child is alive (outside a stopping/starting state).
    pub engine_present: bool,
    /// The capture routes are in place and that child's listeners are
    /// registered: selected flows reach it.
    pub steering: bool,
    /// A socket-ready child whose listeners are being registered.
    pub awaiting_commit: bool,
    /// An engine transaction is in flight.
    pub convergence_busy: bool,
}

impl Phase {
    /// Compute the honest current phase directly from committed runtime facts.
    ///
    /// Never reports `Disabled` or `Paused` while an engine child is still
    /// leaving or a policy withdrawal is still pending (`withdraw_pending`),
    /// and never drops out of `Stopping` while a cancellation stop is mid-exit
    /// (even if re-enabled before the child exits).
    pub fn observe(o: Observation) -> Self {
        let mode = DesiredMode::of(o.shutdown, o.disable_present, o.ssid_paused);
        match mode {
            DesiredMode::Shutdown | DesiredMode::Disabled => {
                if o.engine_present || o.convergence_busy || o.stopping || o.withdraw_pending {
                    Phase::Stopping
                } else {
                    Phase::Disabled
                }
            }
            DesiredMode::SsidPaused => {
                if o.engine_present || o.convergence_busy || o.stopping || o.withdraw_pending {
                    Phase::Stopping
                } else {
                    Phase::Paused
                }
            }
            DesiredMode::Run => {
                if o.stopping {
                    return Phase::Stopping;
                }
                if o.steering && o.engine_present && !o.awaiting_commit {
                    return Phase::Active;
                }
                if o.engine_present || o.awaiting_commit || o.convergence_busy {
                    return Phase::Activating;
                }
                Phase::Inactive
            }
        }
    }
}

/// Manager-list glyph. Strings stay in the daemon so this crate stays English.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayKind {
    /// §27.1.3 Active / RUNNING.
    Running,
    /// Enabled, concrete error.
    Failed,
    /// Enabled, converging, no error token.
    Starting,
    /// `[ssid]` pause.
    Paused,
    /// Disable complete.
    Stopped,
    /// Disable / stop / pause requested, engine or teardown still leaving.
    Stopping,
}

/// Shared projection for the JSON `state` and the `module.prop` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommittedView {
    /// Wire state (§10.1 / §24.1).
    pub state: State,
    /// Which §27.1.3 template to render.
    pub display: DisplayKind,
    /// Whether `engine.running` is reported. Only a committed generation.
    pub engine_running: bool,
}

/// Project [`Phase`] plus an optional stable error token.
pub fn project(phase: Phase, error: Option<&str>) -> CommittedView {
    match phase {
        Phase::Active => CommittedView {
            state: State::Active,
            display: DisplayKind::Running,
            engine_running: true,
        },
        Phase::Disabled => CommittedView {
            state: State::Disabled,
            display: DisplayKind::Stopped,
            engine_running: false,
        },
        Phase::Stopping => CommittedView {
            state: State::Inactive,
            display: DisplayKind::Stopping,
            engine_running: false,
        },
        Phase::Paused => CommittedView {
            state: State::Inactive,
            display: DisplayKind::Paused,
            engine_running: false,
        },
        Phase::Activating | Phase::Inactive => CommittedView {
            state: State::Inactive,
            display: if error.is_some() {
                DisplayKind::Failed
            } else {
                DisplayKind::Starting
            },
            engine_running: false,
        },
    }
}

/// Monotonic engine generation owner (§6.5). `committed == 0` before the
/// first generation is registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Generations {
    next: u64,
    committed: u64,
}

impl Default for Generations {
    fn default() -> Self {
        Self::new()
    }
}

impl Generations {
    /// First candidate is generation 1.
    pub fn new() -> Self {
        Self {
            next: 1,
            committed: 0,
        }
    }

    /// Allocate the next candidate id. Overflow is a programming error: a
    /// device will not live long enough to exhaust `u64`.
    pub fn allocate(&mut self) -> u64 {
        let id = self.next;
        self.next = self
            .next
            .checked_add(1)
            .expect("engine generation counter overflow");
        id
    }

    /// Record the generation whose listeners were registered.
    pub fn commit(&mut self, id: u64) {
        self.committed = id;
    }

    /// The last committed generation, or 0.
    pub fn committed(self) -> u64 {
        self.committed
    }
}

/// Decision 1A arming boundary: distinguishes bootstrap / capability-gate
/// failures (fail-loud Direct) from armed runtime failures (C15 fail-closed).
///
/// Before the data plane has entered force for the current enabled session
/// (`ever_armed == false`), every prerequisite must pass before writing any
/// policy rule into the kernel. Once armed (`ever_armed == true`), C15 holds
/// across engine crashes and bad reloads until `disable`, `stop` or `[ssid]`
/// pause withdraws the policy and resets `ever_armed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArmGate {
    /// Whether the data plane has already entered force in this enabled session.
    pub ever_armed: bool,
    /// `fluxd` is running in the root network namespace (PID 1 netns).
    pub in_init_netns: bool,
    /// `flux.toml` and app selection resolved cleanly into a policy.
    pub policy_valid: bool,
    /// The `sing-box` binary exists and passes the host page-size ELF check.
    pub engine_binary_ready: bool,
    /// A complete, non-empty engine configuration candidate was generated.
    pub engine_candidate_ready: bool,
    /// The kernel data-plane capability probe succeeded.
    pub dataplane_capable: bool,
}

/// Decision returned by [`ArmGate::decide`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmDecision {
    /// Enforce (or update) the resolved policy in the kernel data plane.
    EnforcePolicy,
    /// Hold the already-enforced C15 policy unchanged; do not withdraw.
    HoldExistingPolicy,
    /// Leave the kernel untouched (Direct) until all bootstrap prerequisites pass.
    StayDirect,
}

impl ArmGate {
    /// Evaluates whether the daemon should enforce a new policy, hold the
    /// already-armed C15 floor, or stay Direct.
    pub const fn decide(self) -> ArmDecision {
        if self.ever_armed {
            if self.in_init_netns && self.policy_valid {
                ArmDecision::EnforcePolicy
            } else {
                ArmDecision::HoldExistingPolicy
            }
        } else if self.in_init_netns
            && self.policy_valid
            && self.engine_binary_ready
            && self.engine_candidate_ready
            && self.dataplane_capable
        {
            ArmDecision::EnforcePolicy
        } else {
            ArmDecision::StayDirect
        }
    }

    /// Whether [`Self::decide`] permits enforcing the policy in the kernel.
    pub const fn should_enforce(self) -> bool {
        matches!(self.decide(), ArmDecision::EnforcePolicy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inactive() -> Observation {
        Observation {
            disable_present: false,
            shutdown: false,
            ssid_paused: false,
            stopping: false,
            withdraw_pending: false,
            engine_present: false,
            steering: false,
            awaiting_commit: false,
            convergence_busy: false,
        }
    }

    #[test]
    fn desired_mode_precedence_and_withdrawal_invariant() {
        assert_eq!(DesiredMode::of(true, true, true), DesiredMode::Shutdown);
        assert_eq!(DesiredMode::of(true, false, false), DesiredMode::Shutdown);
        assert_eq!(DesiredMode::of(false, true, true), DesiredMode::Disabled);
        assert_eq!(DesiredMode::of(false, true, false), DesiredMode::Disabled);
        assert_eq!(DesiredMode::of(false, false, true), DesiredMode::SsidPaused);
        assert_eq!(DesiredMode::of(false, false, false), DesiredMode::Run);

        assert!(DesiredMode::Shutdown.withdraws_policy());
        assert!(DesiredMode::Disabled.withdraws_policy());
        assert!(DesiredMode::SsidPaused.withdraws_policy());
        assert!(!DesiredMode::Run.withdraws_policy());
    }

    #[test]
    fn observe_matches_committed_facts() {
        let base = inactive();
        assert_eq!(Phase::observe(base), Phase::Inactive);
        assert_eq!(
            Phase::observe(Observation {
                disable_present: true,
                ..base
            }),
            Phase::Disabled
        );
        assert_eq!(
            Phase::observe(Observation {
                disable_present: true,
                engine_present: true,
                ..base
            }),
            Phase::Stopping
        );
        assert_eq!(
            Phase::observe(Observation {
                disable_present: true,
                withdraw_pending: true,
                ..base
            }),
            Phase::Stopping,
            "Disabled must never claim Stopped while kernel floors remain held"
        );
        assert_eq!(
            Phase::observe(Observation {
                ssid_paused: true,
                ..base
            }),
            Phase::Paused
        );
        assert_eq!(
            Phase::observe(Observation {
                ssid_paused: true,
                withdraw_pending: true,
                ..base
            }),
            Phase::Stopping,
            "SsidPaused must never claim Paused while kernel floors remain held"
        );
        assert_eq!(
            Phase::observe(Observation {
                ssid_paused: true,
                stopping: true,
                ..base
            }),
            Phase::Stopping,
            "SsidPaused reports Stopping while the engine is still exiting"
        );
        assert_eq!(
            Phase::observe(Observation {
                stopping: true,
                convergence_busy: true,
                ..base
            }),
            Phase::Stopping,
            "Re-enabling mid-cancel stays Stopping until the old child exits"
        );
        assert_eq!(
            Phase::observe(Observation {
                convergence_busy: true,
                ..base
            }),
            Phase::Activating,
            "Hot-reload switch in Run reports Activating, not Stopping"
        );
        assert_eq!(
            Phase::observe(Observation {
                engine_present: true,
                awaiting_commit: true,
                ..base
            }),
            Phase::Activating
        );
        assert_eq!(
            Phase::observe(Observation {
                engine_present: true,
                steering: true,
                ..base
            }),
            Phase::Active
        );
        assert_eq!(
            Phase::observe(Observation {
                engine_present: true,
                steering: true,
                convergence_busy: true,
                ..base
            }),
            Phase::Active,
            "Checking a candidate while the old engine is still steering stays Active"
        );
        assert_eq!(
            Phase::observe(Observation {
                engine_present: true,
                ..base
            }),
            Phase::Activating
        );
    }

    #[test]
    fn project_is_the_single_view() {
        assert_eq!(
            project(Phase::Active, None),
            CommittedView {
                state: State::Active,
                display: DisplayKind::Running,
                engine_running: true,
            }
        );
        assert_eq!(project(Phase::Disabled, None).state, State::Disabled);
        assert_eq!(
            project(Phase::Stopping, None).display,
            DisplayKind::Stopping
        );
        assert_eq!(project(Phase::Paused, None).display, DisplayKind::Paused);
        assert_eq!(
            project(Phase::Inactive, None).display,
            DisplayKind::Starting
        );
        assert_eq!(
            project(Phase::Inactive, Some("engine_exited")).display,
            DisplayKind::Failed
        );
        assert!(!project(Phase::Activating, None).engine_running);
    }

    #[test]
    fn generations_are_a_single_owner() {
        let mut gens = Generations::new();
        assert_eq!(gens.committed(), 0);
        assert_eq!(gens.allocate(), 1);
        assert_eq!(gens.allocate(), 2);
        gens.commit(2);
        assert_eq!(gens.committed(), 2);
    }

    #[test]
    fn arm_gate_separates_bootstrap_direct_from_armed_c15() {
        let ready = ArmGate {
            ever_armed: false,
            in_init_netns: true,
            policy_valid: true,
            engine_binary_ready: true,
            engine_candidate_ready: true,
            dataplane_capable: true,
        };
        assert_eq!(ready.decide(), ArmDecision::EnforcePolicy);
        assert!(ready.should_enforce());

        for blocked in [
            ArmGate {
                in_init_netns: false,
                ..ready
            },
            ArmGate {
                policy_valid: false,
                ..ready
            },
            ArmGate {
                engine_binary_ready: false,
                ..ready
            },
            ArmGate {
                engine_candidate_ready: false,
                ..ready
            },
            ArmGate {
                dataplane_capable: false,
                ..ready
            },
        ] {
            assert_eq!(blocked.decide(), ArmDecision::StayDirect);
            assert!(!blocked.should_enforce());
        }

        let armed = ArmGate {
            ever_armed: true,
            engine_binary_ready: false,
            engine_candidate_ready: false,
            dataplane_capable: false,
            ..ready
        };
        assert_eq!(armed.decide(), ArmDecision::EnforcePolicy);
        assert_eq!(
            ArmGate {
                policy_valid: false,
                ..armed
            }
            .decide(),
            ArmDecision::HoldExistingPolicy
        );
        assert_eq!(
            ArmGate {
                in_init_netns: false,
                ..armed
            }
            .decide(),
            ArmDecision::HoldExistingPolicy
        );
    }
}
