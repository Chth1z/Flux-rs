//! Pure control-plane lifecycle: desired operating mode, observed phases,
//! arming gate, and the shared status projection.
//!
//! The daemon's epoll loop is a level-triggered reconciler over [`DesiredMode`]:
//! every external change (disable switch, signal, config/package edit, Wi-Fi
//! change, engine exit, or backoff expiry) re-evaluates what mode the daemon
//! should be in and drives the data plane and engine toward it. Illegal
//! combinations of switch / engine / capture flags are not representable as a
//! [`Phase`]. The JSON `State` and the `module.prop` line are both projections
//! of one [`CommittedView`] (`docs/spec/control.md`, `docs/spec/interaction.md`).
//!
//! The network is not in this lifecycle. A route, an address or a link changing
//! never changes the desired mode: the data plane reconciles itself against the
//! kernel on every such event (`docs/spec/dataplane.md`).
//!
//! Neither is the engine's health a reason to let a policy go. From the
//! first valid configuration until the switch, `stop` or `[ssid]` says
//! otherwise, the policy is in force: what it sends to the proxy is proxied
//! in `Active` and held everywhere else.

use crate::control_wire::State;

/// Level-triggered desired operating mode derived solely from the three
/// authoritative deactivation/activation inputs (`docs/spec/control.md`):
/// `shutdown > disable_present > ssid_paused > Run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesiredMode {
    /// Graceful daemon shutdown (`SIGTERM`, `SIGINT`, or control `stop`).
    Shutdown,
    /// Manager `disable` file is present or unreadable (fail-closed off).
    Disabled,
    /// Enabled, but `[ssid]` keeps Flux out of the kernel.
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
    /// supervised engine (only `disable`, `stop`, and `[ssid]` ever withdraw
    /// policy).
    pub const fn withdraws_policy(self) -> bool {
        !matches!(self, Self::Run)
    }
}

/// Internal lifecycle phase. Distinct from the three-value wire [`State`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// The manager switch is off and no engine work or pending teardown remains.
    Disabled,
    /// Graceful shutdown is complete and no engine work or pending teardown remains.
    Shutdown,
    /// Disable, shutdown, or `[ssid]` pause is withdrawing policy or stopping
    /// the engine (or a cancellation stop has not yet reaped the old child).
    Stopping,
    /// Enabled, `[ssid]` keeps Flux out of the kernel cleanly.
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
    /// Never reports `Disabled`, `Shutdown`, or `Paused` while an engine child is still
    /// leaving or a policy withdrawal is still pending (`withdraw_pending`),
    /// and never drops out of `Stopping` while a cancellation stop or pending
    /// withdrawal has not finished (even if re-enabled in the meantime).
    pub fn observe(o: Observation) -> Self {
        let mode = DesiredMode::of(o.shutdown, o.disable_present, o.ssid_paused);
        let teardown_active = o.engine_present
            || o.convergence_busy
            || o.awaiting_commit
            || o.stopping
            || o.withdraw_pending;
        match mode {
            DesiredMode::Shutdown if !teardown_active => Phase::Shutdown,
            DesiredMode::Disabled if !teardown_active => Phase::Disabled,
            DesiredMode::SsidPaused if !teardown_active => Phase::Paused,
            DesiredMode::Shutdown | DesiredMode::Disabled | DesiredMode::SsidPaused => {
                Phase::Stopping
            }
            DesiredMode::Run => {
                if o.stopping || o.withdraw_pending {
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
    /// Active / RUNNING.
    Running,
    /// Enabled, concrete error.
    Failed,
    /// Enabled, converging, no error token.
    Starting,
    /// `[ssid]` pause.
    Paused,
    /// Manager `disable` switch is off and teardown is complete.
    Disabled,
    /// Graceful shutdown complete (`stop` / termination signal).
    Stopped,
    /// Disable / stop / pause requested, engine or teardown still leaving.
    Stopping,
}

/// Shared projection for the JSON `state` and the `module.prop` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommittedView {
    /// Wire state (`docs/spec/interaction.md`).
    pub state: State,
    /// Which `module.prop` status template to render.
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
            display: DisplayKind::Disabled,
            engine_running: false,
        },
        Phase::Shutdown => CommittedView {
            state: State::Inactive,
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

/// Monotonic engine generation owner. `committed == 0` before the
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
    ///
    /// Returns `false` without updating if `id` is `0`, was not allocated
    /// (`id >= next`), or regresses below `committed`.
    #[must_use]
    pub fn commit(&mut self, id: u64) -> bool {
        if id == 0 || id >= self.next || id < self.committed {
            return false;
        }
        self.committed = id;
        true
    }

    /// The last committed generation, or 0.
    pub fn committed(self) -> u64 {
        self.committed
    }
}

/// Arming boundary: distinguishes bootstrap / capability-gate failures
/// (fail-loud Direct) from armed runtime failures (fail-closed).
///
/// Before the data plane has entered force for the current enabled session
/// ([`Self::Cold`]), every prerequisite must pass before writing any policy
/// rule into the kernel; if every prerequisite except `sing-box check` has
/// passed, [`ArmDecision::DeferUntilChecked`] keeps the kernel Direct while
/// the check runs. Once armed ([`Self::Armed`]), fail-closed holds across
/// engine crashes and bad reloads until `disable`, `stop` or `[ssid]` pause
/// withdraws the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmGate {
    /// Before the data plane has entered force in this enabled session.
    Cold {
        /// `fluxd` is running in the root network namespace (PID 1 netns).
        in_init_netns: bool,
        /// `flux.toml` and app selection resolved cleanly into a policy.
        policy_valid: bool,
        /// The `sing-box` binary exists and passes the host page-size ELF check.
        engine_binary_ready: bool,
        /// A complete, non-empty engine configuration candidate was generated.
        engine_candidate_ready: bool,
        /// `sing-box check` has validated the candidate configuration.
        engine_checked: bool,
        /// The kernel data-plane capability probe succeeded.
        dataplane_capable: bool,
    },
    /// After the data plane has already entered force in this enabled session.
    Armed {
        /// `fluxd` is running in the root network namespace (PID 1 netns).
        in_init_netns: bool,
        /// `flux.toml` and app selection resolved cleanly into a policy.
        policy_valid: bool,
    },
}

/// Decision returned by [`ArmGate::decide`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmDecision {
    /// Enforce (or update) the resolved policy in the kernel data plane.
    EnforcePolicy,
    /// All cold-start prerequisites except `sing-box check` passed; keep the
    /// kernel Direct until the check succeeds.
    DeferUntilChecked,
    /// Hold the already-enforced policy unchanged; do not withdraw.
    HoldExistingPolicy,
    /// Leave the kernel untouched (Direct) until all bootstrap prerequisites pass.
    StayDirect,
}

impl ArmGate {
    /// Evaluates whether the daemon should enforce a new policy, defer cold
    /// arming until `sing-box check` passes, hold the already-armed floor, or
    /// stay Direct.
    pub const fn decide(self) -> ArmDecision {
        match self {
            Self::Armed {
                in_init_netns,
                policy_valid,
            } => {
                if in_init_netns && policy_valid {
                    ArmDecision::EnforcePolicy
                } else {
                    ArmDecision::HoldExistingPolicy
                }
            }
            Self::Cold {
                in_init_netns,
                policy_valid,
                engine_binary_ready,
                engine_candidate_ready,
                engine_checked,
                dataplane_capable,
            } => {
                if in_init_netns
                    && policy_valid
                    && engine_binary_ready
                    && engine_candidate_ready
                    && dataplane_capable
                {
                    if engine_checked {
                        ArmDecision::EnforcePolicy
                    } else {
                        ArmDecision::DeferUntilChecked
                    }
                } else {
                    ArmDecision::StayDirect
                }
            }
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
                shutdown: true,
                ..base
            }),
            Phase::Shutdown
        );
        assert_eq!(
            Phase::observe(Observation {
                shutdown: true,
                disable_present: true,
                ..base
            }),
            Phase::Shutdown
        );
        assert_eq!(
            Phase::observe(Observation {
                shutdown: true,
                withdraw_pending: true,
                ..base
            }),
            Phase::Stopping,
            "Shutdown must never claim Shutdown while kernel floors remain held"
        );
        assert_eq!(
            Phase::observe(Observation {
                withdraw_pending: true,
                engine_present: true,
                steering: true,
                ..base
            }),
            Phase::Stopping,
            "Run must report Stopping while a prior withdrawal is still pending"
        );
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
        assert_eq!(
            project(Phase::Disabled, None),
            CommittedView {
                state: State::Disabled,
                display: DisplayKind::Disabled,
                engine_running: false,
            }
        );
        assert_eq!(
            project(Phase::Shutdown, None),
            CommittedView {
                state: State::Inactive,
                display: DisplayKind::Stopped,
                engine_running: false,
            }
        );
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
        assert!(!gens.commit(0));
        assert!(!gens.commit(1));
        assert_eq!(gens.allocate(), 1);
        assert_eq!(gens.allocate(), 2);
        assert!(!gens.commit(3));
        assert!(gens.commit(2));
        assert!(!gens.commit(1));
        assert_eq!(gens.committed(), 2);

        // `awaiting_commit` alone keeps withdrawing modes in `Stopping`.
        for mode_flags in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            assert_eq!(
                Phase::observe(Observation {
                    disable_present: mode_flags.0,
                    shutdown: mode_flags.1,
                    ssid_paused: mode_flags.2,
                    awaiting_commit: true,
                    ..inactive()
                }),
                Phase::Stopping
            );
        }
    }

    #[test]
    fn arm_gate_separates_bootstrap_direct_from_armed_c15() {
        let ready = ArmGate::Cold {
            in_init_netns: true,
            policy_valid: true,
            engine_binary_ready: true,
            engine_candidate_ready: true,
            engine_checked: true,
            dataplane_capable: true,
        };
        assert_eq!(ready.decide(), ArmDecision::EnforcePolicy);
        assert!(ready.should_enforce());

        let unchecked = ArmGate::Cold {
            in_init_netns: true,
            policy_valid: true,
            engine_binary_ready: true,
            engine_candidate_ready: true,
            engine_checked: false,
            dataplane_capable: true,
        };
        assert_eq!(unchecked.decide(), ArmDecision::DeferUntilChecked);
        assert!(!unchecked.should_enforce());

        for engine_checked in [false, true] {
            for blocked in [
                ArmGate::Cold {
                    in_init_netns: false,
                    policy_valid: true,
                    engine_binary_ready: true,
                    engine_candidate_ready: true,
                    engine_checked,
                    dataplane_capable: true,
                },
                ArmGate::Cold {
                    in_init_netns: true,
                    policy_valid: false,
                    engine_binary_ready: true,
                    engine_candidate_ready: true,
                    engine_checked,
                    dataplane_capable: true,
                },
                ArmGate::Cold {
                    in_init_netns: true,
                    policy_valid: true,
                    engine_binary_ready: false,
                    engine_candidate_ready: true,
                    engine_checked,
                    dataplane_capable: true,
                },
                ArmGate::Cold {
                    in_init_netns: true,
                    policy_valid: true,
                    engine_binary_ready: true,
                    engine_candidate_ready: false,
                    engine_checked,
                    dataplane_capable: true,
                },
                ArmGate::Cold {
                    in_init_netns: true,
                    policy_valid: true,
                    engine_binary_ready: true,
                    engine_candidate_ready: true,
                    engine_checked,
                    dataplane_capable: false,
                },
            ] {
                assert_eq!(blocked.decide(), ArmDecision::StayDirect);
                assert!(!blocked.should_enforce());
            }
        }

        let armed = ArmGate::Armed {
            in_init_netns: true,
            policy_valid: true,
        };
        assert_eq!(armed.decide(), ArmDecision::EnforcePolicy);
        assert!(armed.should_enforce());
        assert_eq!(
            ArmGate::Armed {
                in_init_netns: true,
                policy_valid: false,
            }
            .decide(),
            ArmDecision::HoldExistingPolicy
        );
        assert_eq!(
            ArmGate::Armed {
                in_init_netns: false,
                policy_valid: true,
            }
            .decide(),
            ArmDecision::HoldExistingPolicy
        );
    }

    #[test]
    fn seeded_lifecycle_projection_and_arm_gate_invariants_hold_across_1000_traces() {
        use crate::control_wire::{Traffic, UplinkStatus};

        struct Rng(u64);
        impl Rng {
            fn next_u64(&mut self) -> u64 {
                let mut x = self.0;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                self.0 = x;
                x
            }
            fn coin(&mut self) -> bool {
                (self.next_u64() & 1) == 1
            }
            fn range(&mut self, upper: usize) -> usize {
                (self.next_u64() as usize) % upper
            }
        }

        let uplink_on = [UplinkStatus {
            family: "ipv4".into(),
            ifindex: 2,
            name: "wlan0".into(),
            class: "wifi".into(),
            admitted: true,
        }];
        let mut rng = Rng(0xF10C_5AFE_2026_1216);

        for trace in 0..1_000 {
            let mut disabled = rng.coin();
            let mut ssid_paused = rng.coin();
            let mut shutdown = false;
            let mut ever_armed = false;
            let mut in_force = false;
            let mut withdraw_pending = false;
            let mut engine_present = false;
            let mut steering = false;
            let mut awaiting_commit = false;
            let mut stopping = false;
            let mut convergence_busy = false;
            let mut policy_valid = rng.coin();
            let mut engine_candidate_ready = rng.coin();
            let mut engine_checked = rng.coin();
            let mut dataplane_capable = true;

            for step in 0..32 {
                match rng.range(10) {
                    0 => disabled = false,
                    1 => disabled = true,
                    2 => ssid_paused = true,
                    3 => ssid_paused = false,
                    4 => {
                        policy_valid = rng.coin();
                        engine_candidate_ready = rng.coin();
                        engine_checked = engine_candidate_ready && rng.coin();
                        dataplane_capable = rng.coin() || ever_armed;
                    }
                    5 => {
                        if engine_present && !stopping {
                            engine_present = false;
                            steering = false;
                            awaiting_commit = false;
                            convergence_busy = false;
                        }
                    }
                    6 => {
                        if convergence_busy && !stopping && !shutdown && !disabled && !ssid_paused {
                            if !ever_armed && !engine_checked {
                                engine_checked = true;
                            } else {
                                engine_present = true;
                                awaiting_commit = false;
                                steering = in_force;
                                convergence_busy = false;
                            }
                        }
                    }
                    7 => {
                        if stopping {
                            stopping = false;
                            engine_present = false;
                            steering = false;
                            awaiting_commit = false;
                            convergence_busy = false;
                        }
                    }
                    8 => {
                        if withdraw_pending && rng.coin() {
                            withdraw_pending = false;
                            in_force = false;
                            ever_armed = false;
                        }
                    }
                    _ => shutdown = true,
                }

                let mode = DesiredMode::of(shutdown, disabled, ssid_paused);
                if mode.withdraws_policy() {
                    if in_force || withdraw_pending {
                        if rng.coin() {
                            in_force = false;
                            withdraw_pending = false;
                        } else {
                            in_force = true;
                            withdraw_pending = true;
                        }
                    }
                    if !withdraw_pending {
                        ever_armed = false;
                    }
                    steering = false;
                    if engine_present || convergence_busy {
                        stopping = true;
                    }
                } else if !stopping {
                    let gate = if ever_armed {
                        ArmGate::Armed {
                            in_init_netns: true,
                            policy_valid,
                        }
                    } else {
                        ArmGate::Cold {
                            in_init_netns: true,
                            policy_valid,
                            engine_binary_ready: true,
                            engine_candidate_ready,
                            engine_checked,
                            dataplane_capable,
                        }
                    };
                    match gate.decide() {
                        ArmDecision::EnforcePolicy => {
                            in_force = true;
                            ever_armed = true;
                            withdraw_pending = false;
                            if engine_candidate_ready && !engine_present {
                                convergence_busy = true;
                            }
                        }
                        ArmDecision::DeferUntilChecked => {
                            assert!(!ever_armed);
                            assert!(!in_force);
                            convergence_busy = true;
                        }
                        ArmDecision::HoldExistingPolicy => {
                            assert!(ever_armed && in_force);
                        }
                        ArmDecision::StayDirect => {
                            assert!(!ever_armed);
                            assert!(!in_force);
                        }
                    }
                }

                let obs = Observation {
                    disable_present: disabled,
                    shutdown,
                    ssid_paused,
                    stopping,
                    withdraw_pending,
                    engine_present,
                    steering,
                    awaiting_commit,
                    convergence_busy,
                };
                let phase = Phase::observe(obs);
                let view = project(phase, (!policy_valid).then_some("config_invalid"));
                let traffic = Traffic::of(view.state, in_force, Some(10), &uplink_on);

                // Invariant 1: Disabled / Shutdown / Paused never reported while engine or teardown remains.
                if matches!(phase, Phase::Disabled | Phase::Shutdown | Phase::Paused) {
                    assert!(
                        !engine_present && !withdraw_pending && !stopping && !convergence_busy,
                        "trace={trace} step={step}: {phase:?} reported with active engine/teardown"
                    );
                    assert_eq!(traffic, Traffic::Direct);
                }
                // Invariant 2: Active requires committed steering engine and produces Proxied.
                if phase == Phase::Active {
                    assert_eq!(view.state, State::Active);
                    assert!(view.engine_running);
                    assert!(in_force && steering && engine_present && !awaiting_commit);
                    assert_eq!(traffic, Traffic::Proxied);
                }
                // Invariant 3: Armed without Active engine is Held, never silently Direct.
                if ever_armed && !mode.withdraws_policy() && phase != Phase::Active {
                    assert_eq!(
                        traffic,
                        Traffic::Held,
                        "trace={trace} step={step}: armed non-active mode must stay Held"
                    );
                }
            }
        }
    }
}
