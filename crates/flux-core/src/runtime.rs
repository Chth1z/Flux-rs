//! Pure §26 lifecycle: phases, stimuli, commands, and the status projection.
//!
//! The daemon's epoll loop is an adapter over [`step`]: it decodes events,
//! asks this module what to do, and executes the returned [`Command`]s.
//! Illegal combinations of switch / engine / capture flags are not
//! representable as a [`Phase`]. The JSON `State` and the `module.prop` line
//! are both projections of one [`CommittedView`] (blueprint §10.1, §26,
//! §27.1.3).
//!
//! The network is not in this table. A route, an address or a link changing
//! never changes the phase: the data plane reconciles itself against the
//! kernel on every such event (§8.7), and this module is not asked.
//!
//! Neither is the engine's health a reason to let a policy go. From the
//! first valid configuration until the switch, `stop` or `[ssid]` says
//! otherwise, the policy is in force: what it sends to the proxy is proxied
//! in `Active` and held everywhere else.

use crate::control_wire::State;

/// Internal lifecycle phase. Distinct from the three-value wire [`State`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// The manager switch is off and no engine work remains.
    Disabled,
    /// Disable or shutdown has been requested; the engine has not yet exited.
    Stopping,
    /// Enabled, but `[ssid]` keeps Flux out of the kernel (§29.5).
    Paused,
    /// Enabled, no committed generation, no in-flight activation. A policy
    /// that is in force holds what it would have proxied.
    Inactive,
    /// An engine candidate is in flight (check / spawn / sock_diag).
    Activating,
    /// A verified engine generation is receiving the selected flows.
    Active,
}

/// A §26 table row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stimulus {
    /// Process start finished constructing the reactor.
    Bootstrap,
    /// The disable file disappeared.
    Enable,
    /// The disable file appeared.
    Disable,
    /// Control `reload`, or `SIGHUP`.
    Reload,
    /// Control `stop`, `SIGTERM` or `SIGINT`.
    Stop,
    /// A burst of authority-file changes has settled.
    Settled,
    /// `[ssid]` now pauses.
    SsidPause,
    /// `[ssid]` no longer pauses.
    SsidResume,
    /// pidfd: the engine child exited.
    EngineExited,
    /// The crash backoff elapsed.
    BackoffExpired,
}

/// A userspace action [`step`] asks the adapter to perform. No syscalls here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// Bring both domains to what the authority files say (§8.7, §10.5).
    Converge,
    /// Take the policy out of force: nothing of Flux stays in the kernel.
    /// Always first, and asked for only by the switch, `stop` and `[ssid]`
    /// (§26 invariant 1).
    Withdraw,
    /// Terminate the engine generation (pidfd-driven).
    StopEngine,
    /// Start the engine again after the crash backoff.
    RestartEngine,
    /// Exit 0 once nothing is left running.
    Exit,
}

/// Result of one [`step`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// Phase after the stimulus.
    pub phase: Phase,
    /// Adapter actions, in order. Empty means "no userspace work".
    pub commands: &'static [Command],
}

impl Step {
    /// Whether the adapter is asked for `command`.
    pub fn asks(&self, command: Command) -> bool {
        self.commands.contains(&command)
    }
}

const fn stay(phase: Phase) -> Option<Step> {
    to(phase, &[])
}

const fn to(phase: Phase, commands: &'static [Command]) -> Option<Step> {
    Some(Step { phase, commands })
}

/// Advance the lifecycle. `None` is a combination absent from §26: one that
/// should not occur. The adapter logs it and MUST NOT invent handling.
pub fn step(phase: Phase, stimulus: Stimulus) -> Option<Step> {
    use Command::{Converge, Exit, RestartEngine, StopEngine, Withdraw};
    use Phase::{Activating, Active, Disabled, Inactive, Paused, Stopping};

    match (phase, stimulus) {
        (Disabled | Stopping, Stimulus::Bootstrap) => stay(phase),
        (Inactive | Paused, Stimulus::Bootstrap) => to(phase, &[Converge]),
        (Activating | Active, Stimulus::Bootstrap) => None,

        (Disabled, Stimulus::Enable) => to(Inactive, &[Converge]),
        (_, Stimulus::Enable) => stay(phase),

        (Disabled | Stopping, Stimulus::Disable) => stay(phase),
        (Paused, Stimulus::Disable) => to(Stopping, &[StopEngine]),
        (Inactive | Activating | Active, Stimulus::Disable) => {
            to(Stopping, &[Withdraw, StopEngine])
        }

        // Nothing to reload while off; an in-flight candidate is not
        // interrupted, the request stays queued behind it.
        (Disabled | Stopping | Activating, Stimulus::Reload) => stay(phase),
        (Inactive | Paused | Active, Stimulus::Reload) => to(phase, &[Converge]),

        (Disabled | Stopping, Stimulus::Stop) => to(phase, &[Exit]),
        (Paused, Stimulus::Stop) => to(Stopping, &[StopEngine, Exit]),
        (Inactive | Activating | Active, Stimulus::Stop) => {
            to(Stopping, &[Withdraw, StopEngine, Exit])
        }

        (Disabled | Stopping, Stimulus::Settled | Stimulus::BackoffExpired) => stay(phase),
        (_, Stimulus::Settled | Stimulus::BackoffExpired) => to(phase, &[Converge]),

        (Disabled | Stopping | Paused, Stimulus::SsidPause) => stay(phase),
        (Inactive | Activating | Active, Stimulus::SsidPause) => {
            to(Paused, &[Withdraw, StopEngine])
        }

        (Paused, Stimulus::SsidResume) => to(Inactive, &[Converge]),
        (_, Stimulus::SsidResume) => stay(phase),

        (Disabled, Stimulus::EngineExited) => None,
        (Stopping, Stimulus::EngineExited) => stay(Disabled),
        (Paused, Stimulus::EngineExited) => stay(Paused),
        (Inactive, Stimulus::EngineExited) => to(Inactive, &[RestartEngine]),
        // The policy stays where it is. Until an engine is back, what it
        // sends to the proxy is held.
        (Activating | Active, Stimulus::EngineExited) => to(Inactive, &[RestartEngine]),
    }
}

/// Observable facts used only to reconstruct [`Phase`] after I/O completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observation {
    /// Manager `disable` file is present **or unreadable**. Unreadable is
    /// not enabled: capture must not start from this observation.
    pub disable_present: bool,
    /// SIGTERM/stop has been accepted.
    pub shutdown: bool,
    /// `[ssid]` is keeping Flux out of the kernel.
    pub ssid_paused: bool,
    /// A supervised engine child exists.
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
    /// Rebuild the phase from committed runtime facts. Used after I/O, not as
    /// a second writer of policy: [`step`] remains the event table.
    pub fn observe(o: Observation) -> Self {
        if o.disable_present || o.shutdown {
            if o.engine_present || o.convergence_busy {
                return Phase::Stopping;
            }
            return Phase::Disabled;
        }
        if o.ssid_paused {
            return Phase::Paused;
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
    /// Disable requested, engine still leaving.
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
    use Command::{Converge, Exit, RestartEngine, StopEngine, Withdraw};

    const ALL_PHASES: [Phase; 6] = [
        Phase::Disabled,
        Phase::Stopping,
        Phase::Paused,
        Phase::Inactive,
        Phase::Activating,
        Phase::Active,
    ];

    const ALL_STIMULI: [Stimulus; 10] = [
        Stimulus::Bootstrap,
        Stimulus::Enable,
        Stimulus::Disable,
        Stimulus::Reload,
        Stimulus::Stop,
        Stimulus::Settled,
        Stimulus::SsidPause,
        Stimulus::SsidResume,
        Stimulus::EngineExited,
        Stimulus::BackoffExpired,
    ];

    fn taken(phase: Phase, stimulus: Stimulus) -> Step {
        step(phase, stimulus).unwrap_or_else(|| panic!("{phase:?} + {stimulus:?} is absent"))
    }

    fn commands_of(phase: Phase, stimulus: Stimulus) -> &'static [Command] {
        taken(phase, stimulus).commands
    }

    fn phase_of(phase: Phase, stimulus: Stimulus) -> Phase {
        taken(phase, stimulus).phase
    }

    #[test]
    fn bootstrap() {
        assert_eq!(
            phase_of(Phase::Disabled, Stimulus::Bootstrap),
            Phase::Disabled
        );
        assert!(commands_of(Phase::Disabled, Stimulus::Bootstrap).is_empty());
        assert_eq!(
            commands_of(Phase::Inactive, Stimulus::Bootstrap),
            [Converge]
        );
    }

    #[test]
    fn exactly_three_combinations_are_absent() {
        let absent: Vec<(Phase, Stimulus)> = ALL_PHASES
            .into_iter()
            .flat_map(|phase| ALL_STIMULI.map(|stimulus| (phase, stimulus)))
            .filter(|(phase, stimulus)| step(*phase, *stimulus).is_none())
            .collect();
        assert_eq!(
            absent,
            [
                (Phase::Disabled, Stimulus::EngineExited),
                (Phase::Activating, Stimulus::Bootstrap),
                (Phase::Active, Stimulus::Bootstrap),
            ]
        );
    }

    #[test]
    fn enable_disable_stop() {
        assert_eq!(
            taken(Phase::Disabled, Stimulus::Enable),
            Step {
                phase: Phase::Inactive,
                commands: &[Converge]
            }
        );
        for phase in [
            Phase::Stopping,
            Phase::Paused,
            Phase::Inactive,
            Phase::Activating,
            Phase::Active,
        ] {
            assert!(commands_of(phase, Stimulus::Enable).is_empty(), "{phase:?}");
            assert_eq!(phase_of(phase, Stimulus::Enable), phase);
        }
        assert!(commands_of(Phase::Disabled, Stimulus::Disable).is_empty());
        for phase in [Phase::Inactive, Phase::Activating, Phase::Active] {
            assert_eq!(
                taken(phase, Stimulus::Disable),
                Step {
                    phase: Phase::Stopping,
                    commands: &[Withdraw, StopEngine]
                },
                "{phase:?}"
            );
            assert_eq!(
                taken(phase, Stimulus::Stop),
                Step {
                    phase: Phase::Stopping,
                    commands: &[Withdraw, StopEngine, Exit]
                },
                "{phase:?}"
            );
        }
        // `[ssid]` already took the policy out.
        assert_eq!(commands_of(Phase::Paused, Stimulus::Disable), [StopEngine]);
        assert_eq!(
            commands_of(Phase::Paused, Stimulus::Stop),
            [StopEngine, Exit]
        );
        assert_eq!(commands_of(Phase::Disabled, Stimulus::Stop), [Exit]);
    }

    #[test]
    fn reload() {
        assert!(commands_of(Phase::Disabled, Stimulus::Reload).is_empty());
        assert_eq!(commands_of(Phase::Inactive, Stimulus::Reload), [Converge]);
        assert_eq!(commands_of(Phase::Active, Stimulus::Reload), [Converge]);
        assert_eq!(phase_of(Phase::Active, Stimulus::Reload), Phase::Active);
        // Queued behind the candidate that is in flight.
        assert!(commands_of(Phase::Activating, Stimulus::Reload).is_empty());
    }

    /// The phases in which a policy can be in force.
    const IN_FORCE: [Phase; 3] = [Phase::Inactive, Phase::Activating, Phase::Active];

    #[test]
    fn the_policy_is_withdrawn_first_and_only_on_a_way_out_of_being_in_force() {
        for phase in ALL_PHASES {
            for stimulus in ALL_STIMULI {
                let Some(stepped) = step(phase, stimulus) else {
                    continue;
                };
                let leaves = IN_FORCE.contains(&phase) && !IN_FORCE.contains(&stepped.phase);
                if leaves {
                    assert_eq!(
                        stepped.commands.first(),
                        Some(&Withdraw),
                        "{phase:?} + {stimulus:?}"
                    );
                } else {
                    assert!(!stepped.asks(Withdraw), "{phase:?} + {stimulus:?}");
                }
            }
        }
    }

    #[test]
    fn only_the_switch_stop_and_ssid_withdraw_the_policy() {
        for phase in ALL_PHASES {
            for stimulus in ALL_STIMULI {
                let asked = step(phase, stimulus).is_some_and(|stepped| stepped.asks(Withdraw));
                let may = matches!(
                    stimulus,
                    Stimulus::Disable | Stimulus::Stop | Stimulus::SsidPause
                );
                assert!(
                    !asked || may,
                    "{phase:?} + {stimulus:?} withdraws the policy"
                );
            }
        }
    }

    #[test]
    fn nothing_but_the_table_enters_active() {
        // `Active` is reached by arming capture, which the adapter reports
        // through `Phase::observe`; no stimulus jumps there.
        for phase in ALL_PHASES {
            if phase == Phase::Active {
                continue;
            }
            for stimulus in ALL_STIMULI {
                if let Some(stepped) = step(phase, stimulus) {
                    assert_ne!(stepped.phase, Phase::Active, "{phase:?} + {stimulus:?}");
                }
            }
        }
    }

    #[test]
    fn a_policy_edit_leaves_active_where_it_is() {
        let stepped = taken(Phase::Active, Stimulus::Settled);
        assert_eq!(stepped.phase, Phase::Active);
        assert_eq!(stepped.commands, [Converge]);
    }

    #[test]
    fn ssid_pause_and_resume() {
        for phase in IN_FORCE {
            assert_eq!(
                taken(phase, Stimulus::SsidPause),
                Step {
                    phase: Phase::Paused,
                    commands: &[Withdraw, StopEngine]
                },
                "{phase:?}"
            );
        }
        assert!(commands_of(Phase::Paused, Stimulus::SsidPause).is_empty());
        assert_eq!(
            taken(Phase::Paused, Stimulus::SsidResume),
            Step {
                phase: Phase::Inactive,
                commands: &[Converge]
            }
        );
        assert!(commands_of(Phase::Active, Stimulus::SsidResume).is_empty());
    }

    #[test]
    fn engine_exit() {
        assert_eq!(
            phase_of(Phase::Stopping, Stimulus::EngineExited),
            Phase::Disabled
        );
        // An engine stopped by `[ssid]` pause must not be restarted on exit.
        assert_eq!(
            taken(Phase::Paused, Stimulus::EngineExited),
            Step {
                phase: Phase::Paused,
                commands: &[],
            }
        );
        assert_eq!(
            commands_of(Phase::Inactive, Stimulus::EngineExited),
            [RestartEngine]
        );
        // An engine that dies takes nothing out of the kernel with it.
        for phase in [Phase::Activating, Phase::Active] {
            assert_eq!(
                taken(phase, Stimulus::EngineExited),
                Step {
                    phase: Phase::Inactive,
                    commands: &[RestartEngine]
                },
                "{phase:?}"
            );
        }
    }

    #[test]
    fn timers() {
        assert!(commands_of(Phase::Disabled, Stimulus::Settled).is_empty());
        assert_eq!(commands_of(Phase::Active, Stimulus::Settled), [Converge]);
        assert_eq!(
            commands_of(Phase::Activating, Stimulus::Settled),
            [Converge]
        );
        assert_eq!(
            commands_of(Phase::Inactive, Stimulus::BackoffExpired),
            [Converge]
        );
        assert!(commands_of(Phase::Stopping, Stimulus::BackoffExpired).is_empty());
    }

    #[test]
    fn observe_matches_committed_flags() {
        let inactive = Observation {
            disable_present: false,
            shutdown: false,
            ssid_paused: false,
            engine_present: false,
            steering: false,
            awaiting_commit: false,
            convergence_busy: false,
        };
        assert_eq!(Phase::observe(inactive), Phase::Inactive);
        assert_eq!(
            Phase::observe(Observation {
                disable_present: true,
                ..inactive
            }),
            Phase::Disabled
        );
        assert_eq!(
            Phase::observe(Observation {
                disable_present: true,
                engine_present: true,
                ..inactive
            }),
            Phase::Stopping
        );
        assert_eq!(
            Phase::observe(Observation {
                ssid_paused: true,
                ..inactive
            }),
            Phase::Paused
        );
        assert_eq!(
            Phase::observe(Observation {
                engine_present: true,
                awaiting_commit: true,
                ..inactive
            }),
            Phase::Activating
        );
        assert_eq!(
            Phase::observe(Observation {
                engine_present: true,
                steering: true,
                ..inactive
            }),
            Phase::Active
        );
        // An engine that is there but not yet receiving anything is not
        // Active, whatever is in force underneath it.
        assert_eq!(
            Phase::observe(Observation {
                engine_present: true,
                ..inactive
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

        // Every bootstrap prerequisite blocks initial arming -> Direct.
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

        // Once armed, engine/capability regressions keep enforcing valid
        // policy updates (C15), while an invalid policy holds the existing one.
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
