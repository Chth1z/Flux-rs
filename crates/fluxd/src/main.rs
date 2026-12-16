//! The Flux-rs daemon and its CLI.
//!
//! Module dependency direction (blueprint §5), which must not be violated:
//!
//! ```text
//! main -> {supervisor, reactor}
//! reactor -> {supervisor's shared policy constants, layout, control, packages,
//!             dataplane, engine, subscription, configuration}
//! dataplane -> {netlink, bpf}
//! ```
//!
//! Nothing below `reactor` depends back on it. All traffic and control state
//! lives in the reactor's single `Reactor` struct; the supervisor keeps only
//! its child pid and crash count, and there are no mutable globals.
//!
//! Two encapsulation boundaries inherited from the old repository's
//! over-design review (blueprint §5, final paragraph):
//!
//! * Raw netlink message construction, sequence numbers, ACK and timeout
//!   handling appear ONLY inside `netlink`.
//! * Raw `bpf(2)` appears ONLY inside `bpf`.
//!
//! `reactor` sees the data plane as a policy to put in force and to take
//! out again; `dataplane` sees typed writes and facts and never an
//! `nlmsghdr`.
//!
//! The daemon itself is Linux/Android-only; on other targets only `version`
//! and `help` work, so `cargo check` stays green on any development host.

#[cfg(any(target_os = "linux", target_os = "android"))]
mod bpf;
mod dataplane;
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
mod limits;
mod packages;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod bugreport;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod checks;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod configuration;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod control;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod converge;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod engine_fsm;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod engine_process;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod epoll;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod install;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod layout;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod listeners;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod logger;
#[cfg(any(target_os = "linux", target_os = "android", test))]
mod netlink;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod reactor;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod ssid;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod status_view;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod subscription;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod supervisor;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod time;
#[cfg(any(target_os = "linux", target_os = "android", test))]
mod watch;

use std::process::ExitCode;

/// `stop` after a socket or protocol failure (`docs/spec/interaction.md` §27.3.4).
/// Success requires proof the daemon is gone — `daemon.lock` is not held —
/// and that nothing it left in the kernel is still there.
fn stop_unreachable_exit(lock_held: bool, swept: bool) -> u8 {
    if lock_held || !swept {
        1
    } else {
        0
    }
}

/// `enable`/`disable` once the C9 file operation has a result. The process
/// exit is not `Response.ok` for "runtime already Active/Disabled".
fn authority_file_exit(file_ok: bool, runtime_at_target: bool) -> (u8, bool) {
    if file_ok {
        (0, !runtime_at_target)
    } else {
        (1, false)
    }
}

fn usage() -> &'static str {
    "\
fluxd — transparent per-app proxying for rooted Android

USAGE:
    fluxd <COMMAND> [OPTIONS]

COMMANDS:
    daemon     Run the daemon in the foreground
    status     Ask the daemon for its state (--json for the raw response)
    check      Validate config and engine (--dump prints effective JSON, incl. node credentials, to stdout)
    ui-url     Print the configured Clash control-panel URL (read from template.json)
    open-ui    Open the configured Clash control-panel URL via Android's intent viewer
    reload     Ask the daemon to re-read configuration and converge
    subscribe  Fetch the subscription once and rotate only when output changes
    stop       Take Flux out of the kernel, stop the engine and the daemon
    enable     Remove the disable file (the daemon reacts via inotify)
    disable    Create the disable file (the daemon reacts via inotify)
    bugreport  Write a diagnostic zip (--with-logcat, --raw, -o <dir>)
    version    Print version and commit

The design contract is docs/spec/blueprint.md.
"
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first().map(String::as_str) else {
        eprint!("{}", usage());
        return ExitCode::from(2);
    };

    match command {
        "version" => {
            println!(
                "fluxd {} (commit {})",
                flux_core::VERSION,
                option_env!("FLUX_COMMIT").unwrap_or("unknown"),
            );
            ExitCode::SUCCESS
        }
        "help" | "-h" | "--help" => {
            print!("{}", usage());
            ExitCode::SUCCESS
        }
        _ => dispatch(command, &args[1..]),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn dispatch(command: &str, _rest: &[String]) -> ExitCode {
    eprintln!("fluxd: `{command}` requires Linux/Android; this host build supports only `version` and `help`");
    ExitCode::from(69) // EX_UNAVAILABLE
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn dispatch(command: &str, rest: &[String]) -> ExitCode {
    use std::io::{Read, Write};
    use std::time::Duration;

    use flux_core::control_wire::{EngineStatus, Request, Response, State, Traffic};

    use crate::engine_process::EngineSpec;
    use crate::layout::Layout;

    /// One request against the running daemon, or a readable refusal.
    fn ask(layout: &Layout, request: Request) -> Result<Response, String> {
        ask_with_timeout(layout, request, crate::limits::CLI_REQUEST_TIMEOUT)
    }

    fn ask_with_timeout(
        layout: &Layout,
        request: Request,
        timeout: Duration,
    ) -> Result<Response, String> {
        control::request(&layout.control_socket(), &request, timeout).map_err(|e| {
            format!(
                "fluxd daemon is not reachable at {} ({e})",
                layout.control_socket().display()
            )
        })
    }

    fn print_status(response: &Response) {
        let state = match response.state {
            State::Disabled => "Disabled",
            State::Inactive => "Inactive",
            State::Active => "Active",
        };
        println!("state:      {state}");
        println!(
            "traffic:    {}",
            match response.traffic {
                Traffic::Proxied => "proxied",
                Traffic::Held => "held (selected apps are offline until the proxy is back)",
                Traffic::Direct => "direct (Flux is not in the path)",
            }
        );
        println!("generation: {}", response.generation);
        println!(
            "manager:    {} {} ({})",
            response.root_manager.name,
            response.root_manager.version,
            response.root_manager.runtime_mode
        );
        if response.backoff_seconds > 0 {
            println!("backoff:    {}s", response.backoff_seconds);
        }
        match response.engine {
            EngineStatus::Running {
                pid,
                sockets_verified,
            } => {
                println!("engine:     running (pid {pid}, {sockets_verified}/4 sockets verified)");
            }
            EngineStatus::Stopped => println!("engine:     not running"),
        }
        let range_word = if response.policy.uid_ranges == 1 {
            "range"
        } else {
            "ranges"
        };
        println!(
            "policy:     apps {}, {} {range_word}; cidr {} ({} v4, {} v6); {} self addresses",
            format_selection_status(response.policy.selection),
            response.policy.uid_ranges,
            response.policy.cidr_mode.as_str(),
            response.policy.cidrs_v4,
            response.policy.cidrs_v6,
            response.policy.self_addresses
        );
        if let Some(nodes_line) = format_nodes_status(response.nodes) {
            println!("nodes:      {nodes_line}");
        }
        if let Some(ssid) = response.ssid {
            let wifi = match (ssid.connected, ssid.paused, ssid.matched_entry) {
                (None, _, _) => "unreadable".to_string(),
                (Some(false), _, _) => "not connected".to_string(),
                (Some(true), true, Some(entry)) => {
                    format!("connected \u{b7} paused by [ssid] blacklist (entry {entry})")
                }
                (Some(true), true, None) => {
                    "connected \u{b7} paused by [ssid] whitelist".to_string()
                }
                (Some(true), false, _) => "connected".to_string(),
            };
            println!("wifi:       {wifi}");
        }
        let network = response.network;
        println!(
            "network:    wifi {}, cellular {}",
            if network.wifi { "on" } else { "off" },
            if network.cellular { "on" } else { "off" }
        );
        for uplink in &response.uplinks {
            println!(
                "uplink:     {} {} ({}{})",
                uplink.family,
                uplink.name,
                uplink.class,
                if uplink.admitted { "" } else { ", not proxied" }
            );
        }
        let counters = &response.counters;
        if counters.observed() {
            let steered = counters.steered;
            println!(
                "steered:    tcp4 {}, udp4 {}, tcp6 {}, udp6 {}; miss {}, error {}",
                steered.tcp4,
                steered.udp4,
                steered.tcp6,
                steered.udp6,
                counters.miss.total(),
                counters.error.total()
            );
        }
        match &response.last_error {
            Some(error) => println!("last error: {error}"),
            None => println!("last error: none"),
        }
        for warning in &response.warnings {
            println!("warning:    {warning}");
        }
        for hint in &response.hints {
            println!("hint:       {hint}");
        }
    }

    /// With no daemon to ask, takes out of the kernel what a killed one left
    /// in force. A daemon that dies leaves its floor on purpose; `stop` and
    /// `disable` are how a user says the floor should go too.
    fn sweep_leftovers() -> bool {
        match dataplane::sweep() {
            Ok(0) => true,
            Ok(count) => {
                println!("fluxd: removed {count} rule(s) and route(s) left in force");
                true
            }
            Err(error) => {
                eprintln!("fluxd: cannot remove what was left in force: {error}");
                false
            }
        }
    }

    let layout = Layout::product();
    match command {
        "install" => {
            let mut root = None;
            let mut defaults = None;
            let mut args = rest.iter();
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--root" => root = args.next().map(std::path::PathBuf::from),
                    "--defaults" => defaults = args.next().map(std::path::PathBuf::from),
                    _ => {
                        eprintln!("fluxd install: expected --root PATH --defaults PATH");
                        return ExitCode::from(2);
                    }
                }
            }
            let (Some(root), Some(defaults)) = (root, defaults) else {
                eprintln!("fluxd install: --root and --defaults are required");
                return ExitCode::from(2);
            };
            if !root.is_absolute() || !defaults.is_absolute() {
                eprintln!("fluxd install: paths must be absolute");
                return ExitCode::from(2);
            }
            match install::run(&Layout::at(root), &defaults) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("fluxd install: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        // Internal plumbing for the read-only Phase 0 probe. Keeping the
        // redactor here gives bugreport and observe.sh exactly one masking
        // implementation without adding a packaged helper script.
        "__redact-stdin" => {
            const MAX_STDIN: u64 = 16 * 1024 * 1024;
            let mut input = String::new();
            match std::io::stdin()
                .take(MAX_STDIN + 1)
                .read_to_string(&mut input)
            {
                Ok(size) if size as u64 <= MAX_STDIN => {
                    let output = bugreport::redact(&input);
                    match std::io::stdout().write_all(output.as_bytes()) {
                        Ok(()) => ExitCode::SUCCESS,
                        Err(error) => {
                            eprintln!("fluxd: cannot write redacted output: {error}");
                            ExitCode::FAILURE
                        }
                    }
                }
                Ok(_) => {
                    eprintln!("fluxd: redactor input exceeds the 16 MiB limit");
                    ExitCode::FAILURE
                }
                Err(error) => {
                    eprintln!("fluxd: cannot read redactor input: {error}");
                    ExitCode::FAILURE
                }
            }
        }

        // Foreground daemon mode — service.sh owns backgrounding (blueprint §10.6).
        "daemon" => {
            if std::env::var_os("FLUX_SUPERVISOR").is_some() {
                ExitCode::from(reactor::run_daemon())
            } else {
                ExitCode::from(supervisor::run())
            }
        }

        "status" => {
            let json = rest.iter().any(|a| a == "--json");
            match ask(&layout, Request::Status) {
                Ok(response) => {
                    if json {
                        match flux_core::control_wire::to_line(&response) {
                            Ok(line) => println!("{line}"),
                            Err(e) => {
                                eprintln!("fluxd: cannot encode response: {e}");
                                return ExitCode::FAILURE;
                            }
                        }
                    } else {
                        print_status(&response);
                    }
                    ExitCode::SUCCESS
                }
                Err(message) => {
                    eprintln!("{message}");
                    eprintln!("(is the daemon running? start it with `fluxd daemon`)");
                    ExitCode::FAILURE
                }
            }
        }

        "check" => {
            let mut dump = false;
            for arg in rest {
                match arg.as_str() {
                    "--dump" => dump = true,
                    other => {
                        eprintln!("fluxd check: unknown option `{other}` (expected [--dump])");
                        return ExitCode::from(2);
                    }
                }
            }
            let spec = EngineSpec::product(&layout);
            let (report, effective) = checks::full_check_with_dump(&layout, &spec);
            let emit = |line: &str| {
                if dump {
                    eprintln!("{line}");
                } else {
                    println!("{line}");
                }
            };
            for error in &report.errors {
                emit(&format!("error:   {error}"));
            }
            for warning in &report.warnings {
                emit(&format!("warning: {warning}"));
            }
            if report.ok() {
                emit("check: ok");
                if dump {
                    if let Some(effective) = effective {
                        match serde_json::to_string_pretty(&effective) {
                            Ok(json) => println!("{json}"),
                            Err(e) => {
                                eprintln!("fluxd check: cannot serialize effective config: {e}");
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                }
                ExitCode::SUCCESS
            } else {
                emit(&format!("check: FAILED ({} error(s))", report.errors.len()));
                ExitCode::FAILURE
            }
        }

        "ui-url" => {
            if !rest.is_empty() {
                eprintln!("fluxd ui-url: unexpected argument `{}`", rest[0]);
                return ExitCode::from(2);
            }
            run_ui_url(&layout)
        }

        "open-ui" => {
            if !rest.is_empty() {
                eprintln!("fluxd open-ui: unexpected argument `{}`", rest[0]);
                return ExitCode::from(2);
            }
            run_open_ui(&layout)
        }

        "reload" => match ask(&layout, Request::Reload) {
            Ok(response) => {
                print_status(&response);
                if response.ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::FAILURE
            }
        },

        "subscribe" => {
            match ask_with_timeout(
                &layout,
                Request::Subscribe,
                crate::limits::CLI_SUBSCRIBE_TIMEOUT,
            ) {
                Ok(response) => {
                    print_status(&response);
                    if response.ok {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(message) => {
                    eprintln!("{message}");
                    ExitCode::FAILURE
                }
            }
        }

        "stop" => {
            // Align lock-wait budget with `supervisor::STOP_GRACE` (10s) + margin.
            let stop_wait = supervisor::STOP_GRACE + Duration::from_secs(2);
            match ask(&layout, Request::Stop) {
                Ok(response) => {
                    let locks_released = layout.wait_locks_released(stop_wait);
                    if response.ok && response.traffic == Traffic::Direct && locks_released {
                        println!("fluxd: daemon stopping");
                        return ExitCode::SUCCESS;
                    }
                    if !locks_released {
                        layout.stop_backoff_supervisor(stop_wait);
                    }
                    let lock_held = layout.supervisor_lock_held() || layout.instance_lock_held();
                    if lock_held {
                        eprintln!(
                            "fluxd: stop incomplete (ok={}, traffic={:?}); daemon lock still held",
                            response.ok, response.traffic
                        );
                        ExitCode::FAILURE
                    } else if sweep_leftovers() {
                        println!("fluxd: daemon stopping");
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(message) => {
                    // If the reactor crashed and the supervisor is sleeping in
                    // restart backoff (or draining STOP_GRACE), wait up to
                    // `stop_wait` before checking locks & sweeping.
                    layout.stop_backoff_supervisor(stop_wait);
                    let lock_held = layout.supervisor_lock_held() || layout.instance_lock_held();
                    let swept = if lock_held {
                        eprintln!("{message}");
                        false
                    } else {
                        println!("fluxd: daemon is not running");
                        sweep_leftovers()
                    };
                    ExitCode::from(stop_unreachable_exit(lock_held, swept))
                }
            }
        }

        // enable/disable are thin front-ends over the C9 disable file — the
        // ONLY switch truth (docs/spec/interaction.md §27.1.3). The daemon notices via inotify;
        // when it is running we also ask over the socket for synchronous
        // feedback, but the file operation alone is already complete.
        "enable" => {
            if let Err(e) = layout.ensure() {
                eprintln!("fluxd: {e}");
                return ExitCode::FAILURE;
            }
            match ask(&layout, Request::Enable) {
                Ok(response) => {
                    print_status(&response);
                    // §27.3.4: `enable` exits 0 once the C9 switch file was
                    // updated even when `response.ok` honestly reports an
                    // immediate config/capability failure.
                    let file_ok = !layout.disabled()
                        && !response
                            .warnings
                            .iter()
                            .any(|w| w.starts_with("enable failed:"));
                    let (code, warn) =
                        authority_file_exit(file_ok, response.state == State::Active);
                    if warn {
                        eprintln!("fluxd: switch updated; runtime is not Active yet");
                    }
                    ExitCode::from(code)
                }
                Err(_) => match layout.set_enabled() {
                    Ok(()) => {
                        println!("fluxd: enabled (switch persisted; daemon did not reply)");
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("fluxd: cannot remove the disable file: {e}");
                        ExitCode::FAILURE
                    }
                },
            }
        }

        "disable" => {
            if let Err(e) = layout.ensure() {
                eprintln!("fluxd: {e}");
                return ExitCode::FAILURE;
            }
            match ask(&layout, Request::Disable) {
                Ok(response) => {
                    print_status(&response);
                    if !response.ok && response.traffic == Traffic::Held {
                        eprintln!(
                            "fluxd: disable switch written, but kernel teardown is incomplete; selected apps remain held"
                        );
                        return ExitCode::FAILURE;
                    }
                    // §27.3.4: once teardown did not leave traffic Held, `disable`
                    // exit status follows whether the C9 switch file persisted.
                    let file_ok = layout.disabled()
                        && !response
                            .warnings
                            .iter()
                            .any(|w| w.starts_with("disable failed:"));
                    let (code, warn) =
                        authority_file_exit(file_ok, response.state == State::Disabled);
                    if warn {
                        eprintln!("fluxd: switch updated; runtime has not reached Disabled yet");
                    }
                    ExitCode::from(code)
                }
                Err(_) => match layout.set_disabled() {
                    Ok(()) => {
                        println!("fluxd: disabled (switch persisted; daemon did not reply)");
                        // A live daemon acts on the file. Without one, off
                        // still has to mean off.
                        if !layout.supervisor_lock_held()
                            && !layout.instance_lock_held()
                            && !sweep_leftovers()
                        {
                            return ExitCode::FAILURE;
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("fluxd: cannot create the disable file: {e}");
                        ExitCode::FAILURE
                    }
                },
            }
        }

        "bugreport" => {
            let mut options = bugreport::BugreportOptions::default();
            let mut iter = rest.iter();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--with-logcat" => options.with_logcat = true,
                    "--raw" => options.raw = true,
                    "-o" | "--output" => match iter.next() {
                        Some(dir) => options.output_dir = Some(dir.into()),
                        None => {
                            eprintln!("fluxd: {arg} needs a directory argument");
                            return ExitCode::from(2);
                        }
                    },
                    other => {
                        eprintln!("fluxd: unknown bugreport option `{other}`");
                        return ExitCode::from(2);
                    }
                }
            }
            if options.with_logcat {
                eprintln!(
                    "fluxd: including logcat on explicit request; it may contain \
                     other apps' output"
                );
            }
            match bugreport::run(&layout, &options) {
                Ok(path) => {
                    println!("bug report written: {}", path.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("fluxd: bugreport failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }

        other => {
            eprintln!("fluxd: unknown command `{other}`");
            eprint!("{}", usage());
            ExitCode::from(2)
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn format_selection_status(selection: flux_core::selector::AppSelectionSummary) -> String {
    use flux_core::selector::AppSelectionSummary;
    let uid_word = |n: u32| if n == 1 { "UID" } else { "UIDs" };
    match selection {
        AppSelectionSummary::Whitelist {
            matched_apps,
            uid_slots,
        } => {
            let app_word = if matched_apps == 1 { "app" } else { "apps" };
            format!(
                "whitelist ({matched_apps} {app_word}, {uid_slots} {})",
                uid_word(uid_slots)
            )
        }
        AppSelectionSummary::Blacklist {
            excluded_apps: 0,
            uid_slots,
        } => format!("blacklist (all apps, {uid_slots} {})", uid_word(uid_slots)),
        AppSelectionSummary::Blacklist {
            excluded_apps,
            uid_slots,
        } => format!(
            "blacklist ({excluded_apps} excluded, {uid_slots} {})",
            uid_word(uid_slots)
        ),
    }
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn format_nodes_status(nodes: flux_core::control_wire::NodesStatus) -> Option<String> {
    if nodes.total == 0 && nodes.subscriptions == 0 {
        return None;
    }
    let sub_word = if nodes.subscriptions == 1 {
        "subscription"
    } else {
        "subscriptions"
    };
    Some(format!(
        "{} ({} {sub_word}, {} manual)",
        nodes.total, nodes.subscriptions, nodes.manual
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn resolve_ui_url(layout: &layout::Layout) -> Result<String, ExitCode> {
    use flux_core::engine_config::{parse_jsonc, MAX_ENGINE_CONFIG_BYTES};
    let path = layout.template_json();
    let bytes = match layout::read_capped(&path, MAX_ENGINE_CONFIG_BYTES + 1) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("fluxd: cannot read {}: {e}", path.display());
            return Err(ExitCode::FAILURE);
        }
    };
    if bytes.len() > MAX_ENGINE_CONFIG_BYTES {
        eprintln!("fluxd: template.json exceeds {MAX_ENGINE_CONFIG_BYTES} bytes");
        return Err(ExitCode::FAILURE);
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        eprintln!("fluxd: template.json is not valid UTF-8");
        return Err(ExitCode::FAILURE);
    };
    let value = match parse_jsonc(text) {
        Ok(value) => value,
        Err(e) => {
            eprintln!("fluxd: invalid JSONC in template.json: {e}");
            return Err(ExitCode::FAILURE);
        }
    };
    let clash = value.pointer("/experimental/clash_api");
    let Some(raw) = clash
        .and_then(|c| c.get("external_controller"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        eprintln!("no Clash control panel configured");
        return Err(ExitCode::from(3));
    };
    let Some((host, port)) = parse_controller(raw) else {
        eprintln!("invalid external_controller: {raw}");
        return Err(ExitCode::from(4));
    };
    let has_ui = clash
        .and_then(|c| c.get("external_ui"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    if !has_ui {
        eprintln!("controller={raw} (no external_ui configured)");
        return Err(ExitCode::from(5));
    }
    let secret = clash
        .and_then(|c| c.get("secret"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    Ok(format_ui_url(&host, port, secret))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn run_ui_url(layout: &layout::Layout) -> ExitCode {
    match resolve_ui_url(layout) {
        Ok(url) => {
            println!("{url}");
            ExitCode::SUCCESS
        }
        Err(code) => code,
    }
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn am_output_has_error(bytes: &[u8]) -> bool {
    bytes.windows(6).any(|w| w == b"Error:")
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn run_open_ui(layout: &layout::Layout) -> ExitCode {
    use std::process::{Command, Stdio};
    let url = match resolve_ui_url(layout) {
        Ok(url) => url,
        Err(code) => return code,
    };
    match Command::new("/system/bin/am")
        .args([
            "start",
            "--user",
            "current",
            "-a",
            "android.intent.action.VIEW",
            "-d",
            &url,
        ])
        .stdin(Stdio::null())
        .output()
    {
        Ok(output)
            if output.status.success()
                && !am_output_has_error(&output.stderr)
                && !am_output_has_error(&output.stdout) =>
        {
            ExitCode::SUCCESS
        }
        Ok(output) if output.status.success() => {
            eprintln!("fluxd open-ui: activity manager reported an intent launch error");
            ExitCode::FAILURE
        }
        Ok(output) => {
            eprintln!(
                "fluxd open-ui: activity manager exited with {}",
                output.status
            );
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("fluxd open-ui: cannot launch /system/bin/am: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_port(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u16>().ok().filter(|&p| p > 0)
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_controller(raw: &str) -> Option<(String, u16)> {
    let raw = raw.trim();
    if let Some(port_str) = raw.strip_prefix(':') {
        return Some(("0.0.0.0".to_string(), parse_port(port_str)?));
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let (host, port_str) = rest.split_once("]:")?;
        if host.is_empty()
            || !host.contains(':')
            || host
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b == b'[' || b == b']')
        {
            return None;
        }
        return Some((host.to_string(), parse_port(port_str)?));
    }
    let (host, port_str) = raw.rsplit_once(':')?;
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b':' | b'/' | b'?' | b'#' | b'@'))
    {
        return None;
    }
    Some((host.to_string(), parse_port(port_str)?))
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn percent_encode(input: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn format_ui_url(host: &str, port: u16, secret: &str) -> String {
    let mapped = if host == "0.0.0.0" || host == "::" {
        "127.0.0.1"
    } else {
        host
    };
    let authority = if mapped.contains(':') {
        format!("[{mapped}]")
    } else {
        mapped.to_string()
    };
    let h = percent_encode(mapped);
    let p = percent_encode(&port.to_string());
    let s = percent_encode(secret);
    let query = format!("hostname={h}&port={p}&secret={s}");
    format!("http://{authority}:{port}/ui/?{query}#/setup?{query}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_succeeds_only_once_the_daemon_and_what_it_left_are_both_gone() {
        assert_eq!(stop_unreachable_exit(true, false), 1);
        assert_eq!(stop_unreachable_exit(false, false), 1);
        assert_eq!(stop_unreachable_exit(false, true), 0);
    }

    #[test]
    fn enable_disable_succeed_once_the_authority_file_is_written() {
        assert_eq!(authority_file_exit(true, false), (0, true));
        assert_eq!(authority_file_exit(true, true), (0, false));
        assert_eq!(authority_file_exit(false, false), (1, false));
    }

    #[test]
    fn ui_url_parses_controllers_and_percent_encodes_rfc3986() {
        assert_eq!(parse_controller(":9090"), Some(("0.0.0.0".into(), 9090)));
        assert_eq!(
            parse_controller("127.0.0.1:9090"),
            Some(("127.0.0.1".into(), 9090))
        );
        assert_eq!(parse_controller("[::]:9090"), Some(("::".into(), 9090)));
        assert_eq!(parse_controller("[::1]:8080"), Some(("::1".into(), 8080)));
        assert_eq!(parse_controller("[::1]:9090"), Some(("::1".into(), 9090)));
        for bad in ["", ":", ":0", "9090", "::1:9090", "[::1]", "bad host:9090"] {
            assert_eq!(parse_controller(bad), None, "accepted {bad:?}");
        }
        assert_eq!(
            format_ui_url("0.0.0.0", 9090, "a+b/c= ?#&~-._"),
            "http://127.0.0.1:9090/ui/?hostname=127.0.0.1&port=9090&secret=a%2Bb%2Fc%3D%20%3F%23%26~-._#/setup?hostname=127.0.0.1&port=9090&secret=a%2Bb%2Fc%3D%20%3F%23%26~-._"
        );
        assert_eq!(
            format_ui_url("::1", 8080, ""),
            "http://[::1]:8080/ui/?hostname=%3A%3A1&port=8080&secret=#/setup?hostname=%3A%3A1&port=8080&secret="
        );
        let (v6_host, v6_port) = parse_controller("[::1]:9090").unwrap();
        assert_eq!(
            format_ui_url(&v6_host, v6_port, "s"),
            "http://[::1]:9090/ui/?hostname=%3A%3A1&port=9090&secret=s#/setup?hostname=%3A%3A1&port=9090&secret=s"
        );
        assert_eq!(
            format_ui_url("::", 9090, "s"),
            "http://127.0.0.1:9090/ui/?hostname=127.0.0.1&port=9090&secret=s#/setup?hostname=127.0.0.1&port=9090&secret=s"
        );
    }

    #[test]
    fn status_formatters_render_selection_and_nodes_cleanly() {
        use flux_core::control_wire::NodesStatus;
        use flux_core::selector::AppSelectionSummary;

        assert_eq!(
            format_selection_status(AppSelectionSummary::Whitelist {
                matched_apps: 17,
                uid_slots: 34,
            }),
            "whitelist (17 apps, 34 UIDs)"
        );
        assert_eq!(
            format_selection_status(AppSelectionSummary::Blacklist {
                excluded_apps: 2,
                uid_slots: 19_996,
            }),
            "blacklist (2 excluded, 19996 UIDs)"
        );
        assert_eq!(
            format_selection_status(AppSelectionSummary::Blacklist {
                excluded_apps: 0,
                uid_slots: 20_000,
            }),
            "blacklist (all apps, 20000 UIDs)"
        );

        assert_eq!(format_nodes_status(NodesStatus::default()), None);
        assert_eq!(
            format_nodes_status(NodesStatus {
                total: 103,
                subscriptions: 1,
                manual: 3,
                refresh_interval: 3600,
            })
            .as_deref(),
            Some("103 (1 subscription, 3 manual)")
        );
        assert_eq!(
            format_nodes_status(NodesStatus {
                total: 0,
                subscriptions: 2,
                manual: 0,
                refresh_interval: 0,
            })
            .as_deref(),
            Some("0 (2 subscriptions, 0 manual)")
        );

        assert!(!am_output_has_error(
            b"Starting: Intent { act=android.intent.action.VIEW }"
        ));
        assert!(am_output_has_error(
            b"Starting: Intent { ... }\nError: Activity not started, unable to resolve Intent"
        ));
    }
}
