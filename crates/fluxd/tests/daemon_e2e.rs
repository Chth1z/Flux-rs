//! The daemon end to end, through the real `fluxd` binary and its CLI
//! (`harness = false`: this test binary is also the fake engine — the daemon
//! is pointed at it via `FLUX_ENGINE_BIN`).
//!
//! Scenarios:
//!
//! 1. Cold start through `fluxd daemon`: engine spawned, `status --json`
//!    reports Active, engine running, 4/4 sockets, and — because this run has
//!    no data plane — a warning that says so (§17.5 exit criteria 1 and 4).
//! 2. A second `fluxd daemon` is rejected by the flock with a readable
//!    reason naming the holder pid (exit criterion 3).
//! 3. `fluxd disable` / `enable`: the state flips Disabled ⇄ Active, the
//!    engine stops and restarts with a new generation, and the selected
//!    traffic goes direct and back.
//! 4. A valid policy with an engine configuration that cannot start: the
//!    policy is in force anyway, `traffic` is `held`, and the manager line
//!    says the selected apps are offline.
//! 5. `fluxd reload`: hot switch — generation grows, pid changes.
//! 6. `SIGKILL` of the supervised engine holds the selected traffic, exposes
//!    the 1/2-second crash backoff and recovers through fresh generations.
//! 7. `SIGKILL` of the reactor leaves the supervisor alive; after its backoff,
//!    a new reactor and engine answer `status`.
//! 8. Policy-only hot updates preserve the generation and engine pid; an
//!    invalid policy remains reported across a successful engine update.
//! 9. Overlapping reload clients wait until the queued transaction converges.
//! 10. `fluxd bugreport`: a zip appears; no logcat entry by default; raw
//!     configs never included (exit criterion 5).
//! 11. `fluxd stop`: daemon exits cleanly, control socket removed, no
//!     effective file left behind; `status` then fails with a clear message.
//!
//! On kernels without `udp_diag` (some sandboxes) the engine cannot verify
//! its sockets; the run degrades to the daemon-only subset and says so.

#[path = "common/fake_engine.rs"]
mod fake_engine;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn main() {
    println!("daemon_e2e: skipped (Linux/Android-only)");
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn main() {
    // Allow daemon_e2e to simulate a sing-box schema rejection during `check -c`
    // and `cmd package query-services` for BIND_VPN_SERVICE advisory detection
    // without touching the shared `tests/common/fake_engine.rs` fixture.
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 4 && args[1] == "check" && args[2] == "-c" {
        if let Ok(text) = std::fs::read_to_string(&args[3]) {
            if text.contains("fake-check-fail-sentinel") {
                eprintln!("fake-engine check: simulated sing-box schema rejection");
                std::process::exit(1);
            }
        }
    }
    if args.get(1).map(String::as_str) == Some("query-services") {
        println!(
            "1 services found:\n  Service #0:\n    ServiceInfo:\n      \
             name=com.example.selected.VpnService\n      \
             packageName=com.example.selected\n      \
             permission=android.permission.BIND_VPN_SERVICE\n      flags=0x0"
        );
        std::process::exit(0);
    }
    fake_engine::maybe_run();
    tests::run_all();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod tests {
    use std::collections::BTreeSet;
    use std::io::Read;
    use std::net::Ipv4Addr;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use flux_core::control_wire::{Response, State, Traffic};

    const FLUXD: &str = env!("CARGO_BIN_EXE_fluxd");

    /// Stands in for a proxy credential inside template.json.
    const CONFIG_SENTINEL: &str = "credential-sentinel-7b2b";

    /// The one app the fixture package database holds and `flux.toml` selects.
    const SELECTED_PACKAGE: &str = "com.example.selected";

    struct Env {
        root: PathBuf,
    }

    impl Env {
        fn command(&self, args: &[&str]) -> Command {
            let mut cmd = Command::new(FLUXD);
            cmd.args(args)
                .env("FLUX_RUNTIME_ROOT", &self.root)
                // The switch lives in the manager's module directory. Tests own
                // a writable stand-in instead of touching /data/adb/modules.
                .env("FLUX_MODULE_DIR", &self.root)
                .env(
                    "FLUX_ENGINE_BIN",
                    std::env::current_exe().expect("own path"),
                )
                .env("FLUX_LISTEN_V4", "127.0.0.1")
                .env("FLUX_LISTEN_V6", "::1")
                .env("FLUX_FAKE_READY_DELAY_MS", "400")
                // This E2E covers the reactor/engine transaction. The data
                // plane has its own root-only suite (`tests/plane.rs`); the
                // spawned test binary normally lacks CAP_NET_ADMIN.
                .env("FLUX_TEST_SKIP_DATAPLANE", "1")
                // A host has no Android package database. Without one app
                // to select there are no selected apps to hold or to proxy.
                .env("FLUX_TEST_PACKAGES_LIST", self.root.join("packages.list"))
                // Simulate primary user 0 plus a secondary work/clone user 95
                // so multi-user bare-package resolution & range subtraction are
                // exercised end-to-end.
                .env("FLUX_TEST_USERS", "0,95")
                .env(
                    "FLUX_TEST_SETTINGS_GLOBAL",
                    self.root.join("settings_global.xml"),
                )
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            cmd
        }

        fn run(&self, args: &[&str]) -> (i32, String, String) {
            let out = self.command(args).output().expect("spawn fluxd");
            (
                out.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        }

        fn status(&self) -> Response {
            let (code, stdout, stderr) = self.run(&["status", "--json"]);
            assert_eq!(code, 0, "status must succeed; stderr: {stderr}");
            serde_json::from_str(stdout.trim()).expect("status is valid wire JSON")
        }
    }

    pub fn run_all() {
        let full = udp_diag_supported();
        if !full {
            println!(
                "daemon_e2e: kernel has no udp_diag handler (sandbox?) — running \
                 the daemon-only subset; CI runners and devices run the full flow"
            );
        }

        let mut root = std::env::temp_dir();
        root.push(format!("flux-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // 0700 like production: the daemon refuses looser modes (§23.1).
        for dir in [root.clone(), root.join("run"), root.join("config")] {
            std::fs::create_dir_all(&dir).expect("dirs");
            std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .expect("chmod");
        }
        let env = Env { root: root.clone() };

        // A valid user engine config must exist before the daemon starts. The
        // sentinel tag stands in for proxy credentials: it must never leak
        // into a bug report.
        std::fs::write(
            root.join("config/template.json"),
            serde_json::json!({
                "outbounds": [ { "type": "direct", "tag": CONFIG_SENTINEL } ]
            })
            .to_string(),
        )
        .expect("template.json");

        std::fs::write(
            root.join("packages.list"),
            format!("{SELECTED_PACKAGE} 10123 0 /data/user/0/{SELECTED_PACKAGE} default 3003 0 0 1 @null\n"),
        )
        .unwrap();
        std::fs::write(
            root.join("config/flux.toml"),
            format!("[apps]\nmode = 'whitelist'\nlist = ['{SELECTED_PACKAGE}']\n"),
        )
        .unwrap();

        // The manager's file: the daemon rewrites its description line and
        // leaves everything else alone.
        std::fs::write(
            root.join("module.prop"),
            "id=Flux-rs\nname=Flux-rs\nversion=test\nversionCode=1\nauthor=test\ndescription=fixture\n",
        )
        .unwrap();

        let mut daemon_command = env.command(&["daemon"]);
        daemon_command.process_group(0);
        let mut daemon = daemon_command.spawn().expect("daemon spawns");
        wait_for(&root.join("run/control.sock"), Duration::from_secs(10));

        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            scenario_status_and_cold_start(&env, full);
            scenario_private_dns_and_vpn_warnings(&env);
            scenario_second_instance_rejected(&env, daemon.id());
            scenario_disable_enable(&env, full);
            scenario_decision_1a_bootstrap_direct(&env, full);
            if full {
                scenario_bootstrap_remote_subscription_and_empty_region(&env);
                scenario_multi_user_blacklist_and_missing_app_warning(&env);
                scenario_reload_hot_switch(&env);
                scenario_engine_crash_backoff(&env);
                scenario_reactor_crash_recovery(&env, &mut daemon);
                scenario_policy_domain_hot_reload(&env);
                scenario_queued_reload_waits_for_convergence(&env);
                scenario_subscription_refresh_after_failure(&env);
                scenario_multiple_sources(&env);
            }
            scenario_bugreport(&env);
            scenario_stop(&env, &mut daemon, &root);
        }));

        if outcome.is_err() {
            // Leave no daemon behind on failure; then re-raise.
            // SAFETY: the daemon was made leader of this exact process group.
            let _ = unsafe { libc::kill(-(daemon.id() as i32), libc::SIGKILL) };
            let _ = daemon.wait();
            dump_daemon_log(&root);
            std::process::exit(101);
        }
        let _ = std::fs::remove_dir_all(&root);
        println!(
            "daemon_e2e: all scenarios passed ({})",
            if full {
                "full flow"
            } else {
                "daemon-only subset"
            }
        );
    }

    fn scenario_status_and_cold_start(env: &Env, full: bool) {
        // Give the cold-start transaction a moment to close.
        let deadline = Instant::now() + Duration::from_secs(10);
        let response = loop {
            let response = env.status();
            if !full || response.engine.running || Instant::now() >= deadline {
                break response;
            }
            std::thread::sleep(Duration::from_millis(100));
        };

        let expected = if full { State::Active } else { State::Inactive };
        assert_eq!(response.state, expected);
        assert_eq!(
            response.ssid, None,
            "an empty [ssid] list must serialize status.ssid as null"
        );
        let (status_code, status_json, status_stderr) = env.run(&["status", "--json"]);
        assert_eq!(status_code, 0, "status JSON: {status_stderr}");
        let status_value: serde_json::Value =
            serde_json::from_str(status_json.trim()).expect("status JSON value");
        assert_eq!(
            status_value.get("ssid"),
            Some(&serde_json::Value::Null),
            "status.ssid must be present and null when the list is empty"
        );
        assert_no_netlink_generic(reactor_pid(env));
        assert!(
            response
                .warnings
                .iter()
                .any(|w| w.contains("no data plane")),
            "a run without a data plane must say so (§17.5 criterion 4): {:?}",
            response.warnings
        );
        // The policy was valid, so it is in force either way: proxied with an
        // engine, held without one. Never direct.
        assert_eq!(
            response.traffic,
            if full {
                Traffic::Proxied
            } else {
                Traffic::Held
            }
        );
        if full {
            assert!(response.engine.running, "engine must be running");
            assert_eq!(response.engine.sockets_verified, 4, "4/4 sockets");
            assert_eq!(response.generation, 1);
            let effective = response
                .engine
                .effective_config
                .as_deref()
                .expect("effective path reported");
            assert!(
                effective.ends_with("sing-box.1.json"),
                "generation-named effective config: {effective}"
            );
            assert!(Path::new(effective).exists());
            println!("PASS cold start via daemon (pid {:?})", response.engine.pid);
        } else {
            assert!(!response.engine.running);
            assert!(
                response.last_error.is_some(),
                "the failed start must be reported"
            );
            println!("PASS status reports Inactive with reason (daemon-only subset)");
        }

        // Human-readable form: never empty, names the state.
        let (code, stdout, _) = env.run(&["status"]);
        assert_eq!(code, 0);
        assert!(
            stdout.contains(&format!("state:      {expected:?}")),
            "{stdout}"
        );
        assert!(
            stdout.contains(if full {
                "traffic:    proxied"
            } else {
                "traffic:    held"
            }),
            "{stdout}"
        );
        assert!(stdout.contains("warning:"), "{stdout}");
        wait_prop(env, if full { "[RUNNING]" } else { "[FAILED]" });
    }

    fn scenario_private_dns_and_vpn_warnings(env: &Env) {
        let settings_path = env.root.join("settings_global.xml");

        // Absent settings_global.xml degrades cleanly to silence.
        assert!(
            !env.status()
                .warnings
                .iter()
                .any(|w| w == flux_core::android::PRIVATE_DNS_WARNING),
            "absent settings_global.xml must not emit a Private DNS warning"
        );

        // Active Private DNS surfaces in both `status` and `check`.
        std::fs::write(
            &settings_path,
            br#"<settings version="200"><setting name="private_dns_mode" value="opportunistic"/></settings>"#,
        )
        .expect("write settings_global.xml");
        let status = env.status();
        assert_eq!(
            status
                .warnings
                .iter()
                .filter(|w| w.as_str() == flux_core::android::PRIVATE_DNS_WARNING)
                .count(),
            1,
            "status must report Private DNS warning when opportunistic: {:?}",
            status.warnings
        );

        // `fluxd check` reports both Private DNS and best-effort BIND_VPN_SERVICE
        // without failing the check gate.
        let out = env
            .command(&["check"])
            .env(
                "FLUX_TEST_CMD_PACKAGE",
                std::env::current_exe().expect("own path"),
            )
            .output()
            .expect("spawn fluxd check");
        assert!(
            out.status.success(),
            "check must stay ok with advisory warnings: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(flux_core::android::PRIVATE_DNS_WARNING),
            "check stdout missing Private DNS warning: {stdout}"
        );
        assert!(
            stdout.contains(
                "0:com.example.selected declares BIND_VPN_SERVICE; its outer socket will be captured"
            ),
            "check stdout missing user 0 BIND_VPN_SERVICE warning: {stdout}"
        );
        assert!(
            stdout.contains(
                "95:com.example.selected declares BIND_VPN_SERVICE; its outer socket will be captured"
            ),
            "check stdout missing user 95 BIND_VPN_SERVICE warning: {stdout}"
        );

        // Turning Private DNS explicitly off clears the warning immediately.
        std::fs::write(
            &settings_path,
            br#"<settings version="200"><setting name="private_dns_mode" value="off"/></settings>"#,
        )
        .expect("write settings_global.xml off");
        assert!(
            !env.status()
                .warnings
                .iter()
                .any(|w| w == flux_core::android::PRIVATE_DNS_WARNING),
            "private_dns_mode=off must clear the Private DNS warning"
        );
        let _ = std::fs::remove_file(&settings_path);
        println!("PASS Private DNS (status+check) and BIND_VPN_SERVICE advisory warnings");
    }

    fn scenario_second_instance_rejected(env: &Env, supervisor_pid: u32) {
        let reactor_pid = reactor_pid(env);
        assert_ne!(
            reactor_pid, supervisor_pid,
            "run/daemon.lock must identify the reactor, not its supervisor"
        );
        let (code, _, stderr) = env.run(&["daemon"]);
        assert_eq!(code, 3, "a held lock is the no-restart exit code");
        assert!(
            stderr.contains("another fluxd instance is already running"),
            "readable reason required, got: {stderr}"
        );
        assert!(
            stderr.contains(&format!("pid {reactor_pid}")),
            "the holder pid must be named, got: {stderr}"
        );
        println!("PASS second instance rejected by flock (reactor pid {reactor_pid} named)");
    }

    fn scenario_disable_enable(env: &Env, full: bool) {
        let (code, _, stderr) = env.run(&["disable"]);
        assert_eq!(code, 0, "disable: {stderr}");
        let response = env.status();
        assert_eq!(response.state, State::Disabled);
        assert_eq!(response.traffic, Traffic::Direct, "disabled => direct");
        assert!(!response.engine.running, "disabled => engine stopped");
        assert!(env.root.join("disable").exists(), "the C9 switch file");
        wait_prop(env, "[STOPPED]");

        let (code, _, stderr) = env.run(&["enable"]);
        assert_eq!(code, 0, "enable: {stderr}");
        let deadline = Instant::now() + Duration::from_secs(10);
        let response = loop {
            let response = env.status();
            if !full || response.engine.running || Instant::now() >= deadline {
                break response;
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        assert_eq!(
            response.state,
            if full { State::Active } else { State::Inactive }
        );
        assert!(!env.root.join("disable").exists());
        assert_eq!(
            response.traffic,
            if full {
                Traffic::Proxied
            } else {
                Traffic::Held
            }
        );
        if full {
            assert!(response.engine.running, "enable => engine restarted");
            assert!(response.generation >= 2, "a fresh generation after enable");
        }
        println!("PASS disable/enable flips the switch file and the engine");
    }

    /// Decision 1A bootstrap gate: before the data plane enters force for an
    /// enabled session (`ever_armed == false`), an invalid or unfilled engine
    /// configuration MUST fail loud and stay `Traffic::Direct` (never bricking
    /// the device on a fresh or re-enabled broken config). Once repaired, it
    /// arms and proxies normally.
    fn scenario_decision_1a_bootstrap_direct(env: &Env, full: bool) {
        let template = env.root.join("config/template.json");
        let good = std::fs::read(&template).expect("template.json");

        let (code, _, stderr) = env.run(&["disable"]);
        assert_eq!(code, 0, "disable: {stderr}");
        std::fs::write(&template, "{ this is not an engine configuration").expect("break");
        let (code, _, stderr) = env.run(&["enable"]);
        assert_eq!(code, 0, "enable persists the switch: {stderr}");

        let direct = wait_status(env, Duration::from_secs(10), |response| {
            response.last_error.as_deref() == Some("engine_config_invalid")
        });
        assert_eq!(direct.state, State::Inactive);
        assert!(!direct.engine.running);
        assert_eq!(
            direct.traffic,
            Traffic::Direct,
            "Decision 1A: invalid template before first arm must stay Direct"
        );
        let line = wait_prop(env, "[FAILED] engine_config_invalid");
        assert!(
            !line.contains("选中的应用已断网"),
            "Direct bootstrap failure must not claim selected apps are offline: {line}"
        );
        let (_, stdout, _) = env.run(&["status"]);
        assert!(stdout.contains("traffic:    direct"), "{stdout}");

        // P0-2 regression (`docs/spec/failures.md:64`): valid JSONC that fails
        // `sing-box check -c` before first arm must ALSO stay Direct.
        std::fs::write(
            &template,
            serde_json::json!({
                "outbounds": [{ "type": "direct", "tag": "fake-check-fail-sentinel" }]
            })
            .to_string(),
        )
        .expect("write schema-failing template");
        let check_failed = wait_status(env, Duration::from_secs(10), |response| {
            response.last_error.as_deref() == Some("engine_check_failed")
        });
        assert_eq!(check_failed.state, State::Inactive);
        assert!(!check_failed.engine.running);
        assert_eq!(
            check_failed.traffic,
            Traffic::Direct,
            "Decision 1A: cold-start `sing-box check` failure must stay Direct"
        );
        let check_line = wait_prop(env, "[FAILED] engine_check_failed");
        assert!(
            !check_line.contains("选中的应用已断网"),
            "Direct check failure must not claim selected apps are offline: {check_line}"
        );

        // Repairing the file is noticed automatically, passes check -> arms C15
        // -> spawns the engine.
        std::fs::write(&template, good).expect("repair");
        let repaired = wait_status(env, Duration::from_secs(15), |response| {
            response.last_error.as_deref() != Some("engine_check_failed")
                && (!full || response.state == State::Active)
        });
        if full {
            assert_eq!(repaired.traffic, Traffic::Proxied);
            wait_prop(env, "[RUNNING]");
        } else {
            assert_eq!(repaired.traffic, Traffic::Held);
        }
        println!(
            "PASS Decision 1A: pre-arm invalid JSON & failed `sing-box check` stay Direct and auto-arm on repair"
        );
    }

    /// Decision 1A critical edge case + C15 empty-region pruning:
    /// On a fresh/re-enabled install with an unfilled template and a remote
    /// subscription URL (no cache yet), the daemon MUST stay Direct while the
    /// bootstrap subscription fetch runs, then automatically arm & activate
    /// once fetched — pruning empty regional groups instead of falling back to
    /// `DIRECT` and surfacing `region_empty:<tag>` as a non-fatal warning.
    fn scenario_bootstrap_remote_subscription_and_empty_region(env: &Env) {
        let flux_path = env.root.join("config/flux.toml");
        let template_path = env.root.join("config/template.json");
        let prev_flux = std::fs::read(&flux_path).expect("flux.toml");
        let prev_template = std::fs::read(&template_path).expect("template.json");

        let provider = Provider::new("Tokyo JP");
        provider
            .delay
            .store(1_500, std::sync::atomic::Ordering::SeqCst);

        let (code, _, stderr) = env.run(&["disable"]);
        assert_eq!(code, 0, "disable: {stderr}");

        std::fs::write(
            &template_path,
            serde_json::json!({
                "outbounds": [
                    { "type": "direct", "tag": "DIRECT" },
                    { "type": "selector", "tag": "PROXY", "outbounds": ["HK", "JP"] },
                    { "type": "selector", "tag": "HK", "outbounds": [] },
                    { "type": "selector", "tag": "JP", "outbounds": [] }
                ]
            })
            .to_string(),
        )
        .expect("write unfilled template");
        std::fs::write(
            &flux_path,
            format!(
                "[apps]\nmode = 'whitelist'\nlist = ['{SELECTED_PACKAGE}']\n\
                 [nodes]\nsources = ['{}']\n\
                 [nodes.fetch]\ninterval = 0\ntimeout = 5\nretries = 0\n",
                provider.url()
            ),
        )
        .expect("write remote flux.toml");

        let (code, _, stderr) = env.run(&["enable"]);
        assert_eq!(code, 0, "enable: {stderr}");

        // While the delayed provider responds, the daemon must remain Direct
        // (not bricked) and have launched the bootstrap fetch.
        let waiting = wait_status(env, Duration::from_secs(5), |response| {
            response.last_error.as_deref() == Some("subscription_cache_missing")
                || response.state == State::Active
        });
        if waiting.state != State::Active {
            assert_eq!(
                waiting.traffic,
                Traffic::Direct,
                "bootstrap fetch with missing cache must stay Direct: {waiting:?}"
            );
        }

        let active = wait_status(env, Duration::from_secs(15), |response| {
            response.state == State::Active && response.engine.running
        });
        assert_eq!(active.traffic, Traffic::Proxied);
        assert!(provider.count() >= 1, "bootstrap fetch must have run");
        assert!(
            active
                .warnings
                .iter()
                .any(|w| w.starts_with("region_empty:HK:")),
            "empty HK region must surface region_empty:HK warning: {:?}",
            active.warnings
        );
        assert_eq!(
            active.last_error, None,
            "region_empty is a warning, not an error"
        );
        wait_prop(env, "[RUNNING]");

        let eff_path = active
            .engine
            .effective_config
            .as_deref()
            .expect("effective config path");
        let eff: serde_json::Value =
            serde_json::from_slice(&std::fs::read(eff_path).expect("read effective")).unwrap();
        let outbounds = eff["outbounds"].as_array().expect("outbounds");
        let proxy = outbounds
            .iter()
            .find(|o| o["tag"] == "PROXY")
            .expect("PROXY group");
        assert_eq!(
            proxy["outbounds"],
            serde_json::json!(["JP"]),
            "empty HK must be pruned from PROXY instead of becoming DIRECT"
        );
        assert!(
            !outbounds.iter().any(|o| o["tag"] == "HK"),
            "unreferenced empty HK group must be removed"
        );

        std::fs::write(&flux_path, prev_flux).expect("restore flux.toml");
        std::fs::write(&template_path, prev_template).expect("restore template.json");
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(code, 0, "restore reload: {stdout} {stderr}");
        println!("PASS Decision 1A bootstrap remote fetch stayed Direct then armed with C15 empty-region pruning");
    }

    /// Decisions 2A & 4A: multi-user bare package resolution (`FLUX_TEST_USERS=0,95`)
    /// produces exact subtracted kernel UID ranges across both users, and a
    /// missing package in blacklist mode emits `app_not_installed:<pkg>` as a
    /// warning while keeping `[RUNNING]`.
    fn scenario_multi_user_blacklist_and_missing_app_warning(env: &Env) {
        let flux_path = env.root.join("config/flux.toml");
        let prev_flux = std::fs::read(&flux_path).expect("flux.toml");

        // Whitelist with bare package across users 0 and 95 -> 2 UIDs, 2 ranges.
        let wl = env.status();
        assert_eq!(wl.policy.selected, 2, "bare pkg covers user 0 and user 95");
        assert_eq!(
            wl.policy.uid_ranges, 2,
            "two single-UID ranges across users 0 and 95"
        );

        // Blacklist excluding SELECTED_PACKAGE plus a non-existent package.
        std::fs::write(
            &flux_path,
            format!(
                "[apps]\nmode = 'blacklist'\nlist = ['{SELECTED_PACKAGE}', 'com.example.not_installed']\n\
                 [log]\nmax_size_mib = 2\nretain = 2\n"
            ),
        )
        .expect("write blacklist flux.toml");
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(code, 0, "blacklist reload: {stdout} {stderr}");

        let bl = wait_status(env, Duration::from_secs(10), |response| {
            response.policy.uid_ranges == 4
        });
        assert_eq!(bl.state, State::Active);
        assert_eq!(bl.policy.selected, 19_998, "(10000 - 1) * 2 active users");
        assert_eq!(bl.last_error, None);
        assert!(
            bl.warnings
                .iter()
                .any(|w| w.starts_with("app_not_installed:com.example.not_installed")),
            "missing package in blacklist must warn: {:?}",
            bl.warnings
        );
        wait_prop(env, "[RUNNING]");

        std::fs::write(&flux_path, prev_flux).expect("restore flux.toml");
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(code, 0, "restore reload: {stdout} {stderr}");
        println!("PASS multi-user blacklist range subtraction (4 ranges / 19998 UIDs) + missing-app warning");
    }

    fn scenario_reload_hot_switch(env: &Env) {
        let before = env.status();
        let old_generation = before.generation;
        let old_pid = before.engine.pid;

        // §28.6: an unchanged template must not rotate. Restarting the engine
        // for identical bytes would drop live connections to prove nothing.
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(code, 0, "reload failed: {stdout} {stderr}");
        let unchanged = env.status();
        assert!(unchanged.engine.running, "engine survives a reload");
        assert_eq!(
            unchanged.generation, old_generation,
            "an unchanged template must not rotate"
        );
        assert_eq!(unchanged.engine.pid, old_pid, "nor restart the engine");

        // A template that does generate different bytes must rotate.
        std::fs::write(
            env.root.join("config/template.json"),
            serde_json::json!({
                "outbounds": [ { "type": "direct", "tag": CONFIG_SENTINEL } ],
                "log": { "level": "debug" }
            })
            .to_string(),
        )
        .expect("template.json");

        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(code, 0, "reload failed: {stdout} {stderr}");
        let response = env.status();
        assert!(response.engine.running, "engine survives a reload");
        assert!(
            response.generation > old_generation,
            "changed content must advance the generation ({} -> {})",
            old_generation,
            response.generation
        );
        assert_ne!(response.engine.pid, old_pid, "a fresh engine process");
        assert_eq!(response.engine.sockets_verified, 4);
        println!(
            "PASS reload hot switch (generation {} -> {}, pid {:?} -> {:?})",
            old_generation, response.generation, old_pid, response.engine.pid
        );
    }

    fn scenario_engine_crash_backoff(env: &Env) {
        let mut previous = env.status();
        for expected_backoff in [1, 2] {
            let pid = previous.engine.pid.expect("promoted engine pid");
            let generation = previous.generation;
            // SAFETY: `pid` is the exact supervised fake-engine child reported
            // by this test daemon. The daemon remains alive and reaps it via
            // pidfd; no process-name or recycled-pid lookup is involved.
            assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGKILL) }, 0);

            let inactive = wait_status(env, Duration::from_secs(2), |response| {
                !response.engine.running
                    && response
                        .last_error
                        .as_deref()
                        .is_some_and(|error| error.starts_with("engine_exited:signal=9"))
            });
            assert_eq!(
                inactive.backoff_seconds, expected_backoff,
                "status must expose the current crash-backoff step"
            );
            assert_eq!(
                inactive.generation, generation,
                "no unverified generation may be reported during backoff"
            );
            assert_eq!(
                inactive.traffic,
                Traffic::Held,
                "a dead engine takes nothing out of force"
            );
            let line = wait_prop(env, "[FAILED] engine_exited:signal=9");
            assert!(
                line.ends_with("选中的应用已断网"),
                "runtime C15 failure must say selected apps are offline: {line}"
            );

            previous = wait_status(env, Duration::from_secs(10), |response| {
                response.engine.running && response.generation > generation
            });
            assert_ne!(previous.engine.pid, Some(pid));
            assert_eq!(previous.backoff_seconds, 0);
        }
        println!(
            "PASS engine SIGKILL recovery exposed 1/2s backoff through generation {}",
            previous.generation
        );
    }

    fn scenario_reactor_crash_recovery(env: &Env, daemon: &mut Child) {
        let supervisor_pid = daemon.id();
        let before = env.status();
        let old_engine_pid = before.engine.pid.expect("promoted engine pid");
        let old_reactor_pid = reactor_pid(env);
        assert_ne!(old_reactor_pid, supervisor_pid);

        // SAFETY: daemon.lock names the exact child that holds this test's
        // single-instance flock. Its supervisor remains the Child we own.
        let killed = unsafe { libc::kill(old_reactor_pid as i32, libc::SIGKILL) };
        assert_eq!(killed, 0, "kill reactor");
        assert!(
            daemon.try_wait().expect("poll supervisor").is_none(),
            "the supervisor must survive its reactor's crash"
        );

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut last_observation;
        let (recovered, new_reactor_pid) = loop {
            let (code, stdout, stderr) = env.run(&["status", "--json"]);
            if code == 0 {
                match serde_json::from_str::<Response>(stdout.trim()) {
                    Ok(response) => {
                        if let Some(new_reactor_pid) = try_reactor_pid(env) {
                            if new_reactor_pid != old_reactor_pid
                                && response.engine.running
                                && response.engine.pid.is_some_and(|pid| pid != old_engine_pid)
                            {
                                break (response, new_reactor_pid);
                            }
                        }
                        last_observation =
                            format!("status replied but had not recovered: {response:?}");
                    }
                    Err(error) => {
                        last_observation = format!("invalid status JSON: {error}; stdout={stdout}");
                    }
                }
            } else {
                last_observation = format!("status exit {code}: {stderr}");
            }
            assert!(
                Instant::now() < deadline,
                "reactor did not recover within 5 seconds: {last_observation}"
            );
            std::thread::sleep(Duration::from_millis(50));
        };

        assert!(
            daemon
                .try_wait()
                .expect("poll recovered supervisor")
                .is_none(),
            "the original supervisor must still own the recovered reactor"
        );
        assert_ne!(new_reactor_pid, supervisor_pid);
        assert_ne!(recovered.engine.pid, Some(old_engine_pid));
        println!(
            "PASS reactor SIGKILL recovery (reactor {old_reactor_pid} -> {new_reactor_pid}, engine {old_engine_pid} -> {:?})",
            recovered.engine.pid
        );
    }

    fn scenario_policy_domain_hot_reload(env: &Env) {
        let before = env.status();
        let generation = before.generation;
        let pid = before.engine.pid;
        let initial_v4 = before.policy.cidrs_v4;

        std::fs::write(
            env.root.join("config/flux.toml"),
            "[apps]\nmode = \"whitelist\"\nlist = []\n[cidr]\nmode = \"blacklist\"\nlist = [\"203.0.113.0/24\"]\n",
        )
        .expect("write valid policy");
        let updated = wait_status(env, Duration::from_secs(10), |response| {
            response.policy.cidrs_v4 == initial_v4 + 1 && response.last_error.is_none()
        });
        assert_eq!(
            updated.generation, generation,
            "policy must not restart engine"
        );
        assert_eq!(updated.engine.pid, pid, "policy must preserve engine pid");

        std::fs::write(
            env.root.join("config/flux.toml"),
            "[apps]\nmode = \"whitelist\"\nlist = []\n[cidr]\nmode = \"blacklist\"\nlist = [true]\n",
        )
        .expect("write invalid policy");
        let rejected = wait_status(env, Duration::from_secs(10), |response| {
            response.last_error.as_deref() == Some("flux_config_invalid")
        });
        assert_eq!(
            rejected.policy, updated.policy,
            "invalid candidate must preserve the committed policy"
        );
        assert_eq!(rejected.generation, generation);
        assert_eq!(rejected.engine.pid, pid);

        std::fs::write(
            env.root.join("config/template.json"),
            serde_json::json!({
                "outbounds": [ {
                    "type": "direct",
                    "tag": format!("{CONFIG_SENTINEL}-updated")
                } ]
            })
            .to_string(),
        )
        .expect("write updated engine config");
        let engine_updated = wait_status(env, Duration::from_secs(10), |response| {
            response.engine.running
                && response.generation > generation
                && response.last_error.as_deref() == Some("flux_config_invalid")
        });
        assert_ne!(
            engine_updated.engine.pid, pid,
            "engine update must switch pid"
        );
        assert_eq!(
            engine_updated.policy, updated.policy,
            "engine success must not alter the policy domain"
        );

        std::fs::write(
            env.root.join("config/flux.toml"),
            "[apps]\nmode = \"whitelist\"\nlist = []\n[cidr]\nmode = \"blacklist\"\nlist = [\"203.0.113.0/24\", \"198.51.100.0/24\"]\n",
        )
        .expect("repair policy");
        let repaired = wait_status(env, Duration::from_secs(10), |response| {
            response.last_error.is_none() && response.policy.cidrs_v4 == initial_v4 + 2
        });
        assert_eq!(
            repaired.generation, engine_updated.generation,
            "policy repair must not advance generation"
        );
        assert_eq!(
            repaired.engine.pid, engine_updated.engine.pid,
            "policy repair must not restart engine"
        );
        println!(
            "PASS policy and engine transaction domains remain independent (generation {})",
            repaired.generation
        );
    }

    fn scenario_queued_reload_waits_for_convergence(env: &Env) {
        let before = env.status();

        // The template must actually differ, or §28.6 skips the rotation and
        // there is no switch window for this scenario to observe.
        std::fs::write(
            env.root.join("config/template.json"),
            serde_json::json!({
                "outbounds": [ { "type": "direct", "tag": CONFIG_SENTINEL } ],
                "log": { "level": "info" }
            })
            .to_string(),
        )
        .expect("template.json");

        let mut first = env.command(&["reload"]).spawn().expect("first reload");

        // The fake engine delays listener creation. Seeing no promoted engine
        // proves the first transaction is in its inactive switch window.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if !env.status().engine.running {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "first reload never entered its switch window"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        // The queued reload needs its own distinct content for the same reason.
        std::fs::write(
            env.root.join("config/template.json"),
            serde_json::json!({
                "outbounds": [ { "type": "direct", "tag": CONFIG_SENTINEL } ],
                "log": { "level": "warn" }
            })
            .to_string(),
        )
        .expect("template.json");

        let second = env.command(&["reload"]).spawn().expect("queued reload");
        let second_output = second.wait_with_output().expect("queued reload output");
        let first_output = first.wait().expect("first reload output");
        assert!(
            first_output.success(),
            "first reload failed: {first_output:?}"
        );
        assert!(
            second_output.status.success(),
            "queued reload failed: stdout={} stderr={}",
            String::from_utf8_lossy(&second_output.stdout),
            String::from_utf8_lossy(&second_output.stderr)
        );

        let after = env.status();
        assert!(after.engine.running, "queued convergence must be terminal");
        assert!(
            after.generation >= before.generation + 2,
            "queued client returned before its generation converged ({} -> {})",
            before.generation,
            after.generation
        );
        println!(
            "PASS overlapping reloads converged through generation {}",
            after.generation
        );
    }

    fn scenario_subscription_refresh_after_failure(env: &Env) {
        let config_path = env.root.join("config/flux.toml");
        let previous = std::fs::read(&config_path).ok();
        let log_path = env.root.join("run/fluxd.log");
        let scheduled = || {
            std::fs::read_to_string(&log_path)
                .unwrap_or_default()
                .matches("subscription fetch started (scheduled refresh)")
                .count()
        };
        let baseline = scheduled();
        // Loopback port zero cannot be a subscription service. No external
        // network or route changes are needed to exercise failed refreshes.
        // Optional `[nodes.fetch]` lives directly in single-file `flux.toml`.
        std::fs::write(
            &config_path,
            "[apps]\nmode = 'whitelist'\n[nodes]\nsources = ['http://127.0.0.1:0']\n\
             [nodes.fetch]\ninterval = 1\ntimeout = 1\nretries = 0\n",
        )
        .unwrap();
        let _ = env.run(&["reload"]);
        let deadline = Instant::now() + Duration::from_secs(8);
        while scheduled() < baseline + 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(
            scheduled() >= baseline + 2,
            "failed requests must not stop the configured refresh schedule"
        );
        assert!(
            env.status().engine.running,
            "failed refresh preserves the existing generation"
        );

        std::fs::write(
            &config_path,
            "[apps]\nmode = 'whitelist'\n[nodes]\nsources = ['http://127.0.0.1:0']\n\
             [nodes.fetch]\ninterval = 0\ntimeout = 1\nretries = 0\n",
        )
        .unwrap();
        let _ = env.run(&["reload"]);
        let manual_only = scheduled();
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(
            scheduled(),
            manual_only,
            "interval zero disables scheduled refresh"
        );
        let _ = env.run(&["subscribe"]);
        assert!(std::fs::read_to_string(&log_path)
            .unwrap()
            .contains("subscription fetch started (manual refresh)"));

        match previous {
            Some(bytes) => std::fs::write(&config_path, bytes).unwrap(),
            None => std::fs::remove_file(&config_path).unwrap(),
        }
        let _ = env.run(&["reload"]);
        println!("PASS failed subscriptions keep configured refresh, interval zero stays manual");
    }

    struct Provider {
        address: std::net::SocketAddr,
        body: std::sync::Arc<std::sync::Mutex<String>>,
        requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        delay: std::sync::Arc<std::sync::atomic::AtomicU64>,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Provider {
        fn new(tag: &str) -> Self {
            use std::io::Write;
            use std::sync::{
                atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
                Arc, Mutex,
            };
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let body = Arc::new(Mutex::new(String::new()));
            let requests = Arc::new(AtomicUsize::new(0));
            let delay = Arc::new(AtomicU64::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let (content, count, delay_ms, stopping) =
                (body.clone(), requests.clone(), delay.clone(), stop.clone());
            let thread = std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { break };
                    if stopping.load(Ordering::SeqCst) {
                        break;
                    }
                    stream
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    let mut request = [0; 8192];
                    if stream.read(&mut request).unwrap_or_default() == 0 {
                        continue;
                    }
                    let body = content.lock().unwrap().clone();
                    count.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(delay_ms.load(Ordering::SeqCst)));
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                }
            });
            let provider = Self {
                address,
                body,
                requests,
                delay,
                stop,
                thread: Some(thread),
            };
            provider.node(tag);
            provider
        }

        fn node(&self, tag: &str) {
            *self.body.lock().unwrap() =
                serde_json::json!({"outbounds": [{"type": "trojan", "tag": tag,
                "server": "example.invalid", "server_port": 443, "password": "fixture-only"}]})
                .to_string();
        }

        fn url(&self) -> String {
            format!("http://{}/subscription", self.address)
        }
        fn count(&self) -> usize {
            self.requests.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl Drop for Provider {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = std::net::TcpStream::connect(self.address);
            let _ = self.thread.take().unwrap().join();
        }
    }

    fn scenario_multiple_sources(env: &Env) {
        let first = Provider::new("duplicate");
        let second = Provider::new("duplicate");
        let main_path = env.root.join("config/flux.toml");
        let template_path = env.root.join("config/template.json");
        let previous = (
            std::fs::read(&main_path).unwrap(),
            std::fs::read(&template_path).unwrap(),
        );
        let configure = |urls: &[String]| {
            let mut sources = vec!["trojan://fixture-only@example.invalid:443#manual".to_string()];
            sources.extend_from_slice(urls);
            std::fs::write(
                &main_path,
                format!(
                    "[apps]\nmode = 'whitelist'\n[nodes]\nsources = {}\n\
                     [nodes.fetch]\ninterval = 0\ntimeout = 5\nretries = 0\n",
                    serde_json::to_string(&sources).unwrap()
                ),
            )
            .unwrap();
        };
        let current_tags = || {
            let path = env.status().engine.effective_config.unwrap();
            let effective: serde_json::Value =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            effective["outbounds"][1]["outbounds"].clone()
        };
        let wait = |predicate: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(12);
            while !predicate() {
                assert!(
                    Instant::now() < deadline,
                    "multi-source condition timed out: {:?}",
                    env.status()
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        };
        std::fs::write(&template_path, r#"{"outbounds":[{"type":"direct","tag":"DIRECT"},{"type":"selector","tag":"AUTO","outbounds":[]}]}"#).unwrap();
        configure(&[first.url(), second.url()]);
        let _ = env.run(&["reload"]);
        wait(&|| {
            env.status()
                .warnings
                .iter()
                .any(|warning| warning.contains("duplicate node tag"))
        });
        assert!(
            first.count() > 0 && second.count() > 0,
            "all sources attempted"
        );
        assert!(
            env.status().engine.running,
            "rejected pool retains running engine"
        );

        second.node("second");
        let _ = env.run(&["subscribe"]);
        wait(&|| current_tags() == serde_json::json!(["manual", "duplicate", "second"]));
        let generation = env.status().generation;
        let _ = env.run(&["subscribe"]);
        assert_eq!(
            env.status().generation,
            generation,
            "identical accepted bytes do not rotate"
        );
        let counts = (first.count(), second.count());
        configure(&[second.url(), first.url()]);
        let _ = env.run(&["reload"]);
        wait(&|| current_tags() == serde_json::json!(["manual", "second", "duplicate"]));
        assert_eq!(
            (first.count(), second.count()),
            counts,
            "source reordering reuses cache"
        );

        *second.body.lock().unwrap() = "invalid provider body".into();
        let _ = env.run(&["subscribe"]);
        let accepted_generation = env.status().generation;
        let counts = (first.count(), second.count());
        let _ = env.run(&["reload"]);
        assert_eq!(
            (first.count(), second.count()),
            counts,
            "interval zero does not fetch again on ordinary reload"
        );
        assert_eq!(
            env.status().generation,
            accepted_generation,
            "invalid response preserves accepted cache"
        );
        assert!(env.status().last_error.is_some());

        // A late response must not recreate the cache or nodes of a removed source.
        configure(&[first.url(), second.url()]);
        second.node("second");
        let _ = env.run(&["reload"]);
        first.node("late-node");
        first.delay.store(2000, std::sync::atomic::Ordering::SeqCst);
        let before = first.count();
        let mut refresh = env.command(&["subscribe"]).spawn().unwrap();
        wait(&|| first.count() > before);
        configure(&[second.url()]);
        let _ = env.run(&["reload"]);
        let _ = refresh.wait();
        wait(&|| current_tags() == serde_json::json!(["manual", "second"]));
        let source = flux_core::subscription::RemoteSource::parse(&first.url()).unwrap();
        assert!(!env
            .root
            .join(format!("run/cache/sources/{}.raw", source.id()))
            .exists());

        std::fs::write(&main_path, previous.0).unwrap();
        std::fs::write(&template_path, previous.1).unwrap();
        let _ = env.run(&["reload"]);
        println!("PASS source collision recovery, ordered cache reuse, unchanged generation, invalid response and late removal");
    }

    fn scenario_bugreport(env: &Env) {
        const CANARY: &str = "flux-canary-7f3a9c1b";
        std::fs::write(
            env.root.join("run/fluxd.log"),
            format!(
                "fetch https://user:{CANARY}@example.invalid/sub?token={CANARY}\n\
                 Authorization: Bearer {CANARY}\n\
                 tls handshake failed password={CANARY}\n\
                 outbound tag={CANARY}\n"
            ),
        )
        .expect("canary log");
        let out_dir = env.root.join("reports");
        let (code, stdout, stderr) = env.run(&[
            "bugreport",
            "-o",
            out_dir.to_str().expect("utf-8 temp path"),
        ]);
        assert_eq!(code, 0, "bugreport failed: {stdout} {stderr}");

        let zip: Vec<PathBuf> = std::fs::read_dir(&out_dir)
            .expect("read reports")
            .flatten()
            .map(|e| e.path())
            .collect();
        assert_eq!(zip.len(), 1, "exactly one zip: {zip:?}");
        let bytes = std::fs::read(&zip[0]).expect("read zip");
        assert!(bytes.starts_with(b"PK\x03\x04"), "zip magic");
        let contains = |name: &str| {
            bytes
                .windows(name.len())
                .any(|window| window == name.as_bytes())
        };
        for name in [
            "meta.txt",
            "status.json",
            "check.txt",
            "observe.txt",
            "README.txt",
        ] {
            assert!(contains(name), "{name} must be in the report");
        }
        assert!(
            !contains("logcat.txt"),
            "logcat MUST NOT be included by default (docs/spec/interaction.md §27.4)"
        );
        assert!(
            !contains(CONFIG_SENTINEL),
            "raw config CONTENT must never appear in a bug report"
        );
        assert!(
            !contains(CANARY),
            "fictional canary credential must not appear in the zip"
        );
        println!("PASS bugreport zip written, no logcat by default");
    }

    fn scenario_stop(env: &Env, daemon: &mut Child, root: &Path) {
        let (code, stdout, _) = env.run(&["stop"]);
        assert_eq!(code, 0);
        assert!(stdout.contains("stopping"), "{stdout}");

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match daemon.try_wait().expect("try_wait") {
                Some(status) => {
                    assert!(status.success(), "daemon must exit 0, got {status:?}");
                    break;
                }
                None if Instant::now() >= deadline => panic!("daemon did not exit"),
                None => std::thread::sleep(Duration::from_millis(50)),
            }
        }
        assert!(
            !root.join("run/control.sock").exists(),
            "control socket unlinked on clean exit"
        );
        let leftovers: Vec<_> = std::fs::read_dir(root.join("run"))
            .expect("run dir")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("sing-box."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "no effective files left: {leftovers:?}"
        );

        // Idempotent stop; readable status refusal.
        let (code, stdout, _) = env.run(&["stop"]);
        assert_eq!(code, 0, "stop is idempotent (§10.3)");
        assert!(stdout.contains("not running"));
        let (code, _, stderr) = env.run(&["status"]);
        assert_eq!(code, 1, "status without a daemon fails clearly");
        assert!(stderr.contains("not reachable"), "{stderr}");
        println!("PASS graceful stop, socket unlinked, no leftovers");
    }

    fn wait_for(path: &Path, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while !path.exists() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {}",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Waits until the description line the daemon mirrors into the manager's
    /// `module.prop` contains `needle`, and returns that line.
    fn wait_prop(env: &Env, needle: &str) -> String {
        let path = env.root.join("module.prop");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let prop = std::fs::read_to_string(&path).unwrap_or_default();
            let line = prop
                .lines()
                .find(|line| line.starts_with("description="))
                .unwrap_or_default()
                .to_string();
            if line.contains(needle) {
                assert!(
                    prop.starts_with("id=Flux-rs\nname=Flux-rs\n"),
                    "every other key is left alone: {prop}"
                );
                return line;
            }
            assert!(
                Instant::now() < deadline,
                "module.prop never showed {needle}: {line}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn reactor_pid(env: &Env) -> u32 {
        try_reactor_pid(env).expect("run/daemon.lock contains the reactor pid")
    }

    fn assert_no_netlink_generic(pid: u32) {
        let fd_dir = format!("/proc/{pid}/fd");
        let socket_inodes: BTreeSet<u64> = std::fs::read_dir(&fd_dir)
            .unwrap_or_else(|error| panic!("read {fd_dir}: {error}"))
            .flatten()
            .filter_map(|entry| std::fs::read_link(entry.path()).ok())
            .filter_map(|target| {
                let target = target.to_string_lossy();
                target
                    .strip_prefix("socket:[")
                    .and_then(|inode| inode.strip_suffix(']'))
                    .and_then(|inode| inode.parse().ok())
            })
            .collect();
        let table_path = format!("/proc/{pid}/net/netlink");
        let table = std::fs::read_to_string(&table_path)
            .unwrap_or_else(|error| panic!("read {table_path}: {error}"));
        let owns_generic = table.lines().skip(1).any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let protocol = fields.get(1).and_then(|value| value.parse::<i32>().ok());
            let inode = fields.last().and_then(|value| value.parse::<u64>().ok());
            protocol == Some(libc::NETLINK_GENERIC)
                && inode.is_some_and(|inode| socket_inodes.contains(&inode))
        });
        assert!(
            !owns_generic,
            "empty [ssid] must open no NETLINK_GENERIC socket in reactor {pid}"
        );
    }

    fn try_reactor_pid(env: &Env) -> Option<u32> {
        std::fs::read_to_string(env.root.join("run/daemon.lock"))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    fn wait_status(
        env: &Env,
        timeout: Duration,
        mut ready: impl FnMut(&Response) -> bool,
    ) -> Response {
        let deadline = Instant::now() + timeout;
        loop {
            let response = env.status();
            if ready(&response) {
                return response;
            }
            assert!(
                Instant::now() < deadline,
                "status did not converge: {response:?}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn dump_daemon_log(root: &Path) {
        if let Ok(mut file) = std::fs::File::open(root.join("run/fluxd.log")) {
            let mut text = String::new();
            let _ = file.read_to_string(&mut text);
            eprintln!("--- fluxd.log ---\n{text}\n--- end fluxd.log ---");
        }
    }

    /// Whether this kernel can enumerate UDP sockets via `NETLINK_SOCK_DIAG`.
    /// Probed exactly like production does, but through a raw request here to
    /// avoid pulling the src modules into this test crate as well.
    fn udp_diag_supported() -> bool {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("probe bind");
        let port = probe.local_addr().unwrap().port();

        // SAFETY: plain socket(2); the fd is immediately owned.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_SOCK_DIAG,
            )
        };
        if fd < 0 {
            return false;
        }
        // SAFETY: just returned by the kernel, not owned elsewhere.
        let sock = unsafe { OwnedFd::from_raw_fd(fd) };

        let mut msg = [0u8; 72];
        msg[0..4].copy_from_slice(&72u32.to_ne_bytes());
        msg[4..6].copy_from_slice(&20u16.to_ne_bytes()); // SOCK_DIAG_BY_FAMILY
        let flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
        msg[6..8].copy_from_slice(&flags.to_ne_bytes());
        msg[8..12].copy_from_slice(&1u32.to_ne_bytes());
        msg[16] = libc::AF_INET as u8;
        msg[17] = libc::IPPROTO_UDP as u8;
        msg[20..24].copy_from_slice(&u32::MAX.to_ne_bytes());
        // SAFETY: msg is valid for its length for the duration of the call.
        let sent = unsafe { libc::send(sock.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
        if sent != msg.len() as isize {
            return false;
        }

        let mut buf = vec![0u8; 64 * 1024];
        let mut found = false;
        loop {
            // SAFETY: buf is valid for its length for the duration of the call.
            let n = unsafe { libc::recv(sock.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n <= 0 {
                return false;
            }
            let mut offset = 0usize;
            while offset + 16 <= n as usize {
                let len = u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap()) as usize;
                let kind = u16::from_ne_bytes(buf[offset + 4..offset + 6].try_into().unwrap());
                if kind == libc::NLMSG_DONE as u16 || kind == libc::NLMSG_ERROR as u16 {
                    return found;
                }
                if len >= 16 + 6 {
                    let sport =
                        u16::from_be_bytes(buf[offset + 20..offset + 22].try_into().unwrap());
                    if sport == port {
                        found = true;
                    }
                }
                offset += (len + 3) & !3;
            }
        }
    }
}
