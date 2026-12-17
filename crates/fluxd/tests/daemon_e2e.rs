//! The daemon end to end, through the real `fluxd` binary and its CLI
//! (`harness = false`: this test binary is also the fake engine — the daemon
//! is pointed at it via `FLUX_ENGINE_BIN`).
//!
//! Scenarios:
//!
//! 1. Cold start through `fluxd daemon`: engine spawned, `status --json`
//!    reports Active, engine running, 4/4 sockets, and — because this run has
//!    no data plane — a warning that says so.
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
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use flux_core::control_wire::{EngineStatus, Response, State, Traffic};
    use flux_core::selector::AppSelectionSummary;

    const FLUXD: &str = env!("CARGO_BIN_EXE_fluxd");

    /// Stands in for a proxy credential inside sing-box.json.
    const CONFIG_SENTINEL: &str = "credential-sentinel-7b2b";

    /// Primary and secondary apps in the fixture package database.
    const SELECTED_PACKAGE: &str = "com.example.selected";
    const SECOND_PACKAGE: &str = "com.example.second";

    fn engine_running(engine: EngineStatus) -> bool {
        matches!(engine, EngineStatus::Running { .. })
    }

    fn engine_pid(engine: EngineStatus) -> Option<u32> {
        match engine {
            EngineStatus::Running { pid, .. } => Some(pid),
            EngineStatus::Stopped => None,
        }
    }

    fn engine_sockets_verified(engine: EngineStatus) -> u8 {
        match engine {
            EngineStatus::Running {
                sockets_verified, ..
            } => sockets_verified,
            EngineStatus::Stopped => 0,
        }
    }

    fn assert_no_disk_effective_configs(root: &Path) {
        let leftovers: Vec<String> = std::fs::read_dir(root.join("run"))
            .expect("read run dir")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("sing-box.") || name.starts_with("check-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "memfd engine delivery must write zero sing-box.*/check-* files to run/: {leftovers:?}"
        );
    }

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
                .env("FLUX_FAKE_READY_GATE", self.root.join("ready.gate"))
                .env("FLUX_FAKE_FAIL_ONCE", self.root.join("fail.once"))
                .env("FLUX_FAKE_CRASH_ON_FILE", self.root.join("crash.now"))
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
        let mut root = std::env::temp_dir();
        root.push(format!("flux-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // 0700 like production: the daemon refuses looser modes (`docs/spec/failures.md`).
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
            root.join("config/sing-box.json"),
            serde_json::json!({
                "outbounds": [ { "type": "direct", "tag": CONFIG_SENTINEL } ]
            })
            .to_string(),
        )
        .expect("sing-box.json");

        std::fs::write(
            root.join("packages.list"),
            format!(
                "{SELECTED_PACKAGE} 10123 0 /data/user/0/{SELECTED_PACKAGE} default 3003 0 0 1 @null\n\
                 {SECOND_PACKAGE} 10124 0 /data/user/0/{SECOND_PACKAGE} default 3003 0 0 1 @null\n"
            ),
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
            "id=flux-rs\nname=Flux-rs\nversion=test\nversionCode=1\nauthor=test\ndescription=fixture\n",
        )
        .unwrap();

        let mut daemon_command = env.command(&["daemon"]);
        daemon_command.process_group(0);
        let mut daemon = daemon_command.spawn().expect("daemon spawns");
        wait_for(&root.join("run/control.sock"), Duration::from_secs(10));

        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            scenario_status_and_cold_start(&env);
            scenario_private_dns_and_vpn_warnings(&env);
            scenario_second_instance_rejected(&env, daemon.id());
            scenario_disable_enable(&env);
            scenario_decision_1a_bootstrap_direct(&env);
            scenario_unconfigured_absent_vs_armed_deleted_sing_box_json(&env);
            scenario_multi_user_blacklist_and_missing_app_warning(&env);
            scenario_reload_hot_switch(&env);
            scenario_engine_crash_backoff(&env);
            scenario_reactor_crash_recovery(&env, &mut daemon);
            scenario_policy_domain_hot_reload(&env);
            scenario_queued_reload_waits_for_convergence(&env);
            scenario_at_file_inotify_reload(&env);
            scenario_ui_url_and_open_ui(&env);
            scenario_post_commit_rollback_and_backoff_recovery(&env);
            scenario_wedged_reactor_active_escape(&env, &mut daemon);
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
        println!("daemon_e2e: all scenarios passed");
    }

    fn scenario_status_and_cold_start(env: &Env) {
        // Give the cold-start transaction a moment to close.
        let deadline = Instant::now() + Duration::from_secs(10);
        let response = loop {
            let response = env.status();
            if engine_running(response.engine) || Instant::now() >= deadline {
                break response;
            }
            std::thread::sleep(Duration::from_millis(50));
        };

        assert_eq!(response.state, State::Active);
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
        assert!(
            status_value.get("network").is_some() && status_value.get("capture").is_none(),
            "wire JSON must expose `network` instead of legacy `capture`: {status_value}"
        );
        assert!(
            status_value.get("nodes").is_none(),
            "wire JSON must not expose retired `nodes` field: {status_value}"
        );
        let (sub_code, _, _) = env.run(&["subscribe"]);
        assert_eq!(sub_code, 2, "retired `fluxd subscribe` must exit 2");
        assert!(
            status_value["engine"].get("effective_config").is_none(),
            "EngineStatus wire JSON must not expose `effective_config`: {status_value}"
        );
        assert_no_netlink_generic(reactor_pid(env));
        assert!(
            response
                .warnings
                .iter()
                .any(|w| w.contains("no data plane")),
            "a run without a data plane must say so: {:?}",
            response.warnings
        );
        assert_eq!(response.traffic, Traffic::Proxied);
        assert!(engine_running(response.engine), "engine must be running");
        assert_eq!(
            status_value["engine"]["state"],
            serde_json::json!("running")
        );
        assert_eq!(engine_sockets_verified(response.engine), 4, "4/4 sockets");
        assert_eq!(response.generation, 1);
        assert_no_disk_effective_configs(&env.root);
        println!(
            "PASS cold start via daemon (pid {:?})",
            engine_pid(response.engine)
        );

        // Human-readable form: never empty, names the state.
        let (code, stdout, _) = env.run(&["status"]);
        assert_eq!(code, 0);
        assert!(stdout.contains("state:      Active"), "{stdout}");
        assert!(stdout.contains("traffic:    proxied"), "{stdout}");
        assert!(
            stdout.contains("network:    wifi on, cellular on"),
            "{stdout}"
        );
        assert!(
            !stdout.contains("capture:"),
            "legacy `capture:` label must be gone: {stdout}"
        );
        assert!(stdout.contains("warning:"), "{stdout}");
        wait_prop(env, "\\n🥰 [RUNNING] proxied · whitelist (1 app)");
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
        assert_no_disk_effective_configs(&env.root);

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

    fn scenario_disable_enable(env: &Env) {
        let (code, _, stderr) = env.run(&["disable"]);
        assert_eq!(code, 0, "disable: {stderr}");
        let response = env.status();
        assert_eq!(response.state, State::Disabled);
        assert_eq!(response.traffic, Traffic::Direct, "disabled => direct");
        assert!(
            !engine_running(response.engine),
            "disabled => engine stopped"
        );
        assert!(env.root.join("disable").exists(), "the C9 switch file");
        wait_prop(env, "\\n😴 [DISABLED] direct · module disabled");

        let (code, _, stderr) = env.run(&["enable"]);
        assert_eq!(code, 0, "enable: {stderr}");
        let deadline = Instant::now() + Duration::from_secs(10);
        let response = loop {
            let response = env.status();
            if engine_running(response.engine) || Instant::now() >= deadline {
                break response;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(response.state, State::Active);
        assert!(!env.root.join("disable").exists());
        assert_eq!(response.traffic, Traffic::Proxied);
        assert!(
            engine_running(response.engine),
            "enable => engine restarted"
        );
        assert!(response.generation >= 2, "a fresh generation after enable");
        assert_no_disk_effective_configs(&env.root);
        println!("PASS disable/enable flips the switch file and the engine");
    }

    /// Decision 1A bootstrap gate: before the data plane enters force for an
    /// enabled session (`ever_armed == false`), an invalid or unfilled engine
    /// configuration MUST fail loud and stay `Traffic::Direct` (never bricking
    /// the device on a fresh or re-enabled broken config). Once repaired, it
    /// arms and proxies normally.
    fn scenario_decision_1a_bootstrap_direct(env: &Env) {
        let config_path = env.root.join("config/sing-box.json");
        let good = std::fs::read(&config_path).expect("sing-box.json");

        let (code, _, stderr) = env.run(&["disable"]);
        assert_eq!(code, 0, "disable: {stderr}");
        std::fs::write(&config_path, "{ this is not an engine configuration").expect("break");
        let (code, _, stderr) = env.run(&["enable"]);
        assert_eq!(code, 0, "enable persists the switch: {stderr}");

        let direct = wait_status(env, Duration::from_secs(10), |response| {
            response.last_error.as_deref() == Some("engine_config_invalid")
        });
        assert_eq!(direct.state, State::Inactive);
        assert!(!engine_running(direct.engine));
        assert_eq!(
            direct.traffic,
            Traffic::Direct,
            "Decision 1A: invalid sing-box.json before first arm must stay Direct"
        );
        let line = wait_prop(env, "[ERROR] direct · invalid sing-box.json");
        assert!(
            !line.contains("apps offline"),
            "Direct bootstrap failure must not claim selected apps are offline: {line}"
        );
        let (_, stdout, _) = env.run(&["status"]);
        assert!(stdout.contains("traffic:    direct"), "{stdout}");

        // P0-2 regression (`docs/spec/failures.md:64`): valid JSONC that fails
        // `sing-box check -c` before first arm must ALSO stay Direct.
        std::fs::write(
            &config_path,
            serde_json::json!({
                "outbounds": [{ "type": "direct", "tag": "fake-check-fail-sentinel" }]
            })
            .to_string(),
        )
        .expect("write schema-failing sing-box.json");
        let check_failed = wait_status(env, Duration::from_secs(10), |response| {
            response.last_error.as_deref() == Some("engine_check_failed")
        });
        assert_eq!(check_failed.state, State::Inactive);
        assert!(!engine_running(check_failed.engine));
        assert_eq!(
            check_failed.traffic,
            Traffic::Direct,
            "Decision 1A: cold-start `sing-box check` failure must stay Direct"
        );
        assert_no_disk_effective_configs(&env.root);
        let check_line = wait_prop(env, "[ERROR] direct · engine check failed");
        assert!(
            !check_line.contains("apps offline"),
            "Direct check failure must not claim selected apps are offline: {check_line}"
        );

        // Repairing the file is noticed automatically, passes check -> arms C15
        // -> spawns the engine.
        std::fs::write(&config_path, good).expect("repair");
        let repaired = wait_status(env, Duration::from_secs(15), |response| {
            response.last_error.as_deref() != Some("engine_check_failed")
                && response.state == State::Active
        });
        assert_eq!(repaired.traffic, Traffic::Proxied);
        wait_prop(env, "[RUNNING]");
        println!(
            "PASS Decision 1A: pre-arm invalid JSON & failed `sing-box check` stay Direct and auto-arm on repair"
        );
    }

    /// Absent `config/sing-box.json` contract:
    /// (a) before first arm (`!ever_armed`), stay cleanly `Inactive`/`Direct`
    ///     with `last_error: null` and `module.prop` showing `not configured`;
    /// (b) placing a valid `sing-box.json` transitions to `Active`/`Proxied`;
    /// (c) deleting `sing-box.json` while armed fails closed (keeps the live
    ///     generation and `Active`/`Proxied`, sets `engine_config_missing`,
    ///     and fails `fluxd reload`);
    /// (d) restoring `sing-box.json` clears the error.
    fn scenario_unconfigured_absent_vs_armed_deleted_sing_box_json(env: &Env) {
        let config_path = env.root.join("config/sing-box.json");
        let good = std::fs::read(&config_path).expect("sing-box.json");

        // (a) Reset `ever_armed` via disable, remove `sing-box.json`, enable.
        let (code, _, stderr) = env.run(&["disable"]);
        assert_eq!(code, 0, "disable: {stderr}");
        wait_status(env, Duration::from_secs(10), |s| {
            s.state == State::Disabled && !engine_running(s.engine)
        });
        std::fs::remove_file(&config_path).expect("remove sing-box.json");
        let (code, _, stderr) = env.run(&["enable"]);
        assert_eq!(code, 0, "enable without sing-box.json: {stderr}");

        wait_prop(env, "not configured");
        let unconfigured = env.status();
        assert_eq!(unconfigured.state, State::Inactive);
        assert_eq!(unconfigured.traffic, Traffic::Direct);
        assert!(!engine_running(unconfigured.engine));
        assert_eq!(unconfigured.last_error, None);
        assert!(unconfigured.ok);
        let (check_code, _, _) = env.run(&["check"]);
        assert_eq!(
            check_code, 1,
            "`fluxd check` without sing-box.json must exit 1"
        );

        // (b) Place valid `sing-box.json` -> arms and activates automatically.
        std::fs::write(&config_path, &good).expect("write sing-box.json");
        let active = wait_status(env, Duration::from_secs(15), |s| {
            s.state == State::Active && engine_running(s.engine)
        });
        assert_eq!(active.traffic, Traffic::Proxied);
        assert_eq!(active.last_error, None);
        let gen_before = active.generation;
        let pid_before = engine_pid(active.engine);
        let _ = dump_effective(env);
        assert_no_disk_effective_configs(&env.root);

        // (c) Delete `sing-box.json` while armed -> fail-closed.
        std::fs::remove_file(&config_path).expect("delete sing-box.json while armed");
        let (reload_code, _, _) = env.run(&["reload"]);
        assert_ne!(
            reload_code, 0,
            "`fluxd reload` with deleted sing-box.json must exit non-zero"
        );
        let missing = wait_status(env, Duration::from_secs(10), |s| {
            s.last_error.as_deref() == Some("engine_config_missing")
        });
        assert_eq!(missing.state, State::Active);
        assert_eq!(missing.traffic, Traffic::Proxied);
        assert_eq!(missing.generation, gen_before);
        assert_eq!(engine_pid(missing.engine), pid_before);

        // (d) Restore `sing-box.json` -> clears error.
        std::fs::write(&config_path, &good).expect("restore sing-box.json");
        let restored = wait_status(env, Duration::from_secs(10), |s| {
            s.last_error.is_none() && s.state == State::Active && engine_running(s.engine)
        });
        assert_eq!(restored.traffic, Traffic::Proxied);
        println!(
            "PASS absent sing-box.json stays Inactive/Direct pre-arm and fails closed when deleted while armed"
        );
    }

    /// Decisions 2A & 4A: multi-user bare package resolution (`FLUX_TEST_USERS=0,95`)
    /// produces exact subtracted kernel UID ranges across both users, and a
    /// missing package in blacklist mode emits `app_not_installed:<pkg>` as a
    /// warning while keeping `[RUNNING]`.
    fn scenario_multi_user_blacklist_and_missing_app_warning(env: &Env) {
        let flux_path = env.root.join("config/flux.toml");
        let prev_flux = std::fs::read(&flux_path).expect("flux.toml");

        // Whitelist with 1 bare package across users 0 and 95 -> 1 app, 4 UIDs (incl. SDK sandboxes), 4 ranges.
        let wl = env.status();
        assert_eq!(
            wl.policy.selected(),
            4,
            "bare pkg covers user 0 and user 95 (plus mirrored SDK sandboxes)"
        );
        assert_eq!(
            wl.policy.selection,
            AppSelectionSummary::Whitelist {
                matched_apps: 1,
                uid_slots: 4,
            }
        );
        assert_eq!(
            wl.policy.uid_ranges, 4,
            "four single-UID ranges across users 0 and 95 (app + SDK sandbox)"
        );
        wait_prop(env, "whitelist (1 app)");

        // Dual-user whitelist with 2 distinct bare packages -> 2 matched apps, 8 UID slots.
        std::fs::write(
            &flux_path,
            format!(
                "[apps]\nmode = 'whitelist'\nlist = ['{SELECTED_PACKAGE}', '{SECOND_PACKAGE}']\n"
            ),
        )
        .expect("write 2-app whitelist flux.toml");
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(code, 0, "2-app whitelist reload: {stdout} {stderr}");
        let wl2 = wait_status(env, Duration::from_secs(10), |response| {
            response.policy.selected() == 8
        });
        assert_eq!(
            wl2.policy.selection,
            AppSelectionSummary::Whitelist {
                matched_apps: 2,
                uid_slots: 8,
            }
        );
        let wl2_prop = wait_prop(env, "whitelist (2 apps)");
        assert!(
            !wl2_prop.contains("8 apps"),
            "dual-user whitelist must report 2 matched apps, not 8 UID slots: {wl2_prop}"
        );

        // Blacklist excluding SELECTED_PACKAGE plus a non-existent package.
        std::fs::write(
            &flux_path,
            format!(
                "[apps]\nmode = 'blacklist'\nlist = ['{SELECTED_PACKAGE}', 'com.example.not_installed']\n\
                 [log]\nlevel = 'info'\n"
            ),
        )
        .expect("write blacklist flux.toml");
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(code, 0, "blacklist reload: {stdout} {stderr}");

        let bl = wait_status(env, Duration::from_secs(10), |response| {
            response.policy.uid_ranges == 6
        });
        assert_eq!(bl.state, State::Active);
        assert_eq!(
            bl.policy.selected(),
            39_996,
            "(20000 - 2) * 2 active users (incl. SDK sandboxes)"
        );
        assert_eq!(
            bl.policy.selection,
            AppSelectionSummary::Blacklist {
                excluded_apps: 1,
                uid_slots: 39_996,
            }
        );
        assert_eq!(bl.last_error, None);
        assert!(
            bl.warnings
                .iter()
                .any(|w| w.starts_with("app_not_installed:com.example.not_installed")),
            "missing package in blacklist must warn: {:?}",
            bl.warnings
        );
        let bl_prop = wait_prop(env, "blacklist (1 excluded)");
        assert!(
            !bl_prop.contains("39996"),
            "blacklist module.prop must report excluded count, not 39996 UID slots: {bl_prop}"
        );

        // Blacklist with empty exclusion list -> all apps across both active users.
        std::fs::write(
            &flux_path,
            "[apps]\nmode = 'blacklist'\nlist = []\n[log]\nlevel = 'info'\n",
        )
        .expect("write all-apps blacklist flux.toml");
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(code, 0, "all-apps blacklist reload: {stdout} {stderr}");
        let bl_all = wait_status(env, Duration::from_secs(10), |response| {
            response.policy.selected() == 40_000
        });
        assert_eq!(
            bl_all.policy.selection,
            AppSelectionSummary::Blacklist {
                excluded_apps: 0,
                uid_slots: 40_000,
            }
        );
        wait_prop(env, "blacklist (all apps)");

        std::fs::write(&flux_path, prev_flux).expect("restore flux.toml");
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(code, 0, "restore reload: {stdout} {stderr}");
        println!(
            "PASS multi-user whitelist/blacklist app counts (2 apps vs 8 UIDs, 1 excluded vs 39996 UIDs, all apps)"
        );
    }

    fn scenario_reload_hot_switch(env: &Env) {
        let before = env.status();
        let old_generation = before.generation;
        let old_pid = engine_pid(before.engine);

        // An unchanged config must not rotate: restarting the engine
        // for identical bytes would drop live connections to prove nothing.
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(code, 0, "reload failed: {stdout} {stderr}");
        let unchanged = env.status();
        assert!(engine_running(unchanged.engine), "engine survives a reload");
        assert_eq!(
            unchanged.generation, old_generation,
            "an unchanged template must not rotate"
        );
        assert_eq!(
            engine_pid(unchanged.engine),
            old_pid,
            "nor restart the engine"
        );

        // A config that does generate different bytes must rotate.
        std::fs::write(
            env.root.join("config/sing-box.json"),
            serde_json::json!({
                "outbounds": [ { "type": "direct", "tag": CONFIG_SENTINEL } ],
                "log": { "level": "debug" }
            })
            .to_string(),
        )
        .expect("sing-box.json");

        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(code, 0, "reload failed: {stdout} {stderr}");
        let response = env.status();
        assert!(engine_running(response.engine), "engine survives a reload");
        assert!(
            response.generation > old_generation,
            "changed content must advance the generation ({} -> {})",
            old_generation,
            response.generation
        );
        assert_ne!(
            engine_pid(response.engine),
            old_pid,
            "a fresh engine process"
        );
        assert_eq!(engine_sockets_verified(response.engine), 4);
        assert_no_disk_effective_configs(&env.root);
        println!(
            "PASS reload hot switch (generation {} -> {}, pid {:?} -> {:?})",
            old_generation,
            response.generation,
            old_pid,
            engine_pid(response.engine)
        );
    }

    fn scenario_engine_crash_backoff(env: &Env) {
        let mut previous = env.status();
        for expected_backoff in [1, 2] {
            let pid = engine_pid(previous.engine).expect("promoted engine pid");
            let generation = previous.generation;
            // SAFETY: `pid` is the exact supervised fake-engine child reported
            // by this test daemon. The daemon remains alive and reaps it via
            // pidfd; no process-name or recycled-pid lookup is involved.
            assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGKILL) }, 0);

            let inactive = wait_status(env, Duration::from_secs(2), |response| {
                !engine_running(response.engine)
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
            let line = wait_prop(env, "[ERROR] held · engine exited (apps offline)");
            assert!(
                line.ends_with("(apps offline)"),
                "runtime C15 failure must say selected apps are offline: {line}"
            );

            previous = wait_status(env, Duration::from_secs(10), |response| {
                engine_running(response.engine) && response.generation > generation
            });
            assert_ne!(engine_pid(previous.engine), Some(pid));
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
        let old_engine_pid = engine_pid(before.engine).expect("promoted engine pid");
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
                                && engine_running(response.engine)
                                && engine_pid(response.engine)
                                    .is_some_and(|pid| pid != old_engine_pid)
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
        assert_ne!(engine_pid(recovered.engine), Some(old_engine_pid));
        println!(
            "PASS reactor SIGKILL recovery (reactor {old_reactor_pid} -> {new_reactor_pid}, engine {old_engine_pid} -> {:?})",
            engine_pid(recovered.engine)
        );
    }

    fn scenario_policy_domain_hot_reload(env: &Env) {
        let before = env.status();
        let generation = before.generation;
        let pid = engine_pid(before.engine);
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
        assert_eq!(
            engine_pid(updated.engine),
            pid,
            "policy must preserve engine pid"
        );
        assert_eq!(updated.policy.selected(), 0);
        assert_eq!(
            updated.traffic,
            Traffic::Direct,
            "empty [apps] whitelist must report Traffic::Direct"
        );
        wait_prop(env, "\\n🥱 [IDLE] direct · no apps selected");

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
        assert_eq!(engine_pid(rejected.engine), pid);

        std::fs::write(
            env.root.join("config/sing-box.json"),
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
            engine_running(response.engine)
                && response.generation > generation
                && response.last_error.as_deref() == Some("flux_config_invalid")
        });
        assert_ne!(
            engine_pid(engine_updated.engine),
            pid,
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
            engine_pid(repaired.engine),
            engine_pid(engine_updated.engine),
            "policy repair must not restart engine"
        );
        println!(
            "PASS policy and engine transaction domains remain independent (generation {})",
            repaired.generation
        );
    }

    fn scenario_queued_reload_waits_for_convergence(env: &Env) {
        struct GateGuard(PathBuf);
        impl Drop for GateGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        let before = env.status();
        let gate_path = env.root.join("ready.gate");
        std::fs::write(&gate_path, b"hold").expect("create ready gate");
        let gate_guard = GateGuard(gate_path.clone());
        let log_path = env.root.join("run/fluxd.log");
        let log_offset = std::fs::metadata(&log_path).map_or(0, |m| m.len() as usize);

        // The config must actually differ, or reload skips the rotation and
        // there is no switch window for this scenario to observe.
        std::fs::write(
            env.root.join("config/sing-box.json"),
            serde_json::json!({
                "outbounds": [ { "type": "direct", "tag": CONFIG_SENTINEL } ],
                "log": { "level": "info" }
            })
            .to_string(),
        )
        .expect("sing-box.json");

        let mut first = env.command(&["reload"]).spawn().expect("first reload");

        // The fake engine parks on `ready.gate` before binding listeners.
        // Seeing no promoted engine proves the first transaction is in its
        // inactive switch window deterministically.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if !engine_running(env.status().engine) {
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
            env.root.join("config/sing-box.json"),
            serde_json::json!({
                "outbounds": [ { "type": "direct", "tag": CONFIG_SENTINEL } ],
                "log": { "level": "warn" }
            })
            .to_string(),
        )
        .expect("sing-box.json");

        let second = env.command(&["reload"]).spawn().expect("queued reload");

        // Wait until the daemon logs that the second reload queued behind the
        // in-flight transaction, then release the gate so both converge.
        let queue_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let log_text = std::fs::read_to_string(&log_path).unwrap_or_default();
            let tail = log_text.get(log_offset..).unwrap_or(log_text.as_str());
            if tail.contains("reload: engine transaction already in progress; queued") {
                break;
            }
            assert!(
                Instant::now() < queue_deadline,
                "second reload never queued behind first transaction"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(gate_guard);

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
        assert!(
            engine_running(after.engine),
            "queued convergence must be terminal"
        );
        assert!(
            after.generation >= before.generation + 2,
            "queued client returned before its generation converged ({} -> {})",
            before.generation,
            after.generation
        );
        assert_no_disk_effective_configs(&env.root);
        println!(
            "PASS overlapping reloads converged through generation {}",
            after.generation
        );
    }

    fn scenario_at_file_inotify_reload(env: &Env) {
        let config_dir = env.root.join("config");
        let main_path = config_dir.join("flux.toml");
        let apps_file = config_dir.join("apps.txt");
        let cidrs_file = config_dir.join("cidrs.txt");
        let previous = std::fs::read(&main_path).unwrap();

        std::fs::write(&apps_file, "# empty whitelist\n").unwrap();
        std::fs::write(&cidrs_file, "# empty cidr list\n").unwrap();
        std::fs::write(
            &main_path,
            "[apps]\nmode = 'whitelist'\nlist = ['@apps.txt']\n\
             [cidr]\nmode = 'blacklist'\nlist = ['@cidrs.txt']\n",
        )
        .unwrap();
        let _ = env.run(&["reload"]);
        let initial = wait_status(env, Duration::from_secs(10), |s| {
            s.state == State::Active && s.policy.selected() == 0 && engine_running(s.engine)
        });
        let base_cidrs_v4 = initial.policy.cidrs_v4;
        let gen_before = initial.generation;

        // Edit @apps.txt and @cidrs.txt directly WITHOUT touching flux.toml or calling reload.
        std::fs::write(&apps_file, format!("{SELECTED_PACKAGE}\n")).unwrap();
        wait_status(env, Duration::from_secs(10), |s| s.policy.selected() == 4);

        std::fs::write(&cidrs_file, "203.0.113.0/24\n").unwrap();
        let after_cidr = wait_status(env, Duration::from_secs(10), |s| {
            s.policy.cidrs_v4 == base_cidrs_v4 + 1 && s.last_error.is_none()
        });
        assert_eq!(
            after_cidr.generation, gen_before,
            "policy-only @file edits must not rotate the engine generation"
        );

        std::fs::write(&main_path, previous).unwrap();
        let _ = std::fs::remove_file(&apps_file);
        let _ = std::fs::remove_file(&cidrs_file);
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(
            code, 0,
            "restore reload after @file test: {stdout} {stderr}"
        );
        println!("PASS editing @apps.txt and @cidrs.txt directly triggers live inotify reload");
    }

    fn scenario_ui_url_and_open_ui(env: &Env) {
        // Default live sing-box.json has no clash_api -> exit 3 on both subcommands.
        for sub in ["ui-url", "open-ui"] {
            let (code, stdout, stderr) = env.run(&[sub]);
            assert_eq!(
                code, 3,
                "`fluxd {sub}` without clash_api must exit 3: stdout={stdout} stderr={stderr}"
            );
            assert!(
                stderr.contains("no Clash control panel configured"),
                "`fluxd {sub}` stderr: {stderr}"
            );
        }

        // Exercise remaining exit codes & IPv6 percent-encoding against an isolated
        // layout root so the live daemon's inotify watcher is not disturbed.
        let ui_root = env.root.join("ui-fixture");
        let ui_cfg = ui_root.join("config");
        std::fs::create_dir_all(&ui_cfg).expect("create ui-fixture/config");
        for dir in [&ui_root, &ui_cfg] {
            std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .expect("chmod ui-fixture");
        }
        let tpl = ui_cfg.join("sing-box.json");
        let run_ui = |args: &[&str]| -> (i32, String, String) {
            let out = Command::new(FLUXD)
                .args(args)
                .env("FLUX_RUNTIME_ROOT", &ui_root)
                .env("FLUX_MODULE_DIR", &ui_root)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .expect("spawn fluxd ui");
            (
                out.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        };

        // Exit 4: invalid external_controller.
        std::fs::write(
            &tpl,
            r#"{"experimental":{"clash_api":{"external_controller":"not-a-host-port"}}}"#,
        )
        .unwrap();
        let (code, _, stderr) = run_ui(&["ui-url"]);
        assert_eq!(code, 4, "invalid controller must exit 4: {stderr}");
        assert!(stderr.contains("invalid external_controller"), "{stderr}");
        assert!(
            !stderr.contains("not-a-host-port"),
            "exit 4 stderr must not echo raw controller: {stderr}"
        );

        // Exit 5: controller present, external_ui absent.
        std::fs::write(
            &tpl,
            r#"{"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090"}}}"#,
        )
        .unwrap();
        let (code, _, stderr) = run_ui(&["ui-url"]);
        assert_eq!(code, 5, "missing external_ui must exit 5: {stderr}");
        assert!(stderr.contains("no external_ui configured"), "{stderr}");
        assert!(
            !stderr.contains("127.0.0.1:9090"),
            "exit 5 stderr must not echo raw controller: {stderr}"
        );

        // Exit 0: `:9090` wildcard maps to 127.0.0.1, warns on non-loopback, and
        // both `ui-url` and `open-ui` omit the Clash secret.
        const UI_SECRET: &str = "ui-secret-canary-8891";
        std::fs::write(
            &tpl,
            serde_json::json!({
                "experimental": {
                    "clash_api": {
                        "external_controller": ":9090",
                        "external_ui": "ui",
                        "secret": UI_SECRET
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        let (code, stdout, stderr) = run_ui(&["ui-url"]);
        assert_eq!(code, 0, "wildcard controller must exit 0: {stderr}");
        assert!(
            stderr.contains("non-loopback"),
            "wildcard controller must warn about non-loopback binding: {stderr}"
        );
        assert_eq!(
            stdout.trim(),
            "http://127.0.0.1:9090/ui/#/setup?hostname=127.0.0.1&port=9090"
        );
        assert!(!stdout.contains(UI_SECRET) && !stderr.contains(UI_SECRET));
        let (_, open_stdout, open_stderr) = run_ui(&["open-ui"]);
        assert!(
            !open_stdout.contains(UI_SECRET) && !open_stderr.contains(UI_SECRET),
            "`fluxd open-ui` must never leak the Clash secret on stdout/stderr"
        );

        // Exit 0 on IPv6 `[::1]:9090`: bracketed authority + `hostname=%3A%3A1`, no warning.
        std::fs::write(
            &tpl,
            r#"{"experimental":{"clash_api":{"external_controller":"[::1]:9090","external_ui":"ui","secret":"v6-sec"}}}"#,
        )
        .unwrap();
        let (code, stdout, stderr) = run_ui(&["ui-url"]);
        assert_eq!(code, 0, "IPv6 controller must exit 0: {stderr}");
        assert!(
            stderr.is_empty(),
            "loopback controller must not warn: {stderr}"
        );
        assert_eq!(
            stdout.trim(),
            "http://[::1]:9090/ui/#/setup?hostname=%3A%3A1&port=9090"
        );

        // Live daemon `Response.ui_available` tracks loopback `clash_api` on committed config.
        let saved_live_cfg = std::fs::read_to_string(env.root.join("config/sing-box.json"))
            .expect("read live sing-box.json");
        assert!(
            !env.status().ui_available,
            "ui_available must be false when clash_api is unconfigured"
        );
        std::fs::write(
            env.root.join("config/sing-box.json"),
            serde_json::json!({
                "experimental": {
                    "clash_api": { "external_controller": "127.0.0.1:9090" }
                },
                "outbounds": [ { "type": "direct", "tag": CONFIG_SENTINEL } ]
            })
            .to_string(),
        )
        .unwrap();
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(code, 0, "reload with loopback clash_api: {stdout} {stderr}");
        assert!(
            env.status().ui_available,
            "ui_available must be true when engine is running with loopback clash_api"
        );
        std::fs::write(
            env.root.join("config/sing-box.json"),
            serde_json::json!({
                "experimental": {
                    "clash_api": { "external_controller": ":9090" }
                },
                "outbounds": [ { "type": "direct", "tag": CONFIG_SENTINEL } ]
            })
            .to_string(),
        )
        .unwrap();
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(code, 0, "reload with wildcard clash_api: {stdout} {stderr}");
        assert!(
            !env.status().ui_available,
            "ui_available must be false for non-loopback clash_api controller"
        );
        std::fs::write(env.root.join("config/sing-box.json"), &saved_live_cfg).unwrap();
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(code, 0, "restore baseline sing-box.json: {stdout} {stderr}");
        assert!(!env.status().ui_available);

        // `fluxd check --root <dir> --sing-box <path>` validates an explicit
        // candidate through the single memfd check pipeline without touching
        // `config/sing-box.json`.
        let check_root = env.root.join("check-override-fixture");
        let check_cfg = check_root.join("config");
        std::fs::create_dir_all(&check_cfg).expect("create check-override-fixture/config");
        for dir in [&check_root, &check_cfg] {
            std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .expect("chmod check-override-fixture");
        }
        std::fs::write(
            check_cfg.join("flux.toml"),
            "[apps]\nmode = 'whitelist'\nlist = []\n",
        )
        .unwrap();
        let staged_good = check_root.join("staged-good.json");
        std::fs::write(
            &staged_good,
            r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#,
        )
        .unwrap();
        let (code, stdout, stderr) = env.run(&[
            "check",
            "--root",
            check_root.to_str().expect("utf-8 root"),
            "--sing-box",
            staged_good.to_str().expect("utf-8 staged_good"),
        ]);
        assert_eq!(
            code, 0,
            "`fluxd check --root --sing-box` must accept valid candidate even when config/sing-box.json is absent: stdout={stdout} stderr={stderr}"
        );
        let staged_bad = check_root.join("staged-bad.json");
        std::fs::write(
            &staged_bad,
            r#"{"inbounds":[{"type":"tproxy","tag":"user"}],"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#,
        )
        .unwrap();
        let (code, stdout, stderr) = env.run(&[
            "check",
            "--root",
            check_root.to_str().expect("utf-8 root"),
            "--sing-box",
            staged_bad.to_str().expect("utf-8 staged_bad"),
        ]);
        assert_ne!(
            code, 0,
            "`fluxd check --root --sing-box` must reject candidate containing top-level inbounds: stdout={stdout} stderr={stderr}"
        );
        assert!(
            !check_cfg.join("sing-box.json").exists(),
            "`fluxd check --sing-box` must never create config/sing-box.json"
        );
        let _ = std::fs::remove_dir_all(&check_root);

        let _ = std::fs::remove_dir_all(&ui_root);
        println!("PASS fluxd ui-url, open-ui, Response.ui_available & check --root --sing-box");
    }

    fn scenario_post_commit_rollback_and_backoff_recovery(env: &Env) {
        let saved_flux =
            std::fs::read_to_string(env.root.join("config/flux.toml")).expect("read flux.toml");
        let saved_cfg = std::fs::read_to_string(env.root.join("config/sing-box.json"))
            .expect("read baseline sing-box.json");
        let fail_once = env.root.join("fail.once");
        let crash_now = env.root.join("crash.now");
        let _ = std::fs::remove_file(&fail_once);
        let _ = std::fs::remove_file(&crash_now);

        std::fs::write(
            env.root.join("config/flux.toml"),
            format!("[apps]\nmode = \"whitelist\"\nlist = [\"{SELECTED_PACKAGE}\"]\n"),
        )
        .unwrap();
        // Commit U1 with loopback clash_api (`ui_available == true`).
        let u1_cfg = serde_json::json!({
            "experimental": {
                "clash_api": { "external_controller": "127.0.0.1:9090" }
            },
            "outbounds": [ { "type": "direct", "tag": "rollback-u1" } ]
        })
        .to_string();
        std::fs::write(env.root.join("config/sing-box.json"), &u1_cfg).unwrap();
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(code, 0, "commit U1 failed: {stdout} {stderr}");
        let u1 = env.status();
        assert_eq!(u1.state, State::Active);
        assert_eq!(u1.traffic, Traffic::Proxied);
        assert!(u1.ui_available, "U1 must report ui_available=true");

        // Commit U2 without clash_api (`ui_available == false`), then crash U2
        // within <3s of commit while injecting a transient exit on U1's first
        // rollback attempt so backoff must retry U1 (never broken U2).
        let u2_cfg = serde_json::json!({
            "outbounds": [ { "type": "direct", "tag": "rollback-u2" } ]
        })
        .to_string();
        std::fs::write(env.root.join("config/sing-box.json"), &u2_cfg).unwrap();
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(code, 0, "commit U2 failed: {stdout} {stderr}");
        let u2 = env.status();
        assert_eq!(u2.state, State::Active);
        assert!(u2.generation > u1.generation);
        assert!(!u2.ui_available, "U2 must report ui_available=false");

        // Create `fail.once` BEFORE `crash.now` so U1's immediate rollback
        // attempt consumes `fail.once` deterministically.
        std::fs::write(&fail_once, b"1").expect("arm fail.once");
        std::fs::write(&crash_now, b"1").expect("arm crash.now");

        let recovered = wait_status(env, Duration::from_secs(10), |response| {
            response.state == State::Active
                && engine_running(response.engine)
                && response.generation > u2.generation
                && response.ui_available
        });
        assert_eq!(recovered.traffic, Traffic::Proxied);
        assert_eq!(recovered.backoff_seconds, 0);
        assert_eq!(
            recovered.last_error.as_deref(),
            Some("engine_exited:code=11"),
            "post-start rollback + backoff recovery must preserve U2's crash error: {recovered:?}"
        );
        assert!(!crash_now.exists(), "U2 must have consumed crash.now");
        assert!(
            !fail_once.exists(),
            "U1's first rollback attempt must have consumed fail.once before backoff retried U1"
        );

        // Restore baseline configs for subsequent scenarios.
        std::fs::write(env.root.join("config/flux.toml"), &saved_flux).unwrap();
        std::fs::write(env.root.join("config/sing-box.json"), &saved_cfg).unwrap();
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(
            code, 0,
            "restore baseline after rollback: {stdout} {stderr}"
        );
        println!(
            "PASS post-commit <3s rollback + transient U1 backoff recovery (gen {} -> {}, ui_available restored)",
            u2.generation, recovered.generation
        );
    }

    fn scenario_wedged_reactor_active_escape(env: &Env, daemon: &mut Child) {
        let saved_flux =
            std::fs::read_to_string(env.root.join("config/flux.toml")).expect("read flux.toml");
        std::fs::write(
            env.root.join("config/flux.toml"),
            format!("[apps]\nmode = \"whitelist\"\nlist = [\"{SELECTED_PACKAGE}\"]\n"),
        )
        .unwrap();
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(
            code, 0,
            "select app before wedged escape: {stdout} {stderr}"
        );
        let before = env.status();
        assert_eq!(before.state, State::Active);
        assert_eq!(before.traffic, Traffic::Proxied);
        let wedged_reactor_pid = reactor_pid(env);
        let old_engine_pid = engine_pid(before.engine).expect("active engine pid");

        // Freeze the reactor with SIGSTOP so `control.sock` accepts into the
        // kernel backlog but never replies, while `daemon.lock` remains held.
        // SAFETY: `wedged_reactor_pid` is the live reactor holding this test's lock.
        let rc = unsafe { libc::kill(wedged_reactor_pid as i32, libc::SIGSTOP) };
        assert_eq!(rc, 0, "SIGSTOP reactor");

        let out = env
            .command(&["disable"])
            .env("FLUX_TEST_CONTROL_TIMEOUT_MS", "300")
            .output()
            .expect("spawn fluxd disable");
        let code = out.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            code, 0,
            "`fluxd disable` must actively escape a SIGSTOPped reactor: stdout={stdout} stderr={stderr}"
        );
        assert!(
            env.root.join("disable").exists(),
            "disable switch file must be persisted"
        );

        // Verify the wedged reactor's engine child died via PR_SET_PDEATHSIG(SIGKILL).
        let kill_deadline = Instant::now() + Duration::from_secs(3);
        loop {
            // SAFETY: probing liveness of the exact previous fake-engine pid.
            let rc = unsafe { libc::kill(old_engine_pid as libc::pid_t, 0) };
            if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                break;
            }
            assert!(
                Instant::now() < kill_deadline,
                "previous engine pid {old_engine_pid} survived wedged reactor termination"
            );
            std::thread::sleep(Duration::from_millis(25));
        }

        assert!(
            daemon.try_wait().expect("poll supervisor").is_none(),
            "supervisor must stay alive to respawn a healthy Disabled reactor"
        );

        // Wait for supervisor to respawn a healthy Disabled/Direct reactor.
        let deadline = Instant::now() + Duration::from_secs(6);
        let recovered = loop {
            let (sc, so, _) = env.run(&["status", "--json"]);
            if sc == 0 {
                if let Ok(resp) = serde_json::from_str::<Response>(so.trim()) {
                    if let Some(new_pid) = try_reactor_pid(env) {
                        if new_pid != wedged_reactor_pid
                            && resp.state == State::Disabled
                            && resp.traffic == Traffic::Direct
                            && !engine_running(resp.engine)
                        {
                            break resp;
                        }
                    }
                }
            }
            assert!(
                Instant::now() < deadline,
                "supervisor did not respawn a Disabled/Direct reactor after wedged escape"
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(recovered.state, State::Disabled);
        assert_eq!(recovered.traffic, Traffic::Direct);

        // Re-enable cleanly so subsequent scenarios see an Active daemon.
        let (code, stdout, stderr) = env.run(&["enable"]);
        assert_eq!(code, 0, "re-enable after wedged escape: {stdout} {stderr}");
        let active = wait_status(env, Duration::from_secs(10), |response| {
            response.state == State::Active && engine_running(response.engine)
        });
        assert_eq!(active.traffic, Traffic::Proxied);
        std::fs::write(env.root.join("config/flux.toml"), &saved_flux).unwrap();
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(
            code, 0,
            "restore baseline flux.toml after wedged escape: {stdout} {stderr}"
        );
        println!(
            "PASS wedged-reactor (SIGSTOP) active escape via `fluxd disable` (killed {wedged_reactor_pid}, respawned Disabled/Direct)"
        );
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
            "logcat MUST NOT be included by default (docs/spec/interaction.md)"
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
        assert!(stdout.contains("stopped"), "{stdout}");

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
        assert_no_disk_effective_configs(root);
        assert!(
            !root.join("disable").exists(),
            "clean `fluxd stop` must not create a disable file"
        );
        let prop = std::fs::read_to_string(root.join("module.prop")).expect("read module.prop");
        let desc = prop
            .lines()
            .find(|line| line.starts_with("description="))
            .expect("module.prop description=");
        assert!(
            desc.contains("\\n😴 [STOPPED] direct · daemon stopped")
                && !desc.contains("module disabled"),
            "clean `fluxd stop` without disable file must write STOPPED suffix: {desc}"
        );

        // Idempotent stop; readable status refusal.
        let (code, stdout, _) = env.run(&["stop"]);
        assert_eq!(code, 0, "stop is idempotent");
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

    fn dump_effective(env: &Env) -> serde_json::Value {
        let (code, stdout, stderr) = env.run(&["check", "--dump"]);
        assert_eq!(code, 0, "check --dump failed: stderr={stderr}");
        assert!(
            stderr.contains("check: ok"),
            "check --dump must write diagnostics to stderr: {stderr}"
        );
        serde_json::from_str(&stdout).expect("check --dump stdout must be valid JSON")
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
                    prop.starts_with("id=flux-rs\nname=Flux-rs\n"),
                    "every other key is left alone: {prop}"
                );
                assert!(
                    line.contains("\\n") && !line.contains('\r'),
                    "module.prop description= must use `\\n` separator on one physical line: {line}"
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
}
