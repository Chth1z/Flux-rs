# Control Plane and Configuration

> **Normative specification.** The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHOULD`, and `MAY` in this document are to be interpreted as described in RFC 2119. If the implementation disagrees with this document, the implementation is wrong. Sibling specifications: [contract.md](contract.md), [dataplane.md](dataplane.md), [engine.md](engine.md), [interaction.md](interaction.md), and [failures.md](failures.md).

## Lifecycle State Machine

The external wire contract exposes exactly three top-level states (`Disabled`, `Inactive`, `Active`) and three `traffic` values (`proxied`, `held`, `direct`). A rejected hot-reload candidate MUST NOT introduce a fourth state; `fluxd` stays `Active` on the committed generation and attaches `last_error`.

Internally, the reactor separates desired mode, lifecycle phase, engine supervision, and shutdown drain:

- **`DesiredMode`** (strict precedence `Shutdown > Disabled > SsidPaused > Run`): `Shutdown`, `Disabled`, `SsidPaused`, `Run`. `withdraws_policy()` is `true` if and only if the mode is `Shutdown`, `Disabled`, or `SsidPaused`.
- **`EngineState`** (7 variants): `Idle`, `Running`, `Checking` (retaining optional `active`, `active_lost`, and `active_term_sent_at` so concurrent `SIGTERM` cancellation keeps total stop wait within `5 s`), `AwaitingArm`, `Stopping`, `Starting`, `AwaitingRegister`.
- **`ShutdownPhase`** (`Running` | `Draining { deadline }`): initialized with `SHUTDOWN_DRAIN_BUDGET = 6 s`. Calling `begin()` while already `Draining` MUST NOT extend the active deadline. Shutdown completes with exit `0` only when the engine is idle, no withdrawal is pending, and pending control replies have flushed. If the deadline expires with incomplete teardown or drain, the reactor MUST exit `SHUTDOWN_INCOMPLETE_EXIT_CODE = 4`.

Internal `Phase` (7 variants) projects onto the external wire contract as follows:

| Internal `Phase` | Wire `state` | `DisplayKind` | `engine.running` | Policy May Be In Force |
| --- | --- | --- | --- | --- |
| `Disabled` | `Disabled` | `Disabled` | `false` | No |
| `Shutdown` | `Inactive` | `Stopped` | `false` | No |
| `Stopping` | `Inactive` | `Stopping` | `false` | Only while withdrawal is pending |
| `Paused` | `Inactive` | `Paused` | `false` | No |
| `Inactive` | `Inactive` | `Starting` / `Failed` | `false` | Yes |
| `Activating` | `Inactive` | `Starting` / `Failed` | `false` | Yes |
| `Active` | `Active` | `Running` | `true` | Yes |

In `Active`, `traffic` is `proxied`; in `Disabled`, `Shutdown`, and `Paused`, `traffic` is `direct`; in `Inactive`, `Activating`, and `Stopping`, `traffic` is `held` while kernel policy is in force and `direct` otherwise.

On a cold start where `!ever_armed && !has_child`, an absent `config/sing-box.json` (`engine_config_missing`) places the reactor in `unconfigured_idle`: top-level `Inactive`, `traffic = direct`, `last_error = null`, no kernel policy, and `cancel_backoff()`. Once `ever_armed` is `true` or an engine child exists, absence or deletion of `sing-box.json` MUST fail closed, retaining committed policy and generation and recording `engine_config_missing`.

Three lifecycle invariants MUST hold at all times:

1. **Exclusive withdrawal:** Only `disable` (present or unreadable), `stop`/`SIGTERM`/`SIGINT`, and `[ssid]` pause MAY withdraw kernel policy. Only confirmed clean teardown resets `ever_armed` to `false`.
2. **Policy-in-force scope:** Kernel policy MAY be in force only during `Inactive`, `Activating`, `Active`, and `Stopping` (while withdrawal is still pending).
3. **Network neutrality:** Network change events reconcile policy and uplinks; they are not lifecycle events and MUST NOT withdraw policy or alter `DesiredMode::Run`.

| Event | Effect |
| --- | --- |
| `disable` appears or becomes unreadable | `DesiredMode::Disabled`; enter `Stopping`, withdraw policy, stop engine, close `nl80211`, finish in `Disabled`. |
| `disable` removed | Re-read authority files and converge toward `Run` (or `SsidPaused` if `[ssid]` matches). |
| `stop` / `SIGTERM` / `SIGINT` | Enter `ShutdownPhase::Draining` (`6 s`, non-extending); withdraw policy, stop engine, cancel backoff, exit `0` or `4`. |
| `[ssid]` pause verdict | `DesiredMode::SsidPaused`; withdraw policy, stop engine, enter `Paused` (wire `Inactive` / `direct`). |
| Valid candidate edit while `Active` | Run `sing-box check`; keep committed policy/generation until commit; switch atomically (see [engine.md](engine.md)). |
| Invalid candidate edit while `Active` | Keep committed policy/generation; attach error; remain `Active`. |
| Engine child exits unexpectedly | Policy stays in force (`held`); restart on crash backoff (`1/2/4/8/30 s`). |

## State Ownership and Two Transaction Domains

Each piece of state has a single authoritative writer:

| State | Single Writer |
| --- | --- |
| `/data/adb/modules/flux-rs/disable` | Root manager toggle, `fluxd enable`, `fluxd disable`. |
| `config/flux.toml`, `config/*.txt`, `config/sing-box.json` | User (read-only to `fluxd`). |
| Kernel FIB rules, routes, BPF anchor, `SOCKMAP` | `fluxd` dataplane module (tagged `RTPROT_FLUX = 202`). |
| Engine child lifecycle (`EngineState`) | `EngineSupervisor`. |
| `nl80211` transport and pause verdict | `SsidMonitor`. |
| `DesiredMode`, `Phase`, `ShutdownPhase`, timers, `unconfigured_idle` | `Reactor`. |
| `module.prop` `description` | `fluxd` (output-only, atomic rename, deduplicated). |

Policy (`flux.toml` + `@file` lists + `packages.list`) and engine (`sing-box.json` + injected effective JSON) form two independent transaction domains with no distributed transaction between them. A `PolicyEpoch` update touches neither the BPF anchor nor the engine generation. (As the sole cold-start coupling, `fakeip_bypass_overlap` with no committed engine suppresses the candidate policy; see [engine.md](engine.md).)

Every kernel `PolicyEpoch` transition MUST execute in `SHRINK -> CHANGE -> GROW` order (detailed rule priorities live in [dataplane.md](dataplane.md)):

1. **`SHRINK` rules** (teardown order: `8990 -> 8992..8995 -> 8991 -> 8996`).
2. **`CHANGE` tables:** inserts longest-prefix first (`throw`, `local`, `floor`); deletes shortest-prefix first (`floor`, `local`, `throw`).
3. **`GROW` rules:** `8996` (`nop`) `-> 8991` (`goto 8996`) `-> 8992..8995 -> 8990` (`uidrange goto 8992`), then delete stale `RTPROT_FLUX = 202` rules.

No intermediate write may expose a selected flow to a third outcome outside the old or new epoch. A failed capture-route write MUST NOT abort the sequence so the underlying `floor` route and selecting rules still land.

## Reactor Event Loop and Timers

The reactor runs on a single thread over one `epoll` instance using contiguous stable tokens (never raw fd numbers). It MUST NOT perform periodic polling, busy loops, BPF timers, heartbeats, or lockout after repeated failures, and MUST NOT block on `wait()` or unbounded netlink `recv()`.

Monitored descriptors:

- **`rtnetlink`:** Subscribed to `RTNLGRP_LINK`, `IPV4_IFADDR`, `IPV6_IFADDR`, `IPV4_ROUTE`, `IPV6_ROUTE`, `IPV4_RULE`, and `IPV6_RULE` before the initial dump. Treated strictly as triggers (not values), NOT debounced; the entire queue is drained per wakeup, and self-generated echoes trigger an idempotent reconcile.
- **`inotify`:** Watches the module directory and its parent, `config/` and its files, the `packages.list` inode directly (watching `/data/system` only while absent), `/data/user_de/`, and the `settings_global.xml` parent if present. `MOVE_SELF`, `DELETE_SELF`, and `IGNORED` rebuild watches; queue overflow rereads all watched inputs.
- **`pidfd` and child pipes:** Exit notifications and non-blocking merged stdout/stderr pipes for the active engine, transitioning engine, and `sing-box check`.
- **`signalfd`:** Receives `SIGTERM`, `SIGINT` (shutdown), and `SIGHUP` (reload).
- **`control.sock`:** Listener and active peer connections.
- **`nl80211`:** Generic netlink `mlme` socket, opened only while `[ssid]` is non-empty and Flux is enabled.

All timers are one-shot `timerfd` descriptors:

| Timer / Constant | Duration | Semantics |
| --- | --- | --- |
| `DEBOUNCE` | `1500 ms` | Trailing debounce for config, package-database, and Wi-Fi churn. |
| `DEBOUNCE_MAX_WAIT` | `3 s` | Hard ceiling from `debounce_first_armed` (reset on drain) against sustained churn. |
| `WITHDRAW_RETRY_DELAY` | `250 ms` | Dedicated `withdraw_timer`, isolated from `DEBOUNCE`; MUST NOT withdraw while in `DesiredMode::Run`. |
| `SSID_RETRY_DELAY` | `5 s` | Delayed retry after transient `nl80211` read or dump failure. |
| `BACKOFF_STEPS` | `1, 2, 4, 8, 30 s` | Crash-restart backoff for both engine and reactor; resets after `BACKOFF_RESET_AFTER = 60 s` uptime. |
| `SHUTDOWN_DRAIN_BUDGET` | `6 s` | Non-extending drain ceiling for `ShutdownPhase::Draining`. |

## Process Supervision

`fluxd daemon` runs as two processes: a process-only supervisor and a supervised reactor (`FLUX_SUPERVISOR=<pid>`). The reactor closes inherited descriptors `>= 3` via `SYS_close_range(3, u32::MAX, 0)`, sets `prctl(PR_SET_NAME, "fluxd")`, and MUST NOT set `PR_SET_PDEATHSIG` so a working reactor survives supervisor death.

On startup, the supervisor MUST call `SYS_close_range(3, u32::MAX, 0)` to close inherited descriptors, prepare the state root, acquire `run/supervisor.lock` (`flock(LOCK_EX | LOCK_NB)`) for its entire lifetime (including backoff intervals), and truncate `run/service.log` if it is a regular root-owned file larger than `64 KiB` (opened with `O_NOFOLLOW`). On lock contention, it reads `run/daemon.lock` read-only for diagnostics and exits `3` (`LOCK_HELD_EXIT_CODE`).

The supervisor MUST NOT lock `daemon.lock` or open `control.sock`, netlink, BPF, or any configuration/state file. To survive in-place binary replacement during upgrades without `ENOENT`, it opens `/proc/self/exe` (`O_RDONLY | O_CLOEXEC`) at startup. Before executing the reactor in the forked child (using pre-built `argv` and `envp` with zero post-fork allocation), it resets supervised signal dispositions and mask, marks descriptors `>= 3` close-on-exec via `SYS_close_range(3, u32::MAX, CLOSE_RANGE_CLOEXEC)`, and calls `SYS_execveat(exe_fd, "", argv, envp, AT_EMPTY_PATH)`, falling back to `execve("/proc/self/exe", ...)` if LSM or seccomp rejects `execveat`.

The supervisor blocks in `sigwaitinfo`/`sigtimedwait` on `{SIGCHLD, SIGTERM, SIGINT, SIGHUP}` (no polling). It forwards `SIGHUP`, and forwards `SIGTERM`/`SIGINT` with `STOP_GRACE = 10 s` before escalating to `SIGKILL`.

| Reactor Outcome | Stopping? | Supervisor Action | Supervisor Exit |
| --- | --- | --- | --- |
| Exit `0` | Any | Do not restart | `0` |
| Exit `3` (`LOCK_HELD_EXIT_CODE`) | Any | Do not restart | `3` |
| Exit `4` (`SHUTDOWN_INCOMPLETE_EXIT_CODE`) | Any | Do not restart | `4` |
| Any other exit or signal | No | Restart using `BACKOFF_STEPS` (`60 s` reset) | -- |
| Any other exit `c` / signal | Yes | Do not restart | `c` / `1` |
| Stop signal during backoff | -- | Cancel backoff, do not restart | `0` |

## Single Instance and Control Protocol

Single-instance execution is enforced by non-blocking `flock(LOCK_EX | LOCK_NB)` on `run/supervisor.lock` (supervisor) and `run/daemon.lock` (reactor). A process that fails to acquire its lock MUST exit `3` without unlinking `control.sock` or modifying kernel objects; only the lock owner removes a stale socket.

`fluxd stop` and `fluxd install` wait for both locks to clear (`INSTALL_POLL_INTERVAL = 250 ms`), signalling an unreachable supervisor via `pidfd_send_signal` only after verifying `/proc/<pid>/exe`.

The control endpoint is `run/control.sock`: `AF_UNIX`, `SOCK_SEQPACKET`, mode `0600`. The reactor MUST reject any peer with `SO_PEERCRED.uid != 0`. Each message is one single-line JSON datagram of at most `64 KiB`. CLI calls enforce `CLI_REQUEST_TIMEOUT = 30 s`.

Exactly six idempotent wire operations exist: `status`, `check`, `enable`, `disable`, `reload`, and `stop`. There is no `toggle` operation and no `request_id` deduplication cache. CLI subcommands are `daemon`, `status`, `check`, `ui-url`, `open-ui`, `reload`, `stop`, `enable`, `disable`, `bugreport`, and `version` (full output and exit-code grammar live in [interaction.md](interaction.md)).

## Authority Files, Permissions, and Persistent State

The fixed state root resides in device-encrypted storage at `/data/adb/flux-rs` (never `/data/user/0/`).

- `/data/adb/modules/flux-rs/disable`: three-state module switch (`present` = disabled, `absent` = enabled, `unreadable` = not enabled; contents are never read).
- `config/flux.toml`: policy configuration (user-owned; seeded once on fresh install).
- `config/sing-box.json`: engine configuration (user-owned; never seeded).
- `config/*.txt`: sibling list files referenced via `@file`.
- `cache/`: `sing-box.db` and remote rule-set caches.
- `run/`: `daemon.lock`, `supervisor.lock`, `control.sock`, `fluxd.log`, `service.log`, and bugreport bundles.

The state root and all subdirectories MUST be `root:root 0700`; configuration files and `control.sock` MUST be `0600`; effective engine JSON exists only in a sealed `memfd`. No persistent last-known-good configuration file is written. On cold start, `fluxd` sweeps only regular root-owned `run/sing-box.<u64>.json` leftovers. `module.prop` is output-only (updated via atomic rename, deduplicated, and idempotent).

`/data/adb/modules/flux-rs/etc/update-subscription.sh` is an `OPTIONAL` standalone user-run reference script. `fluxd` MUST NOT execute, schedule, or manage it.

## Policy Configuration Schema and Limits

`config/flux.toml` contains strictly five flat tables:

- `[apps]`: `mode` (`"whitelist"` | `"blacklist"`), `list` (package entries and `@file`).
- `[cidr]`: `mode` (`"whitelist"` | `"blacklist"`), `list` (canonical CIDRs and `@file`).
- `[ssid]`: `mode` (`"whitelist"` | `"blacklist"`), `list` (exact SSID strings and `@file`).
- `[network]`: `wifi` (bool), `cellular` (bool). Omitting the table defaults both to `true`.
- `[log]`: `level` (`"off"` | `"error"` | `"warn"` | `"info"` | `"debug"`, default `"info"`).

Unknown keys, duplicate keys, and non-canonical CIDRs MUST reject the entire candidate. `@file` entries resolve strictly inside `config/` (no path traversal), read one entry per line with `#` comments, prohibit recursion, fail if the referenced file is missing, and never guess whether a literal entry is a path.

Oversize inputs MUST be rejected whole and never truncated:

| Resource | Limit |
| --- | --- |
| `flux.toml` and each `@file` | `256 KiB` |
| `sing-box.json` | `8 MiB` |
| `/data/system/packages.list` | `8 MiB` |
| `/data/system/users/0/settings_global.xml` | `4 MiB` |
| `cmd package` advisory VPN query output | `512 KiB` |
| `control.sock` datagram | `64 KiB` |
| Third-party `module.prop` in `bugreport` (`MAX_MODULE_PROP_BYTES`) | `16 KiB` |
| UID ranges (`MAX_UID_RANGES`) | `1024` |
| CIDR prefixes per address family | `65536` |
| `run/fluxd.log` rotation threshold | `4 MiB` + 1 rotated file (`level = "off"` writes nothing) |

Reserved prefixes (MUST never be captured):

- **IPv4:** `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `198.51.100.1/32`, `224.0.0.0/4`, `255.255.255.255/32`.
- **IPv6:** `::/128`, `::1/128`, `fe80::/10`, `ff00::/8`, `2001:db8:0:1::2/128`.

`PRIVATE_PREFIXES` (listed in the shipped default `flux.toml`, not reserved): `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`.

## Multi-User Package Resolution

`fluxd` resolves packages without Binder by reading `/data/system/packages.list` (`<= 8 MiB`), deriving `app_id = uid % 100000`.

Active Android users are discovered by scanning numeric directories under `/data/user_de/` and `/data/user/` (rejecting leading zeros, regular files, and dangling symlinks; user `0` is always included). For every `id != 0`, when `/data/system/users` exists, `fluxd` MUST verify that `/data/system/users/<id>.xml` is a regular file to exclude orphaned user directories.

A bare `packageName` expands across all active users; `userId:packageName` targets only `userId`. Entries resolving to `app_id == 0` MUST be rejected. Each UID is `userId * 100000 + app_id`. Blacklist mode subtracts excluded UIDs from `[u * 100000 + 10000 ..= u * 100000 + 19999]`; UIDs outside that app range emit a warning.

Missing-package handling is mode-asymmetric: `blacklist` warns `app_not_installed:<pkg>` and keeps going; `whitelist` warns while remaining matches stay active and fails with `selector_empty_after_resolve` only when a non-empty whitelist resolves to zero UIDs. Two packages sharing an `app_id` emit a warning.

Advisory `cmd package` VPN detection runs only during `fluxd check` (`VPN_QUERY_POLL_INTERVAL = 20 ms`, output capped at `512 KiB`). Advisory Private DNS inspection reads `/data/system/users/0/settings_global.xml` (`<= 4 MiB`).

## Startup Timing and Bootstrap Gate

`fluxd` MUST NOT wait on `sys.boot_completed` and MUST NOT make lifecycle decisions from wall-clock time (only monotonic `generation` and monotonic `Instant` are used).

While `!ever_armed`, cold start MUST pass all bootstrap checks before writing any kernel policy rule:

1. Network namespace and live kernel/SELinux capabilities succeed.
2. `bin/sing-box` ELF `PT_LOAD` alignment supports `sysconf(_SC_PAGESIZE)` (otherwise fail with `unsupported_page_size:<ps>`).
3. `config/flux.toml` and `/data/system/packages.list` parse and validate.
4. `config/sing-box.json` is present and valid (no FakeIP overlap).

If any prerequisite fails before arming, traffic stays `direct` (`last_error = null` when `sing-box.json` is absent; explicit error otherwise). Once armed, kernel policy is installed before starting `sing-box` and remains fail-closed across runtime failures until `DesiredMode::withdraws_policy()` confirms teardown. Missing uplinks or a delayed `packages.list` at boot leave the daemon waiting cleanly on `rtnetlink` and `inotify`.

## Webroot Status Card and Launcher

`webroot/index.html` is the sole file under `module/webroot/` (zero external assets). It MUST NOT navigate the privileged manager WebView away from `https://mui.kernelsu.org` (preventing cleartext refusal and root-bridge exposure), and MUST NOT expose the controller URL or `experimental.clash_api.secret` to JavaScript, `status --json`, or `bugreport`.

Using `window.ksu.exec`, the page executes `fluxd status --json` to render a read-only status card with a `Refresh` button and zero write controls. When `status.engine.state` is `"running"`, it reveals `Open Clash UI`, which runs `fluxd open-ui`.

`fluxd open-ui` resolves the configured controller URL inside Rust and runs `/system/bin/am start --user current -a android.intent.action.VIEW -d <url>`, capturing and suppressing output and checking stdout and stderr for `Error:` without echoing the URL. `fluxd ui-url` prints the URL only when invoked directly from a terminal.

| `fluxd open-ui` Exit Code | Meaning |
| --- | --- |
| `0` | Android intent launched with no `Error:` in stdout or stderr. |
| `1` | Activity manager launch failed or reported `Error:`. |
| `3` | `experimental.clash_api` is not configured. |
| `4` | `external_controller` address is invalid. |
| `5` | No panel is served at `/ui/`. |

## Conditional SSID Activation

`[ssid]` performs exact UTF-8 byte-for-byte comparison with no wildcards and no case folding. Only `NL80211_IFTYPE_STATION` interfaces are inspected. When the primary Wi-Fi uplink's `ifindex` (`primary_wifi_ifindex`) is present among associated stations, only that interface's SSID is evaluated; otherwise all associated stations are evaluated.

- `blacklist` pauses if any evaluated station SSID matches a list entry.
- `whitelist` pauses if at least one station is connected and no evaluated SSID matches a list entry.
- When no Wi-Fi station is connected, `[ssid]` MUST NOT pause activation.

Inspection uses `NETLINK_GENERIC` `nl80211` (`GENL_ID_CTRL` resolving the `mlme` multicast group), never Binder or `dumpsys`. The transport is opened only while `[ssid]` is non-empty and Flux is enabled, and MUST be closed immediately when `[ssid]` is cleared or Flux is disabled. If `nl80211` is absent, `[ssid]` remains inert (`connected: null`, `paused: false`) and remembers the setup failure for that policy until the policy changes or a retry is requested.

The `mlme` socket MUST join before the initial `NL80211_CMD_GET_INTERFACE` dump. Six `mlme` commands act as change triggers routed through `DEBOUNCE`: `NL80211_CMD_ASSOCIATE`, `NL80211_CMD_DEAUTHENTICATE`, `NL80211_CMD_DISASSOCIATE`, `NL80211_CMD_CONNECT`, `NL80211_CMD_ROAM`, and `NL80211_CMD_DISCONNECT`. A post-dump drain schedules a follow-up debounce if Wi-Fi changed during the dump.

On a multicast event-socket read error, `SsidMonitor` MUST immediately drop the event descriptor (detaching it from `epoll` to prevent spinning) and schedule a one-shot retry after `SSID_RETRY_DELAY = 5 s`. On a transient `dump_interfaces` error, it MUST preserve the previous `paused` verdict and `matched_entry`, set `connected: null`, and schedule a one-shot retry after `SSID_RETRY_DELAY = 5 s`. All retries use one-shot timers; periodic polling is prohibited.

Pausing withdraws kernel policy and stops the engine via the same teardown path as `disable`. Raw SSID bytes MUST NOT leave the daemon's evaluation stack frame (never emitted to `status`, `module.prop`, logs, or `bugreport`); only `connected`, `paused`, and `matched_entry` (list index) are exposed. Automatic latency-based node selection (owned by `sing-box` `urltest`) and auto-rollback network watchdogs are deliberately absent.
