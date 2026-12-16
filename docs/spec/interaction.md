# Interaction Contract

> **Normative contract.** If the implementation disagrees with this document, the implementation is wrong. Sibling specifications: [`contract.md`](contract.md), [`dataplane.md`](dataplane.md), [`engine.md`](engine.md), [`control.md`](control.md), and [`failures.md`](failures.md). Reader-facing guides live in [`../guide/introduction.md`](../guide/introduction.md), [`../guide/architecture.md`](../guide/architecture.md), and [`../guide/how-to.md`](../guide/how-to.md).

## Module Switch and Live Status Display

### Single Source of Truth

```text
/data/adb/modules/flux-rs/disable
present     = desired disabled (MAY briefly be Inactive during convergence; Disabled on completion)
absent      = desired enabled (then MAY be Inactive or Active)
unreadable  = not enabled: no policy is put or kept in force; `status` reports the observation failure
```

**This is the same file that Magisk, KernelSU, and APatch create and delete when the user toggles the module switch.** Flux maintains no second switch: `/data/adb/flux-rs/disable` does not exist, and `flux.toml` has no `enabled` key. Installation places a thin `0755` boot launcher at `/data/adb/service.d/flux-rs.sh` delegating to `/data/adb/modules/flux-rs/service.sh`, so even when `disable` is present at boot (where managers skip module `service.sh`), `fluxd` still starts passively in `Disabled` and watches `disable` via `inotify` — re-enabling the module later takes effect immediately without a second reboot.

`fluxd` watches the module directory with its `inotify` source:

- File appears: withdraw the policy — reset flows that were being proxied and remove every Flux-tagged rule and route from the kernel — then stop the engine; the daemon remains in the event loop and waits.
- File disappears: reread the authority files and converge.

Turning off the module in the manager therefore **takes effect immediately, without a reboot**. The manager's boot-time semantics (do not activate while `disable` is present) remain intact, and Flux gives the same switch immediate runtime effect.

`fluxd enable` and `fluxd disable` write the same file, so the CLI and manager UI always agree.

"Disable immediately" means complete withdrawal: proxied flows are reset, every rule and route carrying Flux's protocol/table ownership is deleted (including the fail-closed floor), the `flux0` anchor is released, the `sk_lookup` steering program is detached, and the engine process is terminated ([`dataplane.md`](dataplane.md)). A disabled Flux leaves nothing in the kernel. Nothing outside Flux's ownership is touched: objects are deleted solely by Flux's own kernel-reported tags, never by position or name ([`dataplane.md`](dataplane.md)).

**The switch is the only user control that releases selected apps from an armed policy.** While enabled and armed, an application selected for proxying is either proxied or offline ([`contract.md`](contract.md)); no runtime failure relaxes that invariant. Turning the switch off is the immediate one-tap recovery when a user needs direct connectivity while their proxy configuration or upstream node is broken. If the reactor crashed, its supervisor restarts it and obeys `disable` on startup ([`control.md`](control.md)); if the supervisor is also absent, `fluxd disable` from a root shell withdraws any residual kernel objects directly ([`dataplane.md`](dataplane.md), [`control.md`](control.md)).

### Module Directory Ownership

The module directory belongs to the root manager. At runtime Flux writes only `disable` and the `description=` line in `module.prop`; it MUST NOT create, move, or delete the module directory, and it MUST NOT modify any other key in `module.prop`.

### `module.prop` Status Display

There is no `action.sh`: the switch is the manager's own toggle, avoiding a second button and avoiding any dependency on Magisk v28+ Action support.

Instead, `fluxd` projects live state into `description=` in `module.prop`, turning the manager's module list into a live status panel:

```text
description=Seamlessly redirect your network Flux.\n🥰 [RUNNING] proxied · blacklist (all apps)
```

`\n` (`DESCRIPTION_BREAK`, two literal characters `\` and `n`) separates the base description from the live status on a single physical `module.prop` line: KernelSU (`ksud`) and APatch unescape `\n` via `java_properties` into a two-line card (Magisk displays it literally). That base sentence MUST state only what the module does for the user and MUST NOT carry marketing or implementation claims ("unmodified", "official", "eBPF") or overstate the failure boundaries defined in [`contract.md`](contract.md).

Every rendered status line MUST obey one English invariant grammar:
`<emoji> [<STATE>] <traffic> · <detail>` (plus an optional trailing ` · <note>` on `RUNNING`), where `<traffic>` is ALWAYS `"proxied"`, `"held"`, or `"direct"` in slot 1, and internal error tokens are humanized (`invalid config`, `engine exited`, `missing sing-box.json`, `invalid sing-box.json`, etc. — never raw `snake_case` tokens or a PID):

| State | Display |
|---|---|
| Active, admitted uplink(s), `selected > 0` | `🥰 [RUNNING] proxied · whitelist (<matched> app/apps)` or `🥰 [RUNNING] proxied · blacklist (all apps)` (when `excluded_apps == 0`) or `🥰 [RUNNING] proxied · blacklist (<excl> excluded)`, optionally followed by ` · reload failed: <reason>` or ` · <N> warning(s)` |
| Active, no apps selected (`selected == 0`, no error) | `🥱 [IDLE] direct · no apps selected` |
| Active, no active uplink (`uplinks` empty, e.g. airplane mode, no error) | `🥱 [IDLE] held · no active uplink` (when `selected > 0`, floor active) or `🥱 [IDLE] direct · no active uplink` |
| Active, all present uplinks excluded by `[network]` | `😴 [PAUSED] direct · network disabled` / `Wi-Fi disabled` / `cellular disabled` / `network excluded` |
| Inactive, unconfigured cold start (`traffic == direct`, `config/sing-box.json` absent, `last_error == null`) | `🥱 [IDLE] direct · not configured` (`last_error` remains `null`) |
| Inactive, concrete error | `🤯 [ERROR] held · <humanized reason> (apps offline)` when `traffic == held`, or `🤯 [ERROR] <traffic> · <humanized reason>` otherwise ([`failures.md`](failures.md)) |
| Inactive, converging / switching generation | `🤔 [STARTING] held · reloading` when `traffic == held`, or `🤔 [STARTING] <traffic> · applying config` |
| Inactive, paused by `[ssid]` on the current Wi-Fi network ([`control.md`](control.md)) | `😴 [PAUSED] <traffic> · Wi-Fi excluded` (`blacklist`) or `😴 [PAUSED] <traffic> · Wi-Fi not in whitelist` (`whitelist`) — never the network's name |
| Stopping | `🤯 [ERROR] held · <humanized reason> (apps offline)` if `withdraw_pending && traffic == held` with an error, else `🤔 [STOPPING] <traffic> · disabling` / `pausing` / `shutting down` / `stopping engine` |
| Disabled, engine stopped | `😴 [DISABLED] direct · module disabled` (or `🤯 [ERROR] direct · switch unreadable` when `disable` metadata is `Presence::Unreadable`) |
| Stopped, graceful shutdown complete | `😴 [STOPPED] direct · daemon stopped` |

These labels project the three-state runtime model; they do not introduce a separate state machine. `RUNNING` requires the `Active` evidence specified in [`control.md`](control.md), at least one admitted uplink, and `selected > 0` (not merely a live PID), and makes no claim about upstream Internet reachability. **A failure line MUST state its user impact**: under [`contract.md`](contract.md), a failure while a policy is in force holds selected apps offline, so `(apps offline)` is appended whenever `traffic == held` and omitted whenever no policy is in force (including cold-start capability or bootstrap errors; see [`failures.md`](failures.md)). `<matched>` and `<excl>` count distinct resolved Android applications (`appId`s) rather than multi-user UID slots (`PolicyCounts.selection`), so multi-user installations (`user 0` + Work Profile / Dual Apps) never inflate the displayed app count. An `Active` generation with a rejected hot reload keeps `RUNNING` and appends ` · reload failed: <reason>`. Generation numbers belong in `fluxd status`.

Three write invariants apply to `module.prop`: compare before writing and skip unchanged content; write to a same-directory temporary file and `rename` atomically so the manager never observes a torn file; and rewrite `description=` idempotently so repeated updates never append without bound. A `module.prop` write failure removes only the display update and MUST NOT disrupt the daemon.

---

## Configuration

### Paths and Ownership

```text
/data/adb/service.d/flux-rs.sh       0755 delegator to /data/adb/modules/flux-rs/service.sh

/data/adb/modules/flux-rs/
├── disable                          Manager-owned; the sole enable/disable switch
├── etc/
│   ├── sing-box.example.json        Read-only sing-box 1.14 deprecation-free example
│   └── update-subscription.sh       Optional standalone user-run reference script
└── webroot/index.html               On-origin status card and external UI launcher

/data/adb/flux-rs/
├── config/                          User authority; read-only to the running daemon
│   ├── flux.toml                    Single English Flux configuration (5 flat tables, zero hidden keys)
│   ├── sing-box.json                Complete user sing-box JSONC without inbounds (NOT seeded on install)
│   └── *.txt                        List files referenced with leading @
├── cache/                           Persistent machine-managed caches
│   └── sing-box.db                  Default engine cache (plus any sing-box rule-set caches)
└── run/                             Runtime locks, IPC, logs, and diagnostic bundles
    ├── fluxd.log                    Current log (4 MiB cap, 1 retained rotated file)
    ├── service.log                  Supervisor stderr log (capped at 64 KiB on startup)
    ├── daemon.lock
    ├── supervisor.lock
    └── control.sock
```

**There is no `disable` under `/data/adb/flux-rs/`, and `backups/` is not pre-created.**

**Everything under `config/` belongs to the user; `cache/` and `run/` belong to the daemon.** User configuration consists of exactly two files:

- `config/flux.toml`: five flat tables only — `[apps]`, `[cidr]`, `[ssid]`, `[network]` (`wifi`, `cellular`), and `[log]` (`level`; see [`control.md`](control.md)). There is **no `[nodes]` table**. Unknown keys (including `[nodes]`, `[interfaces]`, `[capture]`, or `hotspot`; see [`contract.md`](contract.md)) and non-booleans under `[network]` fail parsing.
- `config/sing-box.json`: a complete user `sing-box` JSONC configuration **without `inbounds`** and with a non-empty `outbounds` array. **Not seeded on fresh install**: until placed, cold start stays in a clean unconfigured `Inactive` / `Direct` state (`last_error: null`). Once armed, deleting `config/sing-box.json` is fail-closed ([`failures.md`](failures.md)).
- Sealed anonymous `memfd` (`-c /proc/self/fd/3`): the effective engine configuration synthesized in memory by injecting `flux-in-v4` / `flux-in-v6` and the default cache path into `config/sing-box.json`, passed to `sing-box check` and `sing-box run` via an immutable sealed `memfd_create` descriptor (`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`, preferring `MFD_NOEXEC_SEAL` with `EINVAL` fallback), **never touching disk** during validation, activation, or rollback ([`engine.md`](engine.md); cold start sweeps any legacy `run/sing-box.<u64>.json` left by an earlier release).

The running daemon MUST NOT write any file under `config/`. Installation seeds only a missing default `flux.toml` (never seeding `sing-box.json` and never overwriting existing user files) and validates any existing `flux.toml` without a TOML migration layer ([`engine.md`](engine.md)). A missing `flux.toml` is a configuration error distinct from an explicitly empty valid file; a missing `sing-box.json` prior to first arm is a clean unconfigured state, not an error.

`cache/` and `run/` are preserved across boots and upgrades. `cache/` holds `sing-box`'s persistent cache (`sing-box.db` and any remote rule-set cache); `run/` holds live locks, `control.sock`, logs, and generated bugreports. Explicit user-supplied engine paths retain their native meaning relative to the engine working directory `/data/adb/flux-rs` ([`engine.md`](engine.md)); an omitted or empty enabled `experimental.cache_file.path` defaults to `/data/adb/flux-rs/cache/sing-box.db`.

### `flux.toml` Schema

Every traffic-selection dimension uses the same `{ mode, list }` structure. Full parser and capacity bounds live in [`control.md`](control.md); this subsection defines the user-visible contract. Every legal key appears in the shipped English `flux.toml` (zero hidden schema):

```toml
[apps]
mode = "blacklist"
list = [
  # Uncomment on captive-portal Wi-Fi networks so the system login page stays direct:
  # "com.google.android.captiveportallogin",
  # "com.android.captiveportallogin",
]

[network]
wifi = true
cellular = true

[log]
level = "info"       # off | error | warn | info | debug
```

Rules:

- Unknown keys MUST be rejected with the closest valid key suggested in the error detail.
- `[network]` accepts only `wifi` and `cellular` as booleans. An omitted `[network]` table defaults to `true` / `true`. An interface name (`wlan0`), `hotspot` (excluded permanently due to AOSP IPv6 tether offload; see [`contract.md`](contract.md)), or extra role (`vpn`) is a parse error. Setting both `wifi` and `cellular` to `false` is valid: no uplink class is admitted and `status` emits `capture_all_off`.
- A bare `packageName` in `[apps]` applies to **every active Android user** (`0`, Work Profile, Private Space, Dual Apps); an explicit `userId:packageName` targets only that user ([`control.md`](control.md)). Blacklist mode subtracts excluded UIDs from each active user's `[10000, 19999]` application UID range.
- Package selectors and CIDRs MUST be canonical, deduplicated, and within configured capacity limits.
- A missing package in `blacklist` mode produces a non-fatal `app_not_installed:<pkg>` warning (suppressed for an absent captive-portal sibling when the other standard captive-portal package is installed). In `whitelist` mode, missing entries warn while valid entries remain selected; only a non-empty whitelist that resolves to zero installed UIDs is rejected ([`failures.md`](failures.md)). Shared-UID sibling expansion MUST be surfaced explicitly by `check` and `status`.
- A list entry beginning with `@` in `[apps]`, `[cidr]`, or `[ssid]` names a direct child file inside `config/`, one entry per line, `#` starting a comment. **Whether an entry is a file reference is determined solely by the leading `@`** — never by fallback parsing after a CIDR parse error.
- `mode = "blacklist"` with an empty `list` is the automatic full-selection mode; no third `mode` enum value exists.
- `[cidr]` omitted, or `mode = "blacklist"` with an empty list, routes every non-reserved destination into the engine, including private address space. The shipped `default-flux.toml` lists the four private prefixes (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`) as direct configuration rather than hardcoded mechanism ([`control.md`](control.md)). Destination port `53` (TCP and UDP DNS) always enters the engine regardless of `[cidr]` ([`dataplane.md`](dataplane.md)).
- `[log] level` accepts `"off"`, `"error"`, `"warn"`, `"info"` (default), or `"debug"`. Log rotation is fixed at 4 MiB with 1 retained file; `"off"` creates and writes no `run/fluxd.log`.
- **`status` MUST print the active `mode`, never merely an entry count.**
- Legacy or retired keys (`apps`, `bypass_cidrs`, `bypass_v4`, `bypass_v6`, `bypass.files`, `[capture]`, `[interfaces]`, `[nodes]`, `[nodes.refine]`, `[nodes.groups]`, `[nodes.fetch]`, `{ node = ... }`, `enabled`) do not exist and MUST fail parsing.

### Bootstrap Engine Configuration

Fresh installation does **not** seed `/data/adb/flux-rs/config/sing-box.json`. Instead, the module ships two read-only reference files under `/data/adb/modules/flux-rs/etc/` (mode `0644`):

- `etc/sing-box.example.json` (repository source `module/sing-box.example.json`): a `sing-box 1.14` deprecation-free JSONC example with DNS splitting, FakeIP, `clash_mode`, `http_clients` + `route.default_http_client`, official upstream SagerNet `.srs` rule-sets (`SagerNet/sing-geosite`, `SagerNet/sing-geoip`), and minimal non-empty `outbounds` (`DIRECT`, `PROXY` selecting `["EXAMPLE-NODE"]`, and an RFC 5737 placeholder `EXAMPLE-NODE` at `192.0.2.1:1080`).
- `etc/update-subscription.sh` (repository source `module/update-subscription.sh`): an optional, standalone, user-run POSIX `sh` reference script (**never** invoked or scheduled by `fluxd`) that fetches a remote `sing-box` JSON profile with `curl` (optionally stripping `inbounds` via `jq`), validates it with `sing-box check -D /data/adb/flux-rs -c`, backs up any existing `sing-box.json` to `sing-box.json.bak`, and atomically replaces `/data/adb/flux-rs/config/sing-box.json`.

Four invariants MUST hold for `module/sing-box.example.json` (`cargo xtask engine-check` enforces all four, runs `sing-box check` with the zero-patch trimmed host binary, and fails if stdout or stderr contains `deprecated`):

| Constraint | Rationale |
|---|---|
| No `inbounds` | Flux injects `flux-in-v4` and `flux-in-v6` at runtime; user-declared inbounds would compete with or bypass Flux's listeners |
| No **active** `experimental.clash_api` | The shipped example opens no control port; a commented example block documents the opt-in trade-offs |
| Non-empty `outbounds`, no empty `selector`/`urltest` groups, all outbound references resolve | `sing-box` rejects empty groups; Flux performs no outbound synthesis or group pruning |
| FakeIP ranges do not overlap reserved prefixes or the private prefixes listed in `default-flux.toml` | The shipped `[cidr]` sends `fc00::/7` direct; an overlapping FakeIP range would route FakeIP traffic direct and break IPv6 FakeIP. Symmetric prefix overlap (`flux_core::cidr::overlaps`) MUST be checked on parsed prefixes against reserved and `PRIVATE_PREFIXES` |

**The user owns `config/sing-box.json` directly.** Flux parses JSONC in memory, injects `flux-in-v4` / `flux-in-v6` and the default `cache/sing-box.db` path when `cache_file.enabled` is true with an omitted or empty `path`, and passes the result to `sing-box check` and `sing-box run` via a sealed anonymous `memfd` (`-c /proc/self/fd/3`) without writing effective JSON to disk (inspectable on demand via `fluxd check --dump`). All other user fields retain their exact values, and `config/sing-box.json` on disk is never modified.

### Optional `clash_api` and Webroot Status Card

Flux packages no bundled Clash dashboard. `webroot/index.html` is a single self-contained page that stays strictly on the manager WebView's own origin (`https://mui.kernelsu.org`): opened from the manager's module card, it runs `fluxd status --json` to render a read-only live status summary (state, traffic, generation, engine, selection, network policy, steered lookups, uplinks, warnings, and last error, with a `Refresh` button). Whenever `engine.state == "running"`, it reveals an `Open Clash UI` button that invokes `fluxd open-ui` (explaining exit codes `3`/`4`/`5`/`1` inline if `clash_api` or `external_ui` is unconfigured or invalid) to launch Android's external browser (`/system/bin/am start --user current -a android.intent.action.VIEW -d <url>`) without navigating the privileged manager WebView to cleartext `http://` or exposing the controller URL, `clash_api.secret`, or node credentials to WebView JavaScript ([`control.md`](control.md)). `clash_api.secret` MUST never appear in `status --json` or `bugreport`.

The example configuration carries a commented `clash_api` block at the end of `experimental` with an empty `secret` and explicit warnings: on Android every app with `INTERNET` can connect to `127.0.0.1`, so an empty secret grants local apps full proxy control; and `external_ui_download_url` instructs `sing-box` to download and unpack an unverified archive at runtime into `/data/adb/flux-rs`.

When a user configures `experimental.clash_api`:

- `external_controller` SHOULD bind loopback only;
- `secret` SHOULD be non-empty;
- UI downloads, TLS, updates, and access control remain the user's responsibility.

**`fluxd check` warns on a non-loopback controller or empty `secret`; it MUST NOT refuse activation or edit user configuration.** Per [`failures.md`](failures.md), an unsafe control port is a visible, user-correctable policy choice inside `sing-box`'s own authority ([`engine.md`](engine.md)), not a silent data-plane failure.

---

## CLI and Control Socket

### Command Set

| Command | Behavior |
|---|---|
| `fluxd daemon` | Foreground supervisor that launches and crash-restarts the reactor ([`control.md`](control.md); no `start` or `run` aliases) |
| `fluxd status [--json]` | Human-readable or raw JSON runtime status |
| `fluxd check [--dump]` | Read-only validation of `flux.toml`, package resolution, `sing-box.json`, and (when run as root) kernel data-plane capability; `--dump` writes diagnostics to stderr and prints pretty-printed effective JSON (including credentials) to stdout without writing to disk |
| `fluxd ui-url` | Reads `experimental.clash_api` from `config/sing-box.json` and prints only the RFC 3986 percent-encoded controller UI URL to stdout (exit `0`), or exits `3` (absent), `4` (invalid controller), `5` (no `external_ui`), or `1` (unreadable/invalid JSONC) |
| `fluxd open-ui` | Resolves the same controller UI URL from `config/sing-box.json` (returning exit codes `3`/`4`/`5`/`1` on absence or error) and launches `/system/bin/am start --user current -a android.intent.action.VIEW -d <url>` while capturing output and checking for `Error:` without echoing the URL or secret |
| `fluxd enable` | Remove `/data/adb/modules/flux-rs/disable` and request convergence |
| `fluxd disable` | Create `disable`, withdraw Flux from the kernel, and stop the engine; when no daemon holds `run/daemon.lock`, directly clean any orphaned kernel objects ([`dataplane.md`](dataplane.md)) |
| `fluxd reload` | Reconcile policy and engine candidates independently; while disabled, report validation diagnostics |
| `fluxd stop` | Withdraw Flux from the kernel, stop the engine child, and terminate the daemon; when no daemon holds `run/daemon.lock`, directly clean any orphaned kernel objects |
| `fluxd bugreport` | Generate a redacted diagnostic ZIP archive |
| `fluxd version` | Print product version and build commit |

Commands not in this table (such as `subscribe`, `explain`, or `watch`) do not exist and MUST exit `2`; **documentation MUST NOT reference non-existent subcommands.**

### Socket Interface

`/data/adb/flux-rs/run/control.sock` is a root-only `SOCK_SEQPACKET` Unix domain socket with mode `0600`, serving six idempotent control requests: `status`, `check`, `enable`, `disable`, `reload`, and `stop`.

Idempotence is mandatory: replaying any control request MUST produce the same state as executing it once, eliminating any need for request-ID deduplication caches ([`control.md`](control.md)).

No separate `wire_version` field is carried: responses include the workspace `version`, and the `fluxd` CLI is shipped atomically in the same module archive.

### Minimum `status` Output

Human-readable `fluxd status` output MUST include at least:

- Top-level state: `Disabled | Inactive | Active`;
- Effective disposition for selected traffic right now: `proxied`, `held`, or `direct` ([`failures.md`](failures.md));
- Active generation number and crash-recovery backoff seconds;
- Root manager identity and runtime mode;
- Engine PID and verified socket count (`4` when ready);
- Active modes and counts: deduplicated matched/excluded apps alongside selected UID slots and canonical UID ranges, user CIDR counts per address family, and device self-address count loaded into BPF;
- When `[ssid]` is non-empty: whether Wi-Fi is connected and whether `[ssid]` is pausing Flux, without printing the SSID string ([`control.md`](control.md));
- `[network]` booleans (`wifi`, `cellular`) and, per address family, the kernel-resolved uid-0 uplink (interface name, class, and `"not proxied"` when excluded by `[network]`); families without an active uplink are omitted;
- Steering counters ([`failures.md`](failures.md)) once non-zero: steered lookups per slot, misses, and errors;
- Active warnings, counter hints, and the primary `last_error` token.

Capture is strictly per-UID/destination, never per-interface. Human-readable output MUST NOT print per-interface attachment rows, an `[interfaces]` mode, or any uplink source IP address.

`Active` requires the `sk_lookup` steering program and `flux0` anchor to be in force alongside an engine generation whose four transparent listeners have been verified via `pidfd_getfd` and registered in `SOCKMAP` ([`engine.md`](engine.md), [`control.md`](control.md)). Network handovers do **not** leave `Active`: capture routes track the default uplink, while any address family lacking an uplink falls through to its `RTN_UNREACHABLE` floor ([`dataplane.md`](dataplane.md)).

### Exit Codes

CLI exit status is distinct from `Response.ok`:

| Outcome | Exit code | Semantics |
|---|---|---|
| Request failed to reach a live daemon | `1` | Missing socket, timeout, or protocol error. `stop` exits `0` without a live socket ONLY when `run/daemon.lock` is **not** held and orphan kernel cleanup succeeds; `disable` exits non-zero if orphan cleanup fails |
| Switch file updated | `0` (with warning if convergence is still in progress) | `enable` / `disable` updated `/data/adb/modules/flux-rs/disable`; target runtime state may still be converging |
| Synchronous request completed | `0` when `Response.ok == true`, `1` otherwise | `reload`, `check`, and `status` reflect `Response.ok` |

`status` exiting `0` does not assert upstream Internet connectivity. When `run/daemon.lock` is held by an unresponsive daemon, `stop` MUST exit non-zero and MUST NOT delete kernel rules or routes out from under the lock holder.

---

## Diagnostic Bundle

By default, `fluxd bugreport` writes a redacted diagnostic ZIP:

- Captures `status`, `version`, root manager metadata, bounded tails of `run/fluxd.log` and `run/service.log` (`service.log.txt`), live kernel policy rules, Flux routing tables, the `flux0` anchor, BPF links, and redacted configuration shape;
- Excludes raw `flux.toml`, raw `sing-box.json`, `clash_api.secret`, and effective engine JSON;
- Applies deterministic token redaction to IP addresses, CIDRs, MACs, SSIDs, interface names, URL userinfo/query parameters, `Authorization`/password/token assignments, and custom outbound node tags (preserving only well-known routing tags);
- Excludes `logcat` unless `--with-logcat` is passed explicitly (which emits a privacy warning);
- Disables address/token redaction only when `--raw` is passed explicitly (which emits a warning);
- Defaults output directory to `/data/adb/flux-rs/run/` (never process `cwd`, which is read-only `/` in root shells); an explicit `-o <dir>` MUST create a new directory with mode `0700` and refuse an existing path.

A diagnostic bundle MUST NOT report kernel state as `"cleaned"` unless a fresh netlink enumeration confirms zero Flux-tagged objects remain.

---

## First-Use Lifecycle

A fresh installation proceeds deterministically:

1. `customize.sh` creates `config/`, `run/`, and `cache/` (`0700`), installs `/data/adb/service.d/flux-rs.sh` (`0755`), extracts `etc/sing-box.example.json` and `etc/update-subscription.sh` (`0644`) into `/data/adb/modules/flux-rs/etc/`, and seeds only a missing default `config/flux.toml` (`config/sing-box.json` is **not** seeded, and `etc/default-flux.toml` is removed from `$MODPATH/etc/` after seeding).
2. Upgrades stop any running daemon until reboot while preserving the user's `disable` file and everything under `config/`. At boot, `/data/adb/service.d/flux-rs.sh` starts `fluxd` even if `disable` is present (`Disabled`, watching via `inotify`). When enabled while `config/sing-box.json` is absent, the capability/bootstrap gate ([`failures.md`](failures.md)) stays in a clean unconfigured `Inactive` / **Direct** state (`last_error: null`, `🥱 [IDLE] direct · not configured`) while watching `config/` via `inotify`.
3. After the single post-flash reboot, the user places a complete inbound-less `sing-box` JSONC file at `/data/adb/flux-rs/config/sing-box.json` (for example copied from `/data/adb/modules/flux-rs/etc/sing-box.example.json` with real outbound credentials, or fetched via `etc/update-subscription.sh`); `fluxd` detects the write via `inotify` and converges automatically without another reboot.
4. Before arming, `fluxd` verifies kernel capabilities and validates the synthesized configuration via `sing-box check` ([`engine.md`](engine.md)). On cold start with `sing-box.json` absent, invalid, or on an incapable kernel, Flux remains `Inactive` with traffic **Direct** (`last_error: null` when absent; concrete error token otherwise). Once capable and validated (including on every subsequent reboot), Flux arms kernel policy **before** spawning `sing-box` and holds traffic fail-closed across engine crashes, invalid reloads, `sing-box.json` deletion, and reactor crashes until disabled, stopped, or paused by `[ssid]` ([`contract.md`](contract.md)).
5. Operators inspect live health via `fluxd status`, the manager's `module.prop` description, or the on-origin Webroot card, and run `fluxd check` (or `fluxd check --dump`) for read-only preflight diagnostics without network I/O.

**Only one reboot is required after flashing.** Subsequent edits to `config/flux.toml`, `config/sing-box.json`, `@file` lists, or the manager's module toggle converge live.

```sh
FLUXD=/data/adb/modules/flux-rs/bin/fluxd
$FLUXD status
$FLUXD check       # Read-only configuration and capability diagnostics (--dump prints effective JSON)
```

When a valid configuration resolves to zero selected UIDs (`uid_slots == 0`), `status` MUST report `selected = 0` and `traffic = "direct"` regardless of engine state.
