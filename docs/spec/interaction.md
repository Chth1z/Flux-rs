# Part 27: Interaction Contract

> **Normative contract** (Part 27). If the implementation disagrees with this document, the implementation is wrong. Reader-facing material lives in [`../guide/introduction.md`](../guide/introduction.md), [`../guide/architecture.md`](../guide/architecture.md), and [`../guide/how-to.md`](../guide/how-to.md).

## 27.1 The switch is the manager's own module switch

### 27.1.1 One source of truth

```text
/data/adb/modules/flux-rs/disable
present     = desired disabled (MAY briefly be Inactive during convergence; Disabled on completion)
absent      = desired enabled (then MAY be Inactive or Active)
unreadable  = not enabled: no policy is put or kept in force; `status` reports the observation failure
```

**This is the same file that Magisk / KernelSU / APatch creates and deletes when you toggle the module switch.** Flux no longer maintains a second switch: `/data/adb/flux-rs/disable` does not exist, and `flux.toml` has no `enabled` key. Installation places a thin `0755` boot launcher at `/data/adb/service.d/flux-rs.sh` delegating to `/data/adb/modules/flux-rs/service.sh`, so even when `disable` is present at boot (where managers skip module `service.sh`), `fluxd` still starts passively in `Disabled` and watches `disable` via `inotify` — re-enabling the module later takes effect immediately without a second reboot.

`fluxd` watches the module directory with the existing inotify source:

- File appears: withdraw the policy — reset what was being proxied and take every rule and route of Flux's out of the kernel — then stop the engine; the daemon remains in the event loop and waits;
- File disappears: reread the authority files and converge.

The result is that **turning off the module in the manager takes effect immediately, without a reboot**. The manager's original semantics—do not load it on the next boot—remain intact; Flux also gives the switch effect during the current boot.

`fluxd enable` / `fluxd disable` write the same file, so the command line and manager UI always agree; there is no state in which "the command line says enabled while the manager shows disabled."

"Disable immediately" means all of it: the flows being proxied are reset, every rule and route carrying Flux's tag is deleted — the floor with them —, the anchor is released, the steering program is detached, and the engine is terminated (§8.7). A disabled Flux has nothing in the kernel. Nothing that is not Flux's is touched on the way: what Flux deletes it identifies by its own tag as the kernel reports it, never by a position or a name (§8.3).

**The switch is the only thing that lets a selected app out.** While it is on, an app the configuration sends to the proxy is proxied or offline (§2.2), and no failure changes that. Turning the switch off is therefore also the answer to "my proxy is broken and I need the network now": it is one tap and it is immediate. The tap needs a daemon to act on it; a daemon that crashed is restarted by its supervisor and obeys the switch as the first thing it does (§13.2.2), and if the supervisor is gone as well, `fluxd disable` from a root shell removes what was left in the kernel by itself (§27.3.1, §8.8).

### 27.1.2 Flux touches only two files in the module directory

The module directory belongs to the manager. Flux writes only `disable` and the `description=` line in `module.prop`; it MUST NOT create, move, or delete this directory, and it does not modify any other key in `module.prop`.

### 27.1.3 `module.prop` is a status display

There is no `action.sh`—the switch is the manager's own switch, so there is no need for a second button and no dependency on Magisk v28+ Action support.

In exchange, `fluxd` writes the current state to `description=` in `module.prop`, turning the manager's module list into a status panel:

```text
description=Seamlessly redirect your network Flux.\n🥰 [RUNNING] proxied · blacklist (all apps)
```

`\n` (`DESCRIPTION_BREAK`, two literal characters `\` and `n`) separates the original description from the live status on a single physical `module.prop` line: KernelSU (`ksud`) and APatch unescape `\n` via `java_properties` into a two-line card (Magisk displays it literally). That base sentence is written for the person reading a module list, not for a reviewer: it says what the module does for them and MUST NOT carry a positioning statement ("unmodified", "official", "eBPF") or overstate the failure semantics of §2.2.

Every rendered status line strictly obeys one English invariant grammar:
`<emoji> [<STATE>] <traffic> · <detail>` (plus an optional trailing ` · <note>` on `RUNNING`), where `<traffic>` is ALWAYS `"proxied"`, `"held"`, or `"direct"` in slot 1, and internal error tokens are humanized (`invalid config`, `engine exited`, `missing sing-box.json`, etc. — never raw `snake_case` tokens or a PID):

| State | Display |
|---|---|
| Active, admitted uplink(s), `selected > 0` | `🥰 [RUNNING] proxied · whitelist (<matched> app/apps)` or `🥰 [RUNNING] proxied · blacklist (all apps)` (when `excluded_apps == 0`) or `🥰 [RUNNING] proxied · blacklist (<excl> excluded)`, optionally followed by ` · reload failed: <reason>` or ` · <N> warning(s)` |
| Active, no apps selected (`selected == 0`, no error) | `🥱 [IDLE] direct · no apps selected` |
| Active, no active uplink (`uplinks` empty, e.g. airplane mode, no error) | `🥱 [IDLE] held · no active uplink` (when `selected > 0`, floor active) or `🥱 [IDLE] direct · no active uplink` |
| Active, all present uplinks excluded by `[network]` | `😴 [PAUSED] direct · network disabled` / `Wi-Fi disabled` / `cellular disabled` / `network excluded` |
| Inactive, unconfigured cold start (`traffic == direct`, `config/sing-box.json` absent, `last_error == null`) | `🥱 [IDLE] direct · not configured` (or equivalent humanized unconfigured detail; `last_error` remains `null`) |
| Inactive, concrete error | `🤯 [ERROR] held · <humanized reason> (apps offline)` when `traffic == held`, or `🤯 [ERROR] <traffic> · <humanized reason>` otherwise (§24.1) |
| Inactive, converging / switching generation | `🤔 [STARTING] held · reloading` when `traffic == held`, or `🤔 [STARTING] <traffic> · applying config` |
| Inactive, paused by `[ssid]` on the current Wi-Fi network (§29.5) | `😴 [PAUSED] <traffic> · Wi-Fi excluded` (`blacklist`) or `😴 [PAUSED] <traffic> · Wi-Fi not in whitelist` (`whitelist`) — never the network's name |
| Stopping | `🤯 [ERROR] held · <humanized reason> (apps offline)` if `withdraw_pending && traffic == held` with an error, else `🤔 [STOPPING] <traffic> · disabling` / `pausing` / `shutting down` / `stopping engine` |
| Disabled, engine stopped | `😴 [DISABLED] direct · module disabled` (or `🤯 [ERROR] direct · switch unreadable` when `disable` metadata is `Presence::Unreadable`) |
| Stopped, graceful shutdown complete | `😴 [STOPPED] direct · daemon stopped` |

These labels project the existing three-state model; they do not create another
state machine. RUNNING requires the Active evidence of §10.1, at least one
admitted uplink, and `selected > 0`, not merely a live PID, and makes no claim
about Internet reachability. **A failure line says what
it costs**: under §2.2 a failure with a policy in force means the selected apps
are offline, and the manager's list is where a user who has just lost their
network will look. The `(apps offline)` suffix is absent when the failure left no
policy in force — including cold-start capability or unconfigured-bootstrap
states under C17 (§23.1). `<matched>` and `<excl>` count distinct resolved
Android applications (`appId`s) rather than multi-user UID slots (`PolicyCounts.selection`),
so multi-user installations (`user 0` + Work Profile / Dual Apps) never inflate
the displayed app count. An Active generation with a rejected update keeps
RUNNING and appends ` · reload failed: <reason>`. Generation identifiers belong
in detailed diagnostics.

Three implementation constraints: compare before writing and do not write when the state is unchanged; atomically replace the file using a temporary file in the same directory plus `rename`, so the manager always reads a complete file; rewriting MUST be idempotent, so repeated writes never cause `description=` to grow without bound. A write failure only removes the status display and MUST NOT affect the daemon—`module.prop` belongs to the manager.

---

## 27.2 Configuration

### 27.2.1 Paths and ownership

```text
/data/adb/service.d/flux-rs.sh       0755 delegator to /data/adb/modules/flux-rs/service.sh

/data/adb/modules/flux-rs/
├── disable                          Manager-owned; the only switch (§27.1.1)
├── etc/
│   ├── sing-box.example.json        Read-only 1.14 deprecation-free example (§27.2.3)
│   └── update-subscription.sh       Optional standalone user-run reference script (§27.2.3)
└── webroot/index.html               On-origin status card and external UI launcher (§28.8)

/data/adb/flux-rs/
├── config/                          User authority; the running daemon is read-only
│   ├── flux.toml                    Single English Flux configuration (5 flat tables, zero hidden keys)
│   ├── sing-box.json                Complete user sing-box JSONC without inbounds (NOT seeded on install)
│   └── *.txt                        List files referenced with @ (§27.2.2)
├── cache/                           Persistent machine-managed caches
│   └── sing-box.db                  Default engine cache (plus any sing-box rule-set caches)
└── run/                             Runtime locks, IPC, logs, and diagnostic bundles
    ├── fluxd.log                    Current log (4 MiB cap, 1 retained rotated file)
    ├── service.log                  Supervisor stderr log (capped at 64 KiB on startup)
    ├── daemon.lock
    ├── supervisor.lock
    └── control.sock
```

**There is no `disable` under the state root, and `backups/` is not pre-created.** There is exactly one switch, in the module directory, created and deleted by the root manager.

**Everything under `config/` is yours; `cache/` and `run/` belong to the daemon.** This boundary is the entire configuration model, with cleanly two user configuration files:

- `config/flux.toml`: five flat tables only — `[apps]`, `[cidr]`, `[ssid]`, `[network]` (`wifi`, `cellular`), and `[log]` (`level`, §11.2.4). There is **no `[nodes]` table**. Unknown keys (including `[nodes]`, `[interfaces]`, `[capture]`, or `hotspot`, §2.2.3(5), §1.3) and non-booleans under `[network]` fail to parse;
- `config/sing-box.json`: your complete `sing-box` JSONC configuration **without `inbounds`** and with a non-empty `outbounds` array. **Not seeded on fresh install**: until placed, cold start stays in a clean unconfigured `Inactive` / `Direct` state (`last_error: null`). Once armed, deleting it is fail-closed (§23.1);
- sealed anonymous `memfd` (`-c /proc/self/fd/3`): the effective engine configuration produced in memory by injecting `flux-in-v4` / `flux-in-v6` and the default cache path into `config/sing-box.json`, passed to `sing-box check` and `sing-box run` through an immutable sealed `memfd_create` descriptor (`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`, preferring `MFD_NOEXEC_SEAL` with `EINVAL` fallback), **never touching disk** during validation, activation, or rollback (§9.4; cold start still sweeps any legacy `run/sing-box.<u64>.json` left by an earlier version).

The running daemon MUST NOT write any file under `config/`. Installation seeds
only a missing default `flux.toml` (never seeding `sing-box.json` and never
overwriting existing user files) and validates any existing `flux.toml` without
a TOML migration layer (§13.2.3). A missing `flux.toml` is an error, distinct
from an explicitly empty valid file; a missing `sing-box.json` before first arm
is a clean unconfigured state, not an error.

`cache/` and `run/` are not wiped at boot or upgrade. `cache/` holds `sing-box`'s
persistent cache (`sing-box.db` and any remote rule-set cache); `run/` holds live
locks, `control.sock`, and logs. Explicit user-supplied engine paths retain their
native meaning (§9.6); an omitted or empty enabled `cache_file.path` is completed
to `cache/sing-box.db`.

See §28 for file ownership and the retired built-in subscription specification.

### 27.2.2 The only `flux.toml` schema

Every traffic-selection dimension has the same shape: a mode and a list. The
full schema (5 flat tables: `[apps]`, `[cidr]`, `[ssid]`, `[network]`, and
`[log]`) is §11.2 and §11.2.4; this section states the user-visible contract.
Every legal key is visible in the shipped English `flux.toml` (zero hidden
schema):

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

- Unknown keys are rejected, with the closest valid key reported.
- `[network]` accepts only `wifi` and `cellular` as booleans. A missing table
  is `true` / `true`. A name (`wlan0`), `hotspot` (permanent AOSP IPv6
  tether-offload boundary, §1.3), or extra role (`vpn`) is a parse failure.
  `wifi` and `cellular` both false is not a parse failure: nothing is proxied
  and `status` warns.
- A bare `packageName` in `[apps]` applies to **every active Android user**
  (`0`, Work Profile, Private Space, Dual Apps); an explicit `userId:packageName`
  targets only that user (§11.3, C17). Blacklist mode subtracts excluded UIDs
  from each active user's `[10000, 19999]` application range.
- Packages and CIDRs MUST be canonical, deduplicated and within capacity.
- A missing package in `blacklist` mode produces a non-fatal
  `app_not_installed:<pkg>` warning (suppressed for an absent captive-portal
  sibling when the other captive-portal package is installed). In `whitelist`
  mode, missing entries warn while valid entries stay active; only a non-empty
  whitelist that resolves to zero installed UIDs is rejected (§23.1). Shared-UID
  expansion is shown explicitly by `check` and `status`.
- A list entry beginning with `@` in `[apps]`, `[cidr]`, or `[ssid]` names a
  direct child file inside `config/`, one entry per line, `#` starting a
  comment. **Whether an entry is a path is decided by the leading `@` alone** —
  never by testing whether it parses as a CIDR, which would turn one mistyped
  CIDR into a silent filename.
- `mode = "blacklist"` with an empty list is the automatic mode. There is no
  third enum value, because a state reachable two ways drifts.
- `[cidr]` absent, or a blacklist with an empty list, sends every destination
  that can be delivered to a proxy into the engine, private address space
  included. The shipped file lists the four private prefixes as direct
  (§11.2.3); they are configuration, not a built-in. A name lookup — port 53 —
  enters the engine whatever the list says (§8.3).
- `[log] level` accepts `"off"`, `"error"`, `"warn"`, `"info"` (default), or
  `"debug"`. Rotation is fixed at 4 MiB with 1 retained file; `"off"` creates
  and writes no `run/fluxd.log`.
- **`status` MUST print the mode in force, not merely the entry count.** In
  whitelist mode a single mistyped entry sends everything Direct, silently.
- There is no `apps`, `bypass_cidrs`, `bypass_v4`, `bypass_v6`, `bypass.files`,
  `[capture]`, `[nodes]`, `[nodes.refine]`, `[nodes.groups]`, `[nodes.fetch]`,
  `{ node = ... }`, or `enabled` key.

### 27.2.3 Bootstrap engine configuration

Fresh installation does **not** seed `/data/adb/flux-rs/config/sing-box.json`.
Instead, the module extracts two read-only reference files into
`/data/adb/modules/flux-rs/etc/` (mode `0644`):

- `etc/sing-box.example.json` (repository source `module/sing-box.example.json`):
  a clean, `sing-box 1.14` deprecation-free JSONC example retaining DNS splitting,
  fakeip, `clash_mode`, `http_clients` + `route.default_http_client`, and official
  upstream SagerNet `.srs` rule-sets (`SagerNet/sing-geosite`, `SagerNet/sing-geoip`),
  with minimal non-empty `outbounds` (`DIRECT`, `PROXY` selecting `["EXAMPLE-NODE"]`,
  and an RFC 5737 placeholder `EXAMPLE-NODE` at `192.0.2.1:1080`).
- `etc/update-subscription.sh` (repository source `module/update-subscription.sh`):
  an optional, standalone, user-run POSIX `sh` reference script (**not** executed
  or scheduled by `fluxd`) for fetching a `sing-box` JSON subscription URL with
  `curl` (and optional `jq` to strip `inbounds`), running `sing-box check -c`,
  backing up `sing-box.json` to `sing-box.json.bak`, and atomically replacing
  `/data/adb/flux-rs/config/sing-box.json`.

Four properties MUST hold for `module/sing-box.example.json` (`cargo xtask engine-check` checks each one, runs real `sing-box check` with the zero-patch trimmed host binary, and fails if stdout or stderr contains `deprecated`):

| Constraint | Why |
|---|---|
| No `inbounds` | Flux injects two tproxy inbounds (`flux-in-v4`, `flux-in-v6`) at runtime; a user-declared inbound would compete for their listeners |
| No **active** `experimental.clash_api` | The example opens no control port. A commented block is carried so the panel is discoverable without being enabled behind the user's back; §27.2.4 defines the rules once uncommented |
| Non-empty `outbounds`, no empty `selector`/`urltest` groups, all member refs resolve | `sing-box` rejects empty groups outright; Flux no longer fills or prunes empty template groups |
| fakeip ranges do not overlap the reserved destinations or the private prefixes the shipped `flux.toml` lists as direct | The shipped configuration sends the entire ULA `fc00::/7` direct; an overlapping fakeip prefix sends fakeip traffic Direct, silently breaking IPv6 fakeip. Determine symmetric overlap (`flux_core::cidr::overlaps`) from parsed prefixes against the reserved set and `PRIVATE_PREFIXES`, not string prefixes—both `fd00::/8`, `FD00::/8`, and wider overlaps like `fc00::/6` MUST be rejected |

**The user owns `config/sing-box.json` directly.** Flux validates it in memory,
injects `flux-in-v4` / `flux-in-v6` and the default `cache/sing-box.db` path
when `cache_file.enabled` is true with an omitted/empty `path`, and hands it to
`sing-box check` and `sing-box run` via a sealed anonymous `memfd`
(`-c /proc/self/fd/3`) without writing an effective JSON file to disk
(inspectable on demand via `fluxd check --dump`). Everything else retains its
JSON value; JSONC comments and formatting stay untouched in
`config/sing-box.json`.

### 27.2.4 Optional `clash_api`

Flux packages no WebUI and manages no zashboard. `webroot/index.html` is a
single self-contained page that stays strictly on the manager WebView's own
origin (`https://mui.kernelsu.org`): opened from the manager's module list, it
queries `fluxd status --json` to render a read-only live status summary (state,
traffic, generation, engine, selection, network policy, steered lookups,
uplinks, warnings, and last error, with a `Refresh` button) and probes
`fluxd ui-url >/dev/null 2>&1` (exit code only — stdout is discarded). When the
engine is running and `clash_api` + `external_ui` are configured, it reveals an
`Open Clash UI` button that invokes `fluxd open-ui` to launch Android's external
browser intent (`/system/bin/am start -a android.intent.action.VIEW -d <url>`)
without ever navigating the privileged manager WebView to cleartext `http://` or
reading the controller URL, `clash_api.secret`, or node credentials into WebView
JavaScript (§28.8). `clash_api.secret` never enters `status --json` or `bugreport`.

The example config carries a commented `clash_api` block at the end of `experimental`, with `secret` blank and both costs of enabling it stated in place: on Android every app holding INTERNET can reach `127.0.0.1`, so an empty secret hands any of them the proxy's controls; and `external_ui_download_url` has the engine fetch and unpack a zip at run time with no digest to check it against, through the proxy, into the engine's working directory (`/data/adb/flux-rs`).

If a user configures `experimental.clash_api`:

- `external_controller` SHOULD listen on loopback;
- `secret` SHOULD be non-empty;
- UI downloads, TLS, updates and access control are the user's responsibility.

**`fluxd check` warns about an unsafe controller or an empty secret; it does not
refuse to start, and it never edits the configuration.** The distinction is §23's:
an unsafe control port is a diagnosable difference of intent, visible in `status`
and correctable by the user, not an undiagnosable failure. Refusing would also
make Flux the arbiter of a decision inside sing-box's own authority (§9.6).

---

## 27.3 CLI and control socket

### 27.3.1 The current command set

| Command | Behavior |
|---|---|
| `fluxd daemon` | Foreground supervisor that runs and, after a crash, restarts the reactor (§13.2.2; no `start` or `run` aliases) |
| `fluxd status [--json]` | Human-readable or raw JSON status |
| `fluxd check [--dump]` | Read-only validation of configuration, package resolution, engine configuration and, as root, whether this kernel accepts the data plane; `--dump` writes diagnostics to stderr and prints the pretty-printed effective JSON (including node credentials) to stdout without leaving a file on disk |
| `fluxd ui-url` | Reads `config/sing-box.json`'s `experimental.clash_api` and prints only the RFC 3986 percent-encoded controller UI URL to stdout (exit `0`), or exits `3` (absent), `4` (invalid controller), `5` (no `external_ui`), or `1` (unreadable/invalid JSONC) |
| `fluxd open-ui` | Resolves the same controller UI URL from `config/sing-box.json` (returning the same exit codes `3`/`4`/`5`/`1` when absent or invalid) and opens it via `/system/bin/am start --user current -a android.intent.action.VIEW -d <url>` while capturing and suppressing output (checking for `Error:` without echoing the URL or secret) |
| `fluxd enable` | Delete the module-directory `disable` and request convergence |
| `fluxd disable` | Create `disable`, take Flux out of the kernel, and stop the engine. With no daemon running, remove what a killed one left in the kernel (§8.8) |
| `fluxd reload` | Process the policy and engine candidate separately. While disabled, report what `check` reports |
| `fluxd stop` | Take Flux out of the kernel, stop the child, and exit the daemon. With no daemon running, remove what a killed one left in the kernel |
| `fluxd bugreport` | Generate a diagnostic ZIP |
| `fluxd version` | Version and the commit it was built from |

There is no `explain` and no `watch`: `status` is made complete and honest first, and an explainer built on an incomplete status would explain the wrong thing. **Documentation MUST NOT show a command that does not exist.**

### 27.3.2 Socket interface

`/data/adb/flux-rs/run/control.sock` is a root-only `SOCK_SEQPACKET` with mode 0600, carrying six idempotent requests: `status`, `check`, `enable`, `disable`, `reload`, and `stop`.

Idempotence is load-bearing rather than incidental: because replaying a request produces the same result as issuing it once, the protocol needs no request-id deduplication cache (§10.3). **A new command MUST preserve that property.**

There is no separate `wire_version`. Responses already carry the product `version`, and the CLI is the only real client; a compatibility policy gets designed when a second independent client exists, not in anticipation of one.

### 27.3.3 The minimum `status` must report

Human-readable output MUST include at least:

- `Disabled | Inactive | Active`;
- what a flow the policy sends to the proxy gets right now: `proxied`, `held` or `direct` (§24.1). `Inactive` alone does not say;
- generation and backoff;
- root manager/runtime mode;
- engine PID and readiness of the 4 sockets;
- the modes in force and the counts: distinct matched/excluded apps alongside selected UID slots and UID ranges, the user's prefixes per family, and the addresses of this device the steering program knows;
- when `[ssid]` has entries: whether Wi-Fi is connected and whether the dimension is pausing Flux, without the network's name (§29.5);
- the `[network]` booleans (`network: wifi ..., cellular ...`) and, per family, the engine's uplink — interface name and class, and "not proxied" when `[network]` turned that class off — so a misclassified `rmnet_data0` is visible without becoming a writable key. A family with no uplink is absent, which is itself the information;
- the counters of §24.1 once anything has been counted: lookups steered per slot, and misses and errors;
- current warnings, hints, and the first concrete error.

Capture is by app, never by interface. Human-readable output MUST NOT print per-interface attachment rows — there are none — and MUST NOT print an `[interfaces]` mode. A `flux.toml` that still contains `[interfaces]` fails to parse (§2.2.3(5)). The source address of an uplink MUST NOT be printed.

`Active` requires the steering program and the anchor to be in place and an engine generation whose four listeners were verified and registered (§10.1). The network changing does **not** leave `Active`: the capture route follows the default network, and a family with no uplink has none and is answered by its floor (§8.7).

### 27.3.4 Exit codes

The process exit code is not `Response.ok`. Three outcomes stay distinct:

| Result | Typical exit | Meaning |
|---|---|---|
| Request never reached the daemon | 1 | Socket missing, timeout, or protocol error. `stop` is 0 only when `daemon.lock` is **not** held and what a dead daemon left in the kernel has been removed; `disable` likewise fails if that removal does |
| Authority file updated | 0, with a warning if the runtime is not yet at the target | `enable`/`disable` wrote the C9 file; Active/Disabled may still be converging |
| Runtime at the requested target | 0 | `reload`/`check`/`status` follow `Response.ok` |

`status` success is not Internet reachability. `stop` must not treat a communication failure as idempotent success while the lock is held, and MUST NOT remove anything from the kernel then: a daemon that holds the lock would put it back.

---

## 27.4 Diagnostic bundle

By default, `fluxd bugreport` generates a redacted ZIP:

- Includes status, version, root manager, limited log tails of `run/fluxd.log` and `run/service.log` (`service.log.txt`), the rules, Flux's table, the anchor and the BPF links as the kernel lists them, and configuration shape;
- Does not include raw `flux.toml`, `sing-box.json`, `clash_api.secret`, or effective engine JSON;
- Applies stable redaction to sensitive address and interface values by default;
- Excludes logcat by default; only `--with-logcat` explicitly includes it and emits a warning;
- `--raw` disables address redaction and emits a warning;
- Default redaction also masks URL userinfo and query, `Authorization` /
  password / token assignments, and node tags other than the well-known
  routing names. It does not claim to anonymise arbitrary third-party text;
- Writes under `/data/adb/flux-rs/run/` unless `-o <dir>` says otherwise. The default is not the process working directory: a root shell's cwd is `/`, which is read-only. A user-specified `-o` directory is created exclusively with mode `0700`; an existing path is refused.

The diagnostic bundle MUST NOT claim "cleaned" unless a fresh actual enumeration proves that the objects are absent.

---

## 27.5 First use

A fresh install follows this deterministic order:

1. The installer ensures `config/`, `run/`, and `cache/`, installs `/data/adb/service.d/flux-rs.sh`, extracts `etc/sing-box.example.json` and `etc/update-subscription.sh` into `/data/adb/modules/flux-rs/etc/`, and seeds only a missing default `flux.toml` (`config/sing-box.json` is **not** seeded; `etc/default-flux.toml` is not left in the module directory);
2. Fresh installs preserve or leave the manager toggle as installed (upgrades stop the old daemon until reboot and preserve whatever `disable` switch and configuration files the user already has). Even when `disable` is present at boot, `/data/adb/service.d/flux-rs.sh` starts `fluxd` passively in `Disabled` watching `disable` via `inotify`; when enabled with `config/sing-box.json` absent, the Capability/Bootstrap Gate (§23.1, C17) stays in a clean unconfigured `Inactive` / **Direct** state (`last_error: null`) while watching `config/` via `inotify` — so one reboot after flashing is always enough;
3. After rebooting once, the user places a complete inbound-less `sing-box` JSONC at `/data/adb/flux-rs/config/sing-box.json` (for example by copying `/data/adb/modules/flux-rs/etc/sing-box.example.json` and editing in real node(s), or by running the optional standalone `etc/update-subscription.sh`); `fluxd` picks up the save automatically without a second reboot;
4. The daemon verifies device capability and validates `config/sing-box.json` (with injected `flux-in-v4`/`flux-in-v6`) via `sing-box check` before activation (§9.4). On cold start with `sing-box.json` absent (or invalid, or on an incompatible device), Flux stays `Inactive` and leaves traffic **Direct** (`last_error: null` when absent; concrete error token otherwise). Once capable and a valid candidate passes `sing-box check` (including on every subsequent reboot), Flux arms the policy **before** starting `sing-box` and holds it fail-closed across engine crashes, reloads, `sing-box.json` deletion, and daemon crashes until the switch is turned off or `[ssid]` pauses it (§2.2);
5. Use `fluxd status`, the manager description, or the read-only WebUI page to confirm the engine and, per family, the uplink being proxied; use `fluxd check` (or `fluxd check --dump`) for configuration and capability diagnostics.

`check` is a diagnostic command, not a prerequisite for enabling: the activation
transaction owns validation. It is read-only and performs no network I/O.

**Only one reboot is required after flashing.** Once `fluxd` is running, editing
`config/flux.toml` or toggling the module switch in the manager takes effect
immediately without another reboot.

After flashing and completing that reboot:

```sh
FLUXD=/data/adb/modules/flux-rs/bin/fluxd
$FLUXD status
$FLUXD check       # Configuration and capability diagnostics (--dump prints effective JSON)
```

If there are no selected apps, the configuration MAY still be valid, but status MUST explicitly show selected=0; it MUST NOT describe the state as "proxied": `traffic` is `direct` then, whatever the engine is doing.

---
