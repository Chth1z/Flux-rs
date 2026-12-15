# Part 27: Interaction Contract

> **Normative contract.** If the implementation disagrees with this document, the implementation is wrong. Reader-facing material lives in three places: [`../guide/introduction.md`](../guide/introduction.md) explains what this is and where its boundaries are (for users), [`../guide/architecture.md`](../guide/architecture.md) explains why it has this shape (for implementers), and [`../guide/how-to.md`](../guide/how-to.md) explains how to install and configure it and what to do when something goes wrong.
>
> §27 opens a new part after the 0.9.0 numbering space. These clauses previously lived in `docs/ux.md` under that document's own §1–§8 numbering, which conflicted with the blueprint's §1–§8—`rg "§3"` returned two unrelated things, so every reference required a filename to disambiguate it. That violated the global stable-numbering rule of AUTH-1.1, so the split folded these clauses into the global numbering.

## 27.1 The switch is the manager's own module switch

### 27.1.1 One source of truth

```text
/data/adb/modules/Flux-rs/disable
present     = desired disabled (MAY briefly be Inactive during convergence; Disabled on completion)
absent      = desired enabled (then MAY be Inactive or Active)
unreadable  = not enabled: no policy is put or kept in force; `status` reports the observation failure
```

**This is the same file that Magisk / KernelSU / APatch creates and deletes when you toggle the module switch.** Flux no longer maintains a second switch: `/data/adb/flux-rs/disable` does not exist, and `flux.toml` has no `enabled` key.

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
description=Seamlessly redirect your network Flux.\n🥰 [RUNNING] PID: 1234 · 黑名单 · 排除清单 3 项
```

`\n` is the literal two-character escape, which the manager renders as a line break; the first line is always the original description. That first line is written for the person reading a module list, not for a reviewer: it says what the module does for them and MUST NOT carry a positioning statement ("unmodified", "official", "eBPF") or overstate the failure semantics of §2.2. Rules:

| State | Display |
|---|---|
| Active | `🥰 [RUNNING] PID: N · <app mode and list meaning>` |
| Inactive, with a concrete error | `🤯 [FAILED] <stable error token>`, followed by ` · 选中的应用已断网` when `traffic` is `held` (§24.1) |
| Inactive, converging | `🤔 [STARTING] 正在应用配置` |
| Inactive, paused by `[ssid]` on the current Wi-Fi network (§29.5) | `😴 [PAUSED] 当前 Wi-Fi 不符合启用条件` — never the network's name |
| Disabled, engine stopped | `😴 [STOPPED] 已停用` |
| Disabled, engine still terminating | `🤔 [STOPPING] 正在停止` |

These labels project the existing three-state model; they do not create another
state machine. RUNNING requires the Active evidence of §10.1, not merely a live
PID, and makes no claim about Internet reachability. **A failure line says what
it costs**: under §2.2 a failure with a policy in force means the selected apps
are offline, and the manager's list is where a user who has just lost their
network will look. The suffix is absent when the failure left no policy in force — including cold-start capability or unconfigured-bootstrap failures under C17 (§23.1) — because then the apps are direct and nothing needs saying. Whitelist mode renders
`白名单 · 选择清单 N 项`; blacklist renders `黑名单 · 排除清单 N 项`. N counts
expanded configuration entries, not selected UIDs or every package sharing a
UID. The number of selected UIDs remains available from `status`.
An Active generation with a rejected update keeps RUNNING and adds the update's
stable error token. Generation identifiers belong in detailed diagnostics.

Three implementation constraints: compare before writing and do not write when the state is unchanged; atomically replace the file using a temporary file in the same directory plus `rename`, so the manager always reads a complete file; rewriting MUST be idempotent, so repeated writes never cause `description=` to grow without bound. A write failure only removes the status display and MUST NOT affect the daemon—`module.prop` belongs to the manager.

---

## 27.2 Configuration

### 27.2.1 Paths and ownership

```text
/data/adb/modules/Flux-rs/
├── disable                          Manager-owned; the only switch (§27.1.1)
└── webroot/index.html               Redirect shell for the manager's button (§28.8)

/data/adb/flux-rs/
├── config/                          User authority; the running daemon is read-only
│   ├── flux.toml                    Single Flux configuration (policy, nodes, optional fetch/refine/groups/log)
│   ├── template.json                sing-box configuration template
│   └── *.txt                        List files referenced with @ (§27.2.2)
└── run/                             Persistent machine-managed data
    ├── fluxd.log                     Current log; numbered retained files beside it
    ├── daemon.lock
    ├── control.sock
    ├── cache/
    │   ├── sing-box.db               Default engine cache
    │   └── sources/<source-id>.raw   Accepted remote responses
    ├── migrations/                  Exact input backups when an upgrade changes schema
    └── sing-box.<generation>.json
```

**There is no `disable` under the state root.** There is exactly one switch, in the module directory, created and deleted by the root manager.

**Everything under `config/` is yours; nothing under `run/` is.** This boundary is the entire configuration model, with cleanly two user configuration files:

- `config/flux.toml`: which apps are selected, which destinations are Direct, where nodes come from, and optional `[nodes.fetch]`, `[nodes.refine]`, `[nodes.groups]`, and `[log]` tables (built-in defaults when omitted, §11.2.4). `[interfaces]` is not a key: its presence is a parse failure (§2.2.3(5)). `[capture]` is two role booleans (`wifi`, `cellular`); absence is on/on. Unknown keys, `hotspot` (permanent AOSP IPv6 tether-offload boundary, §1.3), and non-booleans fail to parse;
- `config/template.json`: the sing-box configuration template—the DNS, routing rules, and selector skeleton. **This is what you edit**, not the file the engine actually runs;
- `run/sing-box.<gen>.json`: generated from the template + raw subscription, one read-only file per generation, deleted when the generation changes.

The running daemon MUST NOT write any file under `config/`. Installation copies
missing bootstrap files and performs only the explicit schema migration of
§13.2.3 (including folding any legacy `config/advanced.toml` into `config/flux.toml`).
The template is always preserved. Missing main configuration is an error, distinct
from an explicitly empty valid file.

`run/` is not wiped at boot or upgrade. Its caches support offline reconstruction;
its socket and lock must remain intact while the daemon is alive. Explicit
user-supplied engine paths retain their native meaning (§9.6); Flux-managed
default outputs stay under `run/`.

See §28 for generation rules, the subscription pipeline, and failure handling; **this section describes only the boundary and does not repeat that algorithm**.

### 27.2.2 The only `flux.toml` schema

Every traffic-selection dimension has the same shape: a mode and a list. The
full schema (including optional `[nodes.fetch]`, `[nodes.refine]`,
`[nodes.groups]`, and `[log]`) is §11.2 and §11.2.4; this section states the
user-visible contract. The shipped main configuration starts with:

```toml
[apps]
mode = "blacklist"
list = [
  "com.google.android.captiveportallogin",
  "com.android.captiveportallogin",
]

[nodes]
sources = []        # HTTP(S) subscriptions, sharing URIs and/or @nodes.txt
```

Rules:

- Unknown keys are rejected, with the closest valid key reported.
- `[capture]` accepts only `wifi` and `cellular` as booleans. A missing table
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
  `app_not_installed:<pkg>` warning so cross-ROM defaults (such as the two
  captive-portal packages) never break startup. In `whitelist` mode, missing
  entries warn while valid entries stay active; only a non-empty whitelist that
  resolves to zero installed UIDs is rejected (§23.1). Shared-UID expansion is
  shown explicitly by `check` and `status`.
- A list entry beginning with `@` names a file inside `config/`, one entry per
  line, `#` starting a comment. **Whether an entry is a path is decided by the
  leading `@` alone** — never by testing whether it parses as a CIDR, which
  would turn one mistyped CIDR into a silent filename.
- `mode = "blacklist"` with an empty list is the automatic mode. There is no
  third enum value, because a state reachable two ways drifts.
- `[cidr]` absent, or a blacklist with an empty list, sends every destination
  that can be delivered to a proxy into the engine, private address space
  included. The shipped file lists the four private prefixes as direct
  (§11.2.3); they are configuration, not a built-in. A name lookup — port 53 —
  enters the engine whatever the list says (§8.3).
- **`status` MUST print the mode in force, not merely the entry count.** In
  whitelist mode a single mistyped entry sends everything Direct, silently.
- There is no `apps`, `bypass_cidrs`, `bypass_v4`, `bypass_v6`, `bypass.files`
  or `enabled` key.

### 27.2.3 Bootstrap engine configuration

The packaged path is `etc/default-template.json`; the repository source is `module/template.json`; the installed device path is `config/template.json`. The default retains the original DNS splitting, fakeip, `clash_mode`, official upstream SagerNet `.srs` rule-sets (`SagerNet/sing-geosite`, `SagerNet/sing-geoip`), and outbound menus: `PROXY` selects `HK`/`TW`/`JP`/`SG`/`US`, and `GLOBAL` selects `PROXY`. Adding a node source MUST NOT rewrite these menus.

Four properties MUST hold for the defaults (`cargo xtask template-check` checks each one and then runs one real `check` with the official sing-box):

| Constraint | Why |
|---|---|
| No `inbounds` | Flux injects two tproxy inbounds at runtime; a template inbound would compete for their listeners |
| No **active** `experimental.clash_api` | The default opens no control port. The original's block is carried in the file **commented out**, so the panel is discoverable without being enabled behind the user's back; §27.2.4 defines the rules once they uncomment it |
| The five regional groups start empty; `PROXY` and `GLOBAL` keep their written menus | Generation fills empty groups and appends nodes (§28.2); it never replaces a nonempty menu. When nodes exist but some regional groups match none, empty groups are pruned from parent selectors (`PROXY`/`GLOBAL`/`AUTO`) if populated siblings remain, or filled with an internal `block` outbound (`flux-empty-group`) if directly referenced — never `DIRECT` — with a `region_empty:<tag>` warning. With zero nodes overall, Flux reports `engine_config_unfilled` |
| fakeip ranges avoid the reserved destinations and the private prefixes the shipped `flux.toml` lists as direct | The shipped configuration sends the entire ULA `fc00::/7` direct; a fakeip inside it is sent Direct, silently breaking all IPv6 fakeip. Determine containment from parsed prefixes against the reserved set and `PRIVATE_PREFIXES` of `flux_core::cidr`, not string prefixes—both `fd00::/8` and `FD00::/8` MUST be rejected |

The template ships with no server, no subscription and no credential: its five
regional groups are empty, waiting for manual nodes or a subscription (§28.2).
Until something fills them there is nothing to run, and `check` says exactly
that — `engine_config_unfilled`, naming the groups. A manual node participates
in a regional group when its name matches that region. A user can also name it
explicitly in an existing menu or add an empty `AUTO` selector to receive all
nodes. Such menu edits belong to the user. Flux never rewrites the user's
template during an upgrade.

**The user edits this template; they do not replace it with a finished config.**
Flux generates `run/sing-box.<generation>.json` from the template plus available
manual and remote nodes (§28), filling empty selector groups and appending nodes.
Everything else retains its JSON value; JSONC comments and formatting are not
part of the generated JSON. The source template remains untouched.

### 27.2.4 Optional `clash_api`

Flux packages no WebUI and manages no zashboard. `webroot/index.html` is a
single redirect page: opened from the manager's module list, it reads the
controller address and secret the user configured and navigates there, so
neither has to be typed (§28.8); when no `clash_api` is configured the page
says so rather than redirecting into a connection failure.

The template carries the original's block, commented, at the end of `experimental`, with `secret` blank and both costs of enabling it stated in place: on Android every app holding INTERNET can reach `127.0.0.1`, so an empty secret hands any of them the proxy's controls; and `external_ui_download_url` has the engine fetch and unpack a zip at run time with no digest to check it against, through the proxy, into the engine's working directory (`/data/adb/flux-rs`). Commenting rather than omitting is what keeps "the shipped default is the original's template" true: the only difference is that this block is inert until the user acts.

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
| `fluxd daemon` | Foreground supervisor that runs and, after a crash, restarts the reactor (§13.2.2); `start` and `run` are aliases |
| `fluxd status [--json]` | Human-readable or raw JSON status |
| `fluxd check` | Read-only validation of configuration, package resolution, engine configuration and, as root, whether this kernel accepts the data plane |
| `fluxd enable` | Delete the module-directory `disable` and request convergence |
| `fluxd disable` | Create `disable`, take Flux out of the kernel, and stop the engine. With no daemon running, remove what a killed one left in the kernel (§8.8) |
| `fluxd reload` | Process the policy and engine candidate separately. While disabled, report what `check` reports |
| `fluxd stop` | Take Flux out of the kernel, stop the child, and exit the daemon. With no daemon running, remove what a killed one left in the kernel |
| `fluxd bugreport` | Generate a diagnostic ZIP |
| `fluxd version` | Version and the commit it was built from |
| `fluxd subscribe` | Refresh the configured remote sources once and rotate if the combined result differs (§28.7) |

There is no `explain` and no `watch`: `status` is made complete and honest first, and an explainer built on an incomplete status would explain the wrong thing. **Documentation MUST NOT show a command that does not exist.**

### 27.3.2 Socket interface

`/data/adb/flux-rs/run/control.sock` is a root-only `SOCK_SEQPACKET` with mode 0600, carrying seven idempotent requests: `status`, `check`, `enable`, `disable`, `reload`, `stop` and `subscribe`.

Idempotence is load-bearing rather than incidental: because replaying a request produces the same result as issuing it once, the protocol needs no request-id deduplication cache (§10.3). **A new command MUST preserve that property.**

There is no separate `wire_version`. Responses already carry the product `version`, and the CLI is the only real client; a compatibility policy gets designed when a second independent client exists, not in anticipation of one.

### 27.3.3 The minimum `status` must report

Human-readable output MUST include at least:

- `Disabled | Inactive | Active`;
- what a flow the policy sends to the proxy gets right now: `proxied`, `held` or `direct` (§24.1). `Inactive` alone does not say;
- generation and backoff;
- root manager/runtime mode;
- engine PID, readiness of the 4 sockets, and effective file;
- the modes in force and the counts: selected UIDs, the user's prefixes per family, the addresses of this device the steering program knows;
- when `[ssid]` has entries: whether Wi-Fi is connected and whether the dimension is pausing Flux, without the network's name (§29.5);
- the `[capture]` booleans and, per family, the engine's uplink — interface name and class, and "not proxied" when `[capture]` turned that class off — so a misclassified `rmnet_data0` is visible without becoming a writable key. A family with no uplink is absent, which is itself the information;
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
| Runtime at the requested target | 0 | `reload`/`subscribe`/`check`/`status` follow `Response.ok` |

`status` success is not Internet reachability. `stop` must not treat a communication failure as idempotent success while the lock is held, and MUST NOT remove anything from the kernel then: a daemon that holds the lock would put it back.

---

## 27.4 Diagnostic bundle

By default, `fluxd bugreport` generates a redacted ZIP:

- Includes status, version, root manager, a limited log tail, the rules, Flux's table, the anchor and the BPF links as the kernel lists them, and configuration shape;
- Does not include raw `flux.toml`, legacy `advanced.toml`, node-list files, source caches, migration backups, `template.json`, or generated `sing-box.<gen>.json`;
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

1. The installer creates the state root and the two missing bootstrap configuration files;
2. It creates `disable` in the module directory, so **the module appears off in the manager immediately after installation**, and installation itself captures no traffic;
3. The user edits `config/flux.toml` and `config/template.json` to add node sources (`[nodes] sources`). If the module is enabled before any node source is configured, the Capability/Bootstrap Gate (§23.1, C17) reports `engine_config_unfilled` and keeps traffic **Direct** rather than locking out the phone;
4. Enable the module in the manager (or run `fluxd enable`; both write the same file), then reboot once after the first installation;
5. The daemon verifies device capability, assembles the available manual and remote nodes, and validates the complete generated candidate before activation (§28.6). It fetches a subscription only when one is configured, as itself — the fetch is not a selected app's and is not held. On cold start with no valid candidate yet (or on an incompatible device), Flux stays `Inactive` and leaves traffic **Direct** with its concrete error token. Once capable and a valid non-empty candidate is ready (including on every subsequent reboot with cached/manual nodes), Flux arms the policy **before** starting `sing-box` and holds it fail-closed across engine crashes, reloads, and daemon crashes until the switch is turned off or `[ssid]` pauses it (§2.2);
6. Use `fluxd status` or the manager description to confirm the engine and, per family, the uplink being proxied; use `fluxd check` for configuration and capability diagnostics.

`check` is a diagnostic command, not a prerequisite for enabling: the activation
transaction owns validation. It is read-only and cannot fetch a subscription.
Before any node source supplies nodes, the shipped template therefore reports
`engine_config_unfilled`, naming its empty groups (§27.2.3); the user need not
run and interpret that incomplete check as an installation step.

The installer MUST explain step 2 clearly; otherwise users will mistake "shown as disabled after installation" for an installation failure. An upgrade does not recreate this file: an enabled module remains enabled.

**The initial enablement in step 5 requires one reboot.** A disabled module does not execute `service.sh`, so no daemon is yet listening for the switch; immediate effect requires the daemon to already be running. Every subsequent toggle takes effect immediately.

After enabling in the manager and completing the first reboot:

```sh
FLUXD=/data/adb/modules/Flux-rs/bin/fluxd
$FLUXD status
$FLUXD check       # Configuration and capability diagnostics, when needed
```

If there are no selected apps, the configuration MAY still be valid, but status MUST explicitly show selected=0; it MUST NOT describe the state as "proxied": `traffic` is `direct` then, whatever the engine is doing.

---
