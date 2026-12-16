# Flux-rs

Flux-rs is transparent per-app proxying for rooted Android. The apps you picked
are handed to a **zero-patch trimmed** official
[sing-box](https://github.com/SagerNet/sing-box) binary (compiled from unmodified
upstream source with official build tags and 16 KiB linker flags) by the kernel's own
routing tables; every other app is left exactly as Android routes it. It does
not create a VPN, does not load a kernel module, and does not alter a packet's
addresses or ports.

> **Status:** workspace is **1.0.0-rc.7**. Preparing the 1.0.0 candidate for
> owner review. The normative
> contract lives in `docs/spec/`; the workspace manifest is the version source.
> A signed release tag is the only release channel. Development packages carry
> their Git revision and are not formal releases. Current software evidence and
> remaining device validation are tracked in `docs/roadmap.md`.

## What it does

Before a connection leaves a device, the kernel asks its routing policy where
the destination is. Flux adds rules to that policy for the UIDs you selected,
and for them the answer is "deliver it on this device": the packet crosses
loopback with its headers untouched, and one small `sk_lookup` program hands
the flow to four sing-box TProxy listeners. For an app you did not select, for
ICMP, and for a destination you listed as direct — the shipped list is the
private address ranges — the rules do not match or the table says "carry on",
and Android answers as if Flux were not installed.

Nothing of Flux's runs on a packet. An unselected app pays one UID comparison
per selected UID range plus a single `goto` skip jump when its route is looked
up, and nothing per packet.

**Flux obeys the configuration: a selected app is proxied, or it is offline.**
While the switch is on, what your configuration sends to the proxy never goes
direct because something failed:

- **Direct is what the configuration says is direct**: the app is not
  selected, the destination is on your direct list, or `[network]` turned the
  default network's class off. That traffic is routed by Android as if Flux
  were not installed.
- **Everything else the selected apps send is proxied or does not leave the
  device.** While the engine is starting, being replaced, crashed, or refusing
  its configuration, a selected app's connection is held: it gets no socket,
  neither the real destination nor another program on the phone. A TCP
  connection attempted in that gap is carried by the next engine if it arrives
  in time.
- **If the daemon itself is killed, the selected apps have no route.** The
  capture routes hang on a network device that exists only while the daemon
  holds it open, and under each of them is a route that says "unreachable" and
  hangs on nothing. The supervisor restarts the daemon one second later.
- **The switch always lets everything out.** Turning the module off removes
  every rule, route and program of Flux's from the kernel at once, with or
  without a living daemon to ask (`fluxd disable` does it by itself when there
  is none).
- Before capture is taken away from a live TCP connection — you deselect the
  app or disable Flux — that connection is reset, so the app reconnects at
  once instead of hanging on a path that changed.
- An engine event-loop livelock while its listeners remain present cannot be
  detected. There is no heartbeat or active connectivity probe.

`fluxd status` says which of the three it is — `proxied`, `held` or `direct` —
and the manager's module description follows the unified status grammar
`<emoji> [<STATE>] <traffic> · <detail>`, ending an error line with
`(apps offline)` whenever the selected apps are being held (`traffic == held`).
On cold start, the **Capability/Bootstrap Gate** (C17) keeps traffic **Direct**
when `config/sing-box.json` has not been placed yet (clean unconfigured `Inactive`,
`last_error: null`) or when the device is incompatible (reporting the concrete error),
so a fresh install never locks out the phone. Once capable and a valid
`config/sing-box.json` is present (including on reboot), Flux arms the policy **before**
starting `sing-box` and holds it fail-closed (including if `sing-box.json` is later
deleted or broken) until the switch is turned off or `[ssid]` pauses it.

Flux does not occupy the system VPN slot, load a kernel module, attach
netfilter, TC or cgroup hooks, use fwmarks or iptables, touch Android's own
rules and routes, change a system-wide sysctl, inject SELinux policy, or ship a
Flux WebUI. Everything it puts in the kernel carries its own tag, and it
removes only what carries that tag. Hotspot / tethering capture is permanently
out of scope (Android's IPv6 tether offload in `offload.c` redirects forwarded
traffic on TC ingress before routing); `[network]` holds cleanly `wifi` and
`cellular`. A selected app's flow is answered before Android's VPN rules are
consulted; that composition has no switch.

## Requirements

| Item | Requirement |
|---|---|
| Root manager | Magisk, KernelSU, or APatch (no minimum beyond module support) |
| CPU | arm64/aarch64 |
| Kernel floor | 5.15 |
| Base page | 4 KiB and 16 KiB (`fluxd` and the zero-patch trimmed `bin/sing-box` are both built 16 KiB aligned and congruent, verified at packaging time and dynamically against `sysconf(_SC_PAGESIZE)` via `flux_core::elf`) |
| Runtime | initial Android network namespace; policy routing, TUN/TAP, `pidfd_getfd`, and `bpf(2)`, all enabled across stock GKI `5.15`–`6.18` |

The version and kernel floor are courtesy filters, not capability proof.
Activation runs an isolated `unshare(CLONE_NEWNET)` + cross-process
`pidfd_getfd` capability probe and stays `Inactive` (fail-loud **Direct** on
cold start) on the first unsupported capability or ELF page-size mismatch. Flux
uses stock kernel interfaces only and depends on no exported kernel symbol, so
it does not care whose build of the kernel it is. `fluxd` and `bin/sing-box` are both built 16 KiB aligned and congruent (using
official `sing-box` source with zero Go patches and `-Wl,-z,max-page-size=16384,--pack-dyn-relocs=relr`,
because upstream prebuilt Android tarballs remain 4 KiB-only), and `fluxd` still
checks `bin/sing-box` dynamically against `sysconf(_SC_PAGESIZE)` at startup.

All device measurements so far come from one phone, an SM-S9180 on a
third-party 5.15 kernel under KernelSU. A stock GKI kernel, Magisk and APatch
are not yet measured; `docs/roadmap.md` lists what is open.

## Per-app DNS boundaries

Android normally `fchown()`s plaintext system-resolver sockets to the requesting
app. Flux therefore captures a selected app's UDP/TCP port-53 queries with the
same per-app boundary as its other traffic, **wherever the resolver is**: a
name lookup is selected by its port and ignores your direct list, so a router
that names itself as the resolver does not decide whether the proxy is asked.
Five qualifications are part of the product contract:

1. System Private DNS (DoT/strict encrypted DNS) uses the system DNS UID and is
   not captured. Flux does not turn it off. sing-box cannot apply its domain
   rules to those resolutions.
2. On an OEM configuration with `enforce_dns_uid`, even plaintext system DNS is
   attributed to the system DNS UID and remains Direct. Flux has no view from
   which to detect it; the symptom is that domain rules stop applying to
   system-resolver lookups while the app's own traffic is still proxied.
3. mDNS (`224.0.0.251:5353` and `[ff02::fb]:5353`) is multicast, which is never
   captured, and remains Direct.
4. A resolver at a link-local or loopback address is not captured; such a
   query cannot be delivered to a proxy at all. And because every other lookup
   now reaches the engine, a name only the local resolver knows — a router's
   own hostname, an intranet domain, a captive portal's sign-in page — is
   resolved only if the engine's DNS rules send it to a resolver that knows
   it. Sign in to a captive network with the module off, or with the sign-in
   app excluded from `[apps]`.
5. Capturing port 53 is not enough to activate sing-box domain routing. The
   user config needs a `sniff` rule and a `hijack-dns` rule. The shipped example
   (`etc/sing-box.example.json`) contains both; `fluxd check` warns, but does not
   reject, if equivalent DNS handling is absent.

sing-box may additionally use `package_name`/`process_name` in its own route and
DNS rules. Flux decides **whether** a UID is captured; sing-box decides **how**
captured traffic is routed.

## Other published boundaries

- A proxied app's traffic reaches the network on the engine's socket, which
  root owns, so Android accounts those bytes to the system rather than to the
  app. Flux does not falsify the counters to move them back.
- Traffic sent on an app's behalf by `DownloadManager`, a media/system service,
  or another delegated process belongs to that process and is not captured for
  the requesting app. System DNS is the documented `fchown()` exception.
- A selected VPN provider's outer socket may itself be selected; Flux warns but
  does not try to infer intent. Selected apps never reach that TUN.
- An app's explicit Android network identity is not inherited by sing-box's
  new root-owned outbound socket. Official sing-box outbound controls remain
  the user's responsibility.
- A socket an app explicitly binds to a network device (`SO_BINDTODEVICE`,
  available unprivileged since Linux 5.7) is not captured; it goes where the
  app bound it.
- **2027 external horizon (Android 18 / `27Q2`):** `android17-qpr2-release`
  merged `loopback_permission_enabled_map` (currently `false` on Android 16).
  If a future Android release enables it globally, every `lo`-based Android
  TProxy design (including Flux-rs) must be re-evaluated (`docs/spec/contract.md`).
- `[network] wifi` / `cellular` follow the class of the device's default
  network, not the interface an individual packet would have left on.
- A peer cannot connect *into* a selected app from an address the
  configuration sends to the proxy: the app's reply is routed like any other
  flow of that app. The shipped direct list covers the private ranges, so
  devices on your local network still can.
- Private address space is direct because the shipped `flux.toml` lists it,
  not because it is built in. Take the four prefixes off the list and local
  traffic enters the engine like any other, to be routed by `sing-box.json`'s
  rules; it is then also held whenever the engine is down.

## Install and first use

Verify the release's `flux-rs-v<version>-arm64.zip` (and `update.json`, if used) against the adjacent `SHA256SUMS`, then install
it from the Magisk, KernelSU, or APatch manager app. Installation checks `arm64`
before unpacking `bin/sing-box`, extracts license materials into
`/data/adb/modules/flux-rs`, and installs a thin `0755` boot launcher at
`/data/adb/service.d/flux-rs.sh` delegating to `/data/adb/modules/flux-rs/service.sh`
so that even when the module starts disabled, `fluxd` runs passively in `Disabled`
watching `disable` via `inotify` and re-enabling needs no second reboot. Upgrades
stop the running daemon (until reboot), preserve your switch, `sing-box.json`, and
existing `flux.toml` verbatim, and carry no pre-1.0 TOML migration layer.

The switch is your root manager's own module toggle (`/data/adb/modules/flux-rs/disable`).
`fluxd` watches that file with inotify, so toggling the module takes effect
immediately instead of at the next boot, and there is no separate switch file,
no `action.sh` and no second place to look. `fluxd enable` / `fluxd disable`
write the same file. The manager's module description doubles as a live English
status readout (`<emoji> [<STATE>] <traffic> · <detail>`), appended after the
two-character `\n` escape on a second line in KernelSU/APatch — for example
`Seamlessly redirect your network Flux.\n🥰 [RUNNING] proxied · blacklist (all apps)`.
This reports local capture readiness, not Internet connectivity.

Configuration lives in cleanly **two user files**:

- `/data/adb/flux-rs/config/flux.toml` — five flat tables only: `[apps]` (supporting all
  active Android users — primary `0`, Work Profile, Private Space, Dual Apps — via bare
  `packageName` or single-user `u:packageName`, default `mode = "blacklist"` and
  `list = []` with Android's two captive-portal login packages commented out in
  place), `[cidr]` and `[ssid]` (each as `mode` + `list`), `[network]` (`wifi` /
  `cellular`), and `[log]` (`level = "info"` — `off | error | warn | info | debug`).
  There is no `[nodes]` table. Every legal key is shown explicitly in English with zero
  hidden schema. The shipped `[cidr]` blacklist holds the four private ranges. Each
  destination entry is a kernel route, so tens of thousands of prefixes cost nothing
  per packet.
- `/data/adb/flux-rs/config/sing-box.json` — your complete `sing-box` JSONC
  configuration **without `inbounds`** (Flux injects `flux-in-v4` and `flux-in-v6`),
  with a non-empty `outbounds` array. **Not seeded on fresh install** — until you place
  it, Flux stays in a clean unconfigured `Inactive` / `Direct` state (`last_error: null`).
  A `sing-box 1.14` deprecation-free starting example ships in the module directory at
  `/data/adb/modules/flux-rs/etc/sing-box.example.json` (no `inbounds`, no active
  `clash_api`, RFC 5737 placeholder node).

**You edit `sing-box.json`; Flux never writes to it or leaves generated JSON on disk.**
Flux parses your JSONC, checks its boundaries, injects the two TProxy inbounds plus an
implicit enabled engine-cache path under `cache/sing-box.db` (explicit paths retain
their meaning), and passes the effective JSON to `sing-box check` and `sing-box run` via
an immutable sealed anonymous memory descriptor (`memfd_create`, `-c /proc/self/fd/3`),
**so effective configurations carrying node credentials are never written to disk**.
Comments and formatting stay in `config/sing-box.json`.

**Subscriptions are intentionally external to `fluxd`.** Flux does not fetch, parse, or
refine remote subscriptions and does not fill empty template groups — manage
`config/sing-box.json` directly, with `sub-store` / a converter, or with a `sing-box`
JSON subscription URL. An optional, standalone, user-run reference script ships at
`/data/adb/modules/flux-rs/etc/update-subscription.sh` (not executed or managed by
`fluxd`; requires `curl` and optional `jq`, strips `inbounds`, runs `sing-box check`,
and atomically replaces `config/sing-box.json` with a `.bak` copy).

**The running daemon only reads `config/`.** Persistent engine caches (`cache/sing-box.db`
and rule-set caches) live under `cache/`, while `run/` holds locks, `control.sock`,
`fluxd.log`, and `service.log` (capped at 64 KiB by the supervisor on startup); both
persist across reboot and upgrade. Never unlink a live daemon lock or socket. A missing
`flux.toml` is an error, not a request to select more apps.

After rebooting once, copy `/data/adb/modules/flux-rs/etc/sing-box.example.json` (or
your own `sing-box` config without `inbounds`) to `/data/adb/flux-rs/config/sing-box.json`
and put your real node(s) in it. Once capable and `sing-box.json` passes `sing-box check`,
Flux arms your policy before starting `sing-box`. Later toggles and saved configuration
edits take effect without rebooting.

For details or diagnostics after that first reboot:

```sh
FLUXD=/data/adb/modules/flux-rs/bin/fluxd
$FLUXD status
$FLUXD check           # add --dump to print effective JSON to stdout
```

`check` is optional diagnostics, not an activation prerequisite. `check --dump` writes
diagnostics to stderr and prints the effective JSON (including credentials) to stdout
without leaving a file on disk. See the [configuration guide](docs/guide/how-to.md) for
examples.

The manager's WebUI entry opens `webroot/index.html`, which stays on the
manager's own origin to render a read-only live status card (`fluxd status --json`)
and, when an active `clash_api` + `external_ui` is configured in `sing-box.json`,
exposes an `Open Clash UI` button that launches the external browser via
`fluxd open-ui` (`fluxd ui-url` also prints the encoded URL on the command line)
— never navigating the privileged manager WebView to cleartext `http://` or
reading node secrets or `clash_api.secret` into WebView JavaScript, `status --json`,
or `bugreport`. The module toggle remains the only switch.

`fluxd bugreport` creates a redacted diagnostic ZIP (including redacted tails of
`run/fluxd.log` and `run/service.log`). Raw config files are never included and
logcat is excluded by default; `--with-logcat` is explicit opt-in and `--raw`
disables address redaction with a warning.

## Build and verify

Dependency versions are not pinned. Rust follows `stable`, Cargo requirements
are open, and `Cargo.lock` is a local generated resolution; `cargo update`
refreshes it. Packaging resolves the latest stable official `sing-box` commit
tarball once per operation and compiles it with **zero Go source patches** using
Go (`tools/ci/setup-go.sh`), the allowlisted official build tags, and the
configured Android NDK (API 31, 16 KiB `PT_LOAD` alignment, `DT_RELR`). `fluxd`
compiles no C and needs no BPF toolchain: the one kernel program is assembled by
the Rust code that loads it. Packaging has one entry point and an explicit
16-entry file allowlist.

```sh
cargo test --workspace
cargo xtask doc-check
cargo xtask engine-check
cargo xtask verify-package
```

`verify-package` performs two clean Android release builds (both `fluxd` and
`sing-box`, from clean `GOCACHE` directories) and requires byte-identical
deterministic DEFLATE/STORE module ZIPs from the same resolved dependencies. It
verifies the official `sing-box` source tarball, enforces strict 16 KiB ELF
alignment on both executables, checks the host build's exact version and tag set,
records actual inputs in `build-info.toml`, and writes `flux-rs-v<version>-arm64.zip`
plus `dist/SHA256SUMS`. Builds that resolve different upstream versions are not
expected to match.

Only a signed annotated `v*` tag whose suffix exactly matches
`[workspace.package] version` can run the release workflow (`-rc.` tags are
published as `--prerelease`). The release publishes `update.json` (matching
`module.prop`'s `updateJson`) alongside the module ZIP, `SHA256SUMS` (covering
both the module ZIP and `update.json`), and the
sing-box source archive for the same resolved upstream revision.

## Documentation and license

The normative implementation contract lives under `docs/spec/` (six topic-based
RFC 2119 specifications; **where the spec and the code disagree, the code is
wrong**):

- [`docs/spec/contract.md`](docs/spec/contract.md) — scope, goals, boundaries,
  kernel floor, verification matrix, and pre-release acceptance
- [`docs/spec/dataplane.md`](docs/spec/dataplane.md) — policy routing, ORTC
  tables, `sk_lookup`, `flux0` anchor, `SOCK_DESTROY`, and reconciliation
- [`docs/spec/engine.md`](docs/spec/engine.md) — inbound injection, `memfd`
  delivery, zero-patch trimmed `sing-box` build, packaging, and release freeze
- [`docs/spec/control.md`](docs/spec/control.md) — reactor state machine,
  `flux.toml`, multi-user discovery, `webroot` redirect, and SSID activation
- [`docs/spec/interaction.md`](docs/spec/interaction.md) — CLI, control socket,
  `status`, `module.prop`, exit codes, and `bugreport`
- [`docs/spec/failures.md`](docs/spec/failures.md) — failure matrix, error and
  warning tokens, and recovery semantics

Supporting documentation (Chinese):

- [`docs/philosophy.md`](docs/philosophy.md),
  [`docs/engineering.md`](docs/engineering.md),
  [`docs/decisions.md`](docs/decisions.md), and
  [`docs/roadmap.md`](docs/roadmap.md)
- Guides: [`introduction.md`](docs/guide/introduction.md),
  [`how-to.md`](docs/guide/how-to.md),
  [`architecture.md`](docs/guide/architecture.md),
  [`network-policy.md`](docs/guide/network-policy.md), and
  [`dev-setup.md`](docs/guide/dev-setup.md)

There is no private kernel ABI: what Flux writes to the kernel is planned in
`flux-core::admission` and `flux-core::steer`.

Flux-rs is GPL-3.0-only. The zero-patch trimmed `sing-box` binary is compiled
from official GPL-3.0-or-later source; see `THIRD_PARTY_NOTICES.md` and the
release's corresponding source archive.
