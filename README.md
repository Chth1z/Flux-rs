# Flux-rs

Flux-rs is transparent per-app proxying for rooted Android. The apps you picked
are handed to an **unmodified** official
[sing-box](https://github.com/SagerNet/sing-box) binary by the kernel's own
routing tables; every other app is left exactly as Android routes it. It does
not create a VPN, does not load a kernel module, and does not alter a packet's
addresses or ports.

> **Status:** workspace is **1.0.0-rc.7**. Preparing the 1.0.0 candidate for
> owner review. The normative
> contract lives in `docs/spec/`; the workspace manifest is the version source.
> A signed release tag is the only release channel. Development packages carry
> their Git revision and are not formal releases. Current software evidence and
> remaining device validation are tracked in `docs/plan/implementation.md`.

## What it does

Before a connection leaves a device, the kernel asks its routing policy where
the destination is. Flux adds rules to that policy for the UIDs you selected,
and for them the answer is "deliver it on this device": the packet crosses
loopback with its headers untouched, and one small `sk_lookup` program hands
the flow to four sing-box TProxy listeners. For an app you did not select, for
ICMP, and for a destination you listed as direct — the shipped list is the
private address ranges — the rules do not match or the table says "carry on",
and Android answers as if Flux were not installed.

Nothing of Flux's runs on a packet. An unselected app pays a UID comparison per
rule when its route is looked up, and nothing per packet.

**Flux obeys the configuration: a selected app is proxied, or it is offline.**
While the switch is on, what your configuration sends to the proxy never goes
direct because something failed:

- **Direct is what the configuration says is direct**: the app is not
  selected, the destination is on your direct list, or `[capture]` turned the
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
and the manager's module description ends a failure line with
`选中的应用已断网` whenever the selected apps are being held (`traffic == held`).
On cold start, the **Capability/Bootstrap Gate** (C17) keeps traffic **Direct**
and reports the error loudly if the device is incompatible or no node source has
been configured yet (`engine_config_unfilled`), so an unconfigured install never
locks out the phone. Once capable and a valid non-empty candidate exists
(including on reboot with cached/manual nodes), Flux arms the policy **before**
starting `sing-box` and holds it fail-closed until the switch is turned off or
`[ssid]` pauses it.

Flux does not occupy the system VPN slot, load a kernel module, attach
netfilter, TC or cgroup hooks, use fwmarks or iptables, touch Android's own
rules and routes, change a system-wide sysctl, inject SELinux policy, or ship a
Flux WebUI. Everything it puts in the kernel carries its own tag, and it
removes only what carries that tag. Hotspot / tethering capture is permanently
out of scope (Android's IPv6 tether offload in `offload.c` redirects forwarded
traffic on TC ingress before routing); `[capture]` holds cleanly `wifi` and
`cellular`. A selected app's flow is answered before Android's VPN rules are
consulted; that composition has no switch.

## Requirements

| Item | Requirement |
|---|---|
| Root manager | Magisk, KernelSU, or APatch (no minimum beyond module support) |
| CPU | arm64/aarch64 |
| Kernel floor | 5.15 |
| Base page | Checked dynamically against `bin/sing-box` ELF `PT_LOAD` alignment & congruence (`flux_core::elf`; official releases through `1.14.9` require `4096`) |
| Runtime | initial Android network namespace; policy routing, TUN/TAP, `pidfd_getfd`, and `bpf(2)`, all enabled across stock GKI `5.15`–`6.18` |

The version and kernel floor are courtesy filters, not capability proof.
Activation runs an isolated `unshare(CLONE_NEWNET)` + cross-process
`pidfd_getfd` capability probe and stays `Inactive` (fail-loud **Direct** on
cold start) on the first unsupported capability or ELF page-size mismatch. Flux
uses stock kernel interfaces only and depends on no exported kernel symbol, so
it does not care whose build of the kernel it is. `fluxd` itself is built 16 KiB
aligned and congruent, and dynamically checks `bin/sing-box` against
`sysconf(_SC_PAGESIZE)` so any future 16 KiB-aligned official upstream release
works automatically without patching `sing-box`.

All device measurements so far come from one phone, an SM-S9180 on a
third-party 5.15 kernel under KernelSU. A stock GKI kernel, Magisk and APatch
are not yet measured; `docs/plan/implementation.md` lists what is open.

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
   user config needs a `sniff` rule and a `hijack-dns` rule. The shipped default
   contains both; `fluxd check` warns, but does not reject, if equivalent DNS
   handling is absent.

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
  TProxy design (including Flux-rs) must be re-evaluated (`docs/spec/blueprint.md` §2.2.3(9)).
- `[capture] wifi` / `cellular` follow the class of the device's default
  network, not the interface an individual packet would have left on.
- A peer cannot connect *into* a selected app from an address the
  configuration sends to the proxy: the app's reply is routed like any other
  flow of that app. The shipped direct list covers the private ranges, so
  devices on your local network still can.
- Private address space is direct because the shipped `flux.toml` lists it,
  not because it is built in. Take the four prefixes off the list and local
  traffic enters the engine like any other, to be routed by the template's
  rules; it is then also held whenever the engine is down.

## Install and first use

Verify the release's `Flux-rs-v<version>-arm64.zip` against the adjacent `SHA256SUMS`, then install
it from the Magisk, KernelSU, or APatch manager app. **A fresh install
lands as a disabled module on purpose**, so installation alone does not capture
traffic. Upgrades preserve the switch, template and explicit settings; structural
TOML migrations retain original files under `run/migrations/`.

The switch is your root manager's own module toggle. `fluxd` watches that file
with inotify, so toggling the module takes effect immediately instead of at the
next boot, and there is no separate switch file, no `action.sh` and no second
place to look. `fluxd enable` / `fluxd disable` write the same file. The
manager's module description doubles as a live status readout, for example
`🥰 [RUNNING] PID: 1234 · 黑名单 · 排除清单 3 项`.
This reports local capture readiness, not Internet connectivity.

Configuration lives in cleanly **two user files**:

- `/data/adb/flux-rs/config/flux.toml` — which apps (supporting all active
  Android users — primary `0`, Work Profile, Private Space, Dual Apps — via bare
  `packageName` or single-user `u:packageName`, with GMS/AOSP captive-portal
  login packages excluded by default), which destinations and which Wi-Fi
  networks (each as `mode` + `list`), which network classes to proxy on
  (`[capture]` `wifi` / `cellular`), the ordered `[nodes] sources` list, plus
  optional `[nodes.fetch]`, `[nodes.refine]`, `[nodes.groups]`, and `[log]`
  tables (built-in defaults when omitted). The shipped `[cidr]` blacklist holds
  the four private ranges. Each destination entry is a kernel route, so tens of
  thousands of prefixes cost nothing per packet.
- `/data/adb/flux-rs/config/template.json` — the sing-box configuration
  template: DNS, routing rules, official upstream SagerNet `.srs` rule-sets, and
  the skeleton of the selector groups.

**You edit the template; Flux generates what the engine runs.** From the
template plus manual and available subscription nodes it produces `run/sing-box.<generation>.json`,
filling the selector groups that are still vacant and appending the refined
nodes. Generation preserves the template
menus and native policy. Runtime completion injects the two TProxy inbounds and
supplies an implicit enabled engine-cache path under `run/cache/`; explicit paths
retain their meaning. Comments and formatting stay in the source template. A
subscription update needs no manual merge.

The shipped bootstrap template is the original Flux module's, so both projects
present the same shape: DNS splitting with fakeip, `clash_mode` rules, remote
rule-sets, and `PROXY` as a menu over the regional groups `HK`/`TW`/`JP`/`SG`/
`US`. It contains no servers, no subscription and no credentials — those five
groups are empty, waiting for matching nodes to fill them — and it declares no
inbound of its own, because Flux injects two tproxy inbounds. The original's
control panel is in the file too, commented out with its secret blank: a default
must not open a port that every app on the device can reach, but you should not
have to discover the panel exists either.

Until something fills those groups the template is not a runnable configuration,
and Flux stays `Inactive` (fail-loud Direct on cold start) reporting
`engine_config_unfilled`. Once nodes exist, any regional group matching zero
nodes is **pruned** from parent selectors (`PROXY`/`GLOBAL`/`AUTO`) when
populated siblings remain, or bound to an internal `flux-empty-group` `block`
outbound if directly referenced — **never `DIRECT`** — with a
`region_empty:<tag>` warning.

**The running daemon only reads `config/`.** Installation owns one-time
configuration migrations (including folding any legacy `config/advanced.toml`
into `config/flux.toml`). `run/` contains logs, caches, generated files and IPC;
it persists across reboot and upgrade. Never unlink a live daemon lock or socket.
A missing main configuration is an error, not a request to select more apps.

After editing the configuration, enable the module in the manager and reboot
once. Once capable and a valid non-empty candidate exists, Flux arms your policy
before starting `sing-box`, validates the complete configuration, and fetches a
subscription when configured — as itself, so the fetch is not held. Valid manual
nodes can run while an optional subscription is unavailable; the fetch error
remains visible. Later toggles and saved configuration edits take effect without
rebooting.

For details or diagnostics after that first reboot:

```sh
FLUXD=/data/adb/modules/Flux-rs/bin/fluxd
$FLUXD status
$FLUXD check
```

`check` is optional diagnostics, not an activation prerequisite. It does not
fetch subscriptions. If neither manual nodes nor a cached response fill the
template, it reports `engine_config_unfilled`.

### One node-source list

```toml
[nodes]
sources = ["https://provider.example.invalid/sub", "@nodes.txt"]
```

Use either input alone or mix several subscriptions, local files and inline
sharing URIs. A local file contains one manual URI per line. Sources preserve
order; an exact duplicate remote URL contributes once. HTTP(S) strings identify
subscriptions, so an HTTP proxy is explicit: `{ node = "http://user:password@proxy.example.invalid:8080#HTTP" }`.
Manual names remain untouched, and conflicting tags report source positions.

The original regional menus remain unchanged: use a matching regional name,
reference a node tag in a menu, or add an empty `AUTO` selector for all nodes.
Optional `[nodes.refine]`, `[nodes.fetch]`, `[nodes.groups]`, and `[log]` live
directly inside `flux.toml`. No second TOML file, overlapping configuration
layers, or user modes are needed. Native engine policy stays in the template.
See the [configuration guide](docs/guide/how-to.md) for examples.

Accepted raw responses live in `run/cache/sources/<source-id>.raw`, identified by
the exact URL. There is no second URL marker file. Local policy edits reuse the
raw response offline; failed refreshes keep the schedule and accepted cache.
Default logs and diagnostic bundles also live under `run/`. Required licence
materials accompany the ZIP without becoming runtime installation prerequisites.

The manager's WebUI entry opens a redirect page for the external controller
configured in the template's optional `clash_api` block. When no controller is
configured, it explains how to enable one. The module toggle remains the only
switch.

`fluxd bugreport` creates a redacted diagnostic ZIP. Raw config files are never
included and logcat is excluded by default; `--with-logcat` is explicit opt-in
and `--raw` disables address redaction with a warning.

## Build and verify

Dependency versions are not pinned. Rust follows `stable`, Cargo requirements
are open, and `Cargo.lock` is a local generated resolution; `cargo update`
refreshes it. Packaging resolves the latest stable official sing-box once per
operation and uses the configured NDK. Nothing in the build is C, and it needs
no BPF toolchain: the one kernel program is assembled by the Rust code that
loads it. Packaging has one entry point and an explicit file allowlist.

```sh
cargo test --workspace
cargo xtask doc-check
cargo xtask template-check
cargo xtask verify-package
```

`verify-package` performs two clean Android release builds and requires
byte-identical module ZIPs from the same resolved dependencies. It verifies the
official sing-box archive, measures ELF alignment, records actual inputs in
`build-info.toml`, and writes the ZIP plus `dist/SHA256SUMS`. Builds that resolve
different upstream versions are not expected to match.

Only a signed annotated `v*` tag whose suffix exactly matches
`[workspace.package] version` can run the release workflow. The release also
publishes the sing-box source archive for the same resolved upstream revision,
including upstream build scripts and dependency manifests.

## Documentation and license

The implementation contract is `docs/spec/blueprint.md`, one document, complete
on its own; **where it and the code disagree, the code is wrong.**
`docs/guide/architecture.md` is the short engineering orientation. There is no
private kernel ABI: what Flux writes to the kernel is planned in
`flux-core::admission` and `flux-core::steer`.

Flux-rs is GPL-3.0-only. The unmodified sing-box binary is
GPL-3.0-or-later; see `THIRD_PARTY_NOTICES.md` and the release's corresponding
source archive.
