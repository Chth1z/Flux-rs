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
ICMP, and for a destination that is private or that you listed as direct, the
rules do not match or the table says "carry on", and Android answers as if Flux
were not installed.

Nothing of Flux's runs on a packet. An unselected app pays a UID comparison per
rule when its route is looked up, and nothing per packet.

The failure boundary is deliberately exact:

- Until a flow has been admitted — the app is not selected, the destination is
  private or listed as direct, that address family has no network, `[capture]`
  turned the network's class off, or Flux is not armed — it is **Direct**.
- Once admitted, a flow is delivered to the engine or dropped. It is never
  handed to another socket on the device and never falls back to its real
  destination. Already-admitted TCP is therefore not promised fail-open.
- Before capture is taken away from a live TCP connection — you deselect the
  app, disable Flux, or the engine is replaced — that connection is reset, so
  the app reconnects at once instead of hanging on a path that changed.
- If the daemon is killed, capture goes with it: the capture routes hang on a
  network device that exists only while the daemon holds it open. Selected
  apps are Direct until it is restarted.
- An engine event-loop livelock while its listeners remain present cannot be
  detected. There is no heartbeat or active connectivity probe.

Flux does not occupy the system VPN slot, load a kernel module, attach
netfilter, TC or cgroup hooks, use fwmarks or iptables, touch Android's own
rules and routes, change a system-wide sysctl, inject SELinux policy, or ship a
Flux WebUI. Everything it puts in the kernel carries its own tag, and it
removes only what carries that tag. Hotspot / tethering capture is not
implemented yet: `[capture] hotspot` is reserved, off by default, and turning
it on only produces a warning. A selected app's flow is answered before
Android's VPN rules are consulted; that composition has no switch.

## Requirements

| Item | Requirement |
|---|---|
| Root manager | Magisk, KernelSU, or APatch (no minimum beyond module support) |
| CPU | arm64/aarch64 |
| Kernel floor | 5.15 |
| Base page | exactly 4096 bytes |
| Runtime | initial Android network namespace; policy routing, TUN/TAP and `bpf(2)`, all of which a GKI kernel has |

The version and kernel floor are courtesy filters, not capability proof.
Activation performs the real operations and stays `Inactive`/Direct on the
first unsupported capability or ownership conflict. Flux uses stock kernel
interfaces only and depends on no exported kernel symbol, so it does not care
whose build of the kernel it is. A 16 KiB base-page device is currently
unsupported; the previously tested sing-box 1.13.19 ELF has 4 KiB `PT_LOAD`
alignment; `fluxd` itself is built with at least 16 KiB alignment so it can
report the refusal cleanly.

All device measurements so far come from one phone, an SM-S9180 on a
third-party 5.15 kernel under KernelSU. A stock GKI kernel, Magisk and APatch
are not yet measured; `docs/plan/implementation.md` lists what is open.

## Per-app DNS boundaries

Android normally `fchown()`s plaintext system-resolver sockets to the requesting
app. Flux therefore captures a selected app's UDP/TCP port-53 queries with the
same per-app boundary as its other traffic. Five qualifications are part of
the product contract:

1. System Private DNS (DoT/strict encrypted DNS) uses the system DNS UID and is
   not captured. Flux does not turn it off. sing-box cannot apply its domain
   rules to those resolutions.
2. On an OEM configuration with `enforce_dns_uid`, even plaintext system DNS is
   attributed to the system DNS UID and remains Direct. Flux has no view from
   which to detect it; the symptom is that domain rules stop applying to
   system-resolver lookups while the app's own traffic is still proxied.
3. mDNS (`224.0.0.251:5353` and `[ff02::fb]:5353`) is multicast, which is never
   captured, and remains Direct.
4. A resolver at a private address is not captured. On a Wi-Fi network whose
   DHCP names the router (`192.168.1.1`, say) as the resolver, a selected app's
   system DNS query leaves directly while its connections are proxied; domain
   rules then act on what `sniff` recovers from each connection, and fakeip
   does not come into play on that network.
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
- A socket an app has bound to a network device is not captured; it goes where
  the app bound it.
- `[capture] wifi` / `cellular` follow the class of the device's default
  network, not the interface an individual packet would have left on.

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

Configuration responsibilities are separate:

- `/data/adb/flux-rs/config/flux.toml` — which apps, which destinations and
  which Wi-Fi networks, each as a mode plus a list; which classes of network
  to proxy on (`[capture]` wifi / cellular; hotspot is reserved); and the
  ordered `nodes.sources` list. Apps, CIDR and SSID default to an empty
  blacklist; use an explicit whitelist to select only named apps. Capture
  defaults to wifi and cellular on. The destination list may be large: each
  entry is a route in the kernel's own table, so a list of tens of thousands
  of prefixes costs nothing per packet.
- `/data/adb/flux-rs/config/advanced.toml` — optional fetch, refinement, group
  matching and daemon-log retention policy. Omitted settings use built-in defaults.
- `/data/adb/flux-rs/config/template.json` — the sing-box configuration
  template: DNS, routing rules, and the skeleton of the selector groups.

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
and Flux says so instead of starting the engine on it: `check` and the module
description report which groups are waiting. A region your provider has no node
for becomes `DIRECT`, so one unused group never takes the configuration down.

**The running daemon only reads `config/`.** Installation owns one-time
configuration migrations. `run/` contains logs, caches, generated files and IPC;
it persists across reboot and upgrade. Never unlink a live daemon lock or socket.
A missing main configuration is an error, not a request to select more apps.

After editing the configuration, enable the module in the manager and reboot
once. Flux validates the complete configuration before activation and fetches a
subscription when configured. Valid manual nodes can run while an optional
subscription is unavailable; the fetch error remains visible. Later toggles
and saved configuration edits take effect without rebooting.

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
Provider cleanup belongs to `advanced.toml`'s `nodes.refine`; acquisition to
`nodes.fetch`; optional selector matching to `nodes.groups`. No overlapping
configuration layers or user modes are needed. Native engine policy stays in
the template. See the [configuration guide](docs/guide/how-to.md) for examples.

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
