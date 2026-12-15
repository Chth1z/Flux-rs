# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/1.1.0/).
This project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed: B1+ hardened route-admission & C17 decisions (1.0.0-rc.7)

- **Capability/Bootstrap Gate + Boot/Runtime C15 (C17):** Cold start now validates
  the initial netns, `bin/sing-box` dynamic ELF page-size alignment/congruence,
  `flux.toml`/`packages.list`, a valid non-empty engine candidate, and an isolated
  `unshare(CLONE_NEWNET)` + cross-process `fork()` `pidfd_getfd` capability probe
  before arming any policy. Unconfigured or incapable cold starts stay **Direct**
  and fail loudly (no `· 选中的应用已断网` suffix); once capable with a valid
  non-empty candidate (including reboots with cached/manual nodes), Flux arms C15
  **before** starting `sing-box` and holds strictly fail-closed across engine
  crashes, bad reloads, and daemon `SIGKILL` (`docs/spec/blueprint.md` §2.2, §8.7).
- **Multi-user range subtraction & captive-portal defaults (C17):** Active Android
  users (`0`, Work Profile, Private Space, Dual Apps) are discovered from
  `/data/user_de/` without Binder. Bare `packageName` applies to all active users;
  explicit `u:packageName` targets user `u`. Blacklist mode subtracts excluded
  UIDs from each active user's `[10000, 19999]` range (~4–32 rules/family, no
  1024-UID blacklist ceiling). Shipped `flux.toml` excludes
  `com.google.android.captiveportallogin` and `com.android.captiveportallogin` by
  default; missing blacklist entries emit a non-fatal `app_not_installed:<pkg>`
  warning, while whitelist rejects only when a non-empty list resolves to 0 UIDs.
- **Consolidated 2-file user configuration (C17):** Folded `config/advanced.toml`
  into optional `[nodes.fetch]`, `[nodes.refine]`, `[nodes.groups]`, and `[log]`
  tables inside `config/flux.toml` (cleanly two user files: `flux.toml` +
  `template.json`; 15-item module ZIP allowlist). Upgrades migrate any existing
  `advanced.toml` into `flux.toml`, back up originals in `run/migrations/`, and
  retire `advanced.toml`.
- **Permanent removal of `[capture] hotspot` (C17):** Android's IPv6 tether
  offload (`offload.c:64-247`) bypasses routing before `LOCAL_IN`/`FORWARD`;
  `[capture]` now accepts only `wifi` and `cellular`, and `hotspot` fails parsing
  citing that boundary.
- **Dynamic ELF page-size & congruence check (C17):** Added `flux_core::elf` to
  check `PT_LOAD` `p_align >= page_size` and `(p_offset % page_size) == (p_vaddr
  % page_size)` at runtime against `sysconf(_SC_PAGESIZE)` (and at packaging time
  for `fluxd` and `sing-box`), unlocking 16 KiB automatically once upstream
  publishes 16 KiB-aligned official `sing-box` assets while keeping C7 intact.
- **Fail-closed empty regional groups & official `.srs` rule-sets:** Empty
  regional groups are pruned from parent selectors (`PROXY`/`GLOBAL`/`AUTO`) when
  populated siblings remain, or bound to an internal `flux-empty-group` `block`
  outbound if directly referenced — never `DIRECT` — with a `region_empty:<tag>`
  warning. Default `module/template.json` now uses official SagerNet upstream
  `.srs` URLs instead of third-party mirrors.
- **Dataplane & reactor hardening:** 3-step `self_addr` sync (`add -> reconcile ->
  prune`), `bpf.rs` `/proc/thread-self/ns/net` support for isolated netns probes,
  `fluxd` decomposed into `epoll.rs` and `ssid.rs`, fixed `(Paused, EngineExited)`
  and `Command::RestartEngine` reactor handling, and fixed `tools/ci/setup-ndk.sh`
  to locate `sdkmanager` under `$ANDROID_HOME/cmdline-tools` and reuse
  preinstalled NDKs.

### Changed: what a failure means (1.0.0-rc.7)

- **A selected app is proxied, or it is offline once armed.** Under the
  Capability/Bootstrap Gate + Boot/Runtime C15 (C17), cold start stays **Direct**
  and fails loudly if the device is incapable, `flux.toml`/`packages.list` is
  invalid, or no valid non-empty engine candidate exists yet (including
  `engine_config_unfilled`, `engine_check_failed`, or `unsupported_page_size`).
  Once capable and a valid non-empty candidate is verified (including on reboot
  with cached/manual nodes), Flux arms C15 **before** starting `sing-box`; from
  that point forward, while the switch is on, every flow the policy sends to
  the proxy is proxied or does not leave the device across engine crashes,
  reloads, bad updates, and daemon `SIGKILL` (`docs/spec/blueprint.md` §2.2, §8.7).
- **What this means on first use.** The shipped `[apps]` selects ordinary apps
  across all active Android users (excluding GMS/AOSP captive-portal login
  packages by default). If enabled before adding a node source, cold start
  reports `engine_config_unfilled` and stays **Direct** without locking out the
  phone; once configured and armed, every subsequent reboot and runtime failure
  holds fail-closed until fixed or switched off.
- **The switch always lets everything out.** Turning the module off removes
  everything of Flux's from the kernel at once. When no daemon is running —
  it was killed and its supervisor with it — `fluxd disable` and `fluxd stop`
  remove what it left in force themselves, and so does installing a package.
- `status` has a new line and JSON field, `traffic`: `proxied`, `held` or
  `direct`. `Inactive` alone no longer says what the selected apps are
  getting. The manager's module description ends a failure line with
  `选中的应用已断网` strictly when `traffic == held`.
- An engine restart or configuration switch no longer takes Flux's rules,
  routes or network device out of the kernel and puts them back. A connection
  attempted during the gap waits for the next engine instead of going direct.
- A device whose page size `bin/sing-box`'s `PT_LOAD` alignment/congruence
  does not support reports `unsupported_page_size:<ps>` and stays **Direct** on
  cold start instead of arming an unserviceable floor.

### Changed: names and destinations (1.0.0-rc.7)

- **Private address space is configuration, not a built-in exception.** The
  reserved destinations are now only those that cannot be delivered to a proxy
  at all: this device's own addresses, loopback, link-local, multicast and
  broadcast. `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and `fc00::/7`
  are direct because the shipped `flux.toml` lists them under `[cidr]`.
  Removing them sends local-network traffic into the engine, to be routed by
  the template's rules; devices on the local network can then no longer
  connect into a selected app, and local traffic is held whenever the engine
  is down. `fluxd check` warns (`private_follows_final`) when private space is
  handed to an engine configuration that has no rule for it.
- **Upgrading from an earlier candidate:** your existing `flux.toml` does not
  contain those four prefixes, and the installer does not edit it. After the
  upgrade local-network destinations enter the engine. Add the four prefixes
  to `[cidr]` `list` to keep them direct.
- **A selected app's name lookups always reach the engine**, whatever the
  direct list says and wherever the resolver is. Earlier candidates left a
  query to a resolver at a private address direct, so on a network whose DHCP
  names the router as the resolver, fakeip and DNS rules did not apply. The
  cost: a name only the local resolver knows — a router's hostname, an
  intranet domain, a captive portal's sign-in page — resolves only if the
  engine's DNS rules send it to a resolver that knows it. Sign in to a captive
  network with the module off or with the sign-in app excluded.
- A fakeip range that overlaps a destination the policy sends direct —
  reserved or listed — is refused, as before; the documents now say "listed"
  too.

### Changed: the data plane (1.0.0-rc.7)

The entries further down that mention TC, a veth, `FLUX_ABI_MAGIC`, per-UID
statistics or a kernel module describe data planes that have since been
replaced. They are kept because they are what happened.

- **Admission is a route.** For each range of selected UIDs, rules send TCP and
  UDP route lookups to a table whose answers are `throw` (leave it to
  Android), `local` (deliver on this device) and, under each `local`, an
  `unreachable` that answers when the `local` is gone. A captured flow crosses
  loopback with its headers untouched, and one `sk_lookup` program hands it to
  the engine's listener (`docs/spec/blueprint.md` §2, §7, §8). Flux ships no
  kernel module and attaches no netfilter, TC or cgroup hook; none of its code
  runs on a packet.
- **Why.** The `LOCAL_OUT` module of rc.4 to rc.6 needed eight symbols that are
  not in the android13-5.15 KMI lists. It loaded on the one test device
  because that device runs an untrimmed third-party kernel, which says nothing
  about a stock one (`docs/history/review-log.md` §0.6.74).
- Turning the module off, `fluxd disable` and `fluxd stop` leave nothing of
  Flux in the kernel. A daemon that is killed loses capture at once: the
  capture routes hang on a network device that exists only while the daemon
  holds it open. What is left is the route underneath, which refuses the flow
  instead of letting it out.
- A live TCP connection is reset before capture is taken away from it — the
  app deselected, a destination listed as direct, a `[capture]` class turned
  off, an `[ssid]` pause, disable — so it reconnects at once instead of
  hanging on a path that changed underneath it.
- A captured flow that finds no engine gets no socket at all. It is never
  handed to another socket on the device and never sent to its real
  destination.
- `[cidr]` entries are routes in the kernel's own table: up to 65 536 prefixes
  per family at no per-packet cost. The refusal to run on kernels 6.6.0 to
  6.6.46 (`unsupported_lpm_trie_kernel`) is gone with the BPF trie it guarded.
- `[capture] wifi` / `cellular` now follow the class of each address family's
  default network rather than the interface of each packet. `[capture] hotspot`
  is permanently removed due to Android's IPv6 tether offload (`offload.c`).
- A network handover no longer leaves `Active`: the capture route follows the
  default network, and a handover that interrupts a kernel dump is retried
  instead of being treated as a failure.
- `status` shows, per address family, the uplink being proxied, and the
  steering counters `steered` / `miss` / `error`. The `kmod` line is gone. In
  the JSON form `policy`, `uplinks` and `counters` changed shape, `traffic`
  is new and `abi_magic` no longer exists. New error tokens: `netns_mismatch`,
  `bpf_denied`, `steer_load:*`, `steer_attach:*`, `anchor*`, `rule_*`,
  `route_*`, `listener_take:*`, `listener_register:*`. Tokens of the retired
  data planes (`lkm_*`, `tc_*`, `veth_*`, `clsact_*` and the rest listed in
  `docs/spec/failures.md` §23) are no longer produced.
- Proxied bytes are accounted by Android to the system, on the engine's
  root-owned socket, rather than twice against the app.

### Fixed (1.0.0-rc.7)

- `fluxd enable` after a completed `fluxd disable` — or turning the module off
  and on again in the manager — did nothing until the daemon was restarted.
- `fluxd reload` while disabled said it re-validated the configuration and
  discarded the result. It now reports what `fluxd check` reports.
- The daemon refuses to run outside the initial network namespace
  (`netns_mismatch`), as the contract always required.
- The daemon no longer wakes whenever Android writes an unrelated file into
  `/data/system`. It watched that directory to notice `packages.list`
  changing; it now watches the file itself.

### Removed (1.0.0-rc.7)

- `kmod/` and `bpf/`, and with them every line of C that was built: the steering program is
  assembled by the Rust code that loads it. Building needs no clang with a BPF
  backend, no libbpf headers and no bpftool.
- `cargo xtask abi-check` and `cargo xtask btf-check`, which compared a C
  header and a hand-written BTF blob with their Rust mirrors. There is no
  private kernel ABI left to compare.
- The Phase 3 to 7 device suites. `plane` drives the data plane against a real
  kernel — in a network namespace on any Linux host and in CI, or on a device
  — and `daemon_device` runs the daemon with the official engine
  (`tools/phase0/README.md`).

### Added

- Subscriptions (`docs/spec/blueprint.md` §28). `[subscription]` in `flux.toml`
  names a URL; `fluxd` fetches it on a worker thread, accepts either a sing-box
  JSON document or a base64 URI list (`vmess`, `vless`, `trojan`, `hysteria`,
  `hysteria2`, `tuic`, `ss`, `socks`, `http`), refines the nodes by the rules in
  `flux.toml`, and fills the template's selector groups. The raw response is
  cached in `run/subscription.raw`, so changing a refinement rule never needs
  the network. Refresh is driven by a one-shot timer and by the default route
  coming back, never by polling; `fluxd subscribe` triggers one fetch. Root
  certificates come from the device's own store, including user-installed CAs.
  A fetch that yields zero usable nodes, or a merged config that fails
  `sing-box check`, leaves the running generation untouched.
- The user owns `config/template.json`; Flux generates `run/sing-box.<gen>.json`
  from it plus the subscription and never writes back. Generation is a pure
  function with a machine-checked test: put the template's outbounds back and
  the result equals the template byte for byte, key order included.
- `flux.toml` gained the same allow/deny shape for every dimension — `[apps]`,
  `[cidr]`, `[interfaces]`, `[ssid]` — each a `mode` plus a `list`, with `@file`
  entries read from `config/`. The two flat keys `apps` and `bypass_cidrs` are
  gone. Editing the template, a list file or a refinement rule regenerates,
  validates and rotates; a rotation happens only when the generated bytes
  actually differ.
- `[ssid]` in `flux.toml` now does something (`docs/spec/blueprint.md` §29).
  Flux reads the connected Wi-Fi network's name over nl80211 — generic netlink,
  never binder or `dumpsys` — and pauses on a listed network (blacklist) or off
  every unlisted one (whitelist), resuming when the network changes. A pause is
  the same transition as switching the module off, reported as `Inactive`; the
  network name itself never appears in `status`, `module.prop`, the log or a
  bug report. With an empty list nothing is opened or read.
- Bypass prefixes are tagged `RESERVED` (loopback, link-local, multicast, the
  listener addresses) or `POLICY` (the user's list), and `flux_control` carries
  the list direction, which is what makes a CIDR *whitelist* expressible without
  inverting the mechanism's own reserved ranges. `FLUX_ABI_MAGIC` moved to
  `0xF10C0904`; the struct layout is unchanged, the contract is not.
- Incremental 0.9.1 design contract (`docs/history/blueprint-0.9.1.md`) that leaves
  the 0.9.0 blueprint content unchanged, records every known cross-document
  conflict as a stable `R091-*` correction, and defines baseline-plus-delta
  precedence without changing the workspace version or release status.
- `ifaces[].pref` in the status response: the TC preference each interface's
  capture filter actually occupies, chosen per interface (R091-05). Additive
  optional field; no existing field is renamed or removed.
- Per-interface lines, traffic counters and the draining / self-address counts
  in human `status` output, which previously reported neither coverage nor
  data-plane activity (`docs/spec/interaction.md` §27.3.3).
- Live status in the manager's module list: `fluxd` rewrites the
  `description=` line of `module.prop` on every settled state change, so the
  current state is visible without a terminal. The rewrite is idempotent,
  skipped when the rendered line is unchanged, and atomic; a failure costs the
  readout and never the daemon.
- Design contract for 0.9.0 (`docs/spec/blueprint.md`), the data-plane ABI
  (`bpf/include/flux_abi.h`) and its compile-time-checked Rust mirror
  (`crates/flux-core/src/abi.rs`).
- Three-crate workspace skeleton: `flux-core` (pure logic, `unsafe` forbidden),
  `fluxd` (runtime), `xtask` (build and packaging).
- Magisk / KernelSU / APatch module envelope.
- Phase 1 (`docs/plan/implementation.md` §17.4): the complete `flux-core` pure
  logic layer — app selectors and `packages.list` resolution, CIDR
  canonicalisation with LPM key encoding and the fixed bypass set, strict
  `flux.toml` parsing, engine-config generation with tproxy
  inbound injection, the hand-written BTF blob for `tcp_decision`, the control
  wire protocol, and SemVer-derived packaging metadata — including all eight
  §15.2 logic tests.
- `cargo xtask abi-check`: clang verifies `flux_abi.h` sizes, alignments and
  field offsets against the compiled Rust mirror, field by field, for both the
  `bpf` and `aarch64` targets; string defines byte-compared; define name sets
  must match exactly. The CI escape hatch (`continue-on-error`) is gone.
- `cargo xtask package` / `verify-package`: allowlist staging (§13.1),
  automated `engine.lock` digest/size/`p_align` verification that refuses to
  package on any mismatch, `p_align >= 0x4000` enforcement for `fluxd`, and a
  deterministic ZIP — two clean builds hash identically, asserted in CI.
- `cargo xtask doc-check` (in CI), over `docs/`, `tools/` and the root markdown:
  chapter map, relative links, identifier resolution across the registered
  namespaces, decision status registries, `FLUX_SEC_*`/`SEC_*` identity within
  the measured-usable set, and overturn numbering consistency.
- Phase 2–7 runtime: root-only control socket and event-driven reactor;
  typed rtnetlink ownership/cleanup; embedded raw-syscall BPF loader; exact TC
  attachment and liveness admission; official sing-box check/readiness,
  generation switching and crash recovery; policy/config/topology convergence;
  per-UID statistics, status hints and privacy-preserving bug reports.
- Phase 8 module lifecycle: one `service.sh` boot path for Magisk, KernelSU and
  APatch; structured root-manager/runtime-mode status; the manager's module
  toggle as the single inotify-watched switch with a live module description;
  synchronous narrow uninstall; blueprint-minimal direct bootstrap config with
  no remote rule-set or WebUI downloads.
- Signed-tag release workflow with tag/workspace-version equality,
  reproducible package verification, git-commit provenance, SHA256SUMS, and the
  pinned official sing-box Corresponding Source archive beside the module ZIP.

### Fixed

- Disable and stop are no longer blocked by a SOCK_DIAG dump while the engine
  candidate starts. Readiness is a non-blocking `ProbeReady` in epoll; an
  incomplete dump is not treated as "socket absent"
  (`docs/spec/blueprint.md` §9.5).
- Policy updates no longer mutate the live UID / bypass / self-address maps.
  `apply_policy` writes the inactive bank and commits with one frozen control
  leaf that names `policy_bank`. `FLUX_ABI_MAGIC` is `0xF10C0905`.
  `publish_inactive` never `MAP_CREATE`s; an empty spare is
  `inactive_publish_failed`.
- The §26 table now drives the reactor. `plan` returns Commands with
  identities; the adapter executes them and does not call `converge` on
  every event. Capture-side drift reattaches locally and does not freeze.
- `sing-box check` now uses the same working directory as `run`, so relative
  resources in a candidate agree. CLI `stop` is no longer success on a dead
  socket while `daemon.lock` is held. `enable`/`disable` warn when the runtime
  has not yet reached Active/Disabled. A fetch batch has a 60s wall clock and
  an 8 MiB total body budget. Map updates refuse a size that does not match
  the spec; CIDR and selector fields are private.
- `parse_pkt` requires each header to sit inside both `l3_end` and `data_end`.
  IPv6 fragments need the 8-byte Fragment header. `bpf_skb_change_type`
  failure is fail-closed on the veth. The JSON counter is
  `drop_selected_fragment`.
- `cargo xtask freeze` records a candidate's identity under `dist/freeze/`.
  Everyday `package` / `verify-package` still resolve the current official
  engine; `cargo xtask release` consumes only that list. CI and release share
  one verify workflow; Actions are pinned to commit SHAs.
- `fluxd bugreport -o` creates the output directory exclusively (mode `0700`)
  and refuses an existing path. Default redaction masks URL userinfo/query,
  credential headers, and non-reserved node tags. A fictional canary secret
  must not appear in the zip.
- Leaving Wi-Fi for cellular no longer takes the whole proxy down until the
  daemon is restarted. netd deletes an interface's `clsact` when it leaves a
  network (`docs/spec/blueprint.md` §8.5.1), and that takes Flux's egress filter
  with it; the manager then tried to delete a filter that was already gone,
  reported `tc_filter:ESTALE`, stopped the engine and blocked every convergence
  after it. Nothing cleared that state, because a filter that no longer exists
  cannot come back. A record the dump no longer backs is now read as what it is
  — there is nothing left to delete — so capture-side drift stays local instead
  of escalating into a global transaction (§26 invariant 4), and `active` and
  the generation are untouched across a handover.
- Subscription fetch on the device. `fluxd` is dynamically linked against
  Bionic so `getaddrinfo` reaches netd; a fully static binary cannot resolve
  names on Android. Lookup failures are reported as
  `subscription_fetch_failed:dns`, not `:io`.
- The original's `clash_api` control panel now ships in the template, commented
  out with its secret blank and both costs of enabling it stated in place. It
  stays off because on Android every app holding INTERNET can reach
  `127.0.0.1`, so a secretless port hands any of them the proxy's controls —
  but the panel is no longer something the user has to know exists, and the
  module's button points at the block instead of listing keys to invent.
- The bootstrap template is the original Flux module's, unchanged apart from the
  four differences Flux forces: `PROXY` is a menu over the empty regional groups
  `HK`/`TW`/`JP`/`SG`/`US` that the subscription fills. Previously `PROXY`
  pointed straight at `DIRECT` and only empty groups were filled, so a fetched
  subscription produced an Active generation that sent every captured flow
  direct.
- A template with no node to fill its groups is no longer handed to sing-box.
  Generation refuses it as `engine_config_unfilled`, naming the groups and the
  two ways to fill them, and the daemon stays Inactive and Direct instead of
  starting an engine that rejects an empty group and crash-restarts. A group the
  subscription has no node for becomes `DIRECT` rather than staying empty, so
  one unused region cannot take the configuration down.
- `check` and `status` warn (`nodes_unreferenced`) when the configuration
  carries nodes that no group selects, because selected apps still egress direct
  in that state.
- `fluxd bugreport` writes under the state root unless `-o` is given. The
  previous default was the process working directory, which is `/` in a root
  shell and is read-only.

### Changed

- The shipped bootstrap template now follows the original Flux module's
  template — DNS splitting with fakeip, `clash_mode` rules, remote rule-sets,
  `PROXY` / `GLOBAL` selectors — instead of a bare direct outbound, so both
  projects present users the same shape. It still ships no servers, no
  subscription and no credentials. `xtask` stopped enumerating allowed keys and
  now checks the four properties a default must actually have: no `inbounds`,
  no `clash_api`, no empty selector, and a fakeip IPv6 range outside `fc00::/7`.
  That last one is load-bearing: Flux bypasses all of ULA as private space, so
  the original's `fc00::/18` fakeip range would have been sent direct and every
  IPv6 fakeip connection would have failed silently.
- `parse_jsonc` skips a leading UTF-8 BOM. Editors on Windows add one routinely
  and the raw parser error points at a byte the user cannot see.
- The on/off switch is now the root manager's own module toggle
  (`/data/adb/modules/flux_rs/disable`), watched with the daemon's existing
  inotify source. Toggling the module in Magisk, KernelSU or APatch therefore
  takes effect immediately rather than at the next boot. `/data/adb/flux-rs/disable`
  is gone: there is one switch file, and `fluxd enable` / `fluxd disable` write
  that same one, so the CLI and the manager UI can never disagree.
- A fresh install now lands as a disabled *module*, which is what the manager
  shows in its list. `customize.sh` says so explicitly, because a greyed-out
  module is otherwise easy to mistake for a failed install. Upgrades leave the
  switch alone.
- The reachability field is three-valued and no longer inferred from dump
  position. Admission publishes no verdict at all; only the `flx_verify`
  liveness probe (or an identity plus preceding-snapshot recheck of an existing
  owned filter) sets `true`, and a decided failure sets `false`. The previous
  computation asserted "lowest preference in chain 0", which is exactly the
  ordering claim R091-05 overturned — on the Q10 device it would have reported
  `false` for a path measured to work. An absent field must not be read as
  `false`.
- That field is named `reachable` on the wire (it was `first_applicable`, a
  name asserting something dump position never established), and the exclusion
  reason `not_first_applicable` is now `identity_drift`. The generated engine
  file is `run/sing-box.<gen>.json` (it was `run/effective-sing-box.<gen>.json`).
  The CLI is the only client, so no compatibility shim was kept.
- The listener addresses and the fixed bypass set are derived from one ABI
  constant instead of being written out in two files.
- A state root whose mode or owner has drifted is put back to `root:0700` and
  logged, instead of holding the daemon `Inactive` with `runtime_dir_mode`.
  The directories are Flux's own, `/data/adb` is root-only anyway, and the boot
  script was tightening the mode regardless. A symlink or a non-directory at
  one of the paths is still refused (`runtime_dir_type`), because that object
  is not Flux's to replace.
- Only the two injected inbound tags, `flux-in-v4` and `flux-in-v6`, are
  reserved. Reserving the whole `flux-` prefix let a subscription provider that
  named a node `flux-hk` invalidate the entire generated configuration.
- `fluxd daemon` supervises itself (`docs/spec/blueprint.md` §13.2.2). The
  process `service.sh` starts re-executes its own binary as the reactor and
  restarts it after a crash on the same 1/2/4/8/30 s schedule the engine uses;
  the shell loop that did this before is gone, and with it a defect — it
  restarted on every non-zero exit, so a second `service.sh` retried forever
  against the instance that was working. A second instance now exits with code
  3 (it was 1), which the supervisor recognises as "do not restart". Killing
  the supervisor leaves the proxy running, only unsupervised.
- A failed subscription fetch names its cause in `last_error` —
  `subscription_fetch_failed:dns`, `:tls`, `:http`, `:timeout`, `:connect` and
  so on — instead of one undifferentiated `:request`. The subscription URL,
  which carries the provider token, is never echoed.
- ureq is built with `rustls-no-provider` and the `ring` provider is installed
  explicitly, so the Mozilla root store (`webpki-roots`) is no longer compiled
  into a binary that only ever trusts the device's own certificate directories.
  `deny.toml` now allows ISC and BSD-3-Clause, which the rustls stack requires;
  `base64` matches ureq's 0.22 so the binary carries one copy.

### Removed

- `module/action.sh`, and with it the Magisk v28+ floor it implied. A dedicated
  action button existed only to work around the manager toggle needing a
  reboot; watching the manager's own switch removes the need for both the
  button and the second switch file.
- `module/module.prop`: generated by `cargo xtask package` from the workspace
  version; the checked-in copy was the second version file blueprint §13.4
  forbids and had already drifted (`updateJson`, `id`, `author`).
- `snell` from the subscription URI parser. It is Surge-proprietary and absent
  from sing-box, so a snell node could never connect through the unmodified
  engine; parsing one only produced a candidate that fails the official check.

### Notes

None of this is a release. The workspace version is still `0.9.0`; the
`v0.9.5` gate (`docs/spec/blueprint.md` §20) requires the remaining rows of
`docs/plan/implementation.md` §17.0.2, a Linux CI pass and a device regression
before the version moves. The ABI magic, the wire field names and the
`flux.toml` schema did change, as listed above.

Subscription conversion (C11) moved into scope by owner decision on 2026-08-30
and is specified in §28. A Flux-built WebUI (C8) and an out-of-the-box proxy
control panel (C10) remain deferred — deferred, not abandoned — and no seam is
pre-built for them. The `webroot/index.html` redirect of §28.8 is not a UI and
is not in the package yet.

Fresh history. The repository previously implemented a different architecture;
`docs/spec/blueprint.md` §0 records what changed and why, and §19 lists the rejected
alternatives with reasons.

The previous 385 commits are preserved in an offline bundle outside this
repository and are not part of this history.

## [1.0.0-rc.7] - 2026-10-02

Named workspace version for the replacement of the data plane
(`docs/history/review-log.md` §0.6.74 to §0.6.81). Derived `versionCode` is
`10000007`. Not a signed 1.0.0. The `plane` and `daemon_device` suites pass on
SM-S9180 (5.15.211, KernelSU) with the official sing-box, and in a network
namespace on 6.18. A stock GKI kernel, Magisk and APatch are not measured yet.
The remaining publish gates are in `docs/plan/implementation.md` §17.0.2 and
§17.0.3.

## [1.0.0-rc.6] - 2026-09-19

Named workspace version after architecture cleanup (`docs/plan/rc6.md` batches
0–5). Derived `versionCode` is `10000006`. Not a signed 1.0.0; remaining
publish gates are in `docs/plan/implementation.md` §17.0.3. User-visible notes
for those batches remain under [Unreleased] until a signed release.

## [1.0.0-rc.5] - 2026-09-18

Named workspace version after the LOCAL_OUT unique dataplane (`docs/plan/rc4.md`)
and its polish (`docs/plan/rc5.md` batches 0–6). Derived `versionCode` is
`10000005`. Not a signed 1.0.0; remaining publish gates are in
`docs/plan/implementation.md` §17.0.3. User-visible notes for those batches
remain under [Unreleased] until a signed release.

## [1.0.0-rc.3] - 2026-09-17

Named workspace version for the core/architecture upgrade
(`docs/plan/rc3.md` batches 0–7). Derived `versionCode` is `10000003`.
Not a signed 1.0.0; remaining publish gates are in
`docs/plan/implementation.md` §17.0.3. User-visible notes for those
batches remain under [Unreleased] until a signed release.
