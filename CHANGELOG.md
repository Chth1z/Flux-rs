# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/1.1.0/).
This project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Current workspace version: `1.0.0-rc.7` (`versionCode 10000007`, preparing the
1.0.0 candidate; not a signed release).

### Added

- **B1+ hardened route-admission data plane:** 7-level `FR_ACT_GOTO` rule ladder
  (`8990..=8996`), weighted two-color ORTC minimal FIB tables (`20260` general,
  `20261` UDP/TCP port-53 DNS), `RTPROT_FLUX` (`202`) ownership tag, `flux0`
  non-persistent TAP anchor, Rust-assembled 107-slot `sk_lookup` steering
  program, three-step `self_addr` synchronization (`add -> reconcile -> prune`),
  `NLM_F_DUMP_INTR` retry, and `SOCK_DESTROY` reset (including connected UDP)
  before withdrawing capture from live flows.
- **Sealed zero-disk engine configuration delivery:** `fluxd` injects
  `flux-in-v4` / `flux-in-v6` and the default `cache/sing-box.db` path in memory
  and passes effective JSON to `sing-box check` (including CLI `fluxd check`,
  which works even when `run/` is absent or read-only) and `sing-box run` via a
  sealed anonymous `memfd_create` descriptor (`MFD_NOEXEC_SEAL` with `EINVAL`
  fallback, `-c /proc/self/fd/3`), never writing credential-bearing generated
  configs to disk. `fluxd check --dump` prints effective JSON to stdout for
  diagnostics.
- **Capability/Bootstrap Gate and `unconfigured_idle`:** Cold start validates
  the initial netns, `bin/sing-box` dynamic ELF page-size alignment and
  congruence (`flux_core::elf`), `flux.toml` / `packages.list`, a valid
  `config/sing-box.json`, and an isolated `unshare(CLONE_NEWNET)` +
  cross-process `fork()` `pidfd_getfd` capability probe before arming policy.
  When `config/sing-box.json` is absent before arming, `fluxd` stays in a clean
  unconfigured `Inactive` / `Direct` state (`last_error: null`, cancelling any
  pending backoff). Once armed, failures — including engine exit, bad reloads,
  daemon `SIGKILL`, or deleting `sing-box.json` — stay strictly fail-closed
  (`held`) until fixed, disabled, or paused via `[ssid]`.
- **Zero-patch trimmed 16 KiB `sing-box` build pipeline:** `xtask` and CI build
  `sing-box` from unmodified, SHA-256-verified official `SagerNet/sing-box`
  `<commit>.tar.gz` archives (`-mod=readonly`, `-trimpath`, `-buildvcs=false`,
  `GOTOOLCHAIN=local`) using a default-deny tag allowlist (`with_quic`,
  `with_wireguard`, `with_utls`, `with_clash_api`, plus conditional upstream
  companion tags `with_gvisor`, `badlinkname`, `tfogo_checklinkname0`), verbatim
  upstream `release/LDFLAGS`, and Android API 31 linker flags
  (`-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 -Wl,--pack-dyn-relocs=relr -Wl,--build-id=none`).
  Enforces strict `0x4000` `PT_LOAD` alignment/congruence on both `fluxd` and
  `bin/sing-box`, host `version` + exact `Tags:` verification, and dual clean
  `GOCACHE` reproducibility in `cargo xtask verify-package`. Added
  `tools/ci/setup-go.sh` (with local cache reuse and SHA-256 verification),
  `cargo xtask engine-check`, and `go-version` / `source_sha256` pinning in
  `cargo xtask freeze` (enforced by `cargo xtask release` and `verify.yml`
  `use_freeze: true` from `release.yml`).
- **Module layout and lifecycle helpers:** 16-entry module ZIP allowlist
  shipping `etc/sing-box.example.json` (`sing-box 1.14` deprecation-free) and an
  optional standalone user-run `etc/update-subscription.sh` (never executed or
  scheduled by `fluxd`; `umask 077`, `curl` size/redirect limits, optional `jq`
  `inbounds` stripping, `sing-box check -D "$RUNTIME_ROOT"`, symlink refusal,
  atomic `mktemp` staging with `.bak`). `customize.sh` treats
  `etc/default-flux.toml` as transient, leaves `config/sing-box.json` unseeded,
  and installs a thin `/data/adb/service.d/flux-rs.sh` boot launcher so
  disabled-at-boot installs still watch `disable` via `inotify`.
- **Manager-origin WebUI redirect card and unified `module.prop` status:**
  `webroot/index.html` stays on the root manager's origin to render a read-only
  status card (`fluxd status --json`) and launches the external browser via
  `fluxd open-ui` (`am start --user current`, paired with `fluxd ui-url`), never
  navigating the privileged WebView to cleartext `http://` or exposing
  `clash_api.secret`. `module.prop` renders two lines via `\n` with the unified
  English grammar `<emoji> [<STATE>] <traffic> · <detail>`, appending
  `(apps offline)` strictly when `traffic == held`.

### Changed

- **Two-file user configuration:** `config/flux.toml` is strictly five flat
  tables (`[apps]`, `[cidr]`, `[ssid]`, `[network]`, `[log]`) with no pre-1.0
  migration layer and bounded `@file` expansion (`MAX_LIST_FILES = 64`,
  `MAX_EXPANDED_LIST_BYTES = 8 MiB`, `MAX_SSIDS = 1024`). `[apps]` discovers
  active Android users from `/data/user_de/` and `/data/user/` (verified against
  `/data/system/users/<id>.xml`) using range subtraction, mirrors Android 13+
  SDK Sandbox UIDs (`app_id + 10000`, `20000..=29999`) for third-party
  `app_id ∈ [10000, 19999]`, and ships `mode = "blacklist"`, `list = []` with
  Android's two captive-portal login packages commented in place. `[cidr]`
  defaults to the four private ranges (while port-53 DNS always enters table
  `20261`). `config/sing-box.json` is renamed from `config/template.json`
  (complete inbound-less `sing-box` JSONC with non-empty `outbounds`, validated
  with Go `strings.EqualFold` key folding and mode-aware FakeIP capture checks).
- **State algebra, supervisor, and dataplane hardening:** Single derived
  `DesiredMode`, algebraic `EngineState` (with `Stopping { overdue }` so
  unresponsive children never resurrect into `Running`, and one-shot `PostStart`
  rollback on non-`SIGKILL`/`SIGTERM` exit within `3 s` of commit),
  `PlaneState::Orphaned` startup adoption of leftover `RTPROT_FLUX = 202`
  rules/floors after `SIGKILL`, `IFF_TUN_EXCL` on `flux0`, per-family
  `[network]` exclusion, packed single-`sendto` netlink slabs (`<= 128` ops /
  `<= 16 KiB`) with `SO_RCVBUFFORCE`, `LinkCache` + `nl80211` family caching,
  zero-debounce `[ssid]` resume, `EPOLLHUP` detachment on closed child pipes,
  single-file `inotify` watching for `settings_global.xml`, `Phase::observe`
  status projection, independent `withdraw_timer` with exponential backoff and
  bounded `ShutdownPhase::Draining` (`SHUTDOWN_INCOMPLETE_EXIT_CODE = 4`), and
  supervisor holding `run/supervisor.lock` with `execveat(AT_EMPTY_PATH)`
  re-exec (fallback `/proc/self/exe`), `SYS_close_range`, and 64 KiB
  `run/service.log` truncation.
- **Control surface, `open-ui`, and redaction:** Reduced to six idempotent
  control operations (`status`, `check`, `enable`, `disable`, `reload`, `stop`).
  `ui-url` and `open-ui` read `config/sing-box.json` and emit fragment-only
  `#/setup?hostname=...&port=...` URLs omitting `clash_api.secret` (preventing
  HTTP/`Referer`/`logcat`/browser-history leaks). `bugreport` redaction covers
  multiline PEM blocks, escaped JSON quotes/arrays/URIs, long secret keys, and
  ccTLD-safe hostnames; `update-subscription.sh` locks HTTPS redirects, reads
  the URL from a `0600` config file, and bounds chunked transfers.
- **Supply chain & CI:** Switched workspace/xtask dependencies from `version = "*"`
  to major-caret pins with `[bans] wildcards = "deny"`, copied
  `dist/freeze/Cargo.lock` before Cargo with `--locked` in frozen workflows,
  pinned tag-signature peeled commit checks in `release.yml`, replaced
  Docker-based `cargo-deny-action` with SHA-pinned `taiki-e/install-action`, and
  hardened tarball/SHA-256 verification in `xtask` and `tools/ci/setup-*.sh`.
- **Documentation and repository layout:** Replaced numbered `blueprint.md`
  with six unnumbered, topic-based Chinese RFC 2119/BCP 14 specifications under
  `docs/spec/` (`contract.md`, `dataplane.md`, `engine.md`, `control.md`,
  `interaction.md`, `failures.md`), unified terminology, added a concise
  Chinese `docs/README.md` landing page, and rewrote `README.md` / `README.en.md`
  as symmetric bilingual user guides. Renamed `tools/phase0/` to `tools/device/`
  and `tools/phase8/module_lifecycle_test.sh` to
  `tools/ci/module-lifecycle-test.sh`. Hardened `cargo xtask doc-check` to check
  relative links and `#fragment` anchors, `docs/README.md` coverage, forbidden
  RFC 2119 synonyms in `docs/spec/`, live `cargo xtask` commands (exempting
  `CHANGELOG.md`), duplicate workspace version strings, workflow action SHA
  pins, and tracked-file hygiene (UTF-8/BOM/LF, forbidden extensions, Windows/
  POSIX/WSL personal paths).

### Removed

- **Built-in subscription pipeline:** Deleted `flux-core/subscription/`,
  `fluxd/subscription.rs`, `ureq`, `rustls`, `ring`, `base64`, `regex-lite`,
  `[nodes]`, `Request::Subscribe`, `NodesStatus`, `cache/sources/`,
  `flux-empty-group`, `region_empty:*`, `engine_config_unfilled`,
  `module/template.json`, and `BSD-3-Clause` / `ISC` from `deny.toml`.
- **`hotspot` network option:** Permanently removed due to Android's IPv6
  tether offload bypassing routing before `LOCAL_IN`/`FORWARD`; `[network]`
  accepts only `wifi` and `cellular`.
- **Legacy documentation and tooling:** Removed `AGENTS.md`,
  `docs/spec/blueprint.md`, `tools/reclone.sh`, `tools/clone-manifest.md`,
  superseded pre-`2026-12-16` snapshots in `tools/device/results/`, section
  numbering checks, and retired `RETIRED_TASKS` constants.

## [1.0.0-rc.7] - 2026-10-02

Named workspace version for the replacement of the data plane
(`docs/history/review-log.md` entries 0.6.74 to 0.6.81, in git history).
Derived `versionCode` is `10000007`. Not a signed 1.0.0. The `plane` and
`daemon_device` suites pass on SM-S9180 (5.15.211, KernelSU) with the official
sing-box, and in a network namespace on 6.18. A stock GKI kernel, Magisk and
APatch are not measured yet. The remaining publish gates are tracked in
`docs/roadmap.md`.

## [1.0.0-rc.6] - 2026-09-19

Named workspace version after architecture cleanup (`docs/plan/rc6.md` batches
0–5, in git history). Derived `versionCode` is `10000006`. Not a signed 1.0.0;
remaining publish gates were tracked in `docs/plan/implementation.md` (17.0.3).
User-visible notes for those batches remain under [Unreleased] until a signed
release.

## [1.0.0-rc.5] - 2026-09-18

Named workspace version after the LOCAL_OUT unique dataplane (`docs/plan/rc4.md`)
and its polish (`docs/plan/rc5.md` batches 0–6, in git history). Derived
`versionCode` is `10000005`. Not a signed 1.0.0; remaining publish gates were
tracked in `docs/plan/implementation.md` (17.0.3). User-visible notes for those
batches remain under [Unreleased] until a signed release.

## [1.0.0-rc.3] - 2026-09-17

Named workspace version for the core/architecture upgrade
(`docs/plan/rc3.md` batches 0–7, in git history). Derived `versionCode` is
`10000003`. Not a signed 1.0.0; remaining publish gates were tracked in
`docs/plan/implementation.md` (17.0.3). User-visible notes for those batches
remain under [Unreleased] until a signed release.
