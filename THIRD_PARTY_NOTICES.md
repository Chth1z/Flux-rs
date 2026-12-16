# Third-party notices

## Shipped in the module ZIP

### sing-box

The module distributes a **zero-patch trimmed** build compiled from the
**unmodified** official upstream source archive (`sing-box-<commit>.tar.gz`)
using only official build tags and linker flags (no Go source patches; see
`docs/spec/blueprint.md` §9.7). Each development build resolves the latest
stable release (tagged releases consume `dist/freeze/`); `build-info.toml`
records the selected revision, source archive digest, Go version, selected and
upstream build tags, linker flags, and resulting binary digests and ELF
alignments. It is not linked into `fluxd`.

- Upstream: <https://github.com/SagerNet/sing-box>
- License: GPL-3.0-or-later (upstream's `LICENSE` also carries a GPLv3 §7
  name-use notice prohibiting derivative works from using the name or implying
  association without prior consent; the exact text ships in
  `licenses/sing-box-LICENSE`).

Every Flux-rs release publishes the upstream source tree corresponding to its
packaged engine beside the module ZIP. That archive includes sing-box's build
scripts, `go.mod`, and `go.sum`; its SHA-256 is published with the release. The
source archive is not nested inside the module ZIP.

## Rust dependencies

Resolved by Cargo and audited in CI by `cargo deny` against `deny.toml`. Run
`cargo deny list` for the current set with licenses. `fluxd` carries no built-in
subscription fetcher, HTTP/TLS client, or C/assembly cryptography dependency.

## Research sources

`docs/spec/blueprint.md` cites AOSP, the Linux kernel, dae, honk, Cilium and several
Android proxy projects as **evidence**, with file and line references. No code
from any of them is present in this repository. Third-party sources used for
research are cloned into a git-ignored `clone/` directory that never enters the
product tree.
