# Third-party notices

## Shipped in the module ZIP

### sing-box

The module distributes the **unmodified** official release binary. Each build
resolves the latest stable release and records the selected revision and asset
digests in `build-info.toml`. It is not linked into `fluxd`.

- Upstream: <https://github.com/SagerNet/sing-box>
- License: GPL-3.0-or-later

Every Flux-rs release publishes the upstream source tree corresponding to its
packaged engine beside the module ZIP. That archive includes sing-box's build
scripts, `go.mod`, and `go.sum`; its SHA-256 is published with the release. The
source archive is not nested inside the module ZIP.

## Rust dependencies

Resolved by Cargo and audited in CI by `cargo deny` against `deny.toml`. Run
`cargo deny list` for the current set with licenses.

The subscription pipeline has five direct Rust dependencies:

- `ureq` — blocking HTTP over rustls, built with `rustls-no-provider` so that
  no bundled root store is compiled in (Flux reads the device's own); upstream
  <https://github.com/algesten/ureq>; MIT OR Apache-2.0.
- `rustls` — the TLS implementation ureq drives, with the `ring` crypto
  provider named explicitly; upstream <https://github.com/rustls/rustls>;
  Apache-2.0 OR ISC OR MIT. Its own tree brings `ring` (Apache-2.0 AND ISC),
  `rustls-webpki` and `untrusted` (ISC) and `subtle` (BSD-3-Clause), which is
  why `deny.toml` allows ISC and BSD-3-Clause.
- `base64` — provider and URI payload decoding; upstream
  <https://github.com/marshallpierce/rust-base64>; MIT OR Apache-2.0.
- `url` — standards-based URL and percent decoding; upstream
  <https://github.com/servo/rust-url>; MIT OR Apache-2.0.
- `regex-lite` — node filtering, renaming, and region grouping; upstream
  <https://github.com/rust-lang/regex>; MIT OR Apache-2.0.

## Research sources

`docs/spec/blueprint.md` cites AOSP, the Linux kernel, dae, honk, Cilium and several
Android proxy projects as **evidence**, with file and line references. No code
from any of them is present in this repository. Third-party sources used for
research are cloned into a git-ignored `clone/` directory that never enters the
product tree.
