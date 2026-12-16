# AGENTS.md

## What this is

A Magisk/KernelSU/APatch module that proxies **the traffic of apps you picked**
through a zero-patch trimmed official sing-box. Admission is the kernel's own policy
routing on socket UID; one `sk_lookup` program hands the flow to the engine.
No VPN, no address rewriting, no kernel module, no netfilter or TC hook,
nothing touched for apps not picked. One Rust daemon (`fluxd`), no C built;
arm64 Android, kernel 5.15+.

## Where things live

`docs/` sorts by one question: **if this document and the code disagree, which
is wrong?**

| Path | Authority | Language |
|---|---|---|
| `docs/philosophy.md` | engineering & contract are wrong (supreme UX north star) | Chinese |
| `docs/engineering.md` | the contract is wrong (systems principles & review gates) | Chinese |
| `docs/spec/` | **the code is wrong** (`blueprint.md`, `interaction.md`, `failures.md`) | English |
| `docs/guide/` | the document is wrong (user & maintainer guides) | Chinese |
| `docs/roadmap.md` | active refactoring stages & 1.0.0 release gates | Chinese |
| `docs/decisions.md` | settled decisions, rejected routes & platform anchors | Chinese |

## Read this first

| Task | Read |
|---|---|
| Proposing or reviewing a design | `docs/philosophy.md` & `docs/engineering.md` |
| Implementing anything | `docs/spec/blueprint.md` (and `interaction.md` / `failures.md`) |
| Refactoring stages & release gates | `docs/roadmap.md` |
| Checking rejected routes or platform facts | `docs/decisions.md` |
| Doc rules, voice & owner approval limits | `docs/README.md` |

## Constraints you cannot infer from the code

- **Never read or write CJK text through PowerShell.** 5.1 treats unmarked
  files as the ANSI codepage (GBK here): it mangles CJK on write, and
  `Get-Content` miscounts UTF-8 lines on read. Use file tools and `rg`; keep
  `.ps1` pure ASCII.
- **Files are LF, no BOM.** Verify after scripted writes.
- **`scratch/` holds real subscription credentials.** Gitignored. Never stage
  or quote it.
- **`§N.M` in `docs/spec/` is stable.** Hundreds of code comments cite `§`
  sections; edit sections in place without renumbering or reusing numbers.
- **`git commit -F <file>`**, because PowerShell has no heredoc.
- **Data-plane proof requires three places** (`docs/engineering.md` section 11): host
  tests, root Linux `netns` (`FLUX_PLANE_TEST=netns`), and a real 5.15+ device.

## Gates

Host-safe, run before every commit:

```
cargo fmt --all -- --check
cargo test -p flux-core && cargo test -p xtask && cargo test -p fluxd --bin fluxd
cargo xtask doc-check
```

Linux CI additionally runs `cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace`, and `FLUX_PLANE_TEST=netns` as root. On Windows, run
Linux and Android NDK (`~/Android/Sdk/ndk`) checks inside WSL2 using
`CARGO_TARGET_DIR=/tmp/flux-linux`, never `target/`.
