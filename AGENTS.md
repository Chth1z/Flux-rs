# AGENTS.md

## What this is

A Magisk/KernelSU/APatch module that proxies **the traffic of apps you picked**
through an unmodified official sing-box. Admission is the kernel's own policy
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
| `docs/engineering.md` | the contract is wrong (systems principles `ENG-1`–`ENG-11`) | Chinese |
| `docs/governance.md`, `docs/authoring.md` | the process is wrong | Chinese |
| `docs/spec/` | **the code is wrong** | English |
| `docs/guide/` | the document is wrong | Chinese |
| `docs/history/` | neither; it records what happened. Append only | as written |
| `docs/plan/` | it has not happened yet | Chinese |

## Read this first

| Task | Read |
|---|---|
| Proposing or reviewing a design | `docs/philosophy.md` & `docs/engineering.md` (`ENG-11`) |
| Implementing anything | `docs/spec/blueprint.md` for the part you touch |
| Refactoring roadmap & remaining rc.7 gates | `docs/plan/implementation.md` (§17) and `docs/plan/rc7.md` |
| Citing a section, allocating a number | `docs/index.md` |
| Changing user-visible behaviour | `docs/spec/interaction.md` (§27) |
| Deciding what needs the owner's approval | `docs/governance.md` GOV-1 |
| Writing or moving a document | `docs/authoring.md` AUTH-0 |
| Checking why something was rejected | `docs/history/rejected-and-deferred.md` |

## Constraints you cannot infer from the code

- **Never read or write CJK text through PowerShell.** 5.1 treats unmarked
  files as the ANSI codepage (GBK here): it mangles CJK on write, and
  `Get-Content` miscounts UTF-8 lines on read — it reported 1637 for a
  2246-line file. Use the file tools and `rg`; keep any `.ps1` pure ASCII.
- **Files are LF, no BOM.** Some editors add one; `parse_jsonc` tolerates a BOM
  but `doc-check` and the TOML parser do not. Check after scripted writes.
- **`scratch/` holds real subscription credentials.** It is gitignored. Never
  stage it, never quote its contents into a document.
- **`§` belongs to the blueprint alone.** Other docs use `ENG-`, `GOV-`,
  `AUTH-` (`PHIL-` & `R09x-` are retired; see `docs/index.md`). Section numbers
  are never reused or renumbered; a retired section keeps its number.
- **`git commit -F <file>`**, because PowerShell has no heredoc.
- **The data plane is proven in three places, and each proves something the
  others cannot**: host tests (the planner and the program, on any OS), a
  network namespace (a real kernel, as root), a device (the 5.15 verifier,
  netd, SELinux). `docs/governance.md` GOV-4.2 says what a change to it owes.

## Gates

Host-safe, run before every commit:

```
cargo fmt --all -- --check
cargo test -p flux-core && cargo test -p xtask && cargo test -p fluxd --bin fluxd
cargo xtask doc-check
```

Linux CI additionally runs `cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace`, and the `plane` suite as root in a network namespace
(`FLUX_PLANE_TEST=netns`). `tools/phase0/device-suites.sh` runs the two device
suites. A Windows pass never substitutes for either (`docs/spec/blueprint.md`
§15.1).

To type-check the Linux-only code from Windows:
`cargo clippy -p fluxd --target aarch64-linux-android --all-targets`. Since
`ureq` brought `ring`, this needs an NDK clang on `PATH`; this host has none,
so run it in WSL (NDK 27.3 under `~/Android/Sdk/ndk`), where the Linux gates
above run too. Use a `CARGO_TARGET_DIR` under `/tmp`, not `target/`.
