//! Build, packaging and release automation.
//!
//! Implements packaging, verification, release automation, and documentation
//! checks (`docs/spec/engine.md`). Runs on the development host only and is
//! never shipped.
//!
//! Packaging rules that must not be relaxed:
//!
//! * The module ZIP is built from an explicit **allowlist**, never by excluding
//!   paths from the working tree.
//! * Two consecutive packaging runs must produce byte-identical archives.
//! * Every `LOAD` segment of `fluxd` and of the zero-patch trimmed `sing-box`
//!   built from official upstream source must satisfy 16 KiB base-page
//!   alignment and `p_offset ≡ p_vaddr (mod 0x4000)` congruence.

#![forbid(unsafe_code)]

mod doc_check;
mod engine_release;
mod freeze;
mod package;
mod sha256;
mod util;

use std::process::{Command, ExitCode};

/// Every dispatchable task name.
///
/// Exists so `doc-check` can reject any `cargo xtask <sub>` cited in a
/// document or workflow that no longer resolves.
pub const TASKS: [&str; 8] = [
    "ci",
    "engine-check",
    "doc-check",
    "build-device",
    "package",
    "verify-package",
    "freeze",
    "release",
];

fn usage() -> &'static str {
    "\
cargo xtask <TASK>

TASKS:
    ci             fmt --check, clippy -D warnings, test, deny, doc-check
    engine-check   build trimmed host sing-box and validate the shipped example config
    doc-check      doc checks (links, xtask commands, workflow SHA pins, file hygiene)
    build-device   cross-build Android fluxd and device test suites (plane, daemon_device)
    package        build the module ZIP from the allowlist
    verify-package package twice from clean cross-build state, assert equal hashes
    freeze         record candidate identity under dist/freeze/
    release TAG    verify TAG/version against a freeze list, never /releases/latest
"
}

fn ci() -> Result<(), String> {
    let root = util::repo_root();
    let cargo = util::cargo();
    let steps: [&[&str]; 3] = [
        &["fmt", "--all", "--", "--check"],
        &[
            "clippy",
            "--locked",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
        &["test", "--locked", "--workspace"],
    ];
    for step in steps {
        util::run(
            Command::new(&cargo).args(step).current_dir(&root),
            &format!("cargo {}", step[0]),
        )?;
    }
    // cargo-deny is a separate install; CI runs it in its own job, so a
    // missing binary here is reported but not fatal to the local loop.
    // Probe `cargo-deny` directly because `cargo deny` exits 101 via `cargo`
    // rather than returning `NotFound` when the subcommand is absent.
    if let Some(cargo_deny) = util::find_in_path("cargo-deny") {
        util::run(
            Command::new(cargo_deny)
                .args(["--locked", "check"])
                .current_dir(&root),
            "cargo-deny --locked check",
        )?;
    } else {
        println!("ci: cargo-deny not installed, skipping (CI's supply-chain job runs it)");
    }
    doc_check::run()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((task, rest)) = args.split_first() else {
        eprint!("{}", usage());
        return ExitCode::from(2);
    };

    if matches!(task.as_str(), "help" | "-h" | "--help") {
        if !rest.is_empty() {
            eprintln!("xtask {task}: unexpected argument `{}`", rest[0]);
            return ExitCode::from(2);
        }
        print!("{}", usage());
        return ExitCode::SUCCESS;
    }

    if TASKS.contains(&task.as_str())
        && rest
            .iter()
            .any(|arg| matches!(arg.as_str(), "-h" | "--help"))
    {
        print!("{}", usage());
        return ExitCode::SUCCESS;
    }

    if task == "release" {
        if rest.len() != 1 {
            eprintln!("xtask release: expected exactly one v* tag argument");
            return ExitCode::from(2);
        }
    } else if TASKS.contains(&task.as_str()) && !rest.is_empty() {
        eprintln!("xtask {task}: unexpected argument `{}`", rest[0]);
        return ExitCode::from(2);
    }

    let result = match task.as_str() {
        "ci" => ci(),
        "engine-check" => package::engine_check(),
        "doc-check" => doc_check::run(),
        "build-device" => package::build_device(),
        "package" => package::run(),
        "verify-package" => package::verify(),
        "freeze" => freeze::run(),
        "release" => package::release(&rest[0]),
        other => {
            eprintln!("xtask: unknown task `{other}`");
            eprint!("{}", usage());
            return ExitCode::from(2);
        }
    };
    debug_assert!(
        TASKS.contains(&task.as_str()),
        "`{task}` dispatched but missing from TASKS, which doc-check validates against"
    );

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("xtask {task}: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{usage, TASKS};

    #[test]
    fn every_task_is_documented_in_usage() {
        let text = usage();
        for task in TASKS {
            assert!(
                text.contains(task),
                "`{task}` is dispatchable but absent from usage()"
            );
        }
    }
}
