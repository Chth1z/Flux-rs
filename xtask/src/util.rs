//! Small shared helpers: repo layout, subprocess wrappers, file access.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The repository root, derived from this crate's manifest directory so it
/// works no matter where `cargo xtask` is invoked from.
pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask sits one level below the repo root")
        .to_path_buf()
}

/// The `cargo` binary to re-invoke. Cargo sets `$CARGO` for `cargo run`, so
/// nested invocations use the exact same cargo rather than whatever is first
/// on PATH.
pub fn cargo() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string())
}

/// Cargo owns output-path resolution, including relative environment values
/// and .cargo configuration. Never infer the built artifact from repo_root.
pub fn target_dir(root: &Path) -> Result<PathBuf, String> {
    target_dir_from_command(Command::new(cargo()).current_dir(root).args([
        "metadata",
        "--no-deps",
        "--format-version",
        "1",
    ]))
}

fn target_dir_from_command(command: &mut Command) -> Result<PathBuf, String> {
    let output = command
        .output()
        .map_err(|error| format!("cargo metadata: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata: {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("cargo metadata output: {error}"))?;
    let path = metadata["target_directory"]
        .as_str()
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or("cargo metadata did not return an absolute target_directory")?;
    Ok(path)
}

/// An exclusively created directory owned by this invocation. A failed run
/// retains its artifacts for diagnosis; a successful caller may remove it.
pub fn work_dir(parent: &Path, name: &str) -> Result<PathBuf, String> {
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("create {}: {error}", parent.display()))?;
    for attempt in 0..1000 {
        let path = parent.join(format!("{name}-{}-{attempt}", std::process::id()));
        match std::fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("create {}: {error}", path.display())),
        }
    }
    Err(format!(
        "no free {name} directory under {}",
        parent.display()
    ))
}

/// Run a command with inherited stdio and fail with a readable message.
pub fn run(cmd: &mut Command, what: &str) -> Result<(), String> {
    let program = cmd.get_program().to_string_lossy().to_string();
    let status = cmd
        .status()
        .map_err(|e| format!("{what}: failed to run `{program}`: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{what}: `{program}` exited with {status}"))
    }
}

pub fn read_text(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))
}

pub fn read_bytes(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))
}

pub fn write_bytes(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    std::fs::write(path, data).map_err(|e| format!("write {}: {e}", path.display()))
}

/// Android NDK API level shared by `fluxd`, trimmed `sing-box`, and freeze evidence.
pub const ANDROID_API: u32 = 31;

/// Android NDK API 31 clang driver name.
pub const ANDROID_CLANG: &str = "aarch64-linux-android31-clang";

/// Shared Android NDK linker flags for 16 KiB base-page alignment, packed RELR
/// relocations (Bionic API 30+), and omitted `NT_GNU_BUILD_ID` (note `ld.lld`'s
/// default build-id is already deterministic, not random).
pub const ANDROID_EXTLDFLAGS: &str =
    "-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 -Wl,--pack-dyn-relocs=relr -Wl,--build-id=none";

/// Returns the 40-character lowercase hex commit SHA of `git rev-parse HEAD`.
pub fn git_head(root: &Path) -> Result<String, String> {
    let output = Command::new("git")
        .current_dir(root)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|error| format!("git rev-parse HEAD: {error}"))?;
    if !output.status.success() {
        return Err("git rev-parse HEAD failed".into());
    }
    let commit = String::from_utf8(output.stdout)
        .map_err(|_| "git commit is not UTF-8".to_string())?
        .trim()
        .to_ascii_lowercase();
    if commit.len() != 40 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("git HEAD `{commit}` is not a 40-character SHA"));
    }
    Ok(commit)
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// Searches `PATH` for `name` (also checking `.exe` and `.cmd` wrappers).
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidates = if cfg!(windows) {
            vec![
                dir.join(format!("{name}.exe")),
                dir.join(format!("{name}.cmd")),
                dir.join(name),
            ]
        } else {
            vec![dir.join(name)]
        };
        if let Some(found) = candidates.into_iter().find(|c| is_executable_file(c)) {
            return Some(found);
        }
    }
    None
}

/// Reads `Pkg.Revision` from `<ndk_root>/source.properties`.
pub fn ndk_revision(ndk_root: &Path) -> Result<String, String> {
    let properties = read_text(&ndk_root.join("source.properties"))?;
    properties
        .lines()
        .find_map(|line| {
            line.strip_prefix("Pkg.Revision")
                .and_then(|rest| rest.trim().strip_prefix('='))
        })
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| "NDK source.properties has no Pkg.Revision".to_string())
}

/// Locates `aarch64-linux-android31-clang` (or `.cmd` on Windows) inside `ndk`.
pub fn find_android_clang_in(ndk: &Path) -> Option<PathBuf> {
    let host = if cfg!(target_os = "linux") {
        "linux-x86_64"
    } else if cfg!(target_os = "macos") {
        "darwin-x86_64"
    } else {
        "windows-x86_64"
    };
    let preferred = ndk.join("toolchains/llvm/prebuilt").join(host).join("bin");
    let probe = |bin: &Path| {
        if cfg!(windows) {
            [
                bin.join(format!("{ANDROID_CLANG}.cmd")),
                bin.join(ANDROID_CLANG),
            ]
            .into_iter()
            .find(|candidate| is_executable_file(candidate))
        } else {
            let candidate = bin.join(ANDROID_CLANG);
            is_executable_file(&candidate).then_some(candidate)
        }
    };
    if let Some(found) = probe(&preferred) {
        return Some(found);
    }
    ndk.join("toolchains/llvm/prebuilt")
        .read_dir()
        .ok()?
        .flatten()
        .find_map(|entry| probe(&entry.path().join("bin")))
}

/// Resolves the Android API 31 clang driver with strict `ANDROID_NDK_HOME`
/// precedence: when `ANDROID_NDK_HOME` is set and non-empty it must contain
/// the driver (never silently falling back to an unrelated compiler on `PATH`).
pub fn find_android_clang() -> Result<PathBuf, String> {
    let ndk_env = std::env::var_os("ANDROID_NDK_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    find_android_clang_with(ndk_env.as_deref(), find_in_path)
}

fn find_android_clang_with(
    ndk_env: Option<&Path>,
    find_path: impl FnOnce(&str) -> Option<PathBuf>,
) -> Result<PathBuf, String> {
    if let Some(ndk) = ndk_env {
        return find_android_clang_in(ndk).ok_or_else(|| {
            format!(
                "ANDROID_NDK_HOME ({}) has no `{ANDROID_CLANG}`",
                ndk.display()
            )
        });
    }
    find_path(ANDROID_CLANG).ok_or_else(|| {
        format!(
            "`{ANDROID_CLANG}` is not on PATH and ANDROID_NDK_HOME is not set; configure an NDK with the API {ANDROID_API} driver"
        )
    })
}

/// Resolves the NDK `Pkg.Revision` for a located clang driver by walking up to
/// `<ndk_root>/source.properties`.
pub fn ndk_revision_for_clang(linker: &Path) -> Result<String, String> {
    let ndk_root = linker
        .ancestors()
        .find(|path| path.join("source.properties").is_file())
        .ok_or("cannot locate NDK root from its compiler path")?;
    ndk_revision(ndk_root)
}

/// Runs `program` and captures stdout as text (lossy), failing on non-zero exit.
pub fn command_text(program: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|error| format!("run `{}`: {error}", program.display()))?;
    if !output.status.success() {
        return Err(format!(
            "`{}` {} failed: {}",
            program.display(),
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or_default().trim().to_string()
}

/// CRLF -> LF. Packaged text files are LF regardless of the checkout;
/// `module.prop` in particular must be LF for the Magisk parser.
pub fn normalize_lf(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut iter = text.iter().peekable();
    while let Some(&b) = iter.next() {
        if b == b'\r' && iter.peek() == Some(&&b'\n') {
            continue;
        }
        out.push(b);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cargo_resolves_configured_and_environment_target_directories() {
        let work = work_dir(&std::env::temp_dir(), "flux-target-dir-test").unwrap();
        write_bytes(
            &work.join("Cargo.toml"),
            b"[package]\nname = \"target-dir-fixture\"\nversion = \"0.0.0\"\nedition = \"2021\"\n[workspace]\n",
        )
        .unwrap();
        write_bytes(&work.join("src/main.rs"), b"fn main() {}\n").unwrap();
        write_bytes(
            &work.join(".cargo/config.toml"),
            b"[build]\ntarget-dir = \"configured-output\"\n",
        )
        .unwrap();
        for (override_dir, suffix) in [
            (None, "configured-output"),
            (Some("environment-output"), "environment-output"),
        ] {
            let mut command = Command::new(cargo());
            command
                .current_dir(&work)
                .args([
                    "metadata",
                    "--no-deps",
                    "--format-version",
                    "1",
                    "--offline",
                ])
                .env_remove("CARGO_TARGET_DIR")
                .env_remove("CARGO_BUILD_TARGET_DIR");
            if let Some(path) = override_dir {
                command.env("CARGO_TARGET_DIR", path);
            }
            let actual = target_dir_from_command(&mut command).unwrap();
            assert!(actual.is_absolute());
            assert_eq!(actual.file_name().unwrap(), suffix);
            // Canonicalise the existing parent, since Windows may report its
            // temporary root with different spelling than temp_dir().
            assert_eq!(
                actual.parent().unwrap().canonicalize().unwrap(),
                work.canonicalize().unwrap()
            );
        }
        std::fs::remove_dir_all(&work).unwrap();
    }

    #[test]
    fn android_clang_matches_api_and_ndk_home_takes_precedence() {
        assert_eq!(
            ANDROID_CLANG,
            format!("aarch64-linux-android{ANDROID_API}-clang")
        );
        let work = work_dir(&std::env::temp_dir(), "flux-ndk-resolve-test").unwrap();
        let host = if cfg!(target_os = "linux") {
            "linux-x86_64"
        } else if cfg!(target_os = "macos") {
            "darwin-x86_64"
        } else {
            "windows-x86_64"
        };
        let bin = work.join("toolchains/llvm/prebuilt").join(host).join("bin");
        let driver_name = if cfg!(windows) {
            format!("{ANDROID_CLANG}.cmd")
        } else {
            ANDROID_CLANG.to_string()
        };
        let driver = bin.join(&driver_name);
        write_bytes(&driver, b"#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&driver, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Explicit ANDROID_NDK_HOME wins over PATH.
        let resolved =
            find_android_clang_with(Some(&work), |_| Some(PathBuf::from("/wrong/path"))).unwrap();
        assert_eq!(resolved, driver);

        // Invalid explicit ANDROID_NDK_HOME errors instead of falling back to PATH.
        let missing = work.join("missing-ndk");
        assert!(
            find_android_clang_with(Some(&missing), |_| Some(PathBuf::from("/wrong/path")))
                .is_err()
        );

        // Unset ANDROID_NDK_HOME falls back to PATH.
        let from_path =
            find_android_clang_with(None, |_| Some(PathBuf::from("/from/path/clang"))).unwrap();
        assert_eq!(from_path, PathBuf::from("/from/path/clang"));

        #[cfg(not(windows))]
        {
            // Non-Windows must never select a Windows `.cmd` wrapper (e.g. WSL DrvFs).
            let cmd_only = work.join("cmd-only-ndk");
            let cmd_driver = cmd_only
                .join("toolchains/llvm/prebuilt/windows-x86_64/bin")
                .join(format!("{ANDROID_CLANG}.cmd"));
            write_bytes(&cmd_driver, b"@echo off\r\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&cmd_driver, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
            assert!(find_android_clang_in(&cmd_only).is_none());
        }

        std::fs::remove_dir_all(&work).unwrap();
    }
}
