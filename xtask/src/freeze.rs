//! `cargo xtask freeze` — candidate identity for a later rebuild (see `docs/spec/engine.md`).
//!
//! Development packaging still resolves the current official engine. A release
//! consumes only this list and never `/releases/latest`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{engine_release, util};

const SCHEMA: i64 = 1;
const REQUIRED_ACTIONS: [&str; 4] = [
    "actions/checkout",
    "Swatinem/rust-cache",
    "actions/upload-artifact",
    "taiki-e/install-action",
];

#[derive(Debug)]
pub struct FreezeList {
    dir: PathBuf,
    manifest: toml::Table,
}

pub fn dir(root: &Path) -> PathBuf {
    root.join("dist/freeze")
}

pub fn load(root: &Path) -> Result<FreezeList, String> {
    let dir = dir(root);
    let path = dir.join("manifest.toml");
    if !path.is_file() {
        return Err(format!(
            "release consumes {}; run `cargo xtask freeze` first and keep that list with the tag",
            path.display()
        ));
    }
    let text = util::read_text(&path)?;
    let value: toml::Value =
        toml::from_str(&text).map_err(|error| format!("parse {}: {error}", path.display()))?;
    let toml::Value::Table(manifest) = value else {
        return Err("freeze manifest is not a TOML table".into());
    };
    if manifest.get("schema").and_then(|value| value.as_integer()) != Some(SCHEMA) {
        return Err("freeze manifest schema is not 1".into());
    }
    let list = FreezeList { dir, manifest };
    list.verify_actions(root)?;
    Ok(list)
}

impl FreezeList {
    pub fn engine(&self) -> Result<engine_release::Release, String> {
        let engine = self
            .manifest
            .get("engine")
            .ok_or("freeze manifest has no [engine] table")?;
        engine_release::Release::from_freeze(engine)
    }

    pub fn go_version(&self) -> Result<&str, String> {
        self.manifest
            .get("toolchain")
            .and_then(toml::Value::as_table)
            .and_then(|table| table.get("go_version"))
            .and_then(toml::Value::as_str)
            .filter(|value| value.starts_with("go") && value.len() > 2)
            .ok_or_else(|| "freeze manifest [toolchain] has no valid string go_version".into())
    }

    pub fn install_lockfile(&self, root: &Path) -> Result<(), String> {
        let source = self.dir.join("Cargo.lock");
        if !source.is_file() {
            return Err(format!(
                "freeze list is missing the Cargo.lock copy at {}",
                source.display()
            ));
        }
        std::fs::copy(&source, root.join("Cargo.lock")).map_err(|error| {
            format!(
                "install frozen Cargo.lock from {}: {error}",
                source.display()
            )
        })?;
        Ok(())
    }

    fn verify_actions(&self, root: &Path) -> Result<(), String> {
        let frozen = frozen_actions(&self.manifest)?;
        let live = collect_action_pins(root)?;
        if frozen != live {
            return Err(
                "freeze [actions] does not match the pinned uses: in .github/workflows; re-run cargo xtask freeze"
                    .into(),
            );
        }
        Ok(())
    }
}

pub fn run() -> Result<(), String> {
    let root = util::repo_root();
    let dest = dir(&root);
    let staging = util::work_dir(&root.join("dist"), "freeze-staging")?;

    let build = (|| -> Result<(), String> {
        let source_commit = util::git_head(&root)?;
        generate_lockfile(&root)?;
        std::fs::copy(root.join("Cargo.lock"), staging.join("Cargo.lock"))
            .map_err(|error| format!("copy Cargo.lock into freeze list: {error}"))?;

        let rustc_verbose = util::command_text(Path::new("rustc"), &["-vV"])?;
        util::write_bytes(
            staging.join("rustc-vv.txt").as_path(),
            rustc_verbose.as_bytes(),
        )?;

        let release = engine_release::Release::resolve()?;
        let source_cache = util::target_dir(&root)?.join("xtask/engine");
        let source = release.acquire_source(&source_cache)?;
        let go_version = source.go_version.clone();
        let ndk = probe_ndk()?;
        let clang = probe_clang(&ndk.path)?;
        let actions = collect_action_pins(&root)?;
        require_actions(&actions)?;

        util::write_bytes(
            staging.join("ndk-revision").as_path(),
            ndk.revision.as_bytes(),
        )?;
        util::write_bytes(staging.join("go-version").as_path(), go_version.as_bytes())?;
        util::write_bytes(
            staging.join("source-commit").as_path(),
            source_commit.as_bytes(),
        )?;

        let manifest = build_manifest(
            &source_commit,
            release.freeze_table(&source),
            &rustc_verbose,
            &go_version,
            &ndk.revision,
            &clang.android_version,
            &actions,
        );
        let rendered = toml::to_string_pretty(&manifest)
            .map_err(|error| format!("serialize freeze manifest: {error}"))?;
        util::write_bytes(staging.join("manifest.toml").as_path(), rendered.as_bytes())
    })();

    if let Err(error) = build {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(error);
    }

    // Preserve any existing freeze list until the newly built staging directory
    // is completely written and swapped into place.
    let backup = dest.with_file_name(format!("freeze-old-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&backup);
    let had_prev = if dest.exists() {
        std::fs::rename(&dest, &backup).map_err(|error| {
            let _ = std::fs::remove_dir_all(&staging);
            format!("move prior {}: {error}", dest.display())
        })?;
        true
    } else {
        false
    };
    if let Err(error) = std::fs::rename(&staging, &dest) {
        if had_prev {
            let _ = std::fs::rename(&backup, &dest);
        }
        let _ = std::fs::remove_dir_all(&staging);
        return Err(format!("commit {}: {error}", dest.display()));
    }
    if had_prev {
        let _ = std::fs::remove_dir_all(&backup);
    }
    println!("freeze: wrote {}", dest.display());
    Ok(())
}

fn build_manifest(
    source_commit: &str,
    engine: toml::Value,
    rustc_verbose: &str,
    go_version: &str,
    ndk_revision: &str,
    clang_android_version: &str,
    actions: &BTreeMap<String, String>,
) -> toml::Value {
    toml::Value::Table(toml::Table::from_iter([
        ("schema".into(), SCHEMA.into()),
        ("source_commit".into(), source_commit.into()),
        (
            "commands".into(),
            toml::Value::Table(toml::Table::from_iter([
                ("freeze".into(), "cargo xtask freeze".into()),
                ("package".into(), "cargo xtask package".into()),
                ("release".into(), "cargo xtask release TAG".into()),
            ])),
        ),
        ("engine".into(), engine),
        (
            "toolchain".into(),
            toml::Value::Table(toml::Table::from_iter([
                ("rustc_verbose".into(), rustc_verbose.into()),
                ("go_version".into(), go_version.into()),
            ])),
        ),
        (
            "ndk".into(),
            toml::Value::Table(toml::Table::from_iter([
                ("revision".into(), ndk_revision.into()),
                ("android_api".into(), 31i64.into()),
            ])),
        ),
        (
            "clang".into(),
            toml::Value::Table(toml::Table::from_iter([(
                "android_version".into(),
                clang_android_version.into(),
            )])),
        ),
        ("actions".into(), actions_table(actions)),
    ]))
}

pub fn collect_action_pins(root: &Path) -> Result<BTreeMap<String, String>, String> {
    let mut pins = BTreeMap::new();
    let workflows = root.join(".github/workflows");
    let entries = std::fs::read_dir(&workflows)
        .map_err(|error| format!("read {}: {error}", workflows.display()))?;
    for entry in entries {
        let path = entry
            .map_err(|error| format!("read {}: {error}", workflows.display()))?
            .path();
        if !path
            .extension()
            .is_some_and(|extension| extension == "yml" || extension == "yaml")
        {
            continue;
        }
        let shown = path.strip_prefix(root).unwrap_or(&path).display();
        collect_action_pins_from(&util::read_text(&path)?, &mut pins, &shown.to_string())?;
    }
    Ok(pins)
}

pub fn collect_action_pins_from(
    text: &str,
    pins: &mut BTreeMap<String, String>,
    shown: &str,
) -> Result<(), String> {
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        let code = trimmed.split('#').next().unwrap_or("").trim();
        let code = code.strip_prefix('-').map(str::trim).unwrap_or(code);
        let Some(rest) = code.strip_prefix("uses:") else {
            continue;
        };
        let spec = rest.trim().trim_matches('"').trim_matches('\'');
        if spec.starts_with("./") || spec.is_empty() {
            continue;
        }
        let Some((action, rev)) = spec.rsplit_once('@') else {
            return Err(format!("{shown}:{}: action `{spec}` has no pin", idx + 1));
        };
        if rev.len() != 40 || !rev.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "{shown}:{}: `{action}@{rev}` is not a 40-character commit SHA",
                idx + 1
            ));
        }
        let rev = rev.to_ascii_lowercase();
        if let Some(existing) = pins.get(action) {
            if existing != &rev {
                return Err(format!("{action} is pinned to both {existing} and {rev}"));
            }
        } else {
            pins.insert(action.to_string(), rev);
        }
    }
    Ok(())
}

fn require_actions(pins: &BTreeMap<String, String>) -> Result<(), String> {
    for action in REQUIRED_ACTIONS {
        if !pins.contains_key(action) {
            return Err(format!(
                "freeze list is missing a pin for {action}; workflows must use a commit SHA"
            ));
        }
    }
    Ok(())
}

fn frozen_actions(manifest: &toml::Table) -> Result<BTreeMap<String, String>, String> {
    let table = manifest
        .get("actions")
        .and_then(toml::Value::as_table)
        .ok_or("freeze manifest has no [actions] table")?;
    let mut pins = BTreeMap::new();
    for (action, value) in table {
        let sha = value
            .as_str()
            .ok_or_else(|| format!("freeze action {action} is not a string"))?;
        if sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("freeze action {action} is not a commit SHA"));
        }
        pins.insert(action.clone(), sha.to_ascii_lowercase());
    }
    require_actions(&pins)?;
    Ok(pins)
}

fn actions_table(pins: &BTreeMap<String, String>) -> toml::Value {
    toml::Value::Table(
        pins.iter()
            .map(|(action, sha)| (action.clone(), sha.clone().into()))
            .collect(),
    )
}

fn generate_lockfile(root: &Path) -> Result<(), String> {
    util::run(
        Command::new(util::cargo())
            .current_dir(root)
            .args(["generate-lockfile"]),
        "cargo generate-lockfile",
    )
}

struct Ndk {
    revision: String,
    path: PathBuf,
}

fn probe_ndk() -> Result<Ndk, String> {
    let path =
        PathBuf::from(std::env::var("ANDROID_NDK_HOME").map_err(|_| "ANDROID_NDK_HOME is unset")?);
    let revision = util::ndk_revision(&path)?;
    Ok(Ndk { revision, path })
}

/// The one C compiler a build depends on: the NDK's, as linker for `fluxd` and
/// CGo compiler/linker for the trimmed `sing-box` build. Flux compiles no C of
/// its own.
struct Clang {
    android_version: String,
}

fn probe_clang(ndk: &Path) -> Result<Clang, String> {
    let android =
        util::find_android_clang_in(ndk).ok_or("NDK has no aarch64-linux-android31-clang")?;
    let android_version = util::first_line(&util::command_text(&android, &["--version"])?);
    Ok(Clang { android_version })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_pins_must_be_commit_shas() {
        let mut pins = BTreeMap::new();
        collect_action_pins_from(
            "      - uses: actions/checkout@f548e57e544e1ff5a4c46bf1e1b8685f8e4a348a\n",
            &mut pins,
            "ci.yml",
        )
        .unwrap();
        assert_eq!(
            pins.get("actions/checkout").map(String::as_str),
            Some("f548e57e544e1ff5a4c46bf1e1b8685f8e4a348a")
        );
        assert!(collect_action_pins_from(
            "      - uses: actions/checkout@main\n",
            &mut BTreeMap::new(),
            "ci.yml",
        )
        .is_err());
        assert!(collect_action_pins_from(
            "      - uses: Swatinem/rust-cache@master\n",
            &mut BTreeMap::new(),
            "ci.yml",
        )
        .is_err());
        collect_action_pins_from(
            "    uses: ./.github/workflows/verify.yml\n",
            &mut pins,
            "release.yml",
        )
        .unwrap();
        assert!(!pins.contains_key("./.github/workflows/verify.yml"));
    }

    #[test]
    fn missing_freeze_list_is_a_release_error() {
        let work = util::work_dir(&std::env::temp_dir(), "flux-freeze-missing").unwrap();
        let error = load(&work).unwrap_err();
        assert!(error.contains("cargo xtask freeze"), "{error}");
        std::fs::remove_dir_all(&work).unwrap();
    }

    #[test]
    fn manifest_records_versions_without_local_host_paths() {
        let manifest = build_manifest(
            "0123456789abcdef0123456789abcdef01234567",
            toml::Value::Table(toml::Table::new()),
            "rustc 1.85.0",
            "go1.26.11",
            "27.3.13750724",
            "Android clang version 18.0.3",
            &BTreeMap::new(),
        );
        let toolchain = manifest["toolchain"].as_table().unwrap();
        assert_eq!(
            toolchain.get("go_version").and_then(toml::Value::as_str),
            Some("go1.26.11")
        );
        let ndk = manifest["ndk"].as_table().unwrap();
        assert_eq!(
            ndk.get("revision").and_then(toml::Value::as_str),
            Some("27.3.13750724")
        );
        assert_eq!(
            ndk.get("android_api").and_then(toml::Value::as_integer),
            Some(31)
        );
        assert!(ndk.get("path").is_none(), "must not leak local NDK path");

        let clang = manifest["clang"].as_table().unwrap();
        assert_eq!(
            clang.get("android_version").and_then(toml::Value::as_str),
            Some("Android clang version 18.0.3")
        );
        assert!(
            clang.get("android").is_none(),
            "must not leak local clang path"
        );

        let toml::Value::Table(table) = manifest else {
            panic!("manifest must be a table");
        };
        let list = FreezeList {
            dir: PathBuf::new(),
            manifest: table,
        };
        assert_eq!(list.go_version().unwrap(), "go1.26.11");
        let empty = FreezeList {
            dir: PathBuf::new(),
            manifest: toml::Table::new(),
        };
        assert!(empty.go_version().is_err());
    }
}
