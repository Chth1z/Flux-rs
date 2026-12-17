//! `cargo xtask package` / `verify-package` (see `docs/spec/engine.md`).
//!
//! `package` is the only packaging entry point, local and CI alike:
//!
//! 1. Derive everything version-shaped from `[workspace.package] version`
//!    (single version source; `module.prop` is generated, never maintained).
//! 2. Resolve one official stable release, verify and extract its source
//!    archive unchanged (zero Go source patches), build a trimmed host
//!    `sing-box`, and validate `module/sing-box.example.json` against it.
//!    Everyday `package` / `verify-package` resolve `/releases/latest`.
//!    `release` consumes `dist/freeze/` instead.
//! 3. Cross-build both `fluxd` (`aarch64-linux-android`) and trimmed `sing-box`
//!    (`GOOS=android GOARCH=arm64`) with 16 KiB max-page-size link flags and
//!    require 16 KiB `PT_LOAD` alignment and `p_offset ≡ p_vaddr (mod 0x4000)`
//!    congruence. The daemon is the whole data plane: there is no kernel object
//!    and no BPF object to ship.
//! 4. Stage the explicit allowlist — never "everything except" — with LF line
//!    endings and fixed modes.
//! 5. Write a deterministic DEFLATE/STORE ZIP in allowlist order plus `SHA256SUMS`.
//!
//! `verify-package` runs the whole pipeline twice from clean cross-build
//! state and asserts the two archives hash identically.

use crate::{engine_release, freeze, sha256, util};
use flux_core::{elf, zip};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Every file of the ZIP, in archive order.
const ALLOWLIST: [&str; 16] = [
    "module.prop",
    "skip_mount",
    "customize.sh",
    "service.sh",
    "uninstall.sh",
    "webroot/index.html",
    "bin/fluxd",
    "bin/sing-box",
    "etc/default-flux.toml",
    "etc/sing-box.example.json",
    "etc/update-subscription.sh",
    "build-info.toml",
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "licenses/sing-box-LICENSE",
    "licenses/DEPENDENCIES.md",
];

pub fn run() -> Result<(), String> {
    let root = util::repo_root();
    let target = util::target_dir(&root)?;
    let inputs = prepare_inputs(&root, &target)?;
    let (zip_path, digest) = package_once(&root, &target, &inputs)?;
    println!("package: OK — {}", zip_path.display());
    println!("package: sha256 {}", sha256::hex(&digest));
    Ok(())
}

/// Cross-build Android `fluxd` and the two device integration test suites
/// (`plane`, `daemon_device`), verifying 16 KiB `PT_LOAD` alignment on all three.
pub fn build_device() -> Result<(), String> {
    let root = util::repo_root();
    let target = util::target_dir(&root)?;
    let clang = find_android_clang()?;
    let out_dir = std::env::var_os("FLUX_DEVICE_OUT")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| target.join("xtask/device"));
    let locked = root.join("Cargo.lock").is_file();
    let provenance = git_provenance(&root)?;
    let encoded_flags = collect_encoded_rustflags(&root, &target)?;

    let fluxd_bytes =
        build_fluxd_with(&root, &target, &clang, &provenance, &encoded_flags, locked)?;
    let fluxd_out = out_dir.join("fluxd");
    util::write_bytes(&fluxd_out, &fluxd_bytes)?;
    set_executable(&fluxd_out)?;
    println!(
        "build-device: {} ({} B)",
        fluxd_out.display(),
        fluxd_bytes.len()
    );

    for suite in ["plane", "daemon_device"] {
        let mut cmd = android_cargo_command(&root, &clang, &provenance, &encoded_flags)?;
        cmd.args([
            "test",
            "--release",
            "-p",
            "fluxd",
            "--target",
            "aarch64-linux-android",
            "--test",
            suite,
            "--no-run",
            "--message-format=json-render-diagnostics",
        ]);
        if locked {
            cmd.arg("--locked");
        }
        cmd.arg("--target-dir")
            .arg(&target)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        println!("build-device: cross-building {suite} (aarch64-linux-android)");
        let output = cmd
            .spawn()
            .map_err(|error| format!("build {suite}: {error}"))?
            .wait_with_output()
            .map_err(|error| format!("wait for {suite} build: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "build {suite}: cargo exited with {}",
                output.status
            ));
        }
        let stdout = String::from_utf8(output.stdout)
            .map_err(|_| format!("build {suite}: cargo JSON output is not UTF-8"))?;
        let exe = parse_cargo_artifact_executable(&stdout, suite)?;
        let bytes = util::read_bytes(&exe)?;
        verify_android_elf(suite, &bytes)?;
        let dest = out_dir.join(suite);
        util::write_bytes(&dest, &bytes)?;
        set_executable(&dest)?;
        println!("build-device: {} ({} B)", dest.display(), bytes.len());
    }

    println!("build-device: OK — {provenance} -> {}", out_dir.display());
    Ok(())
}

/// Two full runs from clean cross-build state must agree byte for byte.
pub fn verify() -> Result<(), String> {
    let root = util::repo_root();
    let target = util::target_dir(&root)?;
    let inputs = prepare_inputs(&root, &target)?;
    verify_with(&root, &target, &inputs)
}

fn verify_with(root: &Path, target: &Path, inputs: &Inputs) -> Result<(), String> {
    let work = util::work_dir(&target.join("xtask"), "verify-package")?;
    println!("verify-package: clean build roots under {}", work.display());
    let (zip_path, first) = package_once(root, &work.join("run1"), inputs)?;
    let first_copy = zip_path.with_extension("zip.run1");
    std::fs::copy(&zip_path, &first_copy)
        .map_err(|e| format!("copy {}: {e}", zip_path.display()))?;

    let (zip_path, second) = match package_once(root, &work.join("run2"), inputs) {
        Ok(result) => result,
        Err(error) => {
            let _ = std::fs::remove_file(&first_copy);
            return Err(error);
        }
    };

    if first != second {
        return Err(format!(
            "NOT reproducible: run 1 {} != run 2 {} (run 1 kept at {})",
            sha256::hex(&first),
            sha256::hex(&second),
            first_copy.display()
        ));
    }
    std::fs::remove_file(&first_copy).map_err(|e| format!("remove run-1 copy: {e}"))?;
    std::fs::remove_dir_all(&work).map_err(|e| {
        format!(
            "remove owned verification directory {}: {e}",
            work.display()
        )
    })?;
    println!(
        "verify-package: OK — two clean builds of {} both hash {}",
        zip_path.display(),
        sha256::hex(&first)
    );
    Ok(())
}

/// Release preparation for one already-signed tag.
///
/// Signature verification belongs to the GitHub workflow because GitHub has
/// the authoritative verification result for both GPG- and SSH-signed tags.
/// This side owns every deterministic artifact and the single-version check.
pub fn release(tag: &str) -> Result<(), String> {
    let root = util::repo_root();
    let version = workspace_version(&root)?;
    let expected = flux_core::version::version_tag(&version);
    if tag != expected {
        return Err(format!(
            "release tag `{tag}` does not equal workspace version tag `{expected}`"
        ));
    }
    let freeze = freeze::load(&root)?;
    let provenance = git_provenance_from_tree(&root)?;
    if provenance.ends_with("-dirty") {
        return Err("release requires a clean working tree".into());
    }
    let actual_go = engine_release::parse_go_version_token(&engine_release::go_version_line()?)?;
    check_frozen_go_version(freeze.go_version()?, &actual_go)?;
    let actual_rustc = util::command_text(Path::new("rustc"), &["-vV"])?;
    let clang = find_android_clang()?;
    let actual_ndk = ndk_revision_for_clang(&clang)?;
    let actual_clang = util::first_line(&util::command_text(&clang, &["--version"])?);
    check_frozen_manifest(
        freeze.manifest(),
        &actual_rustc,
        &actual_ndk,
        &actual_clang,
        |expected_commit| verify_frozen_source_commit(&root, expected_commit),
    )?;
    freeze.install_lockfile(&root)?;
    let target = util::target_dir(&root)?;
    let inputs = prepare_inputs_from(&root, &target, freeze.engine()?, true)?;
    let inputs = Inputs {
        release_name: true,
        ..inputs
    };
    verify_with(&root, &target, &inputs)?;
    let (source, digest) = inputs
        .release
        .corresponding_source(&inputs.source, &root.join("dist"))?;
    let zip_name = flux_core::version::artifact_name(&version);
    let sums = root.join("dist/SHA256SUMS");
    let module_sum = util::read_text(&sums)?;
    if !module_sum.ends_with(&format!("  {zip_name}\n")) {
        return Err("package checksum does not name the version-derived module ZIP".into());
    }
    let source_name = source
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "Corresponding Source artifact name is not UTF-8".to_string())?;
    let update_json = render_update_json(&version)?;
    let update_bytes = update_json.as_bytes();
    util::write_bytes(&root.join("dist/update.json"), update_bytes)?;
    let update_digest = sha256::digest(update_bytes);
    util::write_bytes(
        &sums,
        format!(
            "{module_sum}{}  {source_name}\n{}  update.json\n",
            sha256::hex(&digest),
            sha256::hex(&update_digest),
        )
        .as_bytes(),
    )?;
    println!("release: OK — {tag}, {zip_name}, {source_name}, update.json, and SHA256SUMS agree");
    Ok(())
}

fn render_update_json(version: &str) -> Result<String, String> {
    let version_code = flux_core::version::parse_version(version)
        .and_then(|v| v.version_code())
        .ok_or_else(|| format!("workspace version `{version}` is not representable"))?;
    let tag = flux_core::version::version_tag(version);
    let zip_name = flux_core::version::artifact_name(version);
    let body = serde_json::json!({
        "version": tag,
        "versionCode": version_code,
        "zipUrl": format!("https://github.com/Chth1z/Flux-rs/releases/download/{tag}/{zip_name}"),
        "changelog": flux_core::version::CHANGELOG_URL,
    });
    let mut rendered =
        serde_json::to_string_pretty(&body).map_err(|e| format!("serialize update.json: {e}"))?;
    rendered.push('\n');
    Ok(rendered)
}

fn package_once(
    root: &Path,
    target: &Path,
    inputs: &Inputs,
) -> Result<(PathBuf, [u8; 32]), String> {
    // 1. Single version source.
    let version = workspace_version(root)?;
    let module_prop = flux_core::version::module_prop(&version)
        .ok_or_else(|| format!("workspace version `{version}` is not representable"))?;
    let zip_name = if inputs.release_name {
        flux_core::version::artifact_name(&version)
    } else {
        let provenance = if inputs.frozen {
            git_provenance_from_tree(root)?
        } else {
            git_provenance(root)?
        };
        let revision = provenance.strip_suffix("-dirty").unwrap_or(&provenance);
        flux_core::version::development_artifact_name(
            &version,
            revision,
            provenance.ends_with("-dirty"),
        )
        .ok_or_else(|| "invalid development artifact identity".to_string())?
    };
    println!("package: version {version} -> {zip_name}");
    if root.join("module/module.prop").exists() {
        return Err(
            "module/module.prop exists in the tree; module.prop is generated from the \
             workspace version, so a checked-in copy is forbidden as a duplicate version file"
                .into(),
        );
    }
    validate_webroot_shape(root)?;

    // 2. Cross-built zero-patch trimmed sing-box using this run's own GOCACHE
    //    so `verify-package` compiles it twice from clean state.
    let (engine, engine_bytes) = inputs.release.build_android(
        &inputs.source,
        &target.join("xtask/sing-box-android"),
        &target.join("xtask/gocache"),
        &inputs.gomodcache,
        &inputs.clang,
    )?;
    verify_android_elf("sing-box", &engine_bytes)?;
    let info = toml::Value::Table(toml::Table::from_iter([
        (
            "engine".into(),
            inputs
                .release
                .evidence(&inputs.source, &engine, &inputs.host),
        ),
        ("tools".into(), inputs.tools.clone()),
    ]));
    let build_info = toml::to_string(&info)
        .map_err(|error| format!("serialize build evidence: {error}"))?
        .into_bytes();

    // 3. Cross-built daemon.
    let fluxd_bytes = build_fluxd(
        root,
        target,
        &inputs.clang,
        inputs.release_name,
        inputs.frozen,
    )?;

    // 4 + 5. Stage the allowlist and write the archive.
    let entries = collect_entries(
        root,
        &module_prop,
        engine_bytes,
        &inputs.source.license_path,
        fluxd_bytes,
        &build_info,
    )?;
    if !names_follow_allowlist(&entries) {
        return Err("ZIP names must be exactly the allowlist, in order".into());
    }

    let stage = target.join("xtask/stage");
    if stage.exists() {
        std::fs::remove_dir_all(&stage).map_err(|e| format!("clear staging: {e}"))?;
    }
    for entry in &entries {
        util::write_bytes(&stage.join(&entry.name), &entry.data)?;
    }
    println!(
        "package: staged {} allowlisted files at {}",
        entries.len(),
        stage.display()
    );

    let epoch = parse_source_date_epoch(std::env::var("SOURCE_DATE_EPOCH"))?;
    let (dos_date, dos_time) = zip::dos_datetime(epoch);
    let archive = zip::build_with_compressor(&entries, dos_date, dos_time, &[], |data| {
        Some(miniz_oxide::deflate::compress_to_vec(data, 6))
    })
    .map_err(|e| format!("build ZIP archive: {e}"))?;
    let digest = sha256::digest(&archive);

    let zip_path = root.join("dist").join(&zip_name);
    util::write_bytes(&zip_path, &archive)?;
    util::write_bytes(
        &root.join("dist/SHA256SUMS"),
        format!("{}  {}\n", sha256::hex(&digest), zip_name).as_bytes(),
    )?;
    Ok((zip_path, digest))
}

fn workspace_version(root: &Path) -> Result<String, String> {
    let manifest: toml::Value = toml::from_str(&util::read_text(&root.join("Cargo.toml"))?)
        .map_err(|e| format!("parse Cargo.toml: {e}"))?;
    manifest
        .get("workspace")
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("version"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| "Cargo.toml has no [workspace.package] version".into())
}

// ------------------------------------------------------------------ engine

struct Inputs {
    release_name: bool,
    frozen: bool,
    release: engine_release::Release,
    source: engine_release::PreparedSource,
    host: engine_release::BuiltBinary,
    tools: toml::Value,
    clang: PathBuf,
    gomodcache: PathBuf,
}

fn resolve_gomodcache(root: &Path, base_target: &Path) -> PathBuf {
    match std::env::var_os("GOMODCACHE").filter(|v| !v.is_empty()) {
        Some(value) => {
            let path = PathBuf::from(value);
            if path.is_absolute() {
                path
            } else {
                root.join(path)
            }
        }
        None => base_target.join("xtask/gomodcache"),
    }
}

fn prepare_inputs(root: &Path, base_target: &Path) -> Result<Inputs, String> {
    let (release, frozen) = resolve_engine(root)?;
    prepare_inputs_from(root, base_target, release, frozen)
}

fn resolve_engine(root: &Path) -> Result<(engine_release::Release, bool), String> {
    if std::env::var("FLUX_USE_FREEZE").is_ok_and(|value| value.trim() == "1") {
        Ok((freeze::load(root)?.engine()?, true))
    } else {
        Ok((engine_release::Release::resolve()?, false))
    }
}

fn parse_source_date_epoch(raw: Result<String, std::env::VarError>) -> Result<i64, String> {
    match raw {
        Err(std::env::VarError::NotPresent) => Ok(0),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("SOURCE_DATE_EPOCH is not valid UTF-8".into())
        }
        Ok(value) => value
            .trim()
            .parse::<i64>()
            .map_err(|_| format!("invalid SOURCE_DATE_EPOCH `{value}`: expected an integer")),
    }
}

fn check_frozen_go_version(expected: &str, actual: &str) -> Result<(), String> {
    if actual != expected {
        return Err(format!(
            "active Go toolchain `{actual}` does not match frozen [toolchain].go_version `{expected}`"
        ));
    }
    Ok(())
}

fn is_lowercase_sha1(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Verifies that `expected_commit` is an ancestor of `HEAD` and that only
/// `dist/freeze/` (never source/build/workflow files) changed between them,
/// avoiding the impossible fixed point where `dist/freeze/manifest.toml` hashes
/// the very commit that adds it.
fn verify_frozen_source_commit(root: &Path, expected_commit: &str) -> Result<(), String> {
    if !is_lowercase_sha1(expected_commit) {
        return Err(format!(
            "freeze manifest `source_commit` `{expected_commit}` is not a 40-char lowercase SHA"
        ));
    }
    let ancestor = Command::new("git")
        .current_dir(root)
        .args(["merge-base", "--is-ancestor", expected_commit, "HEAD"])
        .status()
        .map_err(|error| format!("git merge-base: {error}"))?;
    if !ancestor.success() {
        return Err(format!(
            "frozen source_commit `{expected_commit}` is not an ancestor of HEAD"
        ));
    }
    let diff = Command::new("git")
        .current_dir(root)
        .args([
            "diff",
            "--name-only",
            expected_commit,
            "HEAD",
            "--",
            ".",
            ":!dist/freeze",
        ])
        .output()
        .map_err(|error| format!("git diff: {error}"))?;
    if !diff.status.success() {
        return Err(format!(
            "git diff failed: {}",
            String::from_utf8_lossy(&diff.stderr).trim()
        ));
    }
    let changed = String::from_utf8_lossy(&diff.stdout);
    let changed = changed.trim();
    if !changed.is_empty() {
        return Err(format!(
            "files outside dist/freeze/ changed since frozen source_commit `{expected_commit}`:\n{changed}"
        ));
    }
    Ok(())
}

/// Normalizes `rustc -vV` output for cross-host comparison (ignoring `host:`).
fn normalize_rustc_verbose(text: &str) -> String {
    text.replace("\r\n", "\n")
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.starts_with("host:"))
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

fn check_frozen_manifest(
    manifest: &toml::Table,
    rustc_verbose: &str,
    ndk_revision: &str,
    clang_android_version: &str,
    verify_commit: impl FnOnce(&str) -> Result<(), String>,
) -> Result<(), String> {
    let require_str = |path: &[&str]| -> Result<&str, String> {
        let (&first, rest) = path
            .split_first()
            .ok_or_else(|| "empty freeze manifest key".to_string())?;
        let mut cursor = manifest
            .get(first)
            .ok_or_else(|| format!("freeze manifest is missing `{}`", path.join(".")))?;
        for segment in rest {
            cursor = cursor
                .get(*segment)
                .ok_or_else(|| format!("freeze manifest is missing `{}`", path.join(".")))?;
        }
        cursor
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                format!(
                    "freeze manifest `{}` is not a non-empty string",
                    path.join(".")
                )
            })
    };

    let expected_commit = require_str(&["source_commit"])?;
    verify_commit(expected_commit)?;
    let expected_rustc = require_str(&["toolchain", "rustc_verbose"])?;
    if normalize_rustc_verbose(rustc_verbose) != normalize_rustc_verbose(expected_rustc) {
        return Err(format!(
            "active rustc does not match frozen [toolchain].rustc_verbose\nexpected:\n{expected_rustc}\nactual:\n{rustc_verbose}"
        ));
    }
    let expected_ndk = require_str(&["ndk", "revision"])?;
    if ndk_revision != expected_ndk {
        return Err(format!(
            "active NDK revision `{ndk_revision}` does not match frozen [ndk].revision `{expected_ndk}`"
        ));
    }
    let expected_clang = require_str(&["clang", "android_version"])?;
    if clang_android_version != expected_clang {
        return Err(format!(
            "active Android clang `{clang_android_version}` does not match frozen [clang].android_version `{expected_clang}`"
        ));
    }
    Ok(())
}

fn prepare_inputs_from(
    root: &Path,
    base_target: &Path,
    release: engine_release::Release,
    frozen: bool,
) -> Result<Inputs, String> {
    let cache = base_target.join("xtask/engine");
    let gomodcache = resolve_gomodcache(root, base_target);
    let source = release.acquire_source(&cache)?;
    let host = release.build_host(
        &source,
        &cache.join(&release.tag).join("host"),
        &base_target.join("xtask/gocache"),
        &gomodcache,
    )?;
    check_example_with_binary(
        root,
        base_target,
        &host.path,
        &release.version,
        &source.tags,
    )?;
    let clang = find_android_clang()?;
    let tools = build_tools(&clang)?;
    Ok(Inputs {
        release_name: false,
        frozen,
        release,
        source,
        host,
        tools,
        clang,
        gomodcache,
    })
}

fn find_android_clang() -> Result<PathBuf, String> {
    util::find_in_path(util::ANDROID_CLANG)
        .or_else(|| {
            let ndk = PathBuf::from(std::env::var_os("ANDROID_NDK_HOME")?);
            util::find_android_clang_in(&ndk)
        })
        .ok_or_else(|| {
            format!(
                "`{}` is not on PATH and ANDROID_NDK_HOME is not set; configure an NDK with the API 31 driver",
                util::ANDROID_CLANG
            )
        })
}

fn ndk_revision_for_clang(linker: &Path) -> Result<String, String> {
    let ndk_root = linker
        .ancestors()
        .find(|path| path.join("source.properties").is_file())
        .ok_or("cannot locate NDK root from its compiler path")?;
    util::ndk_revision(ndk_root)
}

fn build_tools(linker: &Path) -> Result<toml::Value, String> {
    let version = |tool: &Path| -> Result<toml::Value, String> {
        Ok(util::first_line(&util::command_text(tool, &["--version"])?).into())
    };
    let revision = ndk_revision_for_clang(linker)?;
    Ok(toml::Value::Table(toml::Table::from_iter([
        ("rustc".into(), version(Path::new("rustc"))?),
        ("cargo".into(), version(Path::new(&util::cargo()))?),
        ("go".into(), engine_release::go_version_line()?.into()),
        ("android_clang".into(), version(linker)?),
        ("ndk".into(), revision.into()),
        (
            "android_api".into(),
            (engine_release::ANDROID_API as i64).into(),
        ),
    ])))
}

// ------------------------------------------------------------------- fluxd

fn encode_rustflags(
    existing_encoded: Option<&str>,
    existing_rustflags: Option<&str>,
    root: &Path,
    target: &Path,
    cargo_home: Option<&Path>,
    rustup_home: Option<&Path>,
) -> Result<String, String> {
    let mut flags: Vec<String> = match existing_encoded {
        Some(encoded) if !encoded.is_empty() => encoded.split('\x1f').map(str::to_string).collect(),
        Some(_) => Vec::new(),
        None => existing_rustflags
            .map(|raw| raw.split_whitespace().map(str::to_string).collect())
            .unwrap_or_default(),
    };
    for flag in util::ANDROID_EXTLDFLAGS.split_whitespace() {
        flags.push("-C".to_string());
        flags.push(format!("link-arg={flag}"));
    }
    let mut push_remap = |label: &str, path: &Path, dest: &str| -> Result<(), String> {
        let text = path
            .to_str()
            .ok_or_else(|| format!("{label} path is not valid UTF-8: {}", path.display()))?;
        if text.contains('\x1f') {
            return Err(format!("{label} path contains ASCII unit separator (0x1f)"));
        }
        flags.push(format!("--remap-path-prefix={text}={dest}"));
        Ok(())
    };
    push_remap("repository root", root, "/flux-rs")?;
    push_remap("target directory", target, "/flux-target")?;
    if let Some(path) = cargo_home.filter(|p| !p.as_os_str().is_empty()) {
        push_remap("CARGO_HOME", path, "/cargo")?;
    }
    if let Some(path) = rustup_home.filter(|p| !p.as_os_str().is_empty()) {
        push_remap("RUSTUP_HOME", path, "/rustup")?;
    }
    Ok(flags.join("\x1f"))
}

fn collect_encoded_rustflags(root: &Path, target: &Path) -> Result<String, String> {
    let existing_encoded = match std::env::var("CARGO_ENCODED_RUSTFLAGS") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("CARGO_ENCODED_RUSTFLAGS is not valid UTF-8".into());
        }
    };
    let existing_rustflags = match std::env::var("RUSTFLAGS") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("RUSTFLAGS is not valid UTF-8".into());
        }
    };
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from);
    let default_home_dir = |subdir: &str| {
        home.as_deref()
            .map(|h| h.join(subdir))
            .filter(|p| p.exists())
    };
    let cargo_home = std::env::var_os("CARGO_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| default_home_dir(".cargo"));
    let rustup_home = std::env::var_os("RUSTUP_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| default_home_dir(".rustup"));
    encode_rustflags(
        existing_encoded.as_deref(),
        existing_rustflags.as_deref(),
        root,
        target,
        cargo_home.as_deref(),
        rustup_home.as_deref(),
    )
}

fn android_cargo_command(
    root: &Path,
    clang: &Path,
    provenance: &str,
    encoded_flags: &str,
) -> Result<Command, String> {
    let mut cmd = Command::new(util::cargo());
    cmd.current_dir(root)
        .env("FLUX_COMMIT", provenance)
        // CARGO_ENCODED_RUSTFLAGS preserves spaces in paths safely. crt-static
        // is intentionally absent: a fully static binary cannot reach netd's resolver.
        .env_remove("RUSTFLAGS")
        .env("CARGO_ENCODED_RUSTFLAGS", encoded_flags)
        // Set the resolved linker path explicitly so Windows `.cmd` wrappers
        // work despite the extensionless `linker` alias in `.cargo/config.toml`.
        .env("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER", clang);
    if let Some(ndk_bin) = clang.parent() {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut parts = vec![ndk_bin.to_path_buf()];
        parts.extend(std::env::split_paths(&path));
        let joined = std::env::join_paths(parts).map_err(|e| format!("extend PATH: {e}"))?;
        cmd.env("PATH", joined);
    }
    Ok(cmd)
}

fn verify_android_elf(label: &str, bytes: &[u8]) -> Result<usize, String> {
    if !bytes.starts_with(b"\x7fELF") || bytes.get(18..20) != Some(&183u16.to_le_bytes()) {
        return Err(format!("built Android {label} is not an AArch64 ELF"));
    }
    let segments = elf::load_segments(bytes)?;
    if segments.is_empty() {
        return Err(format!("built Android {label} has no PT_LOAD segments"));
    }
    for (index, segment) in segments.iter().enumerate() {
        if !segment.supports_page_size(0x4000) {
            return Err(format!(
                "{label} PT_LOAD[{index}] (offset={:#x}, vaddr={:#x}, align={:#x}) fails 16 KiB \
                 page-size alignment/congruence: the binary would break on 16 KiB base-page \
                 devices",
                segment.offset, segment.vaddr, segment.align
            ));
        }
    }
    Ok(segments.len())
}

fn parse_cargo_artifact_executable(stdout: &str, target_name: &str) -> Result<PathBuf, String> {
    let mut found = None;
    for line in stdout.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if value.get("reason").and_then(|v| v.as_str()) == Some("compiler-artifact")
            && value
                .get("target")
                .and_then(|t| t.get("name"))
                .and_then(|v| v.as_str())
                == Some(target_name)
        {
            if let Some(exe) = value
                .get("executable")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                found = Some(PathBuf::from(exe));
            }
        }
    }
    found.ok_or_else(|| format!("cargo did not emit an executable path for `{target_name}`"))
}

fn set_executable(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .map_err(|error| format!("chmod 0755 {}: {error}", path.display()))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Cross-build `fluxd` with `util::ANDROID_EXTLDFLAGS`, enforce 16 KiB
/// `p_align` and `p_offset ≡ p_vaddr (mod 0x4000)` congruence on every LOAD
/// segment, and return the verified binary bytes to avoid re-reading.
fn build_fluxd(
    root: &Path,
    target: &Path,
    clang: &Path,
    release_name: bool,
    frozen: bool,
) -> Result<Vec<u8>, String> {
    let provenance = if release_name || frozen {
        git_provenance_from_tree(root)?
    } else {
        git_provenance(root)?
    };
    let encoded_flags = collect_encoded_rustflags(root, target)?;
    build_fluxd_with(root, target, clang, &provenance, &encoded_flags, frozen)
}

fn build_fluxd_with(
    root: &Path,
    target: &Path,
    clang: &Path,
    provenance: &str,
    encoded_flags: &str,
    locked: bool,
) -> Result<Vec<u8>, String> {
    let mut cmd = android_cargo_command(root, clang, provenance, encoded_flags)?;
    cmd.args([
        "build",
        "--release",
        "-p",
        "fluxd",
        "--target",
        "aarch64-linux-android",
    ]);
    if locked {
        cmd.arg("--locked");
    }
    cmd.arg("--target-dir").arg(target);

    println!("package: cross-building fluxd (aarch64-linux-android, commit {provenance})");
    util::run(&mut cmd, "fluxd cross build")?;

    let fluxd = target.join("aarch64-linux-android/release/fluxd");
    let bytes = util::read_bytes(&fluxd)?;
    let segments = verify_android_elf("fluxd", &bytes)?;
    println!("package: fluxd built — {segments} LOAD segments all 16 KiB aligned and congruent");
    Ok(bytes)
}

fn git_provenance(root: &Path) -> Result<String, String> {
    if let Ok(value) = std::env::var("FLUX_COMMIT") {
        let value = value.trim();
        if valid_provenance(value) {
            return Ok(value.to_string());
        }
        return Err("FLUX_COMMIT is not a 7-64 character lowercase hex commit provenance".into());
    }
    git_provenance_from_tree(root)
}

fn git_provenance_from_tree(root: &Path) -> Result<String, String> {
    let commit = util::git_head(root)?;
    let status = Command::new("git")
        .current_dir(root)
        .args(["status", "--porcelain", "--untracked-files=normal"])
        .output()
        .map_err(|error| format!("read git worktree status: {error}"))?;
    if !status.status.success() {
        return Err("git status failed while deriving build provenance".into());
    }
    Ok(if status.stdout.is_empty() {
        commit
    } else {
        format!("{commit}-dirty")
    })
}

fn valid_provenance(value: &str) -> bool {
    let commit = value.strip_suffix("-dirty").unwrap_or(value);
    (7..=64).contains(&commit.len())
        && commit
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

// ----------------------------------------------------------------- staging

/// The manager button gets one redirect shell, never a bundled
/// Flux WebUI. Reject any second entry before the expensive packaging work.
fn validate_webroot_shape(root: &Path) -> Result<(), String> {
    let webroot = root.join("module/webroot");
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(&webroot)
        .map_err(|error| format!("read {}: {error}", webroot.display()))?
    {
        let entry = entry.map_err(|error| format!("read {} entry: {error}", webroot.display()))?;
        let kind = entry
            .file_type()
            .map_err(|error| format!("inspect {}: {error}", entry.path().display()))?;
        entries.push((entry.file_name(), kind.is_file()));
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));

    let valid =
        entries.len() == 1 && entries[0].0 == std::ffi::OsStr::new("index.html") && entries[0].1;
    if !valid {
        let found = if entries.is_empty() {
            "nothing".to_string()
        } else {
            entries
                .iter()
                .map(|(name, is_file)| {
                    format!(
                        "{} ({})",
                        name.to_string_lossy(),
                        if *is_file { "file" } else { "non-file" }
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        return Err(format!(
            "module/webroot must contain exactly one regular file, index.html; found {found}. \
             Additional content would be the Flux WebUI deferred as C8; refusing to package"
        ));
    }
    Ok(())
}

fn collect_entries(
    root: &Path,
    module_prop: &str,
    engine_bytes: Vec<u8>,
    engine_license: &Path,
    fluxd_bytes: Vec<u8>,
    build_info: &[u8],
) -> Result<Vec<zip::Entry>, String> {
    let text = |rel: &str| -> Result<Vec<u8>, String> {
        Ok(util::normalize_lf(&util::read_bytes(&root.join(rel))?))
    };

    let mut entries = Vec::new();
    let mut push = |name: &str, mode: u32, data: Vec<u8>| {
        entries.push(zip::Entry {
            name: name.to_string(),
            mode,
            data,
        });
    };

    push("module.prop", 0o644, module_prop.as_bytes().to_vec());
    // Empty by definition: its existence tells the manager not to mount a
    // system overlay.
    push("skip_mount", 0o644, Vec::new());
    push("customize.sh", 0o755, text("module/customize.sh")?);
    push("service.sh", 0o755, text("module/service.sh")?);
    push("uninstall.sh", 0o755, text("module/uninstall.sh")?);
    push(
        "webroot/index.html",
        0o644,
        text("module/webroot/index.html")?,
    );
    push("bin/fluxd", 0o755, fluxd_bytes);
    push("bin/sing-box", 0o755, engine_bytes);
    push("etc/default-flux.toml", 0o644, text("module/flux.toml")?);
    push(
        "etc/sing-box.example.json",
        0o644,
        text("module/sing-box.example.json")?,
    );
    push(
        "etc/update-subscription.sh",
        0o644,
        text("module/update-subscription.sh")?,
    );
    push("build-info.toml", 0o644, build_info.to_vec());
    push("LICENSE", 0o644, text("LICENSE")?);
    push(
        "THIRD_PARTY_NOTICES.md",
        0o644,
        text("THIRD_PARTY_NOTICES.md")?,
    );
    push(
        "licenses/sing-box-LICENSE",
        0o644,
        util::normalize_lf(&util::read_bytes(engine_license)?),
    );
    push(
        "licenses/DEPENDENCIES.md",
        0o644,
        dependencies_md(root)?.into_bytes(),
    );
    Ok(entries)
}

fn names_follow_allowlist(entries: &[zip::Entry]) -> bool {
    entries
        .iter()
        .map(|entry| entry.name.as_str())
        .eq(ALLOWLIST)
}

/// The Rust dependency inventory shipped under `licenses/`, generated from
/// `Cargo.lock` so it cannot drift from what was actually built. License
/// terms are audited by `cargo deny` against `deny.toml` in CI.
fn dependencies_md(root: &Path) -> Result<String, String> {
    let lock: toml::Value = toml::from_str(&util::read_text(&root.join("Cargo.lock"))?)
        .map_err(|e| format!("parse Cargo.lock: {e}"))?;
    let mut rows: Vec<(String, String)> = lock
        .get("package")
        .and_then(|p| p.as_array())
        .map(|packages| {
            packages
                .iter()
                .filter(|p| p.get("source").is_some()) // workspace members have none
                .filter_map(|p| {
                    Some((
                        p.get("name")?.as_str()?.to_string(),
                        p.get("version")?.as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    rows.sort();

    let mut out = String::from(
        "# Rust dependencies\n\n\
         Generated by `cargo xtask package` from `Cargo.lock`. License terms are\n\
         audited in CI by `cargo deny` against `deny.toml`; run `cargo deny list`\n\
         in the source tree for the full text mapping.\n\n",
    );
    for (name, version) in &rows {
        out.push_str(&format!("- {name} {version} (crates.io)\n"));
    }
    Ok(out)
}

/// Shape constraints on the shipped example `sing-box` configuration.
fn validate_example_config_shape(example: &str) -> Result<(), String> {
    let user = flux_core::engine_config::parse_jsonc(example)
        .map_err(|e| format!("module/sing-box.example.json is invalid JSONC: {e}"))?;
    let top = user
        .as_object()
        .ok_or_else(|| "module/sing-box.example.json must be a JSON object".to_string())?;

    if flux_core::engine_config::get_field(top, "inbounds").is_some() {
        return Err(
            "module/sing-box.example.json must not declare inbounds: Flux injects its own".into(),
        );
    }
    if flux_core::engine_config::iter_field(top, "experimental")
        .filter_map(serde_json::Value::as_object)
        .any(|exp| flux_core::engine_config::get_field(exp, "clash_api").is_some())
    {
        return Err(
            "module/sing-box.example.json must not ship active experimental.clash_api".into(),
        );
    }

    let outbounds = user
        .get("outbounds")
        .and_then(|value| value.as_array())
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| {
            "module/sing-box.example.json outbounds must be a non-empty array".to_string()
        })?;
    let has_direct = outbounds
        .iter()
        .any(|outbound| outbound.get("type").and_then(|value| value.as_str()) == Some("direct"));
    if !has_direct {
        return Err("module/sing-box.example.json must contain an official direct outbound".into());
    }
    let tags: Vec<&str> = outbounds
        .iter()
        .filter_map(|outbound| outbound.get("tag").and_then(|value| value.as_str()))
        .collect();
    for outbound in outbounds {
        let kind = outbound.get("type").and_then(|value| value.as_str());
        if !matches!(kind, Some("selector") | Some("urltest")) {
            continue;
        }
        let group_tag = outbound
            .get("tag")
            .and_then(|value| value.as_str())
            .unwrap_or("<untagged>");
        let members = outbound
            .get("outbounds")
            .and_then(|value| value.as_array())
            .ok_or_else(|| {
                format!("module/sing-box.example.json group '{group_tag}' has no outbounds array")
            })?;
        if members.is_empty() {
            return Err(format!(
                "module/sing-box.example.json group '{group_tag}' must not be empty"
            ));
        }
        for member in members {
            let member = member.as_str().ok_or_else(|| {
                format!(
                    "module/sing-box.example.json group '{group_tag}' contains a non-string member"
                )
            })?;
            if !tags.contains(&member) {
                return Err(format!(
                    "module/sing-box.example.json group '{group_tag}' names '{member}', which no outbound declares"
                ));
            }
        }
    }

    let route_field = |name: &str| {
        flux_core::engine_config::iter_field(top, "route")
            .filter_map(serde_json::Value::as_object)
            .filter_map(|route| flux_core::engine_config::get_field(route, name))
            .last()
            .and_then(|value| value.as_array())
    };
    let rules = route_field("rules")
        .ok_or_else(|| "module/sing-box.example.json route.rules must be an array".to_string())?;
    if rules
        .first()
        .and_then(|rule| rule.get("action"))
        .and_then(|value| value.as_str())
        != Some("sniff")
    {
        return Err("module/sing-box.example.json must begin with the sniff rule".into());
    }
    if !flux_core::engine_config::has_dns_hijack_rule(&user) {
        return Err("module/sing-box.example.json has no hijack-dns route rule".into());
    }
    let rule_sets = route_field("rule_set").ok_or_else(|| {
        "module/sing-box.example.json route.rule_set must be an array".to_string()
    })?;
    for entry in rule_sets {
        let Some(url) = entry.get("url").and_then(|value| value.as_str()) else {
            continue;
        };
        let valid = url
            .strip_prefix("https://raw.githubusercontent.com/SagerNet/")
            .is_some_and(|rest| {
                let lower = rest.to_ascii_lowercase();
                url.ends_with(".srs")
                    && !rest.contains(['\\', '?', '#'])
                    && !lower.contains("%2e")
                    && !lower.contains("%2f")
                    && !lower.contains("%5c")
                    && rest.split('/').all(|seg| !matches!(seg, "" | "." | ".."))
            });
        if !valid {
            return Err(format!(
                "module/sing-box.example.json remote rule_set URL `{url}` must come directly from official \
                 upstream SagerNet .srs repositories (no third-party mirrors, personal forks, or traversal)"
            ));
        }
    }
    validate_fakeip_outside_reserved(&user)?;

    Ok(())
}

/// A fakeip range must not land inside a prefix the shipped configuration
/// never proxies.
fn validate_fakeip_outside_reserved(user: &flux_core::engine_config::Value) -> Result<(), String> {
    use flux_core::cidr::{Ipv4Cidr, Ipv6Cidr, PRIVATE_PREFIXES};
    use flux_core::config::ListMode;
    use flux_core::engine_config::{validate_fakeip_captured, FakeIpError, FakeIpMode};

    let mut private_v4 = Vec::new();
    let mut private_v6 = Vec::new();
    for text in PRIVATE_PREFIXES {
        match (Ipv4Cidr::parse(text), Ipv6Cidr::parse(text)) {
            (Ok(prefix), _) => private_v4.push(prefix),
            (_, Ok(prefix)) => private_v6.push(prefix),
            _ => return Err(format!("private prefix `{text}` is not canonical")),
        }
    }

    validate_fakeip_captured(
        user,
        ListMode::Blacklist,
        &private_v4,
        &private_v6,
        FakeIpMode::Canonical,
    )
    .map_err(|err| match err {
        FakeIpError::NonStringRange { field } => {
            format!("module/sing-box.example.json fakeip {field} must be a CIDR string")
        }
        FakeIpError::InvalidCidr { field, raw, error } => {
            format!("module/sing-box.example.json fakeip {field} `{raw}`: {error:?}")
        }
        FakeIpError::OverlapV4 { raw, direct, .. } => format!(
            "module/sing-box.example.json fakeip inet4_range {raw} overlaps {direct}, which the \
             shipped configuration never proxies; overlapping fakeip addresses would be routed direct"
        ),
        FakeIpError::OverlapV6 { raw, direct, .. } => format!(
            "module/sing-box.example.json fakeip inet6_range {raw} overlaps {direct}, which the \
             shipped configuration never proxies; overlapping fakeip addresses would be routed direct"
        ),
        FakeIpError::UncoveredV4 { raw, .. } => format!(
            "module/sing-box.example.json fakeip inet4_range {raw} is not covered by [cidr]"
        ),
        FakeIpError::UncoveredV6 { raw, .. } => format!(
            "module/sing-box.example.json fakeip inet6_range {raw} is not covered by [cidr]"
        ),
    })
}

pub fn engine_check() -> Result<(), String> {
    let root = util::repo_root();
    let (release, _) = resolve_engine(&root)?;
    let base_target = util::target_dir(&root)?;
    let cache = base_target.join("xtask/engine");
    let gomodcache = resolve_gomodcache(&root, &base_target);
    let source = release.acquire_source(&cache)?;
    let host = release.build_host(
        &source,
        &cache.join(&release.tag).join("host"),
        &base_target.join("xtask/gocache"),
        &gomodcache,
    )?;
    check_example_with_binary(
        &root,
        &base_target,
        &host.path,
        &release.version,
        &source.tags,
    )?;
    println!("engine-check: host-binary={}", host.path.display());
    Ok(())
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn check_example_with_binary(
    root: &Path,
    base_target: &Path,
    binary: &Path,
    version: &str,
    tags: &[String],
) -> Result<(), String> {
    let work = TempDir(util::work_dir(&base_target.join("xtask"), "engine-check")?);
    let example = util::read_text(&root.join("module/sing-box.example.json"))?;
    validate_example_config_shape(&example)?;
    let user = flux_core::engine_config::parse_jsonc(&example)
        .map_err(|e| format!("module/sing-box.example.json is invalid JSONC: {e}"))?;
    let params = flux_core::engine_config::EngineParams {
        generation: 1,
        port_v4: flux_core::engine_config::LISTEN_PORT_MIN,
        port_v6: flux_core::engine_config::LISTEN_PORT_MIN + 1,
    };
    let effective = flux_core::engine_config::build_effective(&user, &params)
        .map_err(|e| format!("build effective example config: {e:?}"))?;
    run_raw_check(
        binary,
        version,
        &work.0,
        "effective-example.json",
        &effective.to_string(),
    )?;

    if tags.iter().any(|tag| tag == "with_wireguard") {
        // RFC 5737 peer address + inert 32-byte base64 probe keys to prove
        // userspace WireGuard (`system: false`) is wired into the trimmed build.
        let wg_probe = r#"{
  "endpoints": [
    {
      "type": "wireguard",
      "tag": "wg-probe",
      "system": false,
      "address": ["198.18.0.2/32"],
      "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "peers": [
        {
          "address": "192.0.2.1",
          "port": 51820,
          "public_key": "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
          "allowed_ips": ["0.0.0.0/0"]
        }
      ]
    }
  ],
  "outbounds": [
    {"type": "direct", "tag": "direct"}
  ],
  "route": {
    "final": "wg-probe"
  }
}"#;
        run_raw_check(binary, version, &work.0, "wireguard-probe.json", wg_probe)?;
    }

    println!(
        "engine-check: OK — sing-box {version} (tags: {}) accepted module/sing-box.example.json with zero deprecations",
        tags.join(",")
    );
    Ok(())
}

fn contains_deprecated(text: &str) -> bool {
    text.to_ascii_lowercase().contains("deprecated")
}

fn run_raw_check(
    binary: &Path,
    version: &str,
    work: &Path,
    filename: &str,
    contents: &str,
) -> Result<(), String> {
    let config = work.join(filename);
    util::write_bytes(&config, contents.as_bytes())?;
    let output = Command::new(binary)
        .arg("check")
        .arg("-c")
        .arg(&config)
        .output()
        .map_err(|e| format!("run {}: {e}", binary.display()))?;
    let _ = std::fs::remove_file(&config);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        return Err(format!(
            "sing-box {version} rejected {filename}: {}",
            stderr.trim()
        ));
    }
    if contains_deprecated(&stdout) || contains_deprecated(&stderr) {
        return Err(format!(
            "sing-box {version} reported a deprecation warning for {filename}:\nstdout: {}\nstderr: {}",
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webroot_remains_one_redirect_file() {
        validate_webroot_shape(&util::repo_root()).unwrap();
    }

    #[test]
    fn the_archive_is_exactly_the_allowlist() {
        assert_eq!(ALLOWLIST.len(), 16);
        assert!(ALLOWLIST.contains(&"etc/default-flux.toml"));
        assert!(ALLOWLIST.contains(&"etc/sing-box.example.json"));
        assert!(ALLOWLIST.contains(&"etc/update-subscription.sh"));
        assert!(!ALLOWLIST.contains(&"etc/default-template.json"));
        assert!(!ALLOWLIST.contains(&"etc/default-advanced.toml"));
        let mut entries: Vec<zip::Entry> = ALLOWLIST
            .iter()
            .map(|name| zip::Entry {
                name: (*name).to_string(),
                mode: 0o644,
                data: Vec::new(),
            })
            .collect();
        assert!(names_follow_allowlist(&entries));
        // Nothing may ride along, least of all a kernel object or retired file.
        entries.push(zip::Entry {
            name: "kmod/fluxrs-android13-5.15.ko".into(),
            mode: 0o644,
            data: Vec::new(),
        });
        assert!(!names_follow_allowlist(&entries));
        entries.pop();
        entries.swap(0, 1);
        assert!(!names_follow_allowlist(&entries));
    }

    #[test]
    fn shipped_flux_toml_and_example_agree() {
        let root = util::repo_root();
        assert!(
            !root.join("module/advanced.toml").exists(),
            "advanced.toml was retired into single-file flux.toml (Decision 4A)"
        );
        let flux_bytes = util::read_bytes(&root.join("module/flux.toml")).unwrap();
        let flux = flux_core::config::FluxConfig::parse(&flux_bytes).unwrap();
        assert_eq!(flux.apps_mode, flux_core::config::ListMode::Blacklist);
        assert!(flux.apps.is_empty());
        assert_eq!(flux.log.level, flux_core::config::LogLevel::Info);

        let example = util::read_text(&root.join("module/sing-box.example.json")).unwrap();
        validate_example_config_shape(&example).unwrap();
        let mirror = example.replace(
            "https://raw.githubusercontent.com/SagerNet/",
            "https://ghfast.top/https://github.com/example/",
        );
        assert_ne!(mirror, example);
        assert!(validate_example_config_shape(&mirror).is_err());
    }

    #[test]
    fn example_validator_rejects_empty_outbounds_and_empty_groups() {
        let empty_outbounds = r#"{
            "outbounds": [],
            "route": {"rules": [{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"}], "rule_set": []}
        }"#;
        assert!(validate_example_config_shape(empty_outbounds).is_err());

        let empty_group = r#"{
            "outbounds": [
                {"type": "direct", "tag": "DIRECT"},
                {"type": "selector", "tag": "PROXY", "outbounds": []}
            ],
            "route": {"rules": [{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"}], "rule_set": []}
        }"#;
        assert!(validate_example_config_shape(empty_group).is_err());

        assert!(contains_deprecated("WARN[0000] foo is deprecated"));
        assert!(contains_deprecated("DEPRECATED option"));
        assert!(!contains_deprecated("ok"));
    }

    /// The shipped example with its fakeip v6 range swapped for `replacement`.
    fn example_with_fakeip_v6(replacement: &str) -> String {
        let root = util::repo_root();
        let example = util::read_text(&root.join("module/sing-box.example.json")).unwrap();
        let swapped = example.replace("2001:db8:f::/48", replacement);
        assert_ne!(swapped, example, "the example moved; update this test");
        swapped
    }

    #[test]
    fn fakeip_inside_what_the_shipped_configuration_sends_direct_is_rejected() {
        let error = validate_example_config_shape(&example_with_fakeip_v6("fd00::/8"))
            .expect_err("a fakeip range inside fc00::/7 must not pass");
        assert!(error.contains("never proxies"), "{error}");
        let error = validate_example_config_shape(&example_with_fakeip_v6("fe80:1::/32"))
            .expect_err("a fakeip range inside fe80::/10 must not pass");
        assert!(error.contains("fe80::/10"), "{error}");
        let error = validate_example_config_shape(&example_with_fakeip_v6("fc00::/6"))
            .expect_err("a wider fakeip range overlapping reserved/private must not pass");
        assert!(error.contains("overlaps"), "{error}");
    }

    #[test]
    fn update_json_is_deterministic_and_uses_flux_rs_artifact_name() {
        let one = render_update_json("1.0.0").unwrap();
        let two = render_update_json("1.0.0").unwrap();
        assert_eq!(one, two);
        assert!(!one.contains('\r') && one.ends_with('\n'));
        let parsed: serde_json::Value = serde_json::from_str(&one).unwrap();
        assert_eq!(parsed["version"], "v1.0.0");
        assert_eq!(parsed["versionCode"], 10_000_999);
        assert_eq!(
            parsed["zipUrl"],
            "https://github.com/Chth1z/Flux-rs/releases/download/v1.0.0/flux-rs-v1.0.0-arm64.zip"
        );
        assert_eq!(parsed["changelog"], flux_core::version::CHANGELOG_URL);
    }

    #[test]
    fn a_non_canonical_fakeip_range_is_rejected_rather_than_ignored() {
        // The string test this replaced looked for a lowercase `fc`/`fd`
        // prefix, so uppercase walked straight past it.
        let error = validate_example_config_shape(&example_with_fakeip_v6("FD00::/8"))
            .expect_err("uppercase must not be a way around the check");
        assert!(error.contains("inet6_range"), "{error}");
    }

    #[test]
    fn provenance_accepts_commits_and_explicit_dirty_suffix_only() {
        assert!(valid_provenance("0123456"));
        assert!(valid_provenance(
            "0123456789abcdef0123456789abcdef01234567-dirty"
        ));
        assert!(!valid_provenance("012345"));
        assert!(!valid_provenance("0123456-unknown"));
        assert!(!valid_provenance("0123456ABCDEF"));
        assert!(!valid_provenance("not-a-commit"));
    }

    #[test]
    fn release_refuses_a_tag_that_is_not_the_workspace_version() {
        let error = release("v999.0.0").unwrap_err();
        assert!(
            error.contains("does not equal workspace version tag"),
            "{error}"
        );
    }

    #[test]
    fn frozen_go_version_and_temp_dir_guard() {
        check_frozen_go_version("go1.26.12", "go1.26.12").unwrap();
        let err = check_frozen_go_version("go1.26.11", "go1.26.12").unwrap_err();
        assert!(
            err.contains("go1.26.11") && err.contains("go1.26.12"),
            "{err}"
        );

        let path = util::work_dir(&std::env::temp_dir(), "flux-tempdir-guard-test").unwrap();
        {
            let _guard = TempDir(path.clone());
            assert!(path.is_dir());
        }
        assert!(!path.exists());
    }

    #[test]
    fn source_date_epoch_rejects_unparseable_values() {
        assert_eq!(
            parse_source_date_epoch(Err(std::env::VarError::NotPresent)),
            Ok(0)
        );
        assert_eq!(
            parse_source_date_epoch(Ok("1700000000".into())),
            Ok(1_700_000_000)
        );
        assert!(parse_source_date_epoch(Ok(String::new())).is_err());
        assert!(parse_source_date_epoch(Ok("not-a-number".into())).is_err());
    }

    #[test]
    fn rule_set_url_rejects_path_traversal() {
        let root = util::repo_root();
        let example = util::read_text(&root.join("module/sing-box.example.json")).unwrap();
        let prefix = "https://raw.githubusercontent.com/SagerNet/";
        for bad in [
            "https://raw.githubusercontent.com/SagerNet/../evil/",
            "https://raw.githubusercontent.com/SagerNet/./",
            "https://raw.githubusercontent.com/SagerNet//",
            "https://raw.githubusercontent.com/SagerNet/%2e%2e/evil/",
            "https://raw.githubusercontent.com/SagerNet/foo\\../",
        ] {
            let mutated = example.replacen(prefix, bad, 1);
            assert!(
                validate_example_config_shape(&mutated).is_err(),
                "must reject {bad}"
            );
        }
    }

    #[test]
    fn encode_rustflags_merges_and_preserves_spaces() {
        let encoded = encode_rustflags(
            None,
            Some("-D warnings"),
            Path::new("/my repo"),
            Path::new("/my target"),
            Some(Path::new("/my cargo")),
            Some(Path::new("/my rustup")),
        )
        .unwrap();
        let parts: Vec<&str> = encoded.split('\x1f').collect();
        assert_eq!(parts[0], "-D");
        assert_eq!(parts[1], "warnings");
        for flag in util::ANDROID_EXTLDFLAGS.split_whitespace() {
            let expected = format!("link-arg={flag}");
            assert!(
                parts.contains(&expected.as_str()),
                "missing {expected} in {parts:?}"
            );
        }
        assert!(parts.contains(&"--remap-path-prefix=/my repo=/flux-rs"));
        assert!(parts.contains(&"--remap-path-prefix=/my target=/flux-target"));
        assert!(parts.contains(&"--remap-path-prefix=/my cargo=/cargo"));
        assert!(parts.contains(&"--remap-path-prefix=/my rustup=/rustup"));

        let from_empty_encoded = encode_rustflags(
            Some(""),
            Some("-D warnings"),
            Path::new("/r"),
            Path::new("/t"),
            None,
            None,
        )
        .unwrap();
        assert!(from_empty_encoded.starts_with("-C\x1f"));
        assert!(!from_empty_encoded.split('\x1f').any(str::is_empty));

        let from_encoded = encode_rustflags(
            Some("-C\x1fdebuginfo=0"),
            Some("-D warnings"),
            Path::new("/r"),
            Path::new("/t"),
            None,
            None,
        )
        .unwrap();
        assert!(from_encoded.starts_with("-C\x1fdebuginfo=0\x1f-C\x1f"));
    }

    #[test]
    fn check_frozen_manifest_enforces_all_pinned_fields() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let rustc =
            "rustc 1.97.0\ncommit-hash: abcdef\nhost: x86_64-unknown-linux-gnu\nrelease: 1.97.0\n";
        let rustc_win =
            "rustc 1.97.0\r\ncommit-hash: abcdef\r\nhost: x86_64-pc-windows-msvc\r\nrelease: 1.97.0\r\n";
        let manifest: toml::Table = toml::from_str(&format!(
            "source_commit = \"{sha}\"\n\
             [toolchain]\nrustc_verbose = {rustc:?}\n\
             [ndk]\nrevision = \"27.3.13750724\"\n\
             [clang]\nandroid_version = \"Android clang version 18.0.3\"\n"
        ))
        .unwrap();
        let exact = |expected: &str| {
            if expected == sha {
                Ok(())
            } else {
                Err("mismatch".into())
            }
        };
        check_frozen_manifest(
            &manifest,
            rustc,
            "27.3.13750724",
            "Android clang version 18.0.3",
            exact,
        )
        .unwrap();
        // Different `host:` triple with identical release/commit-hash is accepted.
        check_frozen_manifest(
            &manifest,
            rustc_win,
            "27.3.13750724",
            "Android clang version 18.0.3",
            exact,
        )
        .unwrap();
        assert!(check_frozen_manifest(
            &manifest,
            rustc,
            "27.3.13750724",
            "Android clang version 18.0.3",
            |_| Err("not ancestor".into()),
        )
        .is_err());
        assert!(check_frozen_manifest(
            &manifest,
            "rustc 1.98.0\n",
            "27.3.13750724",
            "Android clang version 18.0.3",
            exact,
        )
        .is_err());
        assert!(check_frozen_manifest(
            &manifest,
            rustc,
            "28.0.0",
            "Android clang version 18.0.3",
            exact,
        )
        .is_err());
        assert!(check_frozen_manifest(
            &manifest,
            rustc,
            "27.3.13750724",
            "Android clang version 19.0.0",
            exact,
        )
        .is_err());

        // Real git repo: accepts same commit and freeze-only follow-up commit,
        // rejects post-freeze edits outside `dist/freeze/` and bad SHAs.
        let repo = util::work_dir(&std::env::temp_dir(), "flux-freeze-commit").unwrap();
        let git = |args: &[&str]| {
            util::run(
                Command::new("git")
                    .current_dir(&repo)
                    .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
                    .args(args),
                "git",
            )
            .unwrap();
        };
        git(&["init"]);
        util::write_bytes(&repo.join("src.txt"), b"v1\n").unwrap();
        git(&["add", "src.txt"]);
        git(&["commit", "-m", "base"]);
        let base_sha = util::git_head(&repo).unwrap();
        verify_frozen_source_commit(&repo, &base_sha).unwrap();

        util::write_bytes(&repo.join("dist/freeze/manifest.toml"), b"ok = true\n").unwrap();
        git(&["add", "dist/freeze/manifest.toml"]);
        git(&["commit", "-m", "freeze"]);
        verify_frozen_source_commit(&repo, &base_sha).unwrap();

        assert!(verify_frozen_source_commit(&repo, "--all").is_err());
        assert!(
            verify_frozen_source_commit(&repo, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef").is_err()
        );

        util::write_bytes(&repo.join("src.txt"), b"v2\n").unwrap();
        git(&["add", "src.txt"]);
        git(&["commit", "-m", "post-freeze code edit"]);
        assert!(verify_frozen_source_commit(&repo, &base_sha).is_err());
        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn parse_cargo_artifact_executable_extracts_matching_target() {
        let stdout = concat!(
            "not json\n",
            r#"{"reason":"compiler-artifact","target":{"name":"fluxd"},"executable":"/tmp/fluxd"}"#,
            "\n",
            r#"{"reason":"compiler-artifact","target":{"name":"plane"},"executable":null}"#,
            "\n",
            r#"{"reason":"compiler-artifact","target":{"name":"plane"},"executable":"/tmp/deps/plane-abc"}"#,
            "\n",
        );
        assert_eq!(
            parse_cargo_artifact_executable(stdout, "plane").unwrap(),
            PathBuf::from("/tmp/deps/plane-abc")
        );
        assert!(parse_cargo_artifact_executable(stdout, "daemon_device").is_err());
    }

    fn double_quoted_strings(line: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut rest = line;
        while let Some(open) = rest.find('"') {
            let after = &rest[open + 1..];
            let Some(close) = after.find('"') else {
                break;
            };
            out.push(&after[..close]);
            rest = &after[close + 1..];
        }
        out
    }

    #[test]
    fn allowlist_matches_customize_and_lifecycle_scripts() {
        use std::collections::BTreeSet;
        let root = util::repo_root();
        let expected: BTreeSet<&str> = ALLOWLIST.into_iter().collect();
        assert_eq!(expected.len(), ALLOWLIST.len(), "duplicate in ALLOWLIST");

        let customize = util::read_text(&root.join("module/customize.sh")).unwrap();
        let mut in_payload_loop = false;
        let mut from_customize = Vec::new();
        for line in customize.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            if in_payload_loop {
                let done = trimmed.contains("; do");
                let body = trimmed.split("; do").next().unwrap_or(trimmed);
                for tok in body.split_whitespace() {
                    let item = tok.trim_end_matches('\\').trim_matches('"');
                    if !item.is_empty() {
                        from_customize.push(item.to_string());
                    }
                }
                if done {
                    in_payload_loop = false;
                }
                continue;
            }
            if trimmed.starts_with("for payload in") {
                in_payload_loop = true;
                continue;
            }
            if trimmed.starts_with("unzip ") {
                let tokens: Vec<&str> = trimmed.split_whitespace().collect();
                if let Some(pos) = tokens.iter().position(|t| *t == "\"$ZIPFILE\"") {
                    if let Some(arg) = tokens.get(pos + 1) {
                        let item = arg.trim_matches('"');
                        if item != "$payload" {
                            from_customize.push(item.to_string());
                        }
                    }
                }
            }
        }
        let customize_set: BTreeSet<&str> = from_customize.iter().map(String::as_str).collect();
        assert_eq!(
            from_customize.len(),
            customize_set.len(),
            "duplicate entry in module/customize.sh: {from_customize:?}"
        );
        assert_eq!(
            customize_set, expected,
            "module/customize.sh extraction list drifted from ALLOWLIST"
        );

        let lifecycle = util::read_text(&root.join("tools/ci/module-lifecycle-test.sh")).unwrap();
        let mut in_zip = false;
        let mut in_etc_tuples = false;
        let mut from_lifecycle = Vec::new();
        for line in lifecycle.lines() {
            let trimmed = line.trim();
            if !in_zip {
                if trimmed.starts_with("with zipfile.ZipFile(target, \"w\"") {
                    in_zip = true;
                }
                continue;
            }
            if trimmed.is_empty() {
                break;
            }
            if trimmed.starts_with('#') {
                continue;
            }
            if in_etc_tuples {
                if trimmed.starts_with("):") {
                    in_etc_tuples = false;
                    continue;
                }
                let qs = double_quoted_strings(trimmed);
                if qs.len() >= 2 {
                    from_lifecycle.push(format!("etc/{}", qs[1]));
                }
                continue;
            }
            if trimmed.starts_with("for source, destination in (") {
                in_etc_tuples = true;
            } else if trimmed.starts_with("for path in (") {
                from_lifecycle.extend(
                    double_quoted_strings(trimmed)
                        .into_iter()
                        .map(str::to_string),
                );
            } else if trimmed.starts_with("archive.writestr(")
                || (trimmed.starts_with("archive.write(") && !trimmed.contains("root / \"module\""))
            {
                if let Some(&first) = double_quoted_strings(trimmed).first() {
                    from_lifecycle.push(first.to_string());
                }
            }
        }
        let lifecycle_set: BTreeSet<&str> = from_lifecycle.iter().map(String::as_str).collect();
        assert_eq!(
            from_lifecycle.len(),
            lifecycle_set.len(),
            "duplicate entry in tools/ci/module-lifecycle-test.sh: {from_lifecycle:?}"
        );
        assert_eq!(
            lifecycle_set, expected,
            "tools/ci/module-lifecycle-test.sh fixture drifted from ALLOWLIST"
        );
    }
}
