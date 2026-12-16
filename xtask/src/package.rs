//! `cargo xtask package` / `verify-package` — blueprint §13.4.
//!
//! `package` is the only packaging entry point, local and CI alike:
//!
//! 1. Derive everything version-shaped from `[workspace.package] version`
//!    (single version source; `module.prop` is generated, never maintained).
//! 2. Resolve one official stable release, verify and extract its source
//!    archive unchanged (zero Go source patches), build a trimmed host
//!    `sing-box`, and validate `module/sing-box.example.json` against it.
//!    Everyday `package` / `verify-package` resolve `/releases/latest`.
//!    `release` consumes `dist/freeze/` instead (§13.5).
//! 3. Cross-build both `fluxd` (`aarch64-linux-android`) and trimmed `sing-box`
//!    (`GOOS=android GOARCH=arm64`) with 16 KiB max-page-size link flags and
//!    require 16 KiB `PT_LOAD` alignment and `p_offset ≡ p_vaddr (mod 0x4000)`
//!    congruence. The daemon is the whole data plane: there is no kernel object
//!    and no BPF object to ship.
//! 4. Stage the §13.1 allowlist — never "everything except" — with LF line
//!    endings and fixed modes.
//! 5. Write a deterministic DEFLATE/STORE ZIP in allowlist order plus `SHA256SUMS`.
//!
//! `verify-package` runs the whole pipeline twice from clean cross-build
//! state and asserts the two archives hash identically (§17.4 exit
//! criterion 4).

use crate::{engine_release, freeze, util};
use flux_core::{elf, sha256, zip};
use std::path::{Path, PathBuf};
use std::process::Command;

/// §13.1: every file of the ZIP, in archive order.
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
    let target = util::target_dir(&util::repo_root())?;
    let inputs = prepare_inputs(&util::repo_root())?;
    let (zip_path, digest) = package_once(&target, &inputs)?;
    println!("package: OK — {}", zip_path.display());
    println!("package: sha256 {}", sha256::hex(&digest));
    Ok(())
}

/// Two full runs from clean cross-build state must agree byte for byte.
pub fn verify() -> Result<(), String> {
    let root = util::repo_root();
    let inputs = prepare_inputs_from(&root, resolve_engine(&root)?)?;
    verify_with(&inputs)
}

fn verify_with(inputs: &Inputs) -> Result<(), String> {
    let root = util::repo_root();
    let target = util::target_dir(&root)?;
    let work = util::work_dir(&target.join("xtask"), "verify-package")?;
    println!("verify-package: clean build roots under {}", work.display());
    let (zip_path, first) = package_once(&work.join("run1"), inputs)?;
    let first_copy = zip_path.with_extension("zip.run1");
    std::fs::copy(&zip_path, &first_copy)
        .map_err(|e| format!("copy {}: {e}", zip_path.display()))?;

    let (zip_path, second) = package_once(&work.join("run2"), inputs)?;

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
    let actual_go = engine_release::parse_go_version_token(&engine_release::go_version_line()?)?;
    check_frozen_go_version(freeze.go_version()?, &actual_go)?;
    freeze.install_lockfile(&root)?;
    let inputs = prepare_inputs_from(&root, freeze.engine()?)?;
    let provenance = git_provenance_from_tree(&root)?;
    if provenance.ends_with("-dirty") {
        return Err("release requires a clean working tree".into());
    }
    let inputs = Inputs {
        release_name: true,
        ..inputs
    };
    verify_with(&inputs)?;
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

fn package_once(target: &Path, inputs: &Inputs) -> Result<(PathBuf, [u8; 32]), String> {
    let root = util::repo_root();

    // 1. Single version source.
    let version = workspace_version(&root)?;
    let module_prop = flux_core::version::module_prop(&version)
        .ok_or_else(|| format!("workspace version `{version}` is not representable (§13.4)"))?;
    let zip_name = if inputs.release_name {
        flux_core::version::artifact_name(&version)
    } else {
        let provenance = git_provenance(&root)?;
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
             workspace version and a checked-in copy is exactly the second version file \
             blueprint §13.4 forbids"
                .into(),
        );
    }
    validate_webroot_shape(&root)?;

    // 2. Cross-built zero-patch trimmed sing-box using this run's own GOCACHE
    //    so `verify-package` compiles it twice from clean state.
    let engine = inputs.release.build_android(
        &inputs.source,
        &target.join("xtask/sing-box-android"),
        &target.join("xtask/gocache"),
        &inputs.gomodcache,
        &inputs.clang,
    )?;
    let engine_bytes = util::read_bytes(&engine.path)?;
    if engine_bytes.get(18..20) != Some(&183u16.to_le_bytes()) {
        return Err("built Android sing-box is not an AArch64 ELF".into());
    }
    if !elf::supports_page_size(&engine_bytes, 0x4000)? {
        return Err(
            "built Android sing-box fails 16 KiB page-size alignment and congruence (mod 0x4000)"
                .into(),
        );
    }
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
    let fluxd = build_fluxd(&root, target, &inputs.clang)?;

    // 4 + 5. Stage the allowlist and write the archive.
    let entries = collect_entries(
        &root,
        &module_prop,
        &engine.path,
        &inputs.source.license_path,
        &fluxd,
        &build_info,
    )?;
    debug_assert!(
        names_follow_allowlist(&entries),
        "ZIP names must be exactly the §13.1 allowlist, in order"
    );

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

    let epoch = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let (dos_date, dos_time) = zip::dos_datetime(epoch);
    let archive = zip::build_with_compressor(&entries, dos_date, dos_time, &[], |data| {
        Some(miniz_oxide::deflate::compress_to_vec(data, 6))
    });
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

fn prepare_inputs(root: &Path) -> Result<Inputs, String> {
    prepare_inputs_from(root, engine_release::Release::resolve()?)
}

fn resolve_engine(root: &Path) -> Result<engine_release::Release, String> {
    if std::env::var("FLUX_USE_FREEZE").is_ok_and(|value| value.trim() == "1") {
        freeze::load(root)?.engine()
    } else {
        engine_release::Release::resolve()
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

fn prepare_inputs_from(root: &Path, release: engine_release::Release) -> Result<Inputs, String> {
    let base_target = util::target_dir(root)?;
    let cache = base_target.join("xtask/engine");
    let gomodcache = resolve_gomodcache(root, &base_target);
    let source = release.acquire_source(&cache)?;
    let host = release.build_host(
        &source,
        &cache.join(&release.tag).join("host"),
        &base_target.join("xtask/gocache"),
        &gomodcache,
    )?;
    check_example_with_binary(root, &host.path, &release.version, &source.tags)?;
    let clang = find_android_clang()?;
    let tools = build_tools(&clang)?;
    Ok(Inputs {
        release_name: false,
        release,
        source,
        host,
        tools,
        clang,
        gomodcache,
    })
}

fn find_android_clang() -> Result<PathBuf, String> {
    const LINKER: &str = "aarch64-linux-android31-clang";
    find_in_path(LINKER)
        .or_else(|| {
            let bin = ndk_bin_dir()?;
            [bin.join(LINKER), bin.join(format!("{LINKER}.cmd"))]
                .into_iter()
                .find(|candidate| candidate.is_file())
        })
        .ok_or_else(|| {
            format!(
                "`{LINKER}` is not on PATH and ANDROID_NDK_HOME is not set; configure an NDK with the API 31 driver"
            )
        })
}

fn build_tools(linker: &Path) -> Result<toml::Value, String> {
    let version = |tool: &Path| -> Result<toml::Value, String> {
        let output = Command::new(tool)
            .arg("--version")
            .output()
            .map_err(|error| format!("run {}: {error}", tool.display()))?;
        if !output.status.success() {
            return Err(format!("{} --version failed", tool.display()));
        }
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .next()
            .unwrap_or_default()
            .trim()
            .to_string()
            .into())
    };
    let ndk_root = linker
        .ancestors()
        .find(|path| path.join("source.properties").is_file())
        .ok_or("cannot locate NDK root from its compiler path")?;
    let properties = util::read_text(&ndk_root.join("source.properties"))?;
    let revision = properties
        .lines()
        .find_map(|line| {
            line.strip_prefix("Pkg.Revision")
                .and_then(|rest| rest.trim().strip_prefix('='))
        })
        .map(str::trim)
        .ok_or("NDK source.properties has no Pkg.Revision")?;
    Ok(toml::Value::Table(toml::Table::from_iter([
        ("rustc".into(), version(Path::new("rustc"))?),
        ("cargo".into(), version(Path::new(&util::cargo()))?),
        ("go".into(), engine_release::go_version_line()?.into()),
        ("android_clang".into(), version(linker)?),
        ("ndk".into(), revision.to_string().into()),
        (
            "android_api".into(),
            (engine_release::ANDROID_API as i64).into(),
        ),
    ])))
}

// ------------------------------------------------------------------- fluxd

/// Cross-build `fluxd` with the 16 KiB page-size link flags, then enforce
/// 16 KiB `p_align` and `p_offset ≡ p_vaddr (mod 0x4000)` congruence on every
/// LOAD segment.
fn build_fluxd(root: &Path, target: &Path, clang: &Path) -> Result<PathBuf, String> {
    let provenance = git_provenance(root)?;
    let mut cmd = Command::new(util::cargo());
    cmd.current_dir(root)
        .args([
            "build",
            "--release",
            "-p",
            "fluxd",
            "--target",
            "aarch64-linux-android",
        ])
        .arg("--target-dir")
        .arg(target)
        .env("FLUX_COMMIT", &provenance)
        // RUSTFLAGS replaces the [target.aarch64-linux-android] rustflags from
        // .cargo/config.toml. crt-static is intentionally absent: a fully
        // static binary cannot reach netd's resolver (blueprint §13.4).
        .env(
            "RUSTFLAGS",
            format!(
                "-C link-arg=-Wl,-z,max-page-size=16384 \
                 -C link-arg=-Wl,-z,common-page-size=16384 \
                 --remap-path-prefix={}=/flux-rs \
                 --remap-path-prefix={}=/flux-target",
                root.display(),
                target.display()
            ),
        );

    if let Some(ndk_bin) = clang.parent() {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut parts = vec![ndk_bin.to_path_buf()];
        parts.extend(std::env::split_paths(&path));
        let joined = std::env::join_paths(parts).map_err(|e| format!("extend PATH: {e}"))?;
        cmd.env("PATH", joined);
    }

    println!("package: cross-building fluxd (aarch64-linux-android, commit {provenance})");
    util::run(&mut cmd, "fluxd cross build")?;

    let fluxd = target.join("aarch64-linux-android/release/fluxd");
    let bytes = util::read_bytes(&fluxd)?;
    let segments = elf::load_segments(&bytes)?;
    for (index, segment) in segments.iter().enumerate() {
        if !segment.supports_page_size(0x4000) {
            return Err(format!(
                "fluxd PT_LOAD[{index}] (offset={:#x}, vaddr={:#x}, align={:#x}) fails 16 KiB \
                 page-size alignment/congruence: the module would break on 16 KiB base-page \
                 devices (blueprint §13.4 step 2)",
                segment.offset, segment.vaddr, segment.align
            ));
        }
    }
    println!(
        "package: fluxd built — {} LOAD segments all 16 KiB aligned and congruent",
        segments.len()
    );
    Ok(fluxd)
}

fn git_provenance(root: &Path) -> Result<String, String> {
    if let Ok(value) = std::env::var("FLUX_COMMIT") {
        let value = value.trim();
        if valid_provenance(value) {
            return Ok(value.to_string());
        }
        return Err("FLUX_COMMIT is not a 7-64 character hex commit provenance".into());
    }
    git_provenance_from_tree(root)
}

fn git_provenance_from_tree(root: &Path) -> Result<String, String> {
    let output = Command::new("git")
        .current_dir(root)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|error| format!("read git commit: {error}"))?;
    if !output.status.success() {
        return Err("git rev-parse HEAD failed; set FLUX_COMMIT explicitly".into());
    }
    let commit = String::from_utf8(output.stdout)
        .map_err(|_| "git commit is not UTF-8".to_string())?
        .trim()
        .to_string();
    if !valid_provenance(&commit) {
        return Err(format!("git returned invalid commit provenance `{commit}`"));
    }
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
    (7..=64).contains(&commit.len()) && commit.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        for candidate in [dir.join(name), dir.join(format!("{name}.cmd"))] {
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn ndk_bin_dir() -> Option<PathBuf> {
    let ndk = std::env::var_os("ANDROID_NDK_HOME")?;
    let host = if cfg!(target_os = "linux") {
        "linux-x86_64"
    } else if cfg!(target_os = "macos") {
        "darwin-x86_64"
    } else {
        "windows-x86_64"
    };
    let bin = PathBuf::from(ndk)
        .join("toolchains/llvm/prebuilt")
        .join(host)
        .join("bin");
    bin.is_dir().then_some(bin)
}

// ----------------------------------------------------------------- staging

/// §13.1/§28.8: the manager button gets one redirect shell, never a bundled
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
    engine_binary: &Path,
    engine_license: &Path,
    fluxd: &Path,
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
    // system overlay (§13.1).
    push("skip_mount", 0o644, Vec::new());
    push("customize.sh", 0o755, text("module/customize.sh")?);
    push("service.sh", 0o755, text("module/service.sh")?);
    push("uninstall.sh", 0o755, text("module/uninstall.sh")?);
    push(
        "webroot/index.html",
        0o644,
        text("module/webroot/index.html")?,
    );
    push("bin/fluxd", 0o755, util::read_bytes(fluxd)?);
    push("bin/sing-box", 0o755, util::read_bytes(engine_binary)?);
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

    if top.contains_key("inbounds") {
        return Err(
            "module/sing-box.example.json must not declare inbounds: Flux injects its own".into(),
        );
    }
    if user.pointer("/experimental/clash_api").is_some() {
        return Err(
            "module/sing-box.example.json must not ship active experimental.clash_api (§27.2.3, C10)"
                .into(),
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

    let rules = user
        .pointer("/route/rules")
        .and_then(|value| value.as_array())
        .ok_or_else(|| "module/sing-box.example.json route.rules must be an array".to_string())?;
    if rules
        .first()
        .and_then(|rule| rule.get("action"))
        .and_then(|value| value.as_str())
        != Some("sniff")
    {
        return Err("module/sing-box.example.json must begin with the blueprint sniff rule".into());
    }
    if !flux_core::engine_config::has_dns_hijack_rule(&user) {
        return Err("module/sing-box.example.json has no hijack-dns route rule".into());
    }
    let rule_sets = user
        .pointer("/route/rule_set")
        .and_then(|value| value.as_array())
        .ok_or_else(|| {
            "module/sing-box.example.json route.rule_set must be an array".to_string()
        })?;
    for entry in rule_sets {
        let Some(url) = entry.get("url").and_then(|value| value.as_str()) else {
            continue;
        };
        if !url.starts_with("https://raw.githubusercontent.com/SagerNet/") || !url.ends_with(".srs")
        {
            return Err(format!(
                "module/sing-box.example.json remote rule_set URL `{url}` must come directly from official \
                 upstream SagerNet .srs repositories (no third-party mirrors or personal forks)"
            ));
        }
    }
    validate_fakeip_outside_reserved(&user)?;

    Ok(())
}

/// A fakeip range must not land inside a prefix the shipped configuration
/// never proxies.
fn validate_fakeip_outside_reserved(user: &flux_core::engine_config::Value) -> Result<(), String> {
    use flux_core::cidr::{reserved_v4, reserved_v6, Ipv4Cidr, Ipv6Cidr, PRIVATE_PREFIXES};
    use flux_core::engine_config::{validate_fakeip_no_overlap, FakeIpError, FakeIpMode};

    let mut direct_v4 = reserved_v4().to_vec();
    let mut direct_v6 = reserved_v6().to_vec();
    for text in PRIVATE_PREFIXES {
        match (Ipv4Cidr::parse(text), Ipv6Cidr::parse(text)) {
            (Ok(prefix), _) => direct_v4.push(prefix),
            (_, Ok(prefix)) => direct_v6.push(prefix),
            _ => return Err(format!("private prefix `{text}` is not canonical")),
        }
    }

    validate_fakeip_no_overlap(user, &direct_v4, &direct_v6, FakeIpMode::Canonical).map_err(
        |err| match err {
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
        },
    )
}

pub fn engine_check() -> Result<(), String> {
    let root = util::repo_root();
    let release = resolve_engine(&root)?;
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
    check_example_with_binary(&root, &host.path, &release.version, &source.tags)?;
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
    binary: &Path,
    version: &str,
    tags: &[String],
) -> Result<(), String> {
    let work = TempDir(util::work_dir(
        &util::target_dir(root)?.join("xtask"),
        "engine-check",
    )?);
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
}
