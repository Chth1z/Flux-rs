//! One official upstream source resolution, shared by validation, packaging and
//! Corresponding Source.
//!
//! Release metadata selects a single upstream commit once. The official source
//! archive is verified, extracted unchanged (zero Go source patches), and built
//! with a default-deny trimmed tag list plus verbatim upstream `release/LDFLAGS`
//! and 16 KiB-aligned Android link flags.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::{sha256, util};
use flux_core::elf;

const API: &str = "https://api.github.com/repos/SagerNet/sing-box";

/// Tags required to be present in upstream `release/DEFAULT_BUILD_TAGS_OTHERS`.
pub const REQUIRED_TAGS: [&str; 4] = ["with_quic", "with_wireguard", "with_utls", "with_clash_api"];

/// Tags enabled if and only if present in upstream `release/DEFAULT_BUILD_TAGS_OTHERS`.
///
/// `with_gvisor` is needed for userspace WireGuard (`system: false`) on 1.14.x
/// and drops automatically when upstream drops it (1.15.0+).
pub const CONDITIONAL_TAGS: [&str; 3] = ["with_gvisor", "badlinkname", "tfogo_checklinkname0"];

/// Android NDK API level matching `fluxd`.
pub use crate::util::ANDROID_API;

/// Pinned byte size and SHA-256 digest of the upstream source archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcePin {
    pub size: u64,
    pub sha256: String,
}

/// One resolved official `SagerNet/sing-box` stable release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub tag: String,
    pub version: String,
    pub commit: String,
    pub source: Option<SourcePin>,
}

/// Verified, extracted upstream source tree ready for zero-patch builds.
pub struct PreparedSource {
    pub dir: PathBuf,
    pub archive_path: PathBuf,
    pub archive_sha256: String,
    pub archive_size: u64,
    pub tags: Vec<String>,
    pub upstream_default_tags: String,
    pub upstream_ldflags: String,
    pub license_path: PathBuf,
    pub go_version: String,
    _extract: Extraction,
}

/// Metadata recorded for a built host or Android `sing-box` binary.
pub struct BuiltBinary {
    pub path: PathBuf,
    pub sha256: String,
    pub size: u64,
    pub load_alignments: Vec<u64>,
    pub max_page_size: u64,
    pub version_output: Option<String>,
}

impl BuiltBinary {
    fn evidence(&self) -> toml::Value {
        let mut table = toml::Table::from_iter([
            ("binary_sha256".into(), self.sha256.clone().into()),
            ("binary_size".into(), (self.size as i64).into()),
            (
                "load_alignments".into(),
                toml::Value::Array(
                    self.load_alignments
                        .iter()
                        .map(|align| format!("{align:#x}").into())
                        .collect(),
                ),
            ),
            ("max_page_size".into(), (self.max_page_size as i64).into()),
        ]);
        if let Some(version_output) = &self.version_output {
            table.insert("version_output".into(), version_output.clone().into());
        }
        toml::Value::Table(table)
    }
}

struct Extraction(PathBuf);

impl Drop for Extraction {
    fn drop(&mut self) {
        // Exclusively created by this operation; no caller tracks cleanup.
        if let Err(error) = std::fs::remove_dir_all(&self.0) {
            eprintln!(
                "cannot remove owned engine extraction {}: {error}",
                self.0.display()
            );
        }
    }
}

/// Select the deterministic trimmed tag set from upstream
/// `release/DEFAULT_BUILD_TAGS_OTHERS` using default-deny filtering.
pub fn select_build_tags(upstream_default_tags: &str) -> Result<Vec<String>, String> {
    let available: BTreeSet<&str> = upstream_default_tags
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|tag| !tag.is_empty())
        .collect();
    if available.is_empty() {
        return Err("upstream release/DEFAULT_BUILD_TAGS_OTHERS is empty".into());
    }
    let mut selected = Vec::with_capacity(REQUIRED_TAGS.len() + CONDITIONAL_TAGS.len());
    for required in REQUIRED_TAGS {
        if !available.contains(required) {
            return Err(format!(
                "upstream release/DEFAULT_BUILD_TAGS_OTHERS is missing required tag `{required}`"
            ));
        }
        selected.push(required.to_string());
    }
    for conditional in CONDITIONAL_TAGS {
        if available.contains(conditional) {
            selected.push(conditional.to_string());
        }
    }
    Ok(selected)
}

/// Return the trimmed first line of `go version`.
pub fn go_version_line() -> Result<String, String> {
    let output = Command::new("go")
        .arg("version")
        .output()
        .map_err(|error| format!("run `go version`: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "`go version` failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let line = String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_string();
    if line.is_empty() {
        return Err("`go version` produced empty output".into());
    }
    Ok(line)
}

/// Extract the version token (e.g. `go1.26.11`) from `go version` output.
pub fn parse_go_version_token(line: &str) -> Result<String, String> {
    let mut parts = line.split_whitespace();
    if parts.next() != Some("go") || parts.next() != Some("version") {
        return Err(format!("unexpected `go version` output: `{line}`"));
    }
    let token = parts
        .next()
        .filter(|token| token.starts_with("go") && token.len() > 2)
        .ok_or_else(|| format!("`go version` output has no version token: `{line}`"))?;
    Ok(token.to_string())
}

/// Verify that `sing-box version` reports the exact version and exact tag set.
pub fn verify_version_output(
    stdout: &str,
    expected_version: &str,
    expected_tags: &[String],
) -> Result<(), String> {
    let expected_header = format!("sing-box version {expected_version}");
    if !stdout.lines().any(|line| line.trim() == expected_header) {
        return Err(format!(
            "sing-box version output does not contain `{expected_header}`:\n{}",
            stdout.trim()
        ));
    }
    let tags_line = stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("Tags:"))
        .ok_or_else(|| {
            format!(
                "sing-box version output has no `Tags:` line:\n{}",
                stdout.trim()
            )
        })?;
    let actual: BTreeSet<&str> = tags_line
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|tag| !tag.is_empty())
        .collect();
    let expected: BTreeSet<&str> = expected_tags.iter().map(String::as_str).collect();
    if actual != expected {
        return Err(format!(
            "sing-box version reported tags {actual:?}, expected {expected:?}"
        ));
    }
    Ok(())
}

impl Release {
    pub fn resolve() -> Result<Self, String> {
        let metadata = api_json(&format!("{API}/releases/latest"))?;
        let tag = string(&metadata, "tag_name")?;
        let _ = validate_tag_version(tag, None)?;
        // The commit endpoint resolves lightweight and annotated tags alike.
        // release.target_commitish can be a moving branch such as "testing".
        let commit = api_json(&format!("{API}/commits/{tag}"))?;
        Self::from_metadata(&metadata, string(&commit, "sha")?)
    }

    fn from_metadata(metadata: &Value, commit: &str) -> Result<Self, String> {
        if metadata["draft"] != false || metadata["prerelease"] != false {
            return Err("official latest release is not a published stable release".into());
        }
        if commit.len() != 40 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("official release tag did not resolve to a commit SHA".into());
        }
        let tag = string(metadata, "tag_name")?;
        let version = validate_tag_version(tag, None)?;
        Ok(Self {
            tag: tag.to_string(),
            version,
            commit: commit.to_ascii_lowercase(),
            source: None,
        })
    }

    /// Rebuild an official release from a freeze list. Never contacts
    /// `/releases/latest`.
    pub fn from_freeze(engine: &toml::Value) -> Result<Self, String> {
        let tag = freeze_string(engine, "tag")?;
        let version = freeze_string(engine, "version")?;
        let version = validate_tag_version(tag, Some(version))?;
        let commit = freeze_string(engine, "commit")?.to_ascii_lowercase();
        if commit.len() != 40 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("freeze engine commit is not a 40-character SHA".into());
        }
        let expected_url = source_url_for_commit(&commit);
        if let Some(url) = engine.get("source_url").and_then(toml::Value::as_str) {
            if url != expected_url {
                return Err(format!(
                    "freeze engine source_url `{url}` does not match commit archive `{expected_url}`"
                ));
            }
        }
        let sha256 = freeze_string(engine, "source_sha256")?.to_ascii_lowercase();
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("freeze engine source_sha256 is not 64 hex digits".into());
        }
        let size = engine
            .get("source_size")
            .and_then(toml::Value::as_integer)
            .ok_or("freeze engine has no integer source_size")?;
        if size <= 0 {
            return Err("freeze engine source_size must be positive".into());
        }
        Ok(Self {
            tag: tag.to_string(),
            version,
            commit,
            source: Some(SourcePin {
                size: size as u64,
                sha256,
            }),
        })
    }

    pub fn freeze_table(&self, source: &PreparedSource) -> toml::Value {
        toml::Value::Table(toml::Table::from_iter([
            ("tag".into(), self.tag.clone().into()),
            ("version".into(), self.version.clone().into()),
            ("commit".into(), self.commit.clone().into()),
            ("source_url".into(), self.source_url().into()),
            ("source_sha256".into(), source.archive_sha256.clone().into()),
            ("source_size".into(), (source.archive_size as i64).into()),
            (
                "build_tags".into(),
                toml::Value::Array(source.tags.iter().cloned().map(Into::into).collect()),
            ),
            (
                "upstream_default_tags".into(),
                source.upstream_default_tags.clone().into(),
            ),
            (
                "upstream_ldflags".into(),
                source.upstream_ldflags.clone().into(),
            ),
        ]))
    }

    pub fn source_url(&self) -> String {
        source_url_for_commit(&self.commit)
    }

    /// Download (if uncached), verify, and extract the official upstream source
    /// archive into an exclusively owned directory.
    pub fn acquire_source(&self, cache: &Path) -> Result<PreparedSource, String> {
        let archive_path = cache.join(format!("{}.tar.gz", self.commit));
        let (bytes, archive_size, archive_sha256) = if archive_path.is_file() {
            let bytes = util::read_bytes(&archive_path)?;
            let (size, digest) = verify_archive_bytes(&bytes, &archive_path, self.source.as_ref())?;
            (bytes, size, digest)
        } else {
            let parent = archive_path
                .parent()
                .ok_or("download has no parent directory")?;
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("create download directory: {error}"))?;
            let partial = archive_path.with_extension(format!("partial-{}", std::process::id()));
            download_to(&self.source_url(), &partial)?;
            let bytes = match util::read_bytes(&partial) {
                Ok(bytes) => bytes,
                Err(error) => {
                    let _ = std::fs::remove_file(&partial);
                    return Err(error);
                }
            };
            let (size, digest) = match verify_archive_bytes(&bytes, &partial, self.source.as_ref())
            {
                Ok(verified) => verified,
                Err(error) => {
                    let _ = std::fs::remove_file(&partial);
                    return Err(error);
                }
            };
            if let Err(error) = std::fs::rename(&partial, &archive_path) {
                let _ = std::fs::remove_file(&partial);
                return Err(format!("commit engine download: {error}"));
            }
            (bytes, size, digest)
        };

        // Pipe the already-verified in-memory bytes directly to `tar` to avoid
        // any hash-vs-extract TOCTOU on disk, and verify both member types
        // (regular files and directories only) and member paths.
        let verbose = run_tar_with_stdin(&bytes, &["-tvzf", "-"], "inspect sing-box source types")?;
        validate_source_types(&verbose)?;
        let listing =
            run_tar_with_stdin(&bytes, &["-tzf", "-"], "inspect sing-box source archive")?;
        validate_source_members(&listing, &self.commit)?;

        let extract = Extraction(util::work_dir(cache, "source-extract")?);
        let extract_str = extract
            .0
            .to_str()
            .ok_or("extraction directory path is not UTF-8")?;
        run_tar_with_stdin(
            &bytes,
            &[
                "--no-same-owner",
                "--no-same-permissions",
                "-xzf",
                "-",
                "-C",
                extract_str,
            ],
            "sing-box source extraction",
        )?;
        let dir = extract.0.join(format!("sing-box-{}", self.commit));
        let upstream_default_tags =
            util::read_text(&dir.join("release/DEFAULT_BUILD_TAGS_OTHERS"))?
                .trim()
                .to_string();
        let upstream_ldflags = util::read_text(&dir.join("release/LDFLAGS"))?
            .trim()
            .to_string();
        let tags = select_build_tags(&upstream_default_tags)?;
        let license_path = dir.join("LICENSE");
        let go_version = parse_go_version_token(&go_version_line()?)?;
        println!(
            "engine: source {} ({archive_size} B, sha256 {archive_sha256}), tags: {}",
            self.tag,
            tags.join(",")
        );
        Ok(PreparedSource {
            dir,
            archive_path,
            archive_sha256,
            archive_size,
            tags,
            upstream_default_tags,
            upstream_ldflags,
            license_path,
            go_version,
            _extract: extract,
        })
    }

    /// Build a trimmed `CGO_ENABLED=0` host `sing-box` binary and verify its
    /// reported version and exact tag set.
    pub fn build_host(
        &self,
        source: &PreparedSource,
        out_dir: &Path,
        gocache: &Path,
        gomodcache: &Path,
    ) -> Result<BuiltBinary, String> {
        std::fs::create_dir_all(out_dir)
            .map_err(|error| format!("create {}: {error}", out_dir.display()))?;
        let name = if cfg!(windows) {
            "sing-box.exe"
        } else {
            "sing-box"
        };
        let path = out_dir.join(name);
        let tags_csv = source.tags.join(",");
        let ldflags = build_ldflags(&self.version, &source.upstream_ldflags, None);
        let mut cmd = Command::new("go");
        cmd.current_dir(&source.dir)
            .args([
                "build",
                "-mod=readonly",
                "-modcacherw",
                "-trimpath",
                "-buildvcs=false",
                "-tags",
                &tags_csv,
                "-ldflags",
                &ldflags,
                "-o",
            ])
            .arg(&path)
            .arg("./cmd/sing-box")
            .env("CGO_ENABLED", "0")
            .env("GOTOOLCHAIN", "local")
            .env("GOCACHE", gocache)
            .env("GOMODCACHE", gomodcache)
            .env_remove("GOOS")
            .env_remove("GOARCH")
            .env_remove("GOARM64");
        sanitize_go_env(&mut cmd);
        println!(
            "engine: building host sing-box {} (tags: {tags_csv})",
            self.version
        );
        util::run(&mut cmd, "host sing-box build")?;

        let version_out = Command::new(&path)
            .arg("version")
            .output()
            .map_err(|error| format!("run `{} version`: {error}", path.display()))?;
        if !version_out.status.success() {
            return Err(format!(
                "`{} version` exited with {}: {}",
                path.display(),
                version_out.status,
                String::from_utf8_lossy(&version_out.stderr).trim()
            ));
        }
        let stdout = String::from_utf8(version_out.stdout)
            .map_err(|_| "sing-box version output is not UTF-8".to_string())?;
        verify_version_output(&stdout, &self.version, &source.tags)?;

        let bytes = util::read_bytes(&path)?;
        let (load_alignments, max_page_size) = if bytes.starts_with(b"\x7fELF") {
            (
                elf::load_aligns(&bytes)?,
                elf::max_supported_page_size(&bytes)?,
            )
        } else {
            (Vec::new(), 0)
        };
        let digest = sha256::hex(&sha256::digest(&bytes));
        Ok(BuiltBinary {
            path,
            sha256: digest,
            size: bytes.len() as u64,
            load_alignments,
            max_page_size,
            version_output: Some(stdout.trim_end().to_string()),
        })
    }

    /// Cross-build a trimmed 16 KiB-aligned Android arm64 `sing-box` binary,
    /// returning both metadata and the verified binary bytes to avoid re-reading.
    pub fn build_android(
        &self,
        source: &PreparedSource,
        out_dir: &Path,
        gocache: &Path,
        gomodcache: &Path,
        clang_path: &Path,
    ) -> Result<(BuiltBinary, Vec<u8>), String> {
        std::fs::create_dir_all(out_dir)
            .map_err(|error| format!("create {}: {error}", out_dir.display()))?;
        let path = out_dir.join("sing-box");
        let tags_csv = source.tags.join(",");
        let ldflags = build_ldflags(
            &self.version,
            &source.upstream_ldflags,
            Some(util::ANDROID_EXTLDFLAGS),
        );
        let mut cmd = Command::new("go");
        cmd.current_dir(&source.dir)
            .args([
                "build",
                "-mod=readonly",
                "-modcacherw",
                "-trimpath",
                "-buildvcs=false",
                "-tags",
                &tags_csv,
                "-ldflags",
                &ldflags,
                "-o",
            ])
            .arg(&path)
            .arg("./cmd/sing-box")
            .env("CGO_ENABLED", "1")
            .env("GOOS", "android")
            .env("GOARCH", "arm64")
            .env("GOARM64", "v8.0")
            .env("CC", clang_path)
            .env("GOTOOLCHAIN", "local")
            .env("GOCACHE", gocache)
            .env("GOMODCACHE", gomodcache);
        sanitize_go_env(&mut cmd);
        println!(
            "engine: cross-building android-arm64 sing-box {} (tags: {tags_csv})",
            self.version
        );
        util::run(&mut cmd, "android sing-box build")?;

        let bytes = util::read_bytes(&path)?;
        let load_alignments = elf::load_aligns(&bytes)?;
        let max_page_size = elf::max_supported_page_size(&bytes)?;
        let digest = sha256::hex(&sha256::digest(&bytes));
        println!(
            "engine: android-arm64 built ({} B, sha256 {digest}), ELF LOAD alignments {load_alignments:x?}, max supported page size {max_page_size:#x}",
            bytes.len()
        );
        Ok((
            BuiltBinary {
                path,
                sha256: digest,
                size: bytes.len() as u64,
                load_alignments,
                max_page_size,
                version_output: None,
            },
            bytes,
        ))
    }

    /// Copy the already-verified upstream source archive into `destination` as
    /// Corresponding Source for release distribution.
    pub fn corresponding_source(
        &self,
        source: &PreparedSource,
        destination: &Path,
    ) -> Result<(PathBuf, [u8; 32]), String> {
        let bytes = util::read_bytes(&source.archive_path)?;
        let digest = sha256::digest(&bytes);
        if sha256::hex(&digest) != source.archive_sha256 {
            return Err(format!(
                "verified source archive {} changed on disk",
                source.archive_path.display()
            ));
        }
        let output = destination.join(format!("sing-box-v{}-source.tar.gz", self.version));
        util::write_bytes(&output, &bytes)?;
        Ok((output, digest))
    }

    pub fn evidence(
        &self,
        source: &PreparedSource,
        android: &BuiltBinary,
        host: &BuiltBinary,
    ) -> toml::Value {
        toml::Value::Table(toml::Table::from_iter([
            ("tag".into(), self.tag.clone().into()),
            ("version".into(), self.version.clone().into()),
            ("upstream_commit".into(), self.commit.clone().into()),
            ("source_archive_url".into(), self.source_url().into()),
            ("source_sha256".into(), source.archive_sha256.clone().into()),
            ("source_size".into(), (source.archive_size as i64).into()),
            ("zero_patch".into(), true.into()),
            (
                "build_tags".into(),
                toml::Value::Array(source.tags.iter().cloned().map(Into::into).collect()),
            ),
            (
                "upstream_default_tags".into(),
                source.upstream_default_tags.clone().into(),
            ),
            (
                "upstream_ldflags".into(),
                source.upstream_ldflags.clone().into(),
            ),
            ("android_extldflags".into(), util::ANDROID_EXTLDFLAGS.into()),
            ("go_version".into(), source.go_version.clone().into()),
            ("android_api".into(), (ANDROID_API as i64).into()),
            ("android".into(), android.evidence()),
            ("host_check".into(), host.evidence()),
        ]))
    }
}

fn source_url_for_commit(commit: &str) -> String {
    format!("https://github.com/SagerNet/sing-box/archive/{commit}.tar.gz")
}

fn build_ldflags(version: &str, upstream_ldflags: &str, extldflags: Option<&str>) -> String {
    let mut flags = String::new();
    if !upstream_ldflags.is_empty() {
        flags.push_str(upstream_ldflags);
        flags.push(' ');
    }
    flags.push_str(&format!(
        "-X 'github.com/sagernet/sing-box/constant.Version={version}' -s -w -buildid="
    ));
    if let Some(ext) = extldflags {
        flags.push_str(&format!(" -extldflags '{ext}'"));
    }
    flags
}

fn sanitize_go_env(cmd: &mut Command) {
    for var in [
        "GOFLAGS",
        "GOENV",
        "CGO_CFLAGS",
        "CGO_CPPFLAGS",
        "CGO_CXXFLAGS",
        "CGO_FFLAGS",
        "CGO_LDFLAGS",
    ] {
        cmd.env_remove(var);
    }
}

fn validate_tag_version(tag: &str, expected_version: Option<&str>) -> Result<String, String> {
    let version = tag
        .strip_prefix('v')
        .ok_or("official release tag has no v prefix")?;
    if version.is_empty()
        || version.starts_with('.')
        || version.ends_with('.')
        || version.contains("..")
        || !version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return Err("official stable release tag is not a numeric version".into());
    }
    if let Some(expected) = expected_version {
        if expected != version {
            return Err(format!(
                "release version `{expected}` does not match tag `{tag}`"
            ));
        }
    }
    Ok(version.to_string())
}

fn verify_archive_bytes(
    bytes: &[u8],
    path: &Path,
    pin: Option<&SourcePin>,
) -> Result<(u64, String), String> {
    let archive_size = bytes.len() as u64;
    let archive_sha256 = sha256::hex(&sha256::digest(bytes));
    if let Some(pin) = pin {
        if archive_size != pin.size {
            return Err(format!(
                "{} size ({archive_size}) does not match frozen source_size ({})",
                path.display(),
                pin.size
            ));
        }
        if archive_sha256 != pin.sha256 {
            return Err(format!(
                "{} SHA-256 ({archive_sha256}) does not match frozen source_sha256 ({})",
                path.display(),
                pin.sha256
            ));
        }
    }
    Ok((archive_size, archive_sha256))
}

fn run_tar_with_stdin(bytes: &[u8], args: &[&str], what: &str) -> Result<String, String> {
    let mut child = Command::new("tar")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{what}: {error}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| format!("{what}: missing tar stdin pipe"))?;
    let (write_res, output_res) = std::thread::scope(|scope| {
        let writer = scope.spawn(move || {
            let res = stdin.write_all(bytes);
            drop(stdin);
            res
        });
        let output = child.wait_with_output();
        (writer.join(), output)
    });
    let output = output_res.map_err(|error| format!("{what}: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "{what} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    match write_res {
        Ok(Ok(())) => {}
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::BrokenPipe => {}
        Ok(Err(error)) => return Err(format!("{what}: write archive to tar stdin: {error}")),
        Err(_) => return Err(format!("{what}: tar stdin writer panicked")),
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn validate_source_types(verbose_listing: &str) -> Result<(), String> {
    let mut count = 0usize;
    for line in verbose_listing.lines() {
        if line.is_empty() {
            continue;
        }
        count += 1;
        let first = line.as_bytes()[0];
        if first != b'-' && first != b'd' {
            return Err(format!(
                "Corresponding Source archive contains disallowed member type `{}`: {line}",
                first as char
            ));
        }
    }
    if count == 0 {
        return Err("Corresponding Source archive is empty".into());
    }
    Ok(())
}

fn validate_source_members(listing: &str, commit: &str) -> Result<(), String> {
    let prefix = format!("sing-box-{commit}/");
    let members = listing.lines().collect::<Vec<_>>();
    if members.is_empty()
        || members
            .iter()
            .any(|name| !name.starts_with(&prefix) || name.split('/').any(|part| part == ".."))
    {
        return Err("Corresponding Source archive does not have the resolved commit root".into());
    }
    for required in [
        "Makefile",
        "go.mod",
        "go.sum",
        "LICENSE",
        "release/DEFAULT_BUILD_TAGS_OTHERS",
        "release/LDFLAGS",
    ] {
        if !members.contains(&format!("{prefix}{required}").as_str()) {
            return Err(format!(
                "Corresponding Source archive is missing {required}"
            ));
        }
    }
    Ok(())
}

fn freeze_string<'a>(value: &'a toml::Value, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(toml::Value::as_str)
        .ok_or_else(|| format!("freeze table has no string {key}"))
}

fn string<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value[key]
        .as_str()
        .ok_or_else(|| format!("official release metadata has no string {key}"))
}

fn api_json(url: &str) -> Result<Value, String> {
    let mut command = Command::new("curl");
    command
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--connect-timeout",
            "30",
            "--max-time",
            "60",
            "--retry",
            "3",
            "-H",
            "Accept: application/vnd.github+json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let token = std::env::var("GH_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref token) = token {
        if token
            .bytes()
            .any(|b| b.is_ascii_control() || b == b'"' || b == b'\\')
        {
            return Err("GH_TOKEN contains disallowed characters for curl config".into());
        }
        command.args(["-K", "-"]).stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    let mut child = command
        .arg(url)
        .spawn()
        .map_err(|error| format!("official release API: {error}"))?;
    let mut write_error = None;
    if let Some(token) = token {
        if let Some(mut stdin) = child.stdin.take() {
            if let Err(error) = writeln!(stdin, "header = \"Authorization: Bearer {token}\"") {
                write_error = Some(format!("official release API: write curl config: {error}"));
            }
        } else {
            write_error = Some("official release API: missing curl stdin pipe".into());
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("official release API: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "official release API failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    if let Some(error) = write_error {
        return Err(error);
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("official release API JSON: {error}"))
}

fn download_to(url: &str, partial: &Path) -> Result<(), String> {
    if let Err(error) = util::run(
        Command::new("curl")
            .args([
                "-fsSL",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--connect-timeout",
                "30",
                "--max-time",
                "600",
                "--retry",
                "3",
                "-o",
            ])
            .arg(partial)
            .arg(url),
        "official engine download",
    ) {
        let _ = std::fs::remove_file(partial);
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn one_resolution_binds_source_to_the_resolved_commit() {
        let mut metadata = json!({
            "tag_name": "v1.14.9",
            "target_commitish": "moving-branch",
            "draft": false,
            "prerelease": false,
        });
        let commit = "45705f2fd5aaece9b64ee55802b5ec04e658c6a0";
        let release = Release::from_metadata(&metadata, commit).unwrap();
        metadata["tag_name"] = "v9.9.9".into();
        assert_eq!(release.tag, "v1.14.9");
        assert_eq!(release.version, "1.14.9");
        assert!(release.source_url().contains(commit));
        assert!(!release.source_url().contains("moving-branch"));
        assert!(release.source.is_none());

        let prerelease = json!({
            "tag_name": "v1.15.0",
            "draft": false,
            "prerelease": true,
        });
        assert!(Release::from_metadata(&prerelease, commit).is_err());
    }

    #[test]
    fn select_build_tags_handles_1_14_1_15_and_missing_required() {
        let v14 = "with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,\
                   with_clash_api,with_tailscale,with_ccm,with_ocm,with_cloudflared,\
                   with_usbip,with_openvpn,with_openconnect,badlinkname,tfogo_checklinkname0";
        assert_eq!(
            select_build_tags(v14).unwrap(),
            vec![
                "with_quic",
                "with_wireguard",
                "with_utls",
                "with_clash_api",
                "with_gvisor",
                "badlinkname",
                "tfogo_checklinkname0",
            ]
        );

        let v15 = "with_quic, with_wireguard, with_utls, with_clash_api, with_ikev2, \
                   with_naive_outbound, with_purego, badlinkname\n";
        assert_eq!(
            select_build_tags(v15).unwrap(),
            vec![
                "with_quic",
                "with_wireguard",
                "with_utls",
                "with_clash_api",
                "badlinkname",
            ]
        );

        let missing = "with_quic,with_utls,with_clash_api,with_gvisor";
        let err = select_build_tags(missing).unwrap_err();
        assert!(err.contains("with_wireguard"), "{err}");
    }

    #[test]
    fn verify_version_output_checks_exact_version_and_tag_set() {
        let expected: Vec<String> = [
            "with_quic",
            "with_wireguard",
            "with_utls",
            "with_clash_api",
            "with_gvisor",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let stdout = "sing-box version 1.14.9\n\n\
                      Environment: go1.26.11 linux/amd64\n\
                      Tags: with_gvisor,with_clash_api,with_quic,with_utls,with_wireguard\n\
                      CGO: disabled\n";
        verify_version_output(stdout, "1.14.9", &expected).unwrap();
        assert!(verify_version_output(stdout, "1.14.8", &expected).is_err());

        let extra = stdout.replace("with_gvisor,", "with_gvisor,with_tailscale,");
        assert!(verify_version_output(&extra, "1.14.9", &expected).is_err());

        let missing = stdout.replace(",with_wireguard", "");
        assert!(verify_version_output(&missing, "1.14.9", &expected).is_err());

        let no_tags = "sing-box version 1.14.9\nCGO: disabled\n";
        assert!(verify_version_output(no_tags, "1.14.9", &expected).is_err());
    }

    #[test]
    fn parse_go_version_token_extracts_version() {
        assert_eq!(
            parse_go_version_token("go version go1.26.11 linux/amd64").unwrap(),
            "go1.26.11"
        );
        assert!(parse_go_version_token("rustc 1.85.0").is_err());
        assert!(parse_go_version_token("go version").is_err());
    }

    #[test]
    fn corresponding_source_requires_the_commit_root_and_build_inputs() {
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let listing = [
            "Makefile",
            "go.mod",
            "go.sum",
            "LICENSE",
            "release/DEFAULT_BUILD_TAGS_OTHERS",
            "release/LDFLAGS",
        ]
        .map(|file| format!("sing-box-{commit}/{file}\n"))
        .concat();
        validate_source_members(&listing, commit).unwrap();
        assert!(validate_source_members("", commit).is_err());
        assert!(validate_source_members("not a source archive", commit).is_err());
        assert!(validate_source_members(&listing.replace("go.mod", "missing"), commit).is_err());
        assert!(validate_source_members(
            &listing.replace("release/LDFLAGS", "release/OTHER"),
            commit
        )
        .is_err());
        assert!(
            validate_source_members(&format!("{listing}sing-box-{commit}/../other\n"), commit)
                .is_err()
        );
        validate_source_types(&format!(
            "drwxr-xr-x root/root 0 2026-01-01 00:00 sing-box-{commit}/\n\
             -rw-r--r-- root/root 10 2026-01-01 00:00 sing-box-{commit}/LICENSE\n"
        ))
        .unwrap();
        assert!(validate_source_types("").is_err());
        assert!(validate_source_types(&format!(
            "lrwxrwxrwx root/root 0 2026-01-01 00:00 sing-box-{commit}/LICENSE -> /etc/passwd\n"
        ))
        .is_err());
        assert!(validate_source_types(&format!(
            "hrw-r--r-- root/root 0 2026-01-01 00:00 sing-box-{commit}/a link to /etc/passwd\n"
        ))
        .is_err());
    }

    #[test]
    fn freeze_reconstructs_the_release_and_rejects_bad_pins() {
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let digest = sha256::hex(&sha256::digest(b"abc"));
        let engine: toml::Value = toml::from_str(&format!(
            "tag = \"v1.14.9\"\nversion = \"1.14.9\"\ncommit = \"{commit}\"\n\
             source_url = \"https://github.com/SagerNet/sing-box/archive/{commit}.tar.gz\"\n\
             source_size = 3\nsource_sha256 = \"{digest}\"\n"
        ))
        .unwrap();
        let release = Release::from_freeze(&engine).unwrap();
        assert_eq!(release.tag, "v1.14.9");
        assert_eq!(
            release.source,
            Some(SourcePin {
                size: 3,
                sha256: digest,
            })
        );

        let mut latest = engine.clone();
        latest["source_url"] =
            toml::Value::String("https://github.com/SagerNet/sing-box/releases/latest".into());
        assert!(Release::from_freeze(&latest).is_err());

        let mut foreign_url = engine.clone();
        foreign_url["source_url"] =
            toml::Value::String("https://example.invalid/other.tar.gz".into());
        assert!(Release::from_freeze(&foreign_url).is_err());

        let mut bad_sha = engine.clone();
        bad_sha["source_sha256"] = toml::Value::String("not-a-sha".into());
        assert!(Release::from_freeze(&bad_sha).is_err());

        let mut zero_size = engine.clone();
        zero_size["source_size"] = toml::Value::Integer(0);
        assert!(Release::from_freeze(&zero_size).is_err());

        let mut bad_tag = engine.clone();
        bad_tag["tag"] = toml::Value::String("v../1.0".into());
        assert!(Release::from_freeze(&bad_tag).is_err());

        let mut mismatch_ver = engine.clone();
        mismatch_ver["version"] = toml::Value::String("1.14.9' -X 'evil".into());
        assert!(Release::from_freeze(&mismatch_ver).is_err());
    }

    #[test]
    fn extraction_lifetime_owns_cleanup() {
        let path = util::work_dir(&std::env::temp_dir(), "flux-extraction-test").unwrap();
        {
            let _owner = Extraction(path.clone());
            assert!(path.is_dir());
        }
        assert!(!path.exists());
    }
}
