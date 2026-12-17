//! `cargo xtask doc-check` — focused documentation and tracked-file checks.
//!
//! 1. Every relative markdown link and `#fragment` anchor across `docs/`, `tools/`,
//!    and root docs resolves inside the repository root (and, when a git index is
//!    present, points to a tracked file or a directory containing tracked files).
//!    Fenced code blocks and inline code spans are ignored.
//! 2. Every markdown file under `docs/` is linked from `docs/README.md`.
//! 3. `docs/spec/*.md` uses canonical BCP-14 Chinese keywords (no `严禁`/`绝不`/
//!    `决不`/`须`/`不得`/`务必`/`切勿`/`应当` outside code spans or `必须`/`无须`/`何须`).
//! 4. `README*.md`, `docs/engineering.md`, `docs/roadmap.md`, and `docs/spec/*.md`
//!    do not duplicate the current `Cargo.toml` workspace version.
//! 5. Every `cargo xtask <sub>` in docs or workflows resolves to a live task
//!    (`CHANGELOG.md` is skipped because historical entries may name removed tasks).
//! 6. Every `.github/workflows/` `uses:` action is pinned to a commit SHA.
//! 7. When a git index is present, every tracked file passes hygiene checks:
//!    no forbidden binary extensions, no UTF-8 BOM, no CR bytes, valid UTF-8,
//!    trailing LF on non-empty files, and no Windows/POSIX/WSL personal host paths
//!    or local file URIs.

use crate::util;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

const FORBIDDEN_EXTENSIONS: &[&str] = &[
    "zip", "apk", "pyc", "o", "a", "so", "ko", "exe", "dll", "tar", "gz", "tgz", "7z", "rar",
    "png", "jpg", "jpeg", "webp", "wasm", "pem", "key", "db", "jar", "zst",
];

const FORBIDDEN_RFC_SYNONYMS: &[&str] =
    &["严禁", "绝不", "决不", "须", "不得", "务必", "切勿", "应当"];

const PLACEHOLDER_USERS: &[&str] = &["public", "alice", "bob", "test", "user", "example"];

// Constructed with `concat!` so this source file never triggers its own scan.
const FILE_URI_PREFIX: &str = concat!("file", ":///");
const WSL_DOLLAR_PREFIX: &str = concat!("\\\\", "wsl$", "\\");
const WSL_LOCALHOST_PREFIX: &str = concat!("\\\\", "wsl.localhost", "\\");

pub fn run() -> Result<(), String> {
    let root = util::repo_root();
    let mut failures: Vec<String> = Vec::new();
    let files = collect_checked_markdown(&root)?;
    let tracked = collect_tracked_files(&root);

    check_markdown(
        &root,
        &files,
        tracked.as_ref(),
        flux_core::VERSION,
        &mut failures,
    )?;
    let commands = check_xtask_commands(&root, &files, &mut failures)?;
    println!("doc-check: commands — {commands} `cargo xtask` citations checked");
    match crate::freeze::collect_action_pins(&root) {
        Ok(pins) => println!(
            "doc-check: actions — {} workflow uses: pins are commit SHAs",
            pins.len()
        ),
        Err(error) => failures.push(error),
    }
    check_tracked_hygiene(&root, tracked.as_ref(), &mut failures);

    if failures.is_empty() {
        Ok(())
    } else {
        for failure in &failures {
            eprintln!("doc-check: {failure}");
        }
        Err(format!("{} defect(s)", failures.len()))
    }
}

// --------------------------------------------------------------- 1. links

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fence {
    marker: u8,
    len: usize,
}

/// Updates CommonMark-style fenced code block state for `line` and returns
/// `true` when the line is a fence delimiter or lies inside an open fence.
fn update_fence(fence: &mut Option<Fence>, line: &str) -> bool {
    let indent = line.bytes().take_while(|&b| b == b' ').count();
    if indent > 3 {
        return fence.is_some();
    }
    let rest = &line.as_bytes()[indent..];
    if let Some(&first) = rest.first() {
        if first == b'`' || first == b'~' {
            let count = rest.iter().take_while(|&&b| b == first).count();
            if count >= 3 {
                let after = &rest[count..];
                match *fence {
                    None => {
                        // CommonMark forbids backticks in a backtick fence's info string.
                        if first == b'~' || !after.contains(&b'`') {
                            *fence = Some(Fence {
                                marker: first,
                                len: count,
                            });
                            return true;
                        }
                    }
                    Some(open) => {
                        if first == open.marker
                            && count >= open.len
                            && after.iter().all(|&b| b == b' ' || b == b'\t')
                        {
                            *fence = None;
                            return true;
                        }
                    }
                }
            }
        }
    }
    fence.is_some()
}

/// Replaces CommonMark inline code spans (single or multi-backtick) with a
/// single ASCII space in `O(N)` time so removed spans cannot fuse adjacent
/// tokens into `](`. Unmatched backtick runs are preserved verbatim.
fn strip_inline_code(line: &str) -> String {
    let bytes = line.as_bytes();
    if !bytes.contains(&b'`') {
        return line.to_string();
    }
    let mut runs_by_len: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut scan = 0;
    while scan < bytes.len() {
        if bytes[scan] == b'`' {
            let len = bytes[scan..].iter().take_while(|&&b| b == b'`').count();
            runs_by_len.entry(len).or_default().push(scan);
            scan += len;
        } else {
            scan += 1;
        }
    }
    let mut cursors: HashMap<usize, usize> = HashMap::new();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        // `0x60` never occurs inside a multi-byte UTF-8 sequence, so every
        // index derived from scanning for `b'`'` stays on a char boundary.
        if bytes[i] == b'`' {
            let ticks = bytes[i..].iter().take_while(|&&b| b == b'`').count();
            let list = &runs_by_len[&ticks];
            let cursor = cursors.entry(ticks).or_insert(0);
            while *cursor < list.len() && list[*cursor] <= i {
                *cursor += 1;
            }
            if let Some(&close_start) = list.get(*cursor) {
                *cursor += 1;
                out.push(' ');
                i = close_start + ticks;
            } else {
                out.push_str(&line[i..i + ticks]);
                i += ticks;
            }
        } else {
            let next = bytes[i..]
                .iter()
                .position(|&b| b == b'`')
                .map_or(bytes.len(), |off| i + off);
            out.push_str(&line[i..next]);
            i = next;
        }
    }
    out
}

fn github_slug(heading: &str) -> String {
    // Strip `[label](url)` to `label` so link targets do not pollute slugs.
    let mut plain = String::with_capacity(heading.len());
    let mut rest = heading.trim();
    while let Some(open) = rest.find('[') {
        plain.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        if let Some(mid) = after_open.find("](") {
            let after_mid = &after_open[mid + 2..];
            if let Some(close) = after_mid.find(')') {
                plain.push_str(&after_open[..mid]);
                rest = &after_mid[close + 1..];
                continue;
            }
        }
        plain.push('[');
        rest = after_open;
    }
    plain.push_str(rest);
    let mut out = String::with_capacity(plain.len());
    for ch in plain.chars() {
        if ch == ' ' || ch == '-' {
            out.push('-');
        } else if ch == '_' || ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
        }
    }
    out
}

fn collect_heading_slugs(text: &str) -> HashSet<String> {
    let mut slugs = HashSet::new();
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut fence: Option<Fence> = None;
    for line in text.lines() {
        if update_fence(&mut fence, line) {
            continue;
        }
        let hashes = line.bytes().take_while(|&b| b == b'#').count();
        if (1..=6).contains(&hashes) && line.as_bytes().get(hashes) == Some(&b' ') {
            let title = line[hashes + 1..].trim_end().trim_end_matches('#').trim();
            let base = github_slug(title);
            let entry = counts.entry(base.clone()).or_insert(0);
            if *entry == 0 {
                slugs.insert(base);
            } else {
                slugs.insert(format!("{base}-{entry}"));
            }
            *entry += 1;
        }
    }
    slugs
}

fn percent_decode_utf8(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_string();
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

fn is_external_link(target: &str) -> bool {
    target.starts_with("http://") || target.starts_with("https://") || target.starts_with("mailto:")
}

fn check_markdown(
    root: &Path,
    files: &[PathBuf],
    tracked: Option<&BTreeSet<String>>,
    version: &str,
    failures: &mut Vec<String>,
) -> Result<(), String> {
    let canon_root = root
        .canonicalize()
        .map_err(|e| format!("canonicalize {}: {e}", root.display()))?;
    let docs_dir = root.join("docs");
    let canon_index = docs_dir.join("README.md").canonicalize().ok();
    let mut index_linked: HashSet<PathBuf> = HashSet::new();
    let mut slug_cache: HashMap<PathBuf, HashSet<String>> = HashMap::new();
    let (mut checked, mut anchors, mut rfc_files, mut ver_files) = (0, 0, 0, 0);

    for file in files {
        let text = util::read_text(file)?;
        let dir = file.parent().expect("every markdown file has a parent");
        let shown = rel_path(root, file);
        let is_spec = shown.starts_with("docs/spec/");
        let check_ver = is_spec
            || matches!(
                shown.as_str(),
                "README.md" | "README.en.md" | "docs/engineering.md" | "docs/roadmap.md"
            );
        rfc_files += usize::from(is_spec);
        ver_files += usize::from(check_ver);

        let canon_self = file.canonicalize().ok();
        let is_index = canon_index.is_some() && canon_self == canon_index;
        if let Some(ref self_path) = canon_self {
            slug_cache
                .entry(self_path.clone())
                .or_insert_with(|| collect_heading_slugs(&text));
        }

        let mut fence: Option<Fence> = None;
        for (idx, line) in text.lines().enumerate() {
            if check_ver && contains_version_token(line, version) {
                failures.push(format!(
                    "{shown}:{}: duplicates current workspace version `{version}` (Cargo.toml is SSOT)",
                    idx + 1
                ));
            }
            if update_fence(&mut fence, line) {
                continue;
            }
            let stripped = strip_inline_code(line);
            if is_spec {
                if let Some(word) = find_forbidden_rfc_synonym_stripped(&stripped) {
                    failures.push(format!(
                        "{shown}:{}: forbidden RFC 2119 synonym `{word}` (use 必须/禁止/应/不应/可)",
                        idx + 1
                    ));
                }
            }
            for raw_target in link_targets(&stripped) {
                let (target, frag) = match raw_target.split_once('#') {
                    Some((t, f)) => (t, Some(f)),
                    None => (raw_target, None),
                };
                if is_external_link(target) {
                    continue;
                }
                let resolved = if target.is_empty() {
                    if frag.is_none_or(str::is_empty) {
                        continue;
                    }
                    canon_self.clone()
                } else {
                    checked += 1;
                    let Ok(canon) = dir.join(target).canonicalize() else {
                        failures.push(format!(
                            "{shown}:{}: link target `{target}` does not resolve",
                            idx + 1
                        ));
                        continue;
                    };
                    let Ok(rel) = canon.strip_prefix(&canon_root) else {
                        failures.push(format!(
                            "{shown}:{}: link target `{target}` escapes repository root",
                            idx + 1
                        ));
                        continue;
                    };
                    if is_index {
                        index_linked.insert(canon.clone());
                    }
                    if let Some(set) = tracked {
                        let rel_owned = rel.to_string_lossy().replace('\\', "/");
                        let rel_str = rel_owned.trim_end_matches('/');
                        let is_tracked = if canon.is_dir() {
                            rel_str.is_empty() || is_tracked_dir(set, rel_str)
                        } else {
                            set.contains(rel_str)
                        };
                        if !is_tracked {
                            failures.push(format!(
                                "{shown}:{}: link target `{target}` is not tracked by git",
                                idx + 1
                            ));
                        }
                    }
                    Some(canon)
                };
                if let (Some(canon), Some(frag)) = (resolved, frag.filter(|f| !f.is_empty())) {
                    if canon.is_file() && canon.extension().is_some_and(|e| e == "md") {
                        anchors += 1;
                        let slugs = match slug_cache.get(&canon) {
                            Some(set) => set,
                            None => {
                                let target_text = util::read_text(&canon)?;
                                slug_cache
                                    .entry(canon.clone())
                                    .or_insert_with(|| collect_heading_slugs(&target_text))
                            }
                        };
                        if !slugs.contains(&percent_decode_utf8(frag)) {
                            let label = if target.is_empty() { &shown } else { target };
                            failures.push(format!(
                                "{shown}:{}: anchor `#{frag}` not found in `{label}`",
                                idx + 1
                            ));
                        }
                    }
                }
            }
        }
    }
    let indexed =
        check_docs_index_coverage(root, files, canon_index.as_deref(), &index_linked, failures);
    println!(
        "doc-check: links — {} markdown files, {checked} relative links, {anchors} anchors checked",
        files.len()
    );
    println!("doc-check: index — {indexed} docs/ files linked from docs/README.md");
    println!("doc-check: rfc — {rfc_files} spec files checked for forbidden synonyms");
    println!("doc-check: version — {ver_files} files checked against `{version}`");
    Ok(())
}

fn is_tracked_dir(tracked: &BTreeSet<String>, rel_dir: &str) -> bool {
    let prefix = format!("{rel_dir}/");
    tracked
        .range(prefix.clone()..)
        .next()
        .is_some_and(|entry| entry.starts_with(&prefix))
}

fn link_targets(line: &str) -> Vec<&str> {
    let mut targets = Vec::new();
    let mut rest = line;
    while let Some(open) = rest.find("](") {
        let after = &rest[open + 2..];
        let Some(close) = after.find(')') else {
            break;
        };
        let target = after[..close].trim();
        targets.push(target.split(' ').next().unwrap_or(target));
        rest = &after[close + 1..];
    }
    targets
}

// -------------------------------------- 1b. docs index, RFC & version SSOT

fn check_docs_index_coverage(
    root: &Path,
    files: &[PathBuf],
    canon_index: Option<&Path>,
    linked: &HashSet<PathBuf>,
    failures: &mut Vec<String>,
) -> usize {
    let docs_dir = root.join("docs");
    let Some(canon_index) = canon_index else {
        failures.push("docs/README.md: missing docs index".to_string());
        return 0;
    };
    let mut checked = 0usize;
    for file in files {
        if !file.starts_with(&docs_dir) {
            continue;
        }
        let Ok(canon) = file.canonicalize() else {
            continue;
        };
        if canon == canon_index {
            continue;
        }
        checked += 1;
        if !linked.contains(&canon) {
            failures.push(format!(
                "docs/README.md: missing link to `{}`",
                rel_path(root, file)
            ));
        }
    }
    checked
}

fn find_forbidden_rfc_synonym_stripped(stripped: &str) -> Option<&'static str> {
    for &word in FORBIDDEN_RFC_SYNONYMS {
        let mut offset = 0;
        while let Some(pos) = stripped[offset..].find(word) {
            let abs = offset + pos;
            let allowed = word == "须"
                && matches!(
                    stripped[..abs].chars().next_back(),
                    Some('必' | '无' | '何')
                );
            if !allowed {
                return Some(word);
            }
            offset = abs + word.len();
        }
    }
    None
}

fn contains_version_token(line: &str, version: &str) -> bool {
    if version.is_empty() {
        return false;
    }
    let bytes = line.as_bytes();
    let is_ver_char = |b: u8| b.is_ascii_alphanumeric() || b == b'.' || b == b'-';
    let mut offset = 0;
    while let Some(pos) = line[offset..].find(version) {
        let start = offset + pos;
        let end = start + version.len();
        let left_ok = start == 0
            || !is_ver_char(bytes[start - 1])
            || (bytes[start - 1] == b'v' && (start == 1 || !is_ver_char(bytes[start - 2])));
        let right_ok = end == bytes.len() || !is_ver_char(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

// -------------------------------------------------- 2. xtask command refs

fn check_xtask_commands(
    root: &Path,
    markdown_files: &[PathBuf],
    failures: &mut Vec<String>,
) -> Result<usize, String> {
    let mut sources = markdown_files.to_vec();
    let workflows = root.join(".github/workflows");
    if workflows.is_dir() {
        for entry in std::fs::read_dir(&workflows).map_err(|e| format!("read workflows: {e}"))? {
            let path = entry.map_err(|e| format!("read workflows: {e}"))?.path();
            if path.extension().is_some_and(|e| e == "yml" || e == "yaml") {
                sources.push(path);
            }
        }
    }
    sources.sort();

    let mut checked = 0usize;
    for source in &sources {
        let shown = rel_path(root, source);
        if shown == "CHANGELOG.md" {
            continue;
        }
        let text = util::read_text(source)?;
        for (idx, line) in text.lines().enumerate() {
            for name in cited_xtask_tasks(line) {
                checked += 1;
                if let Some(problem) = task_citation_problem(&shown, &name) {
                    failures.push(format!(
                        "{shown}:{}: `cargo xtask {name}` {problem}",
                        idx + 1
                    ));
                }
            }
        }
    }
    Ok(checked)
}

fn task_citation_problem(file: &str, name: &str) -> Option<&'static str> {
    if file == "CHANGELOG.md" || crate::TASKS.contains(&name) {
        return None;
    }
    Some("is not a task")
}

fn cited_xtask_tasks(line: &str) -> Vec<String> {
    let mut found = Vec::new();
    for marker in ["cargo xtask ", "-p xtask -- "] {
        let mut rest = line;
        while let Some(at) = rest.find(marker) {
            let after = &rest[at + marker.len()..];
            let name: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect();
            let name_len = name.len();
            if !name.is_empty() {
                found.push(name);
            }
            let step = name_len.max(after.chars().next().map_or(0, char::len_utf8));
            if step == 0 {
                break;
            }
            rest = &after[step..];
        }
    }
    found
}

// -------------------------------------------------- 4. tracked file hygiene

fn check_tracked_hygiene(
    root: &Path,
    tracked: Option<&BTreeSet<String>>,
    failures: &mut Vec<String>,
) {
    let Some(tracked) = tracked else {
        println!("doc-check: hygiene — skipped (no git index)");
        return;
    };
    let before = failures.len();
    for rel in tracked {
        if has_forbidden_extension(rel) {
            failures.push(format!("{rel}: forbidden binary file extension"));
            continue;
        }
        let path = root.join(rel);
        let bytes = match util::read_bytes(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                failures.push(format!("{rel}: {error}"));
                continue;
            }
        };
        for issue in byte_hygiene_issues(&bytes) {
            failures.push(format!("{rel}: {issue}"));
        }
        if let Ok(text) = std::str::from_utf8(&bytes) {
            for (idx, line) in text.lines().enumerate() {
                if has_personal_path(line) {
                    failures.push(format!(
                        "{rel}:{}: personal host path or local file URI",
                        idx + 1
                    ));
                }
            }
        }
    }
    if failures.len() == before {
        println!("doc-check: hygiene — {} tracked files clean", tracked.len());
    }
}

fn has_forbidden_extension(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            FORBIDDEN_EXTENSIONS
                .iter()
                .any(|forbidden| ext.eq_ignore_ascii_case(forbidden))
        })
}

fn byte_hygiene_issues(bytes: &[u8]) -> Vec<&'static str> {
    let mut issues = Vec::new();
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        issues.push("contains UTF-8 BOM");
    }
    if bytes.contains(&b'\r') {
        issues.push("contains CR byte (use LF line endings)");
    }
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        issues.push("missing trailing LF newline");
    }
    if std::str::from_utf8(bytes).is_err() {
        issues.push("is not valid UTF-8");
    }
    issues
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn match_win_sep(bytes: &[u8], pos: usize) -> Option<usize> {
    if bytes.get(pos..pos + 2) == Some(b"\\\\") {
        Some(pos + 2)
    } else if matches!(bytes.get(pos), Some(b'\\') | Some(b'/')) {
        Some(pos + 1)
    } else {
        None
    }
}

fn match_ascii_ci(bytes: &[u8], pos: usize, needle: &[u8]) -> Option<usize> {
    bytes
        .get(pos..pos + needle.len())
        .filter(|slice| slice.eq_ignore_ascii_case(needle))
        .map(|_| pos + needle.len())
}

fn match_exact(bytes: &[u8], pos: usize, needle: &[u8]) -> Option<usize> {
    bytes
        .get(pos..pos + needle.len())
        .filter(|slice| *slice == needle)
        .map(|_| pos + needle.len())
}

fn path_segment(line: &str, start: usize) -> &str {
    let bytes = line.as_bytes();
    let mut end = start;
    while end < bytes.len() {
        let b = bytes[end];
        if b.is_ascii_whitespace()
            || matches!(
                b,
                b'/' | b'\\'
                    | b'"'
                    | b'\''
                    | b'`'
                    | b')'
                    | b']'
                    | b'}'
                    | b','
                    | b';'
                    | b':'
                    | b'?'
                    | b'#'
                    | b'|'
            )
        {
            break;
        }
        end += 1;
    }
    // `start` follows an ASCII delimiter and `end` stops on ASCII bytes only,
    // so both offsets are valid UTF-8 boundaries.
    &line[start..end]
}

fn is_non_placeholder_user(seg: &str) -> bool {
    if seg.is_empty() || seg.starts_with('<') || seg.starts_with("...") {
        return false;
    }
    !PLACEHOLDER_USERS
        .iter()
        .any(|placeholder| seg.eq_ignore_ascii_case(placeholder))
}

fn has_personal_path(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if lower.contains(FILE_URI_PREFIX)
        || lower.contains(WSL_DOLLAR_PREFIX)
        || lower.contains(WSL_LOCALHOST_PREFIX)
    {
        return true;
    }
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        let preceded_by_ident = i > 0 && is_ident_byte(bytes[i - 1]);
        if preceded_by_ident {
            continue;
        }
        // Windows: `<drive>:\Users\<seg>` (unless placeholder) or `<drive>:\<seg>` (any non-placeholder root segment).
        if bytes[i].is_ascii_alphabetic() && bytes.get(i + 1) == Some(&b':') {
            if let Some(after_sep) = match_win_sep(bytes, i + 2) {
                if let Some(after_users) = match_ascii_ci(bytes, after_sep, b"Users")
                    .and_then(|pos| match_win_sep(bytes, pos))
                {
                    if is_non_placeholder_user(path_segment(line, after_users)) {
                        return true;
                    }
                } else if is_non_placeholder_user(path_segment(line, after_sep)) {
                    return true;
                }
            }
        }
        // POSIX: `/Users/<seg>`, `/home/<seg>`, or WSL `/mnt/<drive>/<seg>`.
        if bytes[i] == b'/' {
            let seg_start = match_exact(bytes, i + 1, b"Users/")
                .or_else(|| match_exact(bytes, i + 1, b"home/"));
            if let Some(seg_start) = seg_start {
                if is_non_placeholder_user(path_segment(line, seg_start)) {
                    return true;
                }
            }
            if let Some(drive_pos) = match_exact(bytes, i + 1, b"mnt/") {
                if bytes.get(drive_pos).is_some_and(u8::is_ascii_alphabetic)
                    && bytes.get(drive_pos + 1) == Some(&b'/')
                {
                    let after_drive = drive_pos + 2;
                    if let Some(after_users) = match_ascii_ci(bytes, after_drive, b"Users/") {
                        if is_non_placeholder_user(path_segment(line, after_users)) {
                            return true;
                        }
                    } else if is_non_placeholder_user(path_segment(line, after_drive)) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

// ------------------------------------------------------------ file walking

fn collect_tracked_files(root: &Path) -> Option<BTreeSet<String>> {
    if !root.join(".git").exists() {
        return None;
    }
    let output = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(root)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let set = output
        .stdout
        .split(|&b| b == b'\0')
        .filter(|entry| !entry.is_empty())
        .map(|entry| String::from_utf8_lossy(entry).replace('\\', "/"))
        .collect();
    Some(set)
}

fn rel_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
        .replace('\\', "/")
}

fn collect_checked_markdown(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    collect_markdown(&root.join("docs"), &mut files)?;
    collect_markdown(&root.join("tools"), &mut files)?;
    for name in [
        "README.md",
        "README.en.md",
        "CHANGELOG.md",
        "THIRD_PARTY_NOTICES.md",
    ] {
        let path = root.join(name);
        if path.is_file() {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn collect_markdown(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries {
        let entry = entry.map_err(|e| format!("read {}: {e}", dir.display()))?;
        let ft = entry
            .file_type()
            .map_err(|e| format!("stat {}: {e}", entry.path().display()))?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            collect_markdown(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "md") {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changelog_is_exempt_and_unknown_tasks_are_rejected() {
        assert_eq!(
            task_citation_problem("docs/guide/dev-setup.md", "package"),
            None
        );
        assert_eq!(task_citation_problem("CHANGELOG.md", "abi-check"), None);
        assert_eq!(
            task_citation_problem("CHANGELOG.md", "template-check"),
            None
        );
        assert_eq!(
            task_citation_problem("docs/spec/engine.md", "template-check"),
            Some("is not a task")
        );
        assert_eq!(
            task_citation_problem(".github/workflows/verify.yml", "no-such-task"),
            Some("is not a task")
        );
    }

    #[test]
    fn xtask_citation_scan_handles_cjk_and_workflow_invocations() {
        assert_eq!(
            cited_xtask_tasks("`cargo xtask `中文后接 cargo xtask bogus"),
            ["bogus"]
        );
        assert_eq!(
            cited_xtask_tasks(
                "run: cargo run ${{ inputs.use_freeze && '--locked' || '' }} -p xtask -- verify-package"
            ),
            ["verify-package"]
        );
        assert_eq!(
            cited_xtask_tasks("cargo run --locked -p xtask -- release \"$GITHUB_REF_NAME\""),
            ["release"]
        );
        assert!(cited_xtask_tasks("cargo test -p xtask").is_empty());
    }

    #[test]
    fn link_targets_extract() {
        assert_eq!(
            link_targets("see [a](x.md) and [b](../y.md#frag) and [c](https://e.com)"),
            ["x.md", "../y.md#frag", "https://e.com"]
        );
        assert!(link_targets("no links here").is_empty());
    }

    #[test]
    fn fence_tracking_follows_commonmark_rules() {
        let mut fence = None;
        // 4-space indent is not a fence; backtick in backtick info string is not a fence.
        assert!(!update_fence(&mut fence, "    ```rust"));
        assert!(!update_fence(&mut fence, "```info`bad"));
        assert_eq!(fence, None);

        // 4-backtick fence ignores shorter and mismatched fences, and trailing non-space.
        assert!(update_fence(&mut fence, "   ````md"));
        assert!(update_fence(&mut fence, "```"));
        assert!(update_fence(&mut fence, "~~~~"));
        assert!(update_fence(&mut fence, "```` still-open"));
        assert!(fence.is_some());
        assert!(update_fence(&mut fence, "`````  "));
        assert_eq!(fence, None);

        // Tilde fence permits backticks in its info string and closes only on tildes.
        assert!(update_fence(&mut fence, "~~~a`b"));
        assert!(update_fence(&mut fence, "```"));
        assert!(fence.is_some());
        assert!(update_fence(&mut fence, "~~~"));
        assert_eq!(fence, None);
    }

    #[test]
    fn inline_code_stripping_handles_multi_backtick_and_boundaries() {
        assert_eq!(strip_inline_code("see `[a](b.md)` ok"), "see   ok");
        assert_eq!(
            strip_inline_code("see ``[a](b.md) and `c` `` and [d](e.md)"),
            "see   and [d](e.md)"
        );
        // Must not fuse adjacent brackets into `](`.
        assert!(link_targets(&strip_inline_code("[a]`x`(b.md)")).is_empty());
        // Unmatched backticks stay literal and preserve subsequent links.
        assert_eq!(
            link_targets(&strip_inline_code("unmatched `` [a](b.md)")),
            ["b.md"]
        );
        // UTF-8 CJK text around code spans stays intact.
        assert_eq!(
            link_targets(&strip_inline_code("中文 `[假](x.md)` 与 [真](y.md)")),
            ["y.md"]
        );
    }

    #[test]
    fn personal_path_detection_catches_real_paths_and_allows_placeholders() {
        let positives = [
            concat!("see ", "file", ":///tmp/a"),
            concat!("FILE", ":///", "C", ":/x"),
            concat!("C:", "\\", "Users", "\\", "jdoe", "\\", "file"),
            concat!("c:", "/", "users", "/", "jdoe"),
            concat!("C:", "\\\\", "Users", "\\\\", "jdoe"),
            concat!("D:", "\\", "Projects", "\\", "Flux-rs"),
            concat!("d:", "/", "work", "/repo"),
            concat!("E:", "\\\\", "src", "\\\\"),
            concat!("/", "Users", "/", "jdoe", "/code"),
            concat!("=", "/", "home", "/", "jdoe", "/sdk"),
            concat!("/", "mnt", "/", "c", "/", "Users", "/", "jdoe", "/file"),
            concat!("/", "mnt", "/", "d", "/", "work", "/", "Flux-rs"),
            concat!("\\\\", "wsl$", "\\", "Ubuntu", "\\", "home"),
            concat!("\\\\", "wsl.localhost", "\\", "Ubuntu", "\\", "tmp"),
        ];
        for sample in positives {
            assert!(has_personal_path(sample), "expected hit: {sample}");
        }

        let negatives = [
            "plain text without paths",
            concat!("https://example.com/", "home", "/jdoe"),
            concat!("prefix/", "Users", "/jdoe"),
            concat!("C:", "\\", "Users", "\\", "Alice", "\\", "doc"),
            concat!("C:", "/", "Users", "/", "<user>", "/", "doc"),
            concat!("C:", "/", "Users", "/", "...", "/", "doc"),
            concat!("D:", "\\", "<dir>", "\\", "repo"),
            concat!("C:", "\\"),
            concat!("/", "home", "/", "public", "/x"),
            concat!("/", "home", "/", "bob"),
            concat!("/", "home", "/", "test"),
            concat!("/", "home", "/", "user"),
            concat!("/", "home", "/", "example"),
            concat!("/", "Users", "/", "<name>"),
            concat!("/", "Users", "/", "..."),
            concat!("/", "home", "/"),
            concat!("C:", "\\", "Users", "\\"),
            concat!("/", "mnt", "/", "d", " bare mount"),
            concat!("/", "mnt", "/", "c", "/", "Users", "/", "example", "/doc"),
            concat!("/", "mnt", "/", "c", "/", "Users", "/", "<user>"),
            concat!("/", "mnt", "/", "d", "/", "example", "/", "repo"),
            concat!("https://example.com/", "mnt", "/", "d", "/", "work", "/"),
        ];
        for sample in negatives {
            assert!(!has_personal_path(sample), "unexpected hit: {sample}");
        }
    }

    #[test]
    fn forbidden_extension_is_case_insensitive() {
        assert!(has_forbidden_extension("dist/flux.zip"));
        assert!(has_forbidden_extension("foo/BAR.APK"));
        assert!(has_forbidden_extension("a/b/c.Png"));
        assert!(has_forbidden_extension("mod.ko"));
        assert!(has_forbidden_extension("secret.pem"));
        assert!(has_forbidden_extension("cache.db"));
        assert!(!has_forbidden_extension("README.md"));
        assert!(!has_forbidden_extension("module/service.sh"));
        assert!(!has_forbidden_extension("LICENSE"));
    }

    #[test]
    fn byte_hygiene_checks_bom_cr_newline_and_utf8() {
        assert!(byte_hygiene_issues(b"").is_empty());
        assert!(byte_hygiene_issues(b"hello\n").is_empty());
        assert!(byte_hygiene_issues(b"\xEF\xBB\xBFhello\n").contains(&"contains UTF-8 BOM"));
        assert!(
            byte_hygiene_issues(b"a\r\nb\n").contains(&"contains CR byte (use LF line endings)")
        );
        assert!(byte_hygiene_issues(b"a\rb\n").contains(&"contains CR byte (use LF line endings)"));
        assert!(byte_hygiene_issues(b"no-newline").contains(&"missing trailing LF newline"));
        assert!(byte_hygiene_issues(b"\xFF\n").contains(&"is not valid UTF-8"));
    }

    #[test]
    fn heading_slugs_handle_cjk_links_and_duplicates() {
        let md = "\
# 标题\n\
## 认证流量由谁处理\n\
## `fluxd` 与 [链接](a.md)\n\
### 故障恢复\n\
### 故障恢复\n\
```md\n\
## fenced-heading\n\
```\n";
        let slugs = collect_heading_slugs(md);
        assert!(slugs.contains("标题"));
        assert!(slugs.contains("认证流量由谁处理"));
        assert!(slugs.contains("fluxd-与-链接"));
        assert!(slugs.contains("故障恢复"));
        assert!(slugs.contains("故障恢复-1"));
        assert!(!slugs.contains("fenced-heading"));
        assert_eq!(percent_decode_utf8("%E6%95%85%E9%9A%9C"), "故障");
    }

    #[test]
    fn forbidden_rfc_synonyms_reject_bad_and_allow_compounds_and_code() {
        let check = |s: &str| find_forbidden_rfc_synonym_stripped(&strip_inline_code(s));
        assert_eq!(check("系统严禁写入"), Some("严禁"));
        assert_eq!(check("绝不放行"), Some("绝不"));
        assert_eq!(check("须提前校验"), Some("须"));
        assert_eq!(check("不得绕过"), Some("不得"));
        assert_eq!(check("应当告警"), Some("应当"));
        assert_eq!(check("必须校验，无须重试，何须等待"), None);
        assert_eq!(check("示例 `严禁` 与 **禁止**"), None);
    }

    #[test]
    fn duplicate_workspace_version_matches_whole_tokens_only() {
        assert!(contains_version_token(
            "release 1.0.0-rc.7 now",
            "1.0.0-rc.7"
        ));
        assert!(contains_version_token("`1.0.0-rc.7`", "1.0.0-rc.7"));
        assert!(!contains_version_token("1.0.0-rc.70", "1.0.0-rc.7"));
        assert!(!contains_version_token("21.0.0-rc.7", "1.0.0-rc.7"));
        assert!(contains_version_token("v1.0.0-rc.7", "1.0.0-rc.7"));
        assert!(!contains_version_token("rv1.0.0-rc.7", "1.0.0-rc.7"));
        assert!(!contains_version_token("sing-box 1.14.9", "1.0.0-rc.7"));
    }

    #[test]
    fn strip_inline_code_handles_many_distinct_unmatched_runs() {
        let mut s = String::new();
        for n in 1..=80 {
            s.extend(std::iter::repeat_n('`', n));
            s.push(' ');
        }
        assert_eq!(strip_inline_code(&s), s);
    }

    #[test]
    fn docs_index_coverage_fails_when_readme_is_missing() {
        let mut failures = Vec::new();
        let checked =
            check_docs_index_coverage(Path::new("."), &[], None, &HashSet::new(), &mut failures);
        assert_eq!(checked, 0);
        assert_eq!(failures, ["docs/README.md: missing docs index"]);
    }
}
