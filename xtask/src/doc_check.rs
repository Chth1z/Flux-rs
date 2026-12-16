//! `cargo xtask doc-check` — focused documentation and tracked-file checks.
//!
//! 1. Every relative markdown link across `docs/`, `tools/`, and root docs
//!    resolves inside the repository root (and, when a git index is present,
//!    points to a tracked file or a directory containing tracked files).
//!    Fenced code blocks and inline code spans are ignored.
//! 2. Every `cargo xtask <sub>` in docs or workflows resolves to a live task
//!    (`CHANGELOG.md` is skipped because historical entries may name removed tasks).
//! 3. Every `.github/workflows/` `uses:` action is pinned to a commit SHA.
//! 4. When a git index is present, every tracked file passes hygiene checks:
//!    no forbidden binary extensions, no UTF-8 BOM, no CR bytes, valid UTF-8,
//!    trailing LF on non-empty files, and no personal host paths or local file URIs.

use crate::util;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

const FORBIDDEN_EXTENSIONS: &[&str] = &[
    "zip", "apk", "pyc", "o", "a", "so", "ko", "exe", "dll", "tar", "gz", "tgz", "7z", "rar",
    "png", "jpg", "jpeg", "webp", "wasm",
];

const PLACEHOLDER_USERS: &[&str] = &["public", "alice", "bob", "test", "user", "example"];

// Constructed with `concat!` so this source file never triggers its own scan.
const FILE_URI_PREFIX: &str = concat!("file", ":///");

pub fn run() -> Result<(), String> {
    let root = util::repo_root();
    let mut failures: Vec<String> = Vec::new();
    let files = collect_checked_markdown(&root)?;
    let tracked = collect_tracked_files(&root);

    check_links(&root, &files, tracked.as_ref(), &mut failures)?;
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
/// single ASCII space so removed spans cannot fuse adjacent tokens into `](`.
/// Unmatched backtick runs are preserved verbatim.
fn strip_inline_code(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        // `0x60` never occurs inside a multi-byte UTF-8 sequence, so every
        // index derived from scanning for `b'`'` stays on a char boundary.
        if bytes[i] == b'`' {
            let ticks = bytes[i..].iter().take_while(|&&b| b == b'`').count();
            let mut j = i + ticks;
            let mut close_end = None;
            while j < bytes.len() {
                if bytes[j] == b'`' {
                    let run = bytes[j..].iter().take_while(|&&b| b == b'`').count();
                    if run == ticks {
                        close_end = Some(j + run);
                        break;
                    }
                    j += run;
                } else {
                    j += 1;
                }
            }
            if let Some(end) = close_end {
                out.push(' ');
                i = end;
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

fn check_links(
    root: &Path,
    files: &[PathBuf],
    tracked: Option<&BTreeSet<String>>,
    failures: &mut Vec<String>,
) -> Result<(), String> {
    let canon_root = root
        .canonicalize()
        .map_err(|e| format!("canonicalize {}: {e}", root.display()))?;
    let mut checked = 0usize;
    for file in files {
        let text = util::read_text(file)?;
        let dir = file.parent().expect("every markdown file has a parent");
        let shown = rel_path(root, file);
        let mut fence: Option<Fence> = None;
        for (idx, line) in text.lines().enumerate() {
            if update_fence(&mut fence, line) {
                continue;
            }
            let stripped = strip_inline_code(line);
            for target in link_targets(&stripped) {
                let target = target.split('#').next().unwrap_or("");
                if target.is_empty()
                    || target.starts_with("http://")
                    || target.starts_with("https://")
                    || target.starts_with("mailto:")
                {
                    continue;
                }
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
            }
        }
    }
    println!(
        "doc-check: links — {} markdown files, {checked} relative links checked",
        files.len()
    );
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
    const MARKER: &str = "cargo xtask ";
    let mut found = Vec::new();
    let mut rest = line;
    while let Some(at) = rest.find(MARKER) {
        let after = &rest[at + MARKER.len()..];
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
    if line.to_ascii_lowercase().contains(FILE_URI_PREFIX) {
        return true;
    }
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        let preceded_by_ident = i > 0 && is_ident_byte(bytes[i - 1]);
        if preceded_by_ident {
            continue;
        }
        // Windows: `<drive>:\Users\<seg>` or `<drive>:\Github\` (also `/` or `\\`).
        if bytes[i].is_ascii_alphabetic() && bytes.get(i + 1) == Some(&b':') {
            if let Some(after_sep) = match_win_sep(bytes, i + 2) {
                if let Some(after_users) = match_ascii_ci(bytes, after_sep, b"Users")
                    .and_then(|pos| match_win_sep(bytes, pos))
                {
                    if is_non_placeholder_user(path_segment(line, after_users)) {
                        return true;
                    }
                }
                if match_ascii_ci(bytes, after_sep, b"Github")
                    .and_then(|pos| match_win_sep(bytes, pos))
                    .is_some()
                {
                    return true;
                }
            }
        }
        // POSIX: `/Users/<seg>` or `/home/<seg>` (exact directory case).
        if bytes[i] == b'/' {
            let seg_start = match_exact(bytes, i + 1, b"Users/")
                .or_else(|| match_exact(bytes, i + 1, b"home/"));
            if let Some(seg_start) = seg_start {
                if is_non_placeholder_user(path_segment(line, seg_start)) {
                    return true;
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
        let path = entry
            .map_err(|e| format!("read {}: {e}", dir.display()))?
            .path();
        if path.is_dir() {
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
    fn xtask_citation_scan_handles_cjk_after_blank_command() {
        assert_eq!(
            cited_xtask_tasks("`cargo xtask `中文后接 cargo xtask bogus"),
            ["bogus"]
        );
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
            concat!("FILE", ":///C:/x"),
            concat!("C:", "\\", "Users", "\\", "jdoe", "\\", "file"),
            concat!("c:", "/", "users", "/", "jdoe"),
            concat!("C:", "\\\\", "Users", "\\\\", "jdoe"),
            concat!("D:", "\\", "Github", "\\", "Flux-rs"),
            concat!("d:", "/", "github", "/"),
            concat!("D:", "\\\\", "Github", "\\\\"),
            concat!("/", "Users", "/", "jdoe", "/code"),
            concat!("=", "/", "home", "/", "jdoe", "/sdk"),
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
            concat!("/", "home", "/", "public", "/x"),
            concat!("/", "home", "/", "bob"),
            concat!("/", "home", "/", "test"),
            concat!("/", "home", "/", "user"),
            concat!("/", "home", "/", "example"),
            concat!("/", "Users", "/", "<name>"),
            concat!("/", "Users", "/", "..."),
            concat!("/", "home", "/"),
            concat!("C:", "\\", "Users", "\\"),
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
}
