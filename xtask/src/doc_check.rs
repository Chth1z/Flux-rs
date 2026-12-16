//! `cargo xtask doc-check` — focused documentation checks.
//!
//! 1. Every relative markdown link across `docs/`, `tools/`, and root docs resolves.
//! 2. Every `cargo xtask <sub>` in docs or workflows resolves to a live task
//!    (`CHANGELOG.md` is skipped because historical entries may name removed tasks).
//! 3. Every `.github/workflows/` `uses:` action is pinned to a commit SHA.

use crate::util;
use std::path::{Path, PathBuf};

pub fn run() -> Result<(), String> {
    let root = util::repo_root();
    let mut failures: Vec<String> = Vec::new();

    check_links(&root, &mut failures)?;
    let commands = check_xtask_commands(&root, &mut failures)?;
    println!("doc-check: commands — {commands} `cargo xtask` citations resolved");
    match crate::freeze::collect_action_pins(&root) {
        Ok(pins) => println!(
            "doc-check: actions — {} workflow uses: pins are commit SHAs",
            pins.len()
        ),
        Err(error) => failures.push(error),
    }

    if failures.is_empty() {
        Ok(())
    } else {
        for failure in &failures {
            eprintln!("doc-check: {failure}");
        }
        Err(format!("{} documentation defect(s)", failures.len()))
    }
}

// --------------------------------------------------------------- 1. links

fn check_links(root: &Path, failures: &mut Vec<String>) -> Result<(), String> {
    let files = collect_checked_markdown(root)?;
    let mut checked = 0usize;
    for file in &files {
        let text = util::read_text(file)?;
        let dir = file.parent().expect("every markdown file has a parent");
        let mut in_fence = false;
        for (idx, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence {
                continue;
            }
            for target in link_targets(line) {
                let target = target.split('#').next().unwrap_or("");
                if target.is_empty()
                    || target.starts_with("http://")
                    || target.starts_with("https://")
                    || target.starts_with("mailto:")
                {
                    continue;
                }
                checked += 1;
                if !dir.join(target).exists() {
                    failures.push(format!(
                        "{}:{}: link target `{target}` does not resolve",
                        rel_path(root, file),
                        idx + 1
                    ));
                }
            }
        }
    }
    println!(
        "doc-check: links — {} markdown files, {checked} relative links resolved",
        files.len()
    );
    Ok(())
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

fn check_xtask_commands(root: &Path, failures: &mut Vec<String>) -> Result<usize, String> {
    let mut sources = collect_checked_markdown(root)?;
    let workflows = root.join(".github/workflows");
    if workflows.is_dir() {
        for entry in std::fs::read_dir(&workflows).map_err(|e| format!("read workflows: {e}"))? {
            let path = entry.map_err(|e| format!("read workflows: {e}"))?.path();
            if path.extension().is_some_and(|e| e == "yml" || e == "yaml") {
                sources.push(path);
            }
        }
    }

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

// ------------------------------------------------------------ file walking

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
    for name in ["README.md", "CHANGELOG.md", "THIRD_PARTY_NOTICES.md"] {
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
}
