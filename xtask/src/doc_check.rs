//! `cargo xtask doc-check` — focused, zero-bureaucracy documentation checks.
//!
//! 1. Every relative markdown link across `docs/`, `tools/`, and root docs resolves.
//! 2. Every `§N.M` subsection cited in `docs/`, `AGENTS.md`, or `README.md`
//!    resolves to a real heading in `docs/spec/*.md`, with no duplicate
//!    subsection definitions.
//! 3. Every `cargo xtask <sub>` in docs or workflows resolves to a live task
//!    (retired tasks may appear only in `CHANGELOG.md`).
//! 4. Every `.github/workflows/` `uses:` action is pinned to a commit SHA.
//! 5. `AGENTS.md` stays within the 80-line context budget.
//! 6. Code, scripts, and workflows carry no retired `R09x-` identifiers.

use crate::util;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub fn run() -> Result<(), String> {
    let root = util::repo_root();
    let mut failures: Vec<String> = Vec::new();

    check_links(&root, &mut failures)?;
    check_spec_subsections(&root, &mut failures)?;
    let commands = check_xtask_commands(&root, &mut failures)?;
    println!("doc-check: commands — {commands} `cargo xtask` citations resolved");
    match crate::freeze::collect_action_pins(&root) {
        Ok(pins) => println!(
            "doc-check: actions — {} workflow uses: pins are commit SHAs",
            pins.len()
        ),
        Err(error) => failures.push(error),
    }
    let agents = check_agents_budget(&root, &mut failures)?;
    println!("doc-check: routing — AGENTS.md is {agents} lines, budget 80");
    let cited = check_code_citations(&root, &mut failures)?;
    println!("doc-check: citations — {cited} source/workflow lines carry no retired R09x");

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

// --------------------------------------------------- 2. spec subsections

fn check_spec_subsections(root: &Path, failures: &mut Vec<String>) -> Result<(), String> {
    let mut spec_files = Vec::new();
    collect_markdown(&root.join("docs/spec"), &mut spec_files)?;
    spec_files.sort();

    let mut defined: BTreeMap<String, String> = BTreeMap::new();
    for file in &spec_files {
        let text = util::read_text(file)?;
        let shown = rel_path(root, file);
        let mut in_fence = false;
        for (idx, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence {
                continue;
            }
            if let Some(id) = heading_subsection(line) {
                let loc = format!("{shown}:{}", idx + 1);
                if let Some(first) = defined.get(&id) {
                    failures.push(format!(
                        "{loc}: duplicate spec subsection §{id} (already defined at {first})"
                    ));
                } else {
                    defined.insert(id, loc);
                }
            }
        }
    }

    let mut checked_docs = Vec::new();
    collect_markdown(&root.join("docs"), &mut checked_docs)?;
    for name in ["AGENTS.md", "README.md"] {
        let path = root.join(name);
        if path.is_file() {
            checked_docs.push(path);
        }
    }
    checked_docs.sort();

    let mut checked = 0usize;
    for file in &checked_docs {
        let text = util::read_text(file)?;
        let shown = rel_path(root, file);
        let mut in_fence = false;
        for (idx, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence {
                continue;
            }
            for sub in cited_subsections(line) {
                checked += 1;
                if !defined.contains_key(&sub) {
                    failures.push(format!(
                        "{shown}:{}: §{sub} does not match any heading in docs/spec/",
                        idx + 1
                    ));
                }
            }
        }
    }

    println!(
        "doc-check: spec — {checked} §N.M cross-references across {} docs resolved ({} headings \
         indexed)",
        checked_docs.len(),
        defined.len()
    );
    Ok(())
}

fn heading_subsection(line: &str) -> Option<String> {
    let rest = line
        .strip_prefix("#### ")
        .or_else(|| line.strip_prefix("### "))
        .or_else(|| line.strip_prefix("## "))?
        .trim_start();
    let token = rest
        .split_whitespace()
        .next()?
        .trim_end_matches([':', '：', '.']);
    is_subsection_id(token).then(|| token.to_string())
}

fn is_subsection_id(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() {
        return false;
    }
    let core = if bytes.last().is_some_and(u8::is_ascii_lowercase) {
        &token[..token.len() - 1]
    } else {
        token
    };
    let mut count = 0usize;
    for seg in core.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count >= 2
}

fn cited_subsections(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(at) = rest.find('§') {
        let after = &rest[at + '§'.len_utf8()..];
        let bytes = after.as_bytes();
        let mut end = 0usize;
        while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
            end += 1;
        }
        let mut token = after[..end].trim_end_matches('.');
        if !token.is_empty()
            && end < bytes.len()
            && bytes[end].is_ascii_lowercase()
            && after[..end].ends_with(|c: char| c.is_ascii_digit())
            && !bytes.get(end + 1).is_some_and(u8::is_ascii_alphanumeric)
        {
            end += 1;
            token = &after[..end];
        }
        if is_subsection_id(token) {
            out.push(token.to_string());
        }
        rest = &after[end.min(after.len())..];
    }
    out
}

// -------------------------------------------------- 3. xtask command refs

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
        let text = util::read_text(source)?;
        let shown = rel_path(root, source);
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
    if crate::TASKS.contains(&name) {
        return None;
    }
    if !crate::RETIRED_TASKS.contains(&name) {
        return Some("is not a task");
    }
    (file != "CHANGELOG.md").then_some("was retired; only CHANGELOG.md may still name it")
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

// -------------------------------------------------- 4. AGENTS.md & R09x

fn check_agents_budget(root: &Path, failures: &mut Vec<String>) -> Result<usize, String> {
    const LIMIT: usize = 80;
    let lines = util::read_text(&root.join("AGENTS.md"))?.lines().count();
    if lines > LIMIT {
        failures.push(format!(
            "AGENTS.md: {lines} lines exceeds the {LIMIT}-line budget; move details into docs/"
        ));
    }
    Ok(lines)
}

fn check_code_citations(root: &Path, failures: &mut Vec<String>) -> Result<usize, String> {
    let mut checked = 0usize;
    for dir in ["crates", "module", "xtask", "tools", ".github/workflows"] {
        let mut files = Vec::new();
        collect_source(&root.join(dir), &mut files)?;
        for file in files {
            let shown = rel_path(root, &file);
            if shown == "xtask/src/doc_check.rs" {
                continue;
            }
            let text = util::read_text(&file)?;
            for (idx, line) in text.lines().enumerate() {
                checked += 1;
                if has_retired_r09x(line) {
                    failures.push(format!(
                        "{shown}:{}: cites retired R09x identifier; cite the § section instead",
                        idx + 1
                    ));
                }
            }
        }
    }
    Ok(checked)
}

fn has_retired_r09x(line: &str) -> bool {
    let mut rest = line;
    while let Some(at) = rest.find("R09") {
        let bytes = &rest.as_bytes()[at..];
        if bytes.len() > 4 && bytes[4] == b'-' {
            return true;
        }
        rest = &rest[at + 3..];
    }
    false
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
    for name in [
        "AGENTS.md",
        "README.md",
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

fn collect_source(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries {
        let path = entry
            .map_err(|e| format!("read {}: {e}", dir.display()))?
            .path();
        if path.is_dir() {
            if path
                .file_name()
                .is_some_and(|n| n == "target" || n == "results")
            {
                continue;
            }
            collect_source(&path, out)?;
        } else if path.extension().is_some_and(|e| {
            matches!(
                e.to_str(),
                Some("rs" | "c" | "h" | "sh" | "json" | "toml" | "md" | "prop" | "yml" | "yaml")
            )
        }) {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subsection_headings_and_citations_extract() {
        assert_eq!(
            heading_subsection("### 10.4.1 Rules for rtnetlink"),
            Some("10.4.1".into())
        );
        assert_eq!(heading_subsection("## How strong is each claim"), None);
        assert_eq!(heading_subsection("# Part 1: Identity"), None);
        assert_eq!(
            cited_subsections("§8.9.2 depends on §2.2.1 and §14.1, not §8."),
            ["8.9.2", "2.2.1", "14.1"]
        );
    }

    #[test]
    fn retired_r09x_scan_checks_every_occurrence() {
        assert!(has_retired_r09x("// see R091-15"));
        assert!(has_retired_r09x("// no R09x here, actually R091-05"));
        assert!(!has_retired_r09x("// R09x is retired; cite §15.1"));
    }

    #[test]
    fn retired_tasks_are_only_allowed_in_changelog() {
        assert_eq!(
            task_citation_problem("docs/guide/dev-setup.md", "package"),
            None
        );
        assert_eq!(task_citation_problem("CHANGELOG.md", "abi-check"), None);
        assert!(task_citation_problem("docs/spec/blueprint.md", "abi-check").is_some());
        assert!(task_citation_problem(".github/workflows/verify.yml", "fidelity").is_some());
        assert_eq!(
            task_citation_problem("CHANGELOG.md", "no-such-task"),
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
