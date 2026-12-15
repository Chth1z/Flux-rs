//! `cargo xtask doc-check` — the mechanical documentation checks of
//! `docs/authoring.md` AUTH-7.3.
//!
//! Each one has caught a real defect before it was automated, which is why it
//! exists:
//!
//! 1. The chapter map in `docs/index.md` points at files that exist and that
//!    really carry the `# 第 N 部分` / `# Part N:` heading (the map once
//!    pointed at files that had been moved out).
//! 2. Every relative markdown link resolves.
//! 3. Every identifier cited anywhere resolves (`ENG-N`, `GOV-N`, `AUTH-N`,
//!    top-level `§N`), retired `PHIL-0`–`PHIL-14` citations stay confined to
//!    frozen history and the `docs/index.md` mapping table, no meta document
//!    outside the blueprint claims a `§` number, every `§N.M` subsection cited
//!    in active documents resolves to a real heading, and active specification
//!    prose does not cite retired subsections.
//! 4. Decision registries (`DN`, `CN`), `cargo xtask` task citations,
//!    workflow action pins, the `AGENTS.md` line budget, and the ban on
//!    retired `R09x` and `PHIL-N` identifiers across code and workflows all
//!    hold.

use crate::util;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub fn run() -> Result<(), String> {
    let root = util::repo_root();
    let mut failures: Vec<String> = Vec::new();

    let map = check_chapter_map(&root, &mut failures)?;
    check_links(&root, &mut failures)?;
    check_identifiers(&root, &map, &mut failures)?;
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
    println!(
        "doc-check: citations — {cited} source/workflow lines carry no retired R09x or PHIL-N \
         identifier"
    );

    if failures.is_empty() {
        Ok(())
    } else {
        for failure in &failures {
            eprintln!("doc-check: {failure}");
        }
        Err(format!("{} documentation defect(s)", failures.len()))
    }
}

// --------------------------------------------------------- 1. chapter map

/// Parse the `## 章节编号 → 文件` table in `docs/index.md` and verify each
/// row: the file exists and carries a level-1 `# 第 N 部分：<title>` heading
/// for that part number. The 内容 column is a description, not the heading
/// text, so the mechanical anchor is the globally stable part number
/// (AUTH-1.1), not a string comparison against prose.
fn check_chapter_map(
    root: &Path,
    failures: &mut Vec<String>,
) -> Result<BTreeMap<u32, PathBuf>, String> {
    let readme_path = root.join("docs/index.md");
    let readme = util::read_text(&readme_path)?;

    let mut rows: Vec<(u32, String, usize)> = Vec::new();
    let mut in_table_section = false;
    for (idx, line) in readme.lines().enumerate() {
        if line.starts_with("## ") {
            in_table_section = line.trim().ends_with("章节编号 → 文件");
            continue;
        }
        if !in_table_section || !line.starts_with('|') {
            continue;
        }
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        // ["", "§0", "内容", "`file`", ""] — skip the header and ruler rows.
        if cells.len() < 5 {
            continue;
        }
        let Some(number) = cells[1].strip_prefix('§') else {
            continue;
        };
        let Ok(number) = number.trim().parse::<u32>() else {
            failures.push(format!(
                "docs/index.md:{}: chapter row `{}` has an unparsable part number",
                idx + 1,
                cells[1]
            ));
            continue;
        };
        rows.push((number, cells[3].trim_matches('`').to_string(), idx + 1));
    }

    if rows.is_empty() {
        failures.push("docs/index.md: chapter map table not found".into());
        return Ok(BTreeMap::new());
    }

    // Numbering must be dense: every part number exactly once, no gaps.
    for pair in rows.windows(2) {
        let (prev, next) = (&pair[0], &pair[1]);
        if next.0 != prev.0 + 1 {
            failures.push(format!(
                "docs/index.md:{}: chapter map jumps from §{} to §{}",
                next.2, prev.0, next.0
            ));
        }
    }

    let mut file_cache: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut part_files: BTreeMap<u32, PathBuf> = BTreeMap::new();
    let mut checked = 0usize;
    for (number, file, line) in &rows {
        let path = root.join("docs").join(file);
        if !path.is_file() {
            failures.push(format!(
                "docs/index.md:{line}: §{number} maps to `{file}`, which does not exist"
            ));
            continue;
        }
        part_files.insert(*number, path.clone());
        let text = match file_cache.entry(path.clone()) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => e.insert(util::read_text(&path)?),
        };
        if heading_for_part(text, *number) {
            checked += 1;
        } else {
            failures.push(format!(
                "docs/index.md:{line}: §{number} maps to `{file}`, but that file has no \
                 `# 第 {number} 部分：…` or `# Part {number}: …` heading"
            ));
        }
    }
    println!(
        "doc-check: chapter map — {} rows (§{}–§{}), {checked} headings verified",
        rows.len(),
        rows.first().map(|r| r.0).unwrap_or(0),
        rows.last().map(|r| r.0).unwrap_or(0),
    );
    Ok(part_files)
}

// ---------------------------------------------------- 2. identifier registry

/// Every live prefix registered in `docs/index.md`, and the document that
/// defines its headings.
const NAMESPACES: [(&str, &str); 3] = [
    ("ENG", "docs/engineering.md"),
    ("GOV", "docs/governance.md"),
    ("AUTH", "docs/authoring.md"),
];

/// Meta documents outside the blueprint that must never claim a `§` heading.
const NO_SECTION_SIGN_DOCS: [&str; 4] = [
    "docs/philosophy.md",
    "docs/engineering.md",
    "docs/governance.md",
    "docs/authoring.md",
];

/// Highest frozen `PHIL-N` identifier retired when `docs/philosophy.md` and
/// `docs/engineering.md` separated (`docs/index.md`).
const RETIRED_PHIL_MAX: u32 = 14;

/// Properties the identifier system promises and cannot enforce by hand:
///
/// 1. every `PREFIX-N` cited anywhere resolves to a heading that exists;
/// 2. no document outside the blueprint namespace claims a `§` number;
/// 3. every `§N.M` subsection cited in active documents resolves to an actual
///    heading, and active specification prose does not cite retired subsections.
fn check_identifiers(
    root: &Path,
    parts: &BTreeMap<u32, PathBuf>,
    failures: &mut Vec<String>,
) -> Result<(), String> {
    // Which identifiers actually exist, per namespace.
    let mut defined: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (prefix, file) in NAMESPACES {
        let text = util::read_text(&root.join(file))?;
        let mut ids = Vec::new();
        for line in text.lines() {
            let Some(rest) = line
                .strip_prefix("## ")
                .or_else(|| line.strip_prefix("### "))
            else {
                continue;
            };
            let Some(tail) = rest.strip_prefix(prefix).and_then(|t| t.strip_prefix('-')) else {
                continue;
            };
            let id: String = tail
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if !id.is_empty() {
                ids.push(id);
            }
        }
        if ids.is_empty() {
            failures.push(format!("{file}: defines no {prefix}-N headings at all"));
        }
        defined.insert(prefix, ids);
    }

    let subsections = collect_subsections(root, parts, failures)?;
    let files = collect_checked_markdown(root)?;

    // A meta document must not use the section sign for its own sections.
    for file in NO_SECTION_SIGN_DOCS {
        let path = root.join(file);
        let text = util::read_text(&path)?;
        for (idx, line) in text.lines().enumerate() {
            if line.starts_with("## ") || line.starts_with("### ") {
                if let Some(rest) = line.trim_start_matches('#').trim_start().strip_prefix('§') {
                    failures.push(format!(
                        "{file}:{}: heading claims §{} — the section sign belongs to the \
                         blueprint alone (index.md)",
                        idx + 1,
                        rest.split_whitespace().next().unwrap_or("?")
                    ));
                }
            }
        }
    }

    // Every cited identifier must resolve.
    let mut checked = 0usize;
    let mut active_subsections_checked = 0usize;
    for file in &files {
        let text = util::read_text(file)?;
        let shown = file
            .strip_prefix(root)
            .unwrap_or(file)
            .display()
            .to_string()
            .replace('\\', "/");
        let check_subs = is_active_doc(&shown);
        let is_spec = shown.starts_with("docs/spec/");
        let mut in_fence = false;
        let mut in_r09x_table = false;
        let mut retired_depth: Option<usize> = None;

        for (idx, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("```") {
                in_fence = !in_fence;
            }
            if !in_fence && line.starts_with('#') {
                let depth = line.chars().take_while(|c| *c == '#').count();
                if depth <= 2 {
                    in_r09x_table = line.trim() == "## Where the previous revision numbers went";
                }
                let is_retired_heading =
                    heading_subsection(line).is_some_and(|(_, retired)| retired);
                retired_depth = update_retired_depth(retired_depth, depth, is_retired_heading);
            }

            for (prefix, ids) in &defined {
                for cited in cited_ids(line, prefix) {
                    checked += 1;
                    if !ids.contains(&cited) {
                        failures.push(format!(
                            "{shown}:{}: {prefix}-{cited} does not exist",
                            idx + 1
                        ));
                    }
                }
            }
            // Retired PHIL-0..14: valid only in history records and the
            // docs/index.md retired mapping table; never outside 0..=14.
            for cited in cited_ids(line, "PHIL") {
                checked += 1;
                if let Some(problem) = retired_phil_problem(&shown, &cited) {
                    failures.push(format!("{shown}:{}: PHIL-{cited} {problem}", idx + 1));
                }
            }
            // Blueprint parts: top-level part number checked everywhere.
            for cited in cited_sections(line) {
                checked += 1;
                if !parts.contains_key(&cited) {
                    failures.push(format!(
                        "{shown}:{}: §{cited} is not a registered part (index.md)",
                        idx + 1
                    ));
                }
            }
            // Active docs: every §N.M subsection must exist, and active spec
            // prose (outside the retired-revision table and retired stubs)
            // must not cite retired subsections.
            if check_subs && !in_fence {
                for sub in cited_subsections(line) {
                    active_subsections_checked += 1;
                    match subsections.get(&sub) {
                        None => failures.push(format!(
                            "{shown}:{}: §{sub} does not match any subsection heading",
                            idx + 1
                        )),
                        Some(true) if is_spec && !in_r09x_table && retired_depth.is_none() => {
                            failures.push(format!(
                                "{shown}:{}: §{sub} is a retired subsection; cite the active \
                                 section or remove the reference",
                                idx + 1
                            ));
                        }
                        Some(_) => {}
                    }
                }
            }
        }
    }
    check_decision_status(root, failures)?;

    println!(
        "doc-check: identifiers — {} namespaces registered, {checked} references resolved, \
         {active_subsections_checked} active §N.M subsections verified ({} indexed)",
        defined.len() + 1,
        subsections.len(),
    );
    Ok(())
}

/// Validate a citation to the retired `PHIL-0`–`PHIL-14` namespace.
fn retired_phil_problem(repo_rel: &str, id: &str) -> Option<&'static str> {
    let valid_frozen = id.parse::<u32>().is_ok_and(|n| n <= RETIRED_PHIL_MAX);
    if !valid_frozen {
        return Some("never existed (frozen PHIL range is 0..=14)");
    }
    if is_active_doc(repo_rel) && repo_rel != "docs/index.md" {
        return Some("was retired; cite ENG-N or docs/philosophy.md (index.md)");
    }
    None
}

/// Active documents where every `§N.M` citation must resolve to a real
/// subsection heading. Append-only history records (`docs/history/`),
/// `CHANGELOG.md`, `THIRD_PARTY_NOTICES.md`, and `tools/` notes are excluded
/// because they preserve historical references from retired data planes.
fn is_active_doc(repo_rel: &str) -> bool {
    if matches!(repo_rel, "AGENTS.md" | "README.md") {
        return true;
    }
    repo_rel.starts_with("docs/") && !repo_rel.starts_with("docs/history/")
}

/// Track whether we are inside a retired section without letting a nested
/// retired child heading shrink the outer retired scope.
fn update_retired_depth(
    current: Option<usize>,
    heading_depth: usize,
    is_retired_heading: bool,
) -> Option<usize> {
    let exited = match current {
        Some(d) if heading_depth <= d => None,
        other => other,
    };
    if exited.is_none() && is_retired_heading {
        Some(heading_depth)
    } else {
        exited
    }
}

/// Index every `§N.M…` subsection heading across all mapped chapter files plus
/// archived Phase 0–8 plan (`docs/history/phase0-8-plan.md`), recording whether
/// the heading marks the subsection as retired and rejecting duplicate IDs
/// (GOV-6.2).
fn collect_subsections(
    root: &Path,
    parts: &BTreeMap<u32, PathBuf>,
    failures: &mut Vec<String>,
) -> Result<BTreeMap<String, bool>, String> {
    let mut sources: BTreeSet<PathBuf> = parts.values().cloned().collect();
    let archived_plan = root.join("docs/history/phase0-8-plan.md");
    if archived_plan.is_file() {
        sources.insert(archived_plan);
    }

    let mut index: BTreeMap<String, (bool, String)> = BTreeMap::new();
    for path in sources {
        let text = util::read_text(&path)?;
        let shown = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .display()
            .to_string()
            .replace('\\', "/");
        let mut in_fence = false;
        for (idx, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence {
                continue;
            }
            if let Some((id, retired)) = heading_subsection(line) {
                let loc = format!("{shown}:{}", idx + 1);
                if let Some((_, first_loc)) = index.get(&id) {
                    failures.push(format!(
                        "{loc}: duplicate subsection §{id} (already defined at {first_loc}; \
                         governance.md GOV-6.2)"
                    ));
                } else {
                    index.insert(id, (retired, loc));
                }
            }
        }
    }
    Ok(index
        .into_iter()
        .map(|(id, (retired, _))| (id, retired))
        .collect())
}

/// Parse a markdown heading `## 8.5 Retired: ...` or `### 10.4.1 Rules` into
/// `(subsection_id, is_retired)`.
fn heading_subsection(line: &str) -> Option<(String, bool)> {
    let rest = line
        .strip_prefix("#### ")
        .or_else(|| line.strip_prefix("### "))
        .or_else(|| line.strip_prefix("## "))?;
    let rest = rest.trim_start();
    let mut parts = rest.splitn(2, char::is_whitespace);
    let token = parts.next()?.trim_end_matches([':', '：', '.']);
    if !is_subsection_id(token) {
        return None;
    }
    let title = parts.next().unwrap_or("").trim_start();
    let retired = title.starts_with("Retired")
        || title.starts_with("retired")
        || title.starts_with("已废弃")
        || title.starts_with("已退役");
    Some((token.to_string(), retired))
}

/// True for `N.M`, `N.M.K`, or `N.M.Ka` (such as `1.6.3a`).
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
    let mut segments = core.split('.');
    let mut count = 0usize;
    for seg in &mut segments {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count >= 2
}

/// Every `§N.M…` subsection citation in one line (skipping bare part citations
/// like `§8` and placeholders like `§17.x`).
fn cited_subsections(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(at) = rest.find('§') {
        let after = &rest[at + '§'.len_utf8()..];
        let mut end = 0usize;
        let bytes = after.as_bytes();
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

/// Each decision namespace: its prefix, the document that defines it, and the
/// heading of that document's status registry.
const DECISION_REGISTRIES: [(&str, &str, &str); 2] = [
    ("D", "docs/history/review-log.md", "D 条目状态登记"),
    (
        "C",
        "docs/history/rejected-and-deferred.md",
        "C 条目状态登记",
    ),
];

/// The only statuses a decision may carry.
const DECISION_STATUSES: [&str; 4] = ["current", "superseded", "deferred", "executed"];

/// The set of decisions a document defines must equal the set its status
/// registry covers, every status must come from the fixed vocabulary, and
/// anything superseded must name what replaced it.
///
/// Without this, a decision that has been replaced reads exactly like one that
/// still binds. That is how settled questions get re-litigated: R092-03 was
/// decided, reversed, and reversed back inside one day.
///
/// Both directions of the equality matter, and an earlier version of this
/// check asserted only one. It also treated the status vocabulary as a filter
/// for deciding which rows were status rows, so a misspelled status made a row
/// invisible rather than wrong, and a single `| D1-D99 | current |` row could
/// silently claim every decision was current. The registry is now delimited by
/// its heading: inside that section every table row is a status row and must
/// parse, which leaves a typo nowhere to hide.
fn check_decision_status(root: &Path, failures: &mut Vec<String>) -> Result<(), String> {
    for (prefix, file, heading) in DECISION_REGISTRIES {
        let text = util::read_text(&root.join(file))?;
        let Some((first, last)) = registry_bounds(&text, heading) else {
            failures.push(format!("{file}: has no `{heading}` section"));
            continue;
        };

        let lines: Vec<&str> = text.lines().collect();
        let mut covered: Vec<u32> = Vec::new();

        for (offset, line) in lines[first..last].iter().enumerate() {
            let number = first + offset + 1;
            let Some(cells) = table_row(line) else {
                continue;
            };
            if cells.len() < 3 || cells[0].starts_with("---") || !cells[0].starts_with(prefix) {
                continue; // header row, alignment row, or prose
            }
            let Some(range) = parse_id_range(cells[0], prefix) else {
                failures.push(format!(
                    "{file}:{number}: `{}` is not a {prefix} identifier or range",
                    cells[0]
                ));
                continue;
            };
            let status = cells[1];
            if !DECISION_STATUSES.contains(&status) {
                failures.push(format!(
                    "{file}:{number}: `{status}` is not one of {}",
                    DECISION_STATUSES.join(" / ")
                ));
            }
            // A replacement has to be something you can look up, so require at
            // least one alphanumeric: an em dash or a stray `？` is not one.
            if status == "superseded" && !cells[2].chars().any(|c| c.is_alphanumeric()) {
                failures.push(format!(
                    "{file}:{number}: {} is superseded but names no replacement",
                    cells[0]
                ));
            }
            for id in range {
                if covered.contains(&id) {
                    failures.push(format!(
                        "{file}:{number}: {prefix}{id} appears twice in the status registry"
                    ));
                }
                covered.push(id);
            }
        }

        let defined = defined_decisions(&lines, prefix, first, last);
        for id in &defined {
            if !covered.contains(id) {
                failures.push(format!(
                    "{file}: {prefix}{id} is defined but missing from the status registry"
                ));
            }
        }
        for id in &covered {
            if !defined.contains(id) {
                failures.push(format!(
                    "{file}: the status registry covers {prefix}{id}, which is never defined"
                ));
            }
        }
    }
    Ok(())
}

/// Line range of the registry section: from its heading to the next heading of
/// the same or higher level.
fn registry_bounds(text: &str, heading: &str) -> Option<(usize, usize)> {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.starts_with('#') && l.contains(heading))?;
    let depth = lines[start].chars().take_while(|c| *c == '#').count();
    let end = lines[start + 1..]
        .iter()
        .position(|l| l.starts_with('#') && l.chars().take_while(|c| *c == '#').count() <= depth)
        .map_or(lines.len(), |offset| start + 1 + offset);
    Some((start, end))
}

/// Cells of a markdown table row, without the leading and trailing empties.
fn table_row(line: &str) -> Option<Vec<&str>> {
    let line = line.trim();
    if !line.starts_with('|') {
        return None;
    }
    Some(
        line.trim_matches('|')
            .split('|')
            .map(|c| c.trim().trim_matches('*').trim())
            .collect(),
    )
}

/// Decisions the document defines, which is to say those appearing in the first
/// cell of a table row outside the registry.
///
/// Restricting this to the first cell matters in both directions: bold text is
/// used for emphasis throughout these documents, so scanning for `**D24**`
/// anywhere invented definitions out of ordinary prose, while requiring the
/// bold markers meant an unemphasised `| D18 |` row went unseen.
fn defined_decisions(lines: &[&str], prefix: &str, skip_from: usize, skip_to: usize) -> Vec<u32> {
    let mut defined = Vec::new();
    for (number, line) in lines.iter().enumerate() {
        if (skip_from..skip_to).contains(&number) {
            continue;
        }
        let Some(cells) = table_row(line) else {
            continue;
        };
        let Some(first) = cells.first() else {
            continue;
        };
        let Some(body) = first.strip_prefix(prefix) else {
            continue;
        };
        if !body.is_empty() && body.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(id) = body.parse() {
                if !defined.contains(&id) {
                    defined.push(id);
                }
            }
        }
    }
    defined.sort_unstable();
    defined
}

/// `D7` or `D1–D6` (any dash) into the numbers it covers.
fn parse_id_range(cell: &str, prefix: &str) -> Option<Vec<u32>> {
    let cell = cell.trim_matches('*').trim();
    let body = cell.strip_prefix(prefix)?;
    let sep = ['–', '—', '-'];
    match body.split_once(|c| sep.contains(&c)) {
        None => body.parse().ok().map(|n| vec![n]),
        Some((lo, hi)) => {
            let lo: u32 = lo.trim().parse().ok()?;
            let hi: u32 = hi.trim().trim_start_matches(prefix).trim().parse().ok()?;
            (lo <= hi).then(|| (lo..=hi).collect())
        }
    }
}

/// `PREFIX-1.2` occurrences in one line, returned as `1.2`.
///
/// Requires a non-word boundary before `PREFIX` so substrings inside longer
/// identifiers (such as `FOO_ENG-1` or `MY_PHIL-1`) do not false-match.
fn cited_ids(line: &str, prefix: &str) -> Vec<String> {
    let mut out = Vec::new();
    let needle = format!("{prefix}-");
    let bytes = line.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = line[offset..].find(&needle) {
        let at = offset + rel;
        let preceded_by_word =
            at > 0 && (bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_');
        let after_start = at + needle.len();
        let after = &line[after_start..];
        let raw: String = after
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let consumed = raw.len();
        let id = raw.trim_end_matches('.').to_string();
        if !preceded_by_word && !id.is_empty() {
            out.push(id);
        }
        offset = after_start + consumed.min(after.len());
    }
    out
}

/// The top-level part number of every `§N…` in one line. `§8.5.3` yields 8.
/// Escaped forms inside `rg` examples (`§8\.5\.3`) are read the same way.
fn cited_sections(line: &str) -> Vec<u32> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(at) = rest.find('§') {
        let after = &rest[at + '§'.len_utf8()..];
        let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
        if let Ok(n) = digits.parse::<u32>() {
            out.push(n);
        }
        rest = &after[digits.len().min(after.len())..];
    }
    out
}

/// Does `text` contain a level-1 heading `# 第 <numbers> 部分：<title>` whose
/// number list (`、`-separated) contains `part` and whose title is non-empty?
/// Whether `text` carries the top-level heading for `part`, in either language.
///
/// `docs/authoring.md` AUTH-0.4 makes the contract layer English and the record
/// and plan layers Chinese, and a part heading follows its own document rather
/// than the numbering. So §23 in `spec/failures.md` reads `# Part 23, 24: …`
/// while §18 in `history/migration.md` reads `# 第 18 部分：…`, and both are
/// correct. The part *number* is the identifier and is identical either way.
fn heading_for_part(text: &str, part: u32) -> bool {
    for line in text.lines() {
        let line = line.trim_end();
        let matched = match line.strip_prefix("# 第 ") {
            Some(rest) => rest
                .split_once(" 部分")
                .filter(|(numbers, _)| covers_part(numbers, '、', part))
                .map(|(_, tail)| tail),
            None => line
                .strip_prefix("# Part ")
                .and_then(|rest| rest.split_once(':'))
                .filter(|(numbers, _)| covers_part(numbers, ',', part))
                .map(|(_, tail)| tail),
        };
        if let Some(tail) = matched {
            if !tail.trim_start_matches(['：', ':']).trim().is_empty() {
                return true;
            }
        }
    }
    false
}

/// `23, 24` or `23、24` contains `part`.
fn covers_part(numbers: &str, separator: char, part: u32) -> bool {
    numbers
        .split(separator)
        .any(|n| n.trim().parse::<u32>() == Ok(part))
}

// --------------------------------------------------------------- 3. links

/// Every `[text](target)` in `docs/**/*.md` with a relative target must
/// resolve to an existing path. External URLs and same-file anchors are out
/// of scope; fenced code blocks are skipped.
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
                        file.strip_prefix(root).unwrap_or(file).display(),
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

/// Files permitted to mention a retired `R09x` identifier, because they define
/// or exercise the identifier grammar itself.
const R09X_GRAMMAR_FILES: [&str; 1] = ["xtask/src/doc_check.rs"];

/// Code and workflows cite `§N.N`, never a version-scoped `R09x-NN`.
///
/// `../governance.md` GOV-6.2 gives the reason: a section number travels with
/// its content and survives a re-issue, while a revision number dies when its
/// layer is folded away. The 0.9.5 fold retired `R09x` entirely, so a citation
/// to one now resolves only through a mapping table — which is exactly the
/// indirection the fold removed.
fn check_code_citations(root: &Path, failures: &mut Vec<String>) -> Result<usize, String> {
    let mut checked = 0usize;
    for dir in ["crates", "module", "xtask", "tools", ".github/workflows"] {
        let mut files = Vec::new();
        collect_source(&root.join(dir), &mut files)?;
        for file in files {
            let shown = file
                .strip_prefix(root)
                .unwrap_or(&file)
                .display()
                .to_string()
                .replace('\\', "/");
            if R09X_GRAMMAR_FILES.contains(&shown.as_str()) {
                continue;
            }
            let text = util::read_text(&file)?;
            for (idx, line) in text.lines().enumerate() {
                checked += 1;
                if has_retired_r09x(line) {
                    failures.push(format!(
                        "{shown}:{}: cites a retired R09x identifier; cite the § that \
                         carries it (governance.md GOV-6.2)",
                        idx + 1
                    ));
                }
                for cited in cited_ids(line, "PHIL") {
                    failures.push(format!(
                        "{shown}:{}: cites retired PHIL-{cited}; cite ENG-N or \
                         docs/philosophy.md (index.md)",
                        idx + 1
                    ));
                }
            }
        }
    }
    Ok(checked)
}

/// True if `line` contains any retired `R09x-` citation, even after an earlier
/// non-matching `R09` token (such as `no R09x, see R091-05`).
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

/// Source, workflow and manifest files that may carry a citation.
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

/// `AGENTS.md` is loaded at the start of every session, so its length is a
/// standing cost on every turn of every session forever.
///
/// `../authoring.md` AUTH-0.5 caps it at 80 lines. That rule used to be
/// restated in a paragraph at the top of `AGENTS.md` itself, which meant
/// spending the most expensive tokens in the repository to explain that those
/// tokens are expensive — and only the rare session that edits the file could
/// use the reminder. A gate costs nothing per session and cannot be skipped by
/// an author who did not read the first paragraph.
///
/// The "routing only, no knowledge" half of AUTH-0.5 is not checkable here and
/// stays a matter of review.
fn check_agents_budget(root: &Path, failures: &mut Vec<String>) -> Result<usize, String> {
    const LIMIT: usize = 80;
    let path = root.join("AGENTS.md");
    let lines = util::read_text(&path)?.lines().count();
    if lines > LIMIT {
        failures.push(format!(
            "AGENTS.md: {lines} lines exceeds the {LIMIT}-line budget (authoring.md AUTH-0.5); \
             move knowledge into docs/ and leave a pointer"
        ));
    }
    Ok(lines)
}

/// Every `cargo xtask <sub>` named in a document or a workflow must be a task
/// that still exists.
///
/// Blueprint §15.4 rule 3 orders this check by name. It was written after an
/// audit found CI calling a task that had been deleted while documents listed
/// others that had been retired — the kind of drift that stays invisible until
/// someone copies the command.
///
/// A record is the exception: `docs/history/` is append-only and the changelog
/// describes past releases, so both may name a task in
/// [`crate::RETIRED_TASKS`]. Nothing else may, and nothing at all may name a
/// task that never existed.
fn check_xtask_commands(root: &Path, failures: &mut Vec<String>) -> Result<usize, String> {
    let mut sources = collect_checked_markdown(root)?;
    let workflows = root.join(".github/workflows");
    if workflows.is_dir() {
        let entries = std::fs::read_dir(&workflows).map_err(|e| format!("read workflows: {e}"))?;
        for entry in entries {
            let path = entry.map_err(|e| format!("read workflows: {e}"))?.path();
            if path.extension().is_some_and(|e| e == "yml" || e == "yaml") {
                sources.push(path);
            }
        }
    }

    let mut checked = 0usize;
    for source in &sources {
        let text = util::read_text(source)?;
        let shown = source
            .strip_prefix(root)
            .unwrap_or(source)
            .display()
            .to_string()
            .replace('\\', "/");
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

/// What is wrong with `file` naming the task `name`, if anything.
fn task_citation_problem(file: &str, name: &str) -> Option<&'static str> {
    if crate::TASKS.contains(&name) {
        return None;
    }
    if !crate::RETIRED_TASKS.contains(&name) {
        return Some("is not a task");
    }
    let record = file.starts_with("docs/history/") || file == "CHANGELOG.md";
    (!record).then_some("was retired; only docs/history/ and CHANGELOG.md may still name it")
}

/// Task names following `cargo xtask` on one line.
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
        if !name.is_empty() {
            found.push(name);
        }
        let Some(next) = after.get(1..) else { break };
        rest = next;
    }
    found
}

/// Every markdown file the checks apply to: all of `docs/`, plus the
/// repository-root documents and `tools/`.
///
/// The root files were outside the walk until they were found to be carrying
/// three drifted claims at once. `AGENTS.md` in particular is read at the start
/// of every session, so an unchecked stale line there is more expensive than
/// the same line buried in `docs/`.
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
    let entries = std::fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read {}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_markdown(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "md") {
            out.push(path);
        }
    }
    Ok(())
}

/// The targets of every `](target)` occurrence in one line. A ` "title"`
/// suffix is dropped.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subsection_headings_extract_and_detect_retired() {
        assert_eq!(
            heading_subsection("## 8.5 Retired: physical-interface filters"),
            Some(("8.5".into(), true))
        );
        assert_eq!(
            heading_subsection("### 1.6.3a Retired: the LPM-trie crash gate"),
            Some(("1.6.3a".into(), true))
        );
        assert_eq!(
            heading_subsection("### 10.4.1 Rules for rtnetlink"),
            Some(("10.4.1".into(), false))
        );
        assert_eq!(
            heading_subsection("## 17.13 深度体检后的结构治理路线"),
            Some(("17.13".into(), false))
        );
        assert_eq!(heading_subsection("## 17.1–17.12 历史实施计划"), None);
        assert_eq!(heading_subsection("## How strong is each claim"), None);
        assert_eq!(heading_subsection("# Part 1: Identity"), None);
    }

    #[test]
    fn subsection_citations_extract_cleanly() {
        assert_eq!(
            cited_subsections("§8.9.2 depends on §1.6.3a and §14.1, not §8 or §17.x."),
            ["8.9.2", "1.6.3a", "14.1"]
        );
        assert_eq!(
            cited_subsections("ranges like §0.6.88–§0.6.91 work"),
            ["0.6.88", "0.6.91"]
        );
        assert!(cited_subsections("top-level §8 and §27 only").is_empty());
    }

    #[test]
    fn active_doc_scope_excludes_history_records() {
        assert!(is_active_doc("docs/spec/blueprint.md"));
        assert!(is_active_doc("docs/plan/implementation.md"));
        assert!(is_active_doc("docs/guide/how-to.md"));
        assert!(is_active_doc("docs/philosophy.md"));
        assert!(is_active_doc("AGENTS.md"));
        assert!(is_active_doc("README.md"));
        assert!(!is_active_doc("docs/history/review-log.md"));
        assert!(!is_active_doc("docs/history/phase0-8-plan.md"));
        assert!(!is_active_doc("CHANGELOG.md"));
        assert!(!is_active_doc("tools/phase0/README.md"));
    }

    #[test]
    fn nested_retired_child_preserves_outer_retired_depth() {
        let depth = update_retired_depth(None, 2, true);
        assert_eq!(depth, Some(2));
        // A retired `###` inside a retired `##` must keep outer depth 2 so
        // subsequent `###` siblings remain inside the retired section.
        let depth = update_retired_depth(depth, 3, true);
        assert_eq!(depth, Some(2));
        let depth = update_retired_depth(depth, 3, false);
        assert_eq!(depth, Some(2));
        // Only a heading at depth <= 2 exits the retired `##` section.
        assert_eq!(update_retired_depth(depth, 2, false), None);
    }

    #[test]
    fn retired_r09x_scan_checks_every_occurrence_on_a_line() {
        assert!(has_retired_r09x("// see R091-15"));
        assert!(has_retired_r09x("// no R09x here, actually R091-05"));
        assert!(!has_retired_r09x("// R09x is retired; cite §15.1"));
        assert!(!has_retired_r09x("// nothing retired"));
    }

    #[test]
    fn identifier_citations_extract() {
        assert_eq!(cited_ids("see ENG-1 and ENG-11", "ENG"), ["1", "11"]);
        assert_eq!(cited_ids("(GOV-1.2) and GOV-6.2.", "GOV"), ["1.2", "6.2"]);
        // A trailing full stop is punctuation, not part of the identifier.
        assert_eq!(cited_ids("per AUTH-0.", "AUTH"), ["0"]);
        assert!(cited_ids("ENGINEERING is not a citation", "ENG").is_empty());
        assert!(cited_ids("FOO_ENG-1 and CHALLENG-2 are not citations", "ENG").is_empty());
        assert!(cited_ids("MY_PHIL-1 is not a citation", "PHIL").is_empty());
        assert!(cited_ids("nothing here", "ENG").is_empty());
    }

    #[test]
    fn retired_phil_citations_are_confined_to_history_and_index() {
        assert_eq!(
            retired_phil_problem("docs/history/review-log.md", "14"),
            None
        );
        assert_eq!(retired_phil_problem("docs/index.md", "0"), None);
        assert!(retired_phil_problem("docs/spec/blueprint.md", "1").is_some());
        assert!(retired_phil_problem("docs/philosophy.md", "0").is_some());
        assert!(retired_phil_problem("docs/history/review-log.md", "15").is_some());
    }

    #[test]
    fn section_citations_yield_the_part_number() {
        assert_eq!(cited_sections("§8.5.3 depends on §14.1"), [8, 14]);
        assert_eq!(cited_sections("the escaped form §8\\.5\\.3"), [8]);
        assert_eq!(cited_sections("§0 and §27"), [0, 27]);
        assert!(cited_sections("no sections").is_empty());
        // A lone sign with no number is prose, not a citation.
        assert!(cited_sections("the § symbol").is_empty());
    }

    #[test]
    fn a_retired_task_may_be_named_by_a_record_and_by_nothing_else() {
        assert_eq!(
            task_citation_problem("docs/guide/dev-setup.md", "package"),
            None
        );
        assert_eq!(
            task_citation_problem("docs/history/handoff-batch-a.md", "abi-check"),
            None
        );
        assert_eq!(task_citation_problem("CHANGELOG.md", "btf-check"), None);
        assert!(task_citation_problem("docs/spec/blueprint.md", "abi-check").is_some());
        assert!(task_citation_problem(".github/workflows/verify.yml", "btf-check").is_some());
        // A record does not get to invent a task that never existed.
        assert_eq!(
            task_citation_problem("docs/history/review-log.md", "no-such-task"),
            Some("is not a task")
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
    fn part_headings_match() {
        assert!(heading_for_part("# 第 16 部分：Phase 0 —— 编码之前", 16));
        assert!(heading_for_part("# 第 21 部分：需要确认的事项", 21));
        assert!(!heading_for_part("# 第 21 部分：需要确认的事项", 22));
        assert!(!heading_for_part("## 第 21 部分：不是一级标题", 21));
        assert!(!heading_for_part("# 第 21 部分：", 21));
    }
}
