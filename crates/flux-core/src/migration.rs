//! Pure, install-only configuration migration (blueprint §13.2.3, Decision 4A).
//!
//! Preparation never performs I/O. It migrates BOTH:
//! * legacy pre-0.9.5 `[subscription]` / `[nodes] list` / `legacy_app_default`
//!   files directly into the single unified `flux.toml`, and
//! * rc.7/0.9.5 dual-file setups (`flux.toml` + `advanced.toml`) by folding
//!   `advanced.toml`'s `[nodes.fetch]`, `[nodes.refine]`, `[nodes.groups]`, and
//!   `[log]` tables cleanly into `flux.toml` and marking `advanced.toml` for
//!   backup-and-retirement.

use toml_edit::{DocumentMut, Item, Table};

/// Document prepared for atomic publication into `config/flux.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedMigration {
    /// New unified `flux.toml` bytes.
    pub main: Vec<u8>,
    /// Whether a legacy `advanced.toml` was present and should be backed up
    /// and removed once `flux.toml` is published.
    pub retire_advanced: bool,
}

/// A field-specific preparation error. Values are deliberately not included:
/// source URLs and node URIs may contain credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationError(pub String);

impl std::fmt::Display for MigrationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MigrationError {}

fn parse(bytes: &[u8], name: &str) -> Result<DocumentMut, MigrationError> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| MigrationError(format!("{name}: invalid UTF-8")))?;
    text.parse()
        .map_err(|_| MigrationError(format!("{name}: invalid TOML")))
}

fn table<'a>(
    parent: &'a mut Table,
    key: &str,
    path: &str,
) -> Result<&'a mut Table, MigrationError> {
    if !parent.contains_key(key) {
        parent.insert(key, Item::Table(Table::new()));
    }
    if parent[key].as_inline_table().is_some() {
        let Item::Value(toml_edit::Value::InlineTable(inline)) = parent.remove(key).unwrap() else {
            unreachable!();
        };
        parent.insert(key, Item::Table(inline.into_table()));
    }
    parent[key]
        .as_table_mut()
        .ok_or_else(|| MigrationError(format!("{path}: expected a table")))
}

fn semantic(item: &Item) -> Result<toml::Value, MigrationError> {
    let mut doc = DocumentMut::new();
    doc.insert("value", item.clone());
    let value: toml::Value = toml::from_str(&doc.to_string())
        .map_err(|_| MigrationError("cannot compare migrated value".into()))?;
    Ok(value["value"].clone())
}

fn merge(dest: &mut Table, key: &str, value: Item, path: &str) -> Result<(), MigrationError> {
    if let Some(existing) = dest.get(key) {
        if semantic(existing)? != semantic(&value)? {
            return Err(MigrationError(format!(
                "{path}: conflicting explicit values"
            )));
        }
    } else {
        dest.insert(key, value);
    }
    Ok(())
}

fn merge_table_entries(
    dest: &mut Table,
    src: &dyn toml_edit::TableLike,
    prefix: &str,
) -> Result<(), MigrationError> {
    for (key, value) in src.iter() {
        merge(dest, key, value.clone(), &format!("{prefix}.{key}"))?;
    }
    Ok(())
}

/// Prepare a structural migration into the single unified `flux.toml`,
/// returning `None` for already-current single-file configs.
///
/// Explicit destination values are reused only when equal, permitting retries
/// after an interrupted upgrade. Callers must validate the resulting `main`
/// bytes against `FluxConfig::parse_with_list_files` before publishing.
pub fn prepare(
    main: &[u8],
    advanced: Option<&[u8]>,
    legacy_app_default: bool,
) -> Result<Option<PreparedMigration>, MigrationError> {
    let mut main_doc = parse(main, "flux.toml")?;
    let has_completion_marker = main_doc
        .get("nodes")
        .and_then(Item::as_table_like)
        .is_some_and(|table| table.contains_key("sources"));
    let legacy = (legacy_app_default && !has_completion_marker)
        || main_doc.contains_key("subscription")
        || main_doc
            .get("nodes")
            .and_then(Item::as_table_like)
            .is_some_and(|t| t.contains_key("list"));

    let retire_advanced = advanced.is_some();
    if !legacy && !retire_advanced {
        return Ok(None);
    }

    if legacy {
        let old_subscription = main_doc.remove("subscription");
        let mut subscription = match old_subscription {
            None => Table::new(),
            Some(Item::Table(t)) => t,
            Some(Item::Value(toml_edit::Value::InlineTable(t))) => t.into_table(),
            Some(_) => return Err(MigrationError("subscription: expected a table".into())),
        };
        let nodes = table(main_doc.as_table_mut(), "nodes", "nodes")?;
        let mut sources = match nodes.remove("list") {
            None => toml_edit::Array::new(),
            Some(Item::Value(toml_edit::Value::Array(a))) => a,
            Some(_) => return Err(MigrationError("nodes.list: expected an array".into())),
        };
        if sources.iter().any(|v| v.as_str().is_none()) {
            return Err(MigrationError("nodes.list: expected strings".into()));
        }
        if let Some(url) = subscription.remove("url") {
            let url = url
                .as_str()
                .ok_or_else(|| MigrationError("subscription.url: expected a string".into()))?;
            if !url.is_empty() && !sources.iter().any(|v| v.as_str() == Some(url)) {
                sources.push(url);
            }
        }
        merge(
            nodes,
            "sources",
            Item::Value(sources.into()),
            "nodes.sources",
        )?;

        for (section, keys) in [
            ("fetch", &["interval", "timeout", "retries"][..]),
            (
                "refine",
                &["exclude_pattern", "rename", "strip_emoji", "max_tag_length"][..],
            ),
        ] {
            for key in keys {
                if let Some(value) = subscription.remove(key) {
                    let nodes = table(main_doc.as_table_mut(), "nodes", "nodes")?;
                    let dest = table(nodes, section, &format!("nodes.{section}"))?;
                    merge(dest, key, value, &format!("nodes.{section}.{key}"))?;
                }
            }
        }
        if let Some(refine) = subscription.remove("refine") {
            let refine = refine
                .as_table_like()
                .ok_or_else(|| MigrationError("subscription.refine: expected a table".into()))?;
            let nodes = table(main_doc.as_table_mut(), "nodes", "nodes")?;
            let dest = table(nodes, "refine", "nodes.refine")?;
            merge_table_entries(dest, refine, "nodes.refine")?;
        }
        if let Some((key, _)) = subscription.iter().next() {
            return Err(MigrationError(format!(
                "subscription.{key}: unsupported legacy field"
            )));
        }
        let apps = table(main_doc.as_table_mut(), "apps", "apps")?;
        if !apps.contains_key("mode") {
            apps.insert("mode", toml_edit::value("whitelist"));
        }
    }

    if let Some(adv_bytes) = advanced {
        let adv_doc = parse(adv_bytes, "advanced.toml")?;
        for (top_key, top_item) in adv_doc.iter() {
            match top_key {
                "nodes" => {
                    let src_nodes = top_item
                        .as_table_like()
                        .ok_or_else(|| MigrationError("advanced.nodes: expected a table".into()))?;
                    for (sub_key, sub_item) in src_nodes.iter() {
                        if !matches!(sub_key, "fetch" | "refine" | "groups") {
                            return Err(MigrationError(format!(
                                "advanced.nodes.{sub_key}: unsupported field"
                            )));
                        }
                        let src_sub = sub_item.as_table_like().ok_or_else(|| {
                            MigrationError(format!("advanced.nodes.{sub_key}: expected a table"))
                        })?;
                        let dest_nodes = table(main_doc.as_table_mut(), "nodes", "nodes")?;
                        let dest_sub = table(dest_nodes, sub_key, &format!("nodes.{sub_key}"))?;
                        merge_table_entries(dest_sub, src_sub, &format!("nodes.{sub_key}"))?;
                    }
                }
                "log" => {
                    let src_log = top_item
                        .as_table_like()
                        .ok_or_else(|| MigrationError("advanced.log: expected a table".into()))?;
                    let dest_log = table(main_doc.as_table_mut(), "log", "log")?;
                    merge_table_entries(dest_log, src_log, "log")?;
                }
                other => {
                    return Err(MigrationError(format!(
                        "advanced.{other}: unsupported field"
                    )));
                }
            }
        }
    }

    Ok(Some(PreparedMigration {
        main: main_doc.to_string().into_bytes(),
        retire_advanced,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prepare(
        main: &[u8],
        advanced: Option<&[u8]>,
    ) -> Result<Option<PreparedMigration>, MigrationError> {
        super::prepare(main, advanced, false)
    }

    fn value(bytes: &[u8]) -> toml::Value {
        toml::from_str(std::str::from_utf8(bytes).unwrap()).unwrap()
    }

    #[test]
    fn current_single_file_configuration_is_byte_exact_noop() {
        for main in [
            b"# current\n[nodes]\nsources = []\n".as_slice(),
            b"# explicitly empty\n",
        ] {
            assert_eq!(prepare(main, None).unwrap(), None);
        }
    }

    #[test]
    fn folds_legacy_advanced_toml_into_flux_toml_and_marks_retire() {
        let main = b"# current\n[apps]\nmode = 'blacklist'\n[nodes]\nsources = []\n";
        let advanced = b"# rc.7 advanced\n[nodes.fetch]\ninterval = 3600\n[nodes.groups]\nEU = 'DE|NL'\n[log]\nretain = 3\n";
        let output = prepare(main, Some(advanced)).unwrap().unwrap();
        assert!(output.retire_advanced);
        let merged = value(&output.main);
        assert_eq!(
            merged["nodes"]["fetch"]["interval"].as_integer(),
            Some(3600)
        );
        assert_eq!(merged["nodes"]["groups"]["EU"].as_str(), Some("DE|NL"));
        assert_eq!(merged["log"]["retain"].as_integer(), Some(3));
        // Retrying after partial publish is idempotent.
        let retry = prepare(&output.main, Some(advanced)).unwrap().unwrap();
        assert_eq!(retry, output);
        // Once advanced.toml is retired, no further migration occurs.
        assert_eq!(prepare(&output.main, None).unwrap(), None);
    }

    #[test]
    fn moves_legacy_subscription_directly_into_single_flux_toml() {
        let main = b"# user heading\n[apps]\nlist = ['org.example'] # retain\n[nodes]\nlist = ['@nodes.txt']\n[subscription]\nurl = 'https://example.invalid/sub'\ninterval = 0 # manual\nstrip_emoji = false\n[subscription.refine]\nmax_tag_length = 64\n";
        let output = prepare(main, None).unwrap().unwrap();
        assert!(!output.retire_advanced);
        let m = value(&output.main);
        assert_eq!(m["apps"]["mode"].as_str(), Some("whitelist"));
        assert_eq!(m["nodes"]["sources"].as_array().unwrap().len(), 2);
        assert_eq!(m["nodes"]["fetch"]["interval"].as_integer(), Some(0));
        assert_eq!(m["nodes"]["refine"]["strip_emoji"].as_bool(), Some(false));
        assert_eq!(
            m["nodes"]["refine"]["max_tag_length"].as_integer(),
            Some(64)
        );
        assert!(String::from_utf8_lossy(&output.main).contains("# retain"));
        assert!(String::from_utf8_lossy(&output.main).contains("# user heading"));
        assert_eq!(prepare(&output.main, None).unwrap(), None);
    }

    #[test]
    fn conflicts_reject_entire_preparation() {
        let main = b"[subscription]\ninterval = 20\n";
        let advanced = b"[nodes.fetch]\ninterval = 10\n";
        assert!(prepare(main, Some(advanced))
            .unwrap_err()
            .0
            .contains("nodes.fetch.interval"));
        assert!(prepare(b"[nodes]\nlist = ['@a']\nsources = ['@b']\n", None)
            .unwrap_err()
            .0
            .contains("nodes.sources"));
        assert!(prepare(
            b"[subscription]\nstrip_emoji = true\n[subscription.refine]\nstrip_emoji = false\n",
            None
        )
        .unwrap_err()
        .0
        .contains("nodes.refine.strip_emoji"));
        assert!(
            prepare(b"[log]\nretain = 1\n", Some(b"[log]\nretain = 3\n"))
                .unwrap_err()
                .0
                .contains("log.retain")
        );
    }

    #[test]
    fn inline_tables_and_ordered_rename_rules_migrate() {
        let main = b"apps = { list = [] }\nnodes = { list = ['@nodes.txt'] }\nsubscription = { refine = { rename = [{ match = 'first', replace = 'second' }, { match = 'second', replace = 'third' }] } }\n";
        let output = prepare(main, None).unwrap().unwrap();
        let merged = value(&output.main);
        let rules = merged["nodes"]["refine"]["rename"].as_array().unwrap();
        assert_eq!(rules[0]["match"].as_str(), Some("first"));
        assert_eq!(rules[1]["match"].as_str(), Some("second"));
        assert_eq!(prepare(&output.main, None).unwrap(), None);
    }

    #[test]
    fn legacy_unknown_fields_and_wrong_shapes_are_not_discarded() {
        for main in [
            b"[subscription]\nunknown = 1\n".as_slice(),
            b"subscription = 1\n",
            b"[nodes]\nlist = [1]\n",
            b"[subscription]\nurl = false\n",
        ] {
            assert!(prepare(main, None).is_err());
        }
        assert!(prepare(b"", Some(b"[unknown]\nx = 1\n")).is_err());
    }

    #[test]
    fn installation_provenance_preserves_unmarked_legacy_app_default_once() {
        for main in [b"# legacy empty\n".as_slice(), b"[apps]\nlist=[]\n"] {
            assert_eq!(super::prepare(main, None, false).unwrap(), None);
            let output = super::prepare(main, None, true).unwrap().unwrap();
            let parsed = value(&output.main);
            assert_eq!(parsed["apps"]["mode"].as_str(), Some("whitelist"));
            assert!(parsed["nodes"]["sources"].as_array().unwrap().is_empty());
            assert_eq!(super::prepare(&output.main, None, true).unwrap(), None);
        }
        let current = b"# completed schema\n[nodes]\nsources=[]\n";
        assert_eq!(super::prepare(current, None, true).unwrap(), None);
    }
}
