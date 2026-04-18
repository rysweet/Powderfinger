//! Pure data helpers for the interactive `explore` subcommand.
//!
//! Kept separate from `explore_cmd.rs` so menu/category logic can be unit
//! tested without a TTY.

use pf_cwe::{CweCatalog, CweEntry};

/// Top-level category menu items.
pub const TOP_LEVEL_MENU: &[&str] = &[
    "OWASP Top 10",
    "Cloud Misconfigurations",
    "Injection",
    "Authentication",
    "Authorization",
    "Cryptography",
    "Logging & Monitoring",
    "Data Exposure",
    "Browse by CWE number...",
    "Exit",
];

/// The canonical OWASP Top 10 CWE set this browser exposes.
pub const OWASP_TOP_10: &[&str] = &[
    "CWE-89",  // SQL Injection
    "CWE-79",  // XSS
    "CWE-532", // Log exposure
    "CWE-798", // Hardcoded credentials
    "CWE-22",  // Path traversal
    "CWE-287", // Improper authentication
    "CWE-306", // Missing authentication
    "CWE-327", // Weak cryptography
    "CWE-611", // XXE
    "CWE-918", // SSRF
];

/// Classification of a top-level menu entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuSelection {
    OwaspTop10,
    CategoryKeyword(&'static str),
    BrowseByNumber,
    Exit,
}

/// Map a top-level menu label to its selection kind.
pub fn classify_menu(label: &str) -> Option<MenuSelection> {
    match label {
        "OWASP Top 10" => Some(MenuSelection::OwaspTop10),
        "Cloud Misconfigurations" => Some(MenuSelection::CategoryKeyword("cloud")),
        "Injection" => Some(MenuSelection::CategoryKeyword("injection")),
        "Authentication" => Some(MenuSelection::CategoryKeyword("authentication")),
        "Authorization" => Some(MenuSelection::CategoryKeyword("access-control")),
        "Cryptography" => Some(MenuSelection::CategoryKeyword("crypto")),
        "Logging & Monitoring" => Some(MenuSelection::CategoryKeyword("logging")),
        "Data Exposure" => Some(MenuSelection::CategoryKeyword("info-exposure")),
        "Browse by CWE number..." => Some(MenuSelection::BrowseByNumber),
        "Exit" => Some(MenuSelection::Exit),
        _ => None,
    }
}

/// Return CWE entries whose `category`, name, or description match the given
/// keyword. Case-insensitive substring match so coarse menu buckets pick up
/// related entries even when the per-entry category field isn't populated.
pub fn cwes_for_keyword<'a>(catalog: &'a CweCatalog, keyword: &str) -> Vec<&'a CweEntry> {
    let kw = keyword.to_lowercase();
    let mut out: Vec<&CweEntry> = catalog
        .all_entries()
        .filter(|e| entry_matches_keyword(e, &kw))
        .collect();
    out.sort_by_key(|e| cwe_sort_key(&e.id));
    out
}

/// Resolve the ordered OWASP Top 10 entries. Missing IDs trigger a stderr
/// warning so a stale or incomplete catalog is visible to the operator
/// (the OWASP Top 10 is a fixed canonical set; missing entries are bugs).
pub fn owasp_top_10_entries(catalog: &CweCatalog) -> Vec<&CweEntry> {
    let mut resolved = Vec::with_capacity(OWASP_TOP_10.len());
    for id in OWASP_TOP_10 {
        match catalog.get(id) {
            Some(entry) => resolved.push(entry),
            None => eprintln!(
                "warning: OWASP Top 10 entry {id} missing from CWE catalog \
                 — catalog may be incomplete or stale"
            ),
        }
    }
    resolved
}

/// Format a list row for a CWE, marking entries without a terrain rule.
pub fn format_entry_label(entry: &CweEntry, has_rule: bool) -> String {
    if has_rule {
        format!("{} — {}", entry.id, entry.name)
    } else {
        format!("{} — {} (no terrain rule yet)", entry.id, entry.name)
    }
}

fn entry_matches_keyword(entry: &CweEntry, kw_lower: &str) -> bool {
    if let Some(cat) = &entry.category
        && cat.to_lowercase().contains(kw_lower)
    {
        return true;
    }
    entry.name.to_lowercase().contains(kw_lower)
        || entry.description.to_lowercase().contains(kw_lower)
}

fn cwe_sort_key(id: &str) -> u32 {
    id.strip_prefix("CWE-")
        .and_then(|n| n.parse().ok())
        .unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_cwe::embedded_catalog;

    #[test]
    fn classify_known_labels() {
        assert_eq!(
            classify_menu("OWASP Top 10"),
            Some(MenuSelection::OwaspTop10)
        );
        assert_eq!(classify_menu("Exit"), Some(MenuSelection::Exit));
        assert_eq!(
            classify_menu("Injection"),
            Some(MenuSelection::CategoryKeyword("injection"))
        );
        assert_eq!(classify_menu("not a label"), None);
    }

    #[test]
    fn top_level_menu_all_classify() {
        for label in TOP_LEVEL_MENU {
            assert!(classify_menu(label).is_some(), "missing: {label}");
        }
    }

    #[test]
    fn owasp_top_10_resolves() {
        let cat = embedded_catalog();
        let entries = owasp_top_10_entries(cat);
        assert!(entries.len() >= 8, "expected most OWASP Top 10 present");
    }

    #[test]
    fn injection_keyword_hits_known_cwes() {
        let cat = embedded_catalog();
        let hits = cwes_for_keyword(cat, "injection");
        assert!(hits.iter().any(|e| e.id == "CWE-89"));
    }

    #[test]
    fn format_entry_label_marks_missing_rule() {
        let entry = CweEntry::new("CWE-1", "test", "desc");
        let marked = format_entry_label(&entry, false);
        assert!(marked.contains("no terrain rule yet"));
        let plain = format_entry_label(&entry, true);
        assert!(!plain.contains("no terrain rule"));
    }

    #[test]
    fn sort_key_orders_numerically() {
        let mut ids = ["CWE-100", "CWE-9", "CWE-79"];
        ids.sort_by_key(|id| cwe_sort_key(id));
        assert_eq!(ids, ["CWE-9", "CWE-79", "CWE-100"]);
    }
}
