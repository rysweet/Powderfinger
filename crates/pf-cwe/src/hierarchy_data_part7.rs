//! Hierarchy data part 7 — expansion from cwe-catalog.json.

use std::collections::HashMap;

pub(crate) fn hierarchy_map_part7() -> HashMap<&'static str, (Option<&'static str>, &'static str)> {
    let mut m = HashMap::with_capacity(2);
    m.insert("CWE-1431", (Some("CWE-200"), "Base"));
    m.insert("CWE-1434", (Some("CWE-440"), "Base"));
    m
}
