//! Embedded CWE catalog — pre-populated with entries critical for
//! cloud / Azure security killchains. The catalog is parsed once from
//! the const JSON in `embedded_data` and cached via `LazyLock`.

use std::sync::LazyLock;

use crate::catalog::CweCatalog;
use crate::embedded_data;
use crate::embedded_data_2;
use crate::embedded_data_3;
use crate::embedded_data_4;
use crate::embedded_data_5;
use crate::embedded_data_6;
use crate::embedded_data_7;
use crate::embedded_data_8;
use crate::embedded_data_9;
use crate::embedded_data_10;
use crate::embedded_data_11;
use crate::embedded_data_12;
use crate::hierarchy;

/// Global, lazily-initialized embedded catalog with hierarchy enrichment.
/// The expect() calls are acceptable here because the JSON is compile-time
/// embedded data. If it's malformed, that's a build bug caught by tests.
static EMBEDDED: LazyLock<CweCatalog> = LazyLock::new(|| {
    try_init_catalog().expect("embedded CWE JSON must be valid — this is a build bug")
});

/// Fallible initialization of the embedded catalog.
/// Loads all embedded JSON data and enriches with hierarchy/category/Azure mappings.
pub fn try_init_catalog() -> Result<CweCatalog, serde_json::Error> {
    let mut catalog = CweCatalog::load_from_json(embedded_data::EMBEDDED_CWE_JSON_1)?;
    catalog.merge_json(embedded_data_2::EMBEDDED_CWE_JSON_2)?;
    catalog.merge_json(embedded_data_3::EMBEDDED_CWE_JSON_3)?;
    catalog.merge_json(embedded_data_4::EMBEDDED_CWE_JSON_4)?;
    catalog.merge_json(embedded_data_5::EMBEDDED_CWE_JSON_5)?;
    catalog.merge_json(embedded_data_6::EMBEDDED_CWE_JSON_6)?;
    catalog.merge_json(embedded_data_7::EMBEDDED_CWE_JSON_7)?;
    catalog.merge_json(embedded_data_8::EMBEDDED_CWE_JSON_8)?;
    catalog.merge_json(embedded_data_9::EMBEDDED_CWE_JSON_9)?;
    catalog.merge_json(embedded_data_10::EMBEDDED_CWE_JSON_10)?;
    catalog.merge_json(embedded_data_11::EMBEDDED_CWE_JSON_11)?;
    catalog.merge_json(embedded_data_12::EMBEDDED_CWE_JSON_12)?;
    hierarchy::enrich_catalog(&mut catalog);
    Ok(catalog)
}

/// Returns a reference to the embedded CWE catalog.
///
/// The catalog is parsed once on first access and cached for the
/// lifetime of the process.
pub fn embedded_catalog() -> &'static CweCatalog {
    &EMBEDDED
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search::CweSearch;

    #[test]
    fn test_embedded_catalog_has_all_entries() {
        let catalog = embedded_catalog();
        assert_eq!(
            catalog.len(),
            959,
            "expected exactly 959 entries, got {}",
            catalog.len()
        );
    }

    #[test]
    fn test_embedded_catalog_has_minimum_entries() {
        let catalog = embedded_catalog();
        assert!(
            catalog.len() >= 150,
            "expected at least 150 entries, got {}",
            catalog.len()
        );
    }

    #[test]
    fn test_required_cwes_present() {
        let catalog = embedded_catalog();
        let required = [
            "CWE-532", "CWE-522", "CWE-269", "CWE-94", "CWE-79", "CWE-89", "CWE-200", "CWE-284",
            "CWE-287", "CWE-306", "CWE-311", "CWE-326", "CWE-352", "CWE-434", "CWE-502", "CWE-611",
            "CWE-732", "CWE-798", "CWE-862", "CWE-918", "CWE-1021", "CWE-1236", "CWE-266",
            "CWE-285", "CWE-639", "CWE-863",
        ];
        for id in &required {
            assert!(catalog.get(id).is_some(), "missing required CWE: {id}");
        }
    }

    #[test]
    fn test_entries_have_all_fields_populated() {
        let catalog = embedded_catalog();
        // All 959 entries must have core fields; enrichment arrays are optional
        // for the 710 expansion entries from the catalog.
        let enriched_count = catalog
            .all_ids()
            .iter()
            .filter(|id| {
                let e = catalog.get(id).unwrap();
                !e.related_cwes.is_empty()
                    && !e.capec_ids.is_empty()
                    && !e.mitre_techniques.is_empty()
                    && !e.detection_methods.is_empty()
                    && !e.mitigations.is_empty()
            })
            .count();
        assert!(
            enriched_count >= 249,
            "at least 249 entries should be fully enriched, got {enriched_count}"
        );
        // All entries must have id, name, description, severity
        for id in catalog.all_ids() {
            let e = catalog.get(id).unwrap();
            assert!(!e.id.is_empty(), "{} missing id", e.id);
            assert!(!e.name.is_empty(), "{} missing name", e.id);
            assert!(!e.description.is_empty(), "{} missing description", e.id);
            assert!(e.severity.is_some(), "{} missing severity", e.id);
        }
    }

    #[test]
    fn test_search_by_severity() {
        let catalog = embedded_catalog();
        let search = CweSearch::new(catalog);
        let critical = search.by_severity("Critical");
        assert!(
            critical.len() >= 5,
            "expected at least 5 critical CWEs, got {}",
            critical.len()
        );
        for entry in &critical {
            assert_eq!(entry.severity.as_deref(), Some("Critical"));
        }
    }

    #[test]
    fn test_search_by_related() {
        let catalog = embedded_catalog();
        let search = CweSearch::new(catalog);
        let related = search.by_related("CWE-287");
        // CWE-287 lists CWE-306, CWE-290, CWE-384 as related, and
        // other entries may list CWE-287 in their related_cwes too.
        assert!(
            !related.is_empty(),
            "expected at least one CWE related to CWE-287"
        );
    }

    #[test]
    fn test_categories_cover_all_entries() {
        let catalog = embedded_catalog();
        let cats = catalog.categories();
        let total: usize = cats.values().map(|v| v.len()).sum();
        assert_eq!(
            total,
            catalog.len(),
            "categories must cover every catalog entry"
        );
    }

    #[test]
    fn test_keyword_search_on_embedded() {
        let catalog = embedded_catalog();
        let search = CweSearch::new(catalog);
        let results = search.by_keyword("injection");
        assert!(
            results.len() >= 2,
            "expected at least 2 injection-related CWEs"
        );
    }

    #[test]
    fn test_specific_entry_data_accuracy() {
        let catalog = embedded_catalog();

        let xss = catalog.get("CWE-79").unwrap();
        assert_eq!(xss.name, "Cross-site Scripting (XSS)");
        assert_eq!(xss.severity.as_deref(), Some("High"));
        assert!(xss.capec_ids.contains(&"CAPEC-86".to_string()));

        let sqli = catalog.get("CWE-89").unwrap();
        assert_eq!(sqli.severity.as_deref(), Some("Critical"));
        assert!(sqli.mitre_techniques.contains(&"T1190".to_string()));

        let ssrf = catalog.get("CWE-918").unwrap();
        assert!(ssrf.name.contains("SSRF"));
    }
}
