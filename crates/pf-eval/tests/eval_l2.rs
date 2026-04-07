use pf_cwe::CweSearch;
use pf_cwe::embedded_catalog;

/// L2: Search by keyword finds the right CWEs
#[test]
fn eval_l2_keyword_search_injection() {
    let catalog = embedded_catalog();
    let search = CweSearch::new(&catalog);
    let results = search.by_keyword("injection");
    let ids: Vec<&str> = results.iter().map(|e| e.id.as_str()).collect();
    assert!(
        ids.contains(&"CWE-89"),
        "SQL Injection should match 'injection'"
    );
    assert!(
        ids.contains(&"CWE-94"),
        "Code Injection should match 'injection'"
    );
}

/// L2: Search by keyword finds credential-related CWEs
#[test]
fn eval_l2_keyword_search_credential() {
    let catalog = embedded_catalog();
    let search = CweSearch::new(&catalog);
    let results = search.by_keyword("credential");
    let ids: Vec<&str> = results.iter().map(|e| e.id.as_str()).collect();
    assert!(
        ids.contains(&"CWE-522") || ids.contains(&"CWE-798"),
        "Credential-related CWEs should match: found {:?}",
        ids
    );
}

/// L2: Search by keyword finds log-related CWEs
#[test]
fn eval_l2_keyword_search_log() {
    let catalog = embedded_catalog();
    let search = CweSearch::new(&catalog);
    let results = search.by_keyword("log");
    let ids: Vec<&str> = results.iter().map(|e| e.id.as_str()).collect();
    assert!(
        ids.contains(&"CWE-532"),
        "CWE-532 should match 'log': found {:?}",
        ids
    );
}

/// L2: Search by keyword finds privilege-related CWEs
#[test]
fn eval_l2_keyword_search_privilege() {
    let catalog = embedded_catalog();
    let search = CweSearch::new(&catalog);
    let results = search.by_keyword("privilege");
    let ids: Vec<&str> = results.iter().map(|e| e.id.as_str()).collect();
    assert!(
        ids.contains(&"CWE-269"),
        "CWE-269 should match 'privilege': found {:?}",
        ids
    );
}

/// L2: Severity search finds high/critical CWEs
#[test]
fn eval_l2_severity_search() {
    let catalog = embedded_catalog();
    let search = CweSearch::new(&catalog);
    let critical = search.by_severity("Critical");
    assert!(!critical.is_empty(), "Should have Critical severity CWEs");
    // All returned should have Critical severity
    for entry in &critical {
        assert_eq!(
            entry.severity.as_deref(),
            Some("Critical"),
            "{} has wrong severity",
            entry.id
        );
    }
}

/// L2: Search for related CWEs finds connections
#[test]
fn eval_l2_related_cwe_search() {
    let catalog = embedded_catalog();
    let search = CweSearch::new(&catalog);
    let related = search.by_related("CWE-532");
    // CWE-532 is related to CWE-200 (info exposure)
    let ids: Vec<&str> = related.iter().map(|e| e.id.as_str()).collect();
    assert!(
        !ids.is_empty(),
        "CWE-532 should have related entries in the catalog"
    );
}

/// L2: Catalog categories group CWEs correctly
#[test]
fn eval_l2_cwe_categories() {
    let catalog = embedded_catalog();
    let categories = catalog.categories();
    assert!(!categories.is_empty(), "Should have at least one category");
}
