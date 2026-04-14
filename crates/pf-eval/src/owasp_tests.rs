use super::*;

#[test]
fn test_all_categories_have_cwe() {
    for cat in OwaspCategory::all() {
        assert!(
            cat.cwe_id().starts_with("CWE-"),
            "category {:?} missing CWE",
            cat
        );
    }
}

#[test]
fn test_ground_truth_totals() {
    let gt = ground_truth();
    assert_eq!(gt.version, "1.2");
    assert_eq!(gt.total_cases, 2740);
    assert_eq!(gt.category_counts.len(), 11);
}

#[test]
fn test_coverage_analysis() {
    let cov = analyze_coverage();
    assert_eq!(cov.total_categories, 11);
    assert_eq!(
        cov.covered_categories,
        11,
        "Expected full OWASP coverage. Missing: {:?}",
        cov.details
            .iter()
            .filter(|d| !d.deployable)
            .map(|d| &d.cwe_id)
            .collect::<Vec<_>>()
    );
    assert!((cov.coverage_pct - 100.0).abs() < f64::EPSILON);
}

#[test]
fn test_resolve_query_cwe_id() {
    assert_eq!(resolve_query("CWE-89").unwrap().cwe_id(), "CWE-89");
}

#[test]
fn test_resolve_query_number() {
    assert_eq!(resolve_query("89").unwrap().cwe_id(), "CWE-89");
}

#[test]
fn test_resolve_query_name() {
    assert_eq!(resolve_query("SQL injection").unwrap().cwe_id(), "CWE-89");
    assert_eq!(resolve_query("path traversal").unwrap().cwe_id(), "CWE-22");
}

#[test]
fn test_resolve_query_unknown() {
    assert!(resolve_query("CWE-999").is_none());
    assert!(resolve_query("foobar").is_none());
}

#[test]
fn test_from_cwe_roundtrip() {
    for cat in OwaspCategory::all() {
        let cwe = cat.cwe_id();
        let roundtrip = OwaspCategory::from_cwe(cwe).unwrap();
        assert_eq!(roundtrip.cwe_id(), cwe);
    }
}

#[test]
fn test_category_stats_serialization() {
    let gt = ground_truth();
    let json = serde_json::to_string(&gt).unwrap();
    let parsed: OwaspGroundTruth = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.total_cases, gt.total_cases);
}

#[test]
fn test_generate_template_sql_injection() {
    let cat = OwaspCategory::SqlInjection;
    let entry = generate_owasp_template(&cat).unwrap();
    assert!(entry.cwe_ids.contains(&"CWE-89".to_string()));
    assert!(!entry.template.main_tf.is_empty());
}

#[test]
fn test_generate_template_all_categories() {
    for cat in OwaspCategory::all() {
        let result = generate_owasp_template(&cat);
        assert!(
            result.is_ok(),
            "Failed to generate template for {:?} ({}): {}",
            cat,
            cat.cwe_id(),
            result.unwrap_err()
        );
    }
}
