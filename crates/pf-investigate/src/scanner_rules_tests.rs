use super::*;

#[test]
fn test_rule_count() {
    let rules = default_rules();
    assert!(
        rules.len() >= 200,
        "expected 200+ rules, got {}",
        rules.len()
    );
}

#[test]
fn test_all_rules_have_remediation() {
    for rule in &default_rules() {
        assert!(
            rule.remediation.is_some(),
            "Rule {} ({}) missing remediation",
            rule.cwe_id,
            rule.title
        );
    }
}

#[test]
fn test_unique_cwe_coverage() {
    let rules = default_rules();
    let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
    assert!(
        cwe_ids.len() >= 220,
        "expected 220+ unique CWEs, got {}",
        cwe_ids.len()
    );
}

#[test]
fn test_all_patterns_non_empty() {
    for rule in &default_rules() {
        assert!(
            !rule.resource_type_patterns.is_empty(),
            "Rule {} has empty patterns",
            rule.title
        );
    }
}

#[test]
fn test_no_duplicate_titles() {
    let rules = default_rules();
    let mut seen = std::collections::HashSet::new();
    for rule in &rules {
        assert!(
            seen.insert(rule.title),
            "Duplicate rule title: {}",
            rule.title
        );
    }
}

#[test]
fn test_cwe_ids_valid_format() {
    for rule in &default_rules() {
        assert!(
            rule.cwe_id.starts_with("CWE-"),
            "Missing CWE- prefix: {}",
            rule.cwe_id
        );
        let num = &rule.cwe_id[4..];
        assert!(
            num.chars().all(|c| c.is_ascii_digit()) && !num.is_empty(),
            "Invalid CWE ID: {}",
            rule.cwe_id
        );
    }
}
