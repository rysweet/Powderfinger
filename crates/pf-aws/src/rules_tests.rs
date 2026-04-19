use super::*;

#[test]
fn default_rules_has_10_rules() {
    let rules = default_rules();
    assert_eq!(rules.len(), 10, "expected exactly 10 AWS rules");
}

#[test]
fn all_rules_have_cwe_ids() {
    for rule in default_rules() {
        assert!(
            rule.cwe_id.starts_with("CWE-"),
            "rule '{}' has bad cwe_id: {}",
            rule.title,
            rule.cwe_id
        );
    }
}

#[test]
fn all_rules_have_titles() {
    for rule in default_rules() {
        assert!(
            !rule.title.is_empty(),
            "rule {} has empty title",
            rule.cwe_id
        );
    }
}

#[test]
fn all_rules_have_descriptions() {
    for rule in default_rules() {
        assert!(
            !rule.description.is_empty(),
            "rule {} has empty description",
            rule.cwe_id
        );
    }
}

#[test]
fn all_rules_have_remediation() {
    for rule in default_rules() {
        assert!(
            rule.remediation.is_some(),
            "rule {} has no remediation",
            rule.cwe_id
        );
    }
}

#[test]
fn all_rules_have_resource_patterns() {
    for rule in default_rules() {
        assert!(
            !rule.resource_type_patterns.is_empty(),
            "rule {} has no resource type patterns",
            rule.cwe_id
        );
    }
}

#[test]
fn rule_debug_format() {
    let rules = default_rules();
    let dbg = format!("{:?}", rules[0]);
    assert!(dbg.contains("ScanRule"));
    assert!(dbg.contains("CWE-"));
}
