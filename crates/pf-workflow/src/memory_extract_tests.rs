//! Tests for memory learning extraction.

use super::*;
use pf_agent::context::Finding;
use pf_types::weakness::Severity;

fn make_finding(cwe: &str, resource_type: &str, severity: Severity, confidence: f64) -> Finding {
    Finding {
        id: uuid::Uuid::new_v4().to_string(),
        cwe_id: cwe.into(),
        title: format!("Finding for {cwe}"),
        description: format!("Detected on {resource_type}"),
        severity,
        resource_id: format!(
            "/subscriptions/s1/resourceGroups/rg/providers/{resource_type}/res1"
        ),
        resource_type: resource_type.into(),
        evidence: "Config analysis".into(),
        remediation: Some("Fix it".into()),
        confidence,
        agent_name: "test-agent".into(),
    }
}

// ---------------------------------------------------------------------------
// extract_learnings — basic
// ---------------------------------------------------------------------------

#[test]
fn test_extract_learnings_empty_findings() {
    let result = extract_learnings("t1", &[]);
    assert!(result.is_empty());
}

#[test]
fn test_extract_learnings_empty_tenant() {
    let findings = vec![make_finding(
        "CWE-89",
        "Microsoft.Sql/servers",
        Severity::High,
        0.9,
    )];
    let result = extract_learnings("", &findings);
    assert!(result.is_empty());
}

#[test]
fn test_extract_learnings_single_finding_no_recurring() {
    let findings = vec![make_finding(
        "CWE-89",
        "Microsoft.Sql/servers",
        Severity::High,
        0.9,
    )];
    let result = extract_learnings("t1", &findings);
    // Single finding → severity pattern (High) but no recurring CWE
    assert!(
        !result.iter().any(|e| e.content.contains("Recurring")),
        "single finding should not produce recurring learning"
    );
}

// ---------------------------------------------------------------------------
// Recurring CWEs
// ---------------------------------------------------------------------------

#[test]
fn test_recurring_cwe_detected() {
    let findings = vec![
        make_finding("CWE-89", "Microsoft.Sql/servers", Severity::High, 0.9),
        make_finding(
            "CWE-89",
            "Microsoft.Sql/managedInstances",
            Severity::Medium,
            0.8,
        ),
    ];
    let result = extract_learnings("t1", &findings);
    let recurring: Vec<_> = result
        .iter()
        .filter(|e| e.content.contains("Recurring"))
        .collect();
    assert_eq!(recurring.len(), 1);
    assert_eq!(recurring[0].cwe_id, "CWE-89");
    assert_eq!(recurring[0].category, MemoryCategory::AgentLearning);
    assert!(recurring[0].confidence > 0.0);
}

#[test]
fn test_recurring_cwe_same_resource_type_still_counts() {
    let findings = vec![
        make_finding(
            "CWE-284",
            "Microsoft.Storage/storageAccounts",
            Severity::High,
            0.9,
        ),
        make_finding(
            "CWE-284",
            "Microsoft.Storage/storageAccounts",
            Severity::High,
            0.8,
        ),
    ];
    let result = extract_learnings("t1", &findings);
    assert!(
        result.iter().any(|e| e.content.contains("Recurring")),
        "two findings with same CWE should trigger recurring"
    );
}

#[test]
fn test_recurring_confidence_increases_with_count() {
    let findings = vec![
        make_finding("CWE-89", "Microsoft.Sql/servers", Severity::High, 0.9),
        make_finding(
            "CWE-89",
            "Microsoft.Sql/managedInstances",
            Severity::High,
            0.8,
        ),
        make_finding(
            "CWE-89",
            "Microsoft.DBforPostgreSQL/servers",
            Severity::High,
            0.7,
        ),
    ];
    let result = extract_learnings("t1", &findings);
    let recurring: Vec<_> = result
        .iter()
        .filter(|e| e.content.contains("Recurring"))
        .collect();
    assert_eq!(recurring.len(), 1);
    // 3 occurrences → confidence ≈ 0.67
    assert!(
        recurring[0].confidence > 0.6,
        "got {}",
        recurring[0].confidence
    );
}

// ---------------------------------------------------------------------------
// Severity patterns
// ---------------------------------------------------------------------------

#[test]
fn test_severity_pattern_for_high_sev_resource() {
    let findings = vec![
        make_finding(
            "CWE-89",
            "Microsoft.Sql/servers",
            Severity::Critical,
            0.95,
        ),
        make_finding("CWE-284", "Microsoft.Sql/servers", Severity::High, 0.85),
    ];
    let result = extract_learnings("t1", &findings);
    let patterns: Vec<_> = result
        .iter()
        .filter(|e| e.content.contains("High-severity pattern"))
        .collect();
    assert_eq!(patterns.len(), 1);
    assert!(patterns[0].content.contains("Microsoft.Sql/servers"));
    assert_eq!(patterns[0].resource_type, "Microsoft.Sql/servers");
    // Both are Critical/High → confidence = 1.0
    assert!((patterns[0].confidence - 1.0).abs() < f64::EPSILON);
}

#[test]
fn test_no_severity_pattern_for_low_only() {
    let findings = vec![
        make_finding("CWE-89", "Microsoft.Sql/servers", Severity::Low, 0.9),
        make_finding("CWE-284", "Microsoft.Sql/servers", Severity::Medium, 0.8),
    ];
    let result = extract_learnings("t1", &findings);
    assert!(
        !result
            .iter()
            .any(|e| e.content.contains("High-severity pattern")),
        "Low/Medium only should not produce high-severity pattern"
    );
}

#[test]
fn test_severity_pattern_partial_ratio() {
    let findings = vec![
        make_finding(
            "CWE-89",
            "Microsoft.Sql/servers",
            Severity::Critical,
            0.95,
        ),
        make_finding("CWE-284", "Microsoft.Sql/servers", Severity::Low, 0.5),
    ];
    let result = extract_learnings("t1", &findings);
    let patterns: Vec<_> = result
        .iter()
        .filter(|e| e.content.contains("High-severity pattern"))
        .collect();
    assert_eq!(patterns.len(), 1);
    // 1 of 2 high-sev → confidence = 0.5
    assert!((patterns[0].confidence - 0.5).abs() < f64::EPSILON);
}

// ---------------------------------------------------------------------------
// False-positive indicators
// ---------------------------------------------------------------------------

#[test]
fn test_false_positive_indicator_for_low_confidence() {
    let findings = vec![make_finding(
        "CWE-79",
        "Microsoft.Web/sites",
        Severity::Medium,
        0.2,
    )];
    let result = extract_learnings("t1", &findings);
    let fps: Vec<_> = result
        .iter()
        .filter(|e| e.category == MemoryCategory::FalsePositive)
        .collect();
    assert_eq!(fps.len(), 1);
    assert_eq!(fps[0].cwe_id, "CWE-79");
    assert!(fps[0].content.contains("Low-confidence"));
    // FP confidence = 1.0 - 0.2 = 0.8
    assert!((fps[0].confidence - 0.8).abs() < f64::EPSILON);
}

#[test]
fn test_no_false_positive_for_high_confidence() {
    let findings = vec![make_finding(
        "CWE-89",
        "Microsoft.Sql/servers",
        Severity::High,
        0.9,
    )];
    let result = extract_learnings("t1", &findings);
    assert!(
        !result
            .iter()
            .any(|e| e.category == MemoryCategory::FalsePositive),
        "high-confidence finding should not produce FP indicator"
    );
}

#[test]
fn test_false_positive_at_threshold_boundary() {
    let findings = vec![make_finding(
        "CWE-79",
        "Microsoft.Web/sites",
        Severity::Medium,
        0.4,
    )];
    let result = extract_learnings("t1", &findings);
    let fps: Vec<_> = result
        .iter()
        .filter(|e| e.category == MemoryCategory::FalsePositive)
        .collect();
    assert_eq!(fps.len(), 1, "confidence=0.4 is at threshold, should be FP");
}

// ---------------------------------------------------------------------------
// All entries have correct tenant_id
// ---------------------------------------------------------------------------

#[test]
fn test_all_entries_have_correct_tenant() {
    let findings = vec![
        make_finding("CWE-89", "Microsoft.Sql/servers", Severity::High, 0.9),
        make_finding(
            "CWE-89",
            "Microsoft.Sql/managedInstances",
            Severity::High,
            0.8,
        ),
        make_finding("CWE-79", "Microsoft.Web/sites", Severity::Low, 0.3),
    ];
    let result = extract_learnings("tenant-xyz", &findings);
    assert!(!result.is_empty());
    for entry in &result {
        assert_eq!(entry.tenant_id, "tenant-xyz");
    }
}

// ---------------------------------------------------------------------------
// confidence_from_count
// ---------------------------------------------------------------------------

#[test]
fn test_confidence_from_count_values() {
    assert!((confidence_from_count(2) - 0.5).abs() < f64::EPSILON);
    assert!((confidence_from_count(5) - 0.8).abs() < f64::EPSILON);
    assert!((confidence_from_count(10) - 0.9).abs() < f64::EPSILON);
}
