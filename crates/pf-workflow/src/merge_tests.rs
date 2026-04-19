//! Tests for enhanced merge module.

use super::*;
use pf_agent::result::{AgentFinding, AgentResult};
use pf_types::weakness::Severity;

fn make_result(agent: &str, findings: Vec<(&str, &str, f64)>) -> AgentResult {
    let mut r = AgentResult::empty(agent, "gpt-4o");
    for (cwe, resource, conf) in findings {
        r.findings.push(AgentFinding {
            cwe_id: cwe.into(),
            title: format!("{cwe} finding"),
            description: "test".into(),
            severity: Severity::Medium,
            resource_id: resource.into(),
            resource_type: "test".into(),
            evidence: format!("{agent} found {cwe}"),
            remediation: None,
            confidence: conf,
        });
    }
    r
}

fn make_result_with_severity(
    agent: &str,
    cwe: &str,
    resource: &str,
    conf: f64,
    sev: Severity,
) -> AgentResult {
    let mut r = AgentResult::empty(agent, "gpt-4o");
    r.findings.push(AgentFinding {
        cwe_id: cwe.into(),
        title: format!("{cwe} finding"),
        description: "test".into(),
        severity: sev,
        resource_id: resource.into(),
        resource_type: "test".into(),
        evidence: format!("{agent} evidence"),
        remediation: None,
        confidence: conf,
    });
    r
}

#[test]
fn test_merge_empty_results() {
    let results: Vec<AgentResult> = vec![];
    let merged = merge_findings(&results);
    assert!(merged.is_empty());
}

#[test]
fn test_merge_single_result_no_findings() {
    let results = vec![AgentResult::empty("agent-a", "gpt-4o")];
    let merged = merge_findings(&results);
    assert!(merged.is_empty());
}

#[test]
fn test_merge_keeps_highest_confidence() {
    let config = MergeConfig {
        enable_fuzzy_dedup: false,
        ..Default::default()
    };
    let results = vec![
        make_result("a", vec![("CWE-89", "r1", 0.5)]),
        make_result("b", vec![("CWE-89", "r1", 0.9)]),
        make_result("c", vec![("CWE-89", "r1", 0.7)]),
    ];
    let merged = merge_findings_with_consensus(&results, &config);
    assert_eq!(merged.len(), 1);
    // 0.9 base + 0.05 * 2 agents = 1.0
    assert!(merged[0].consensus_confidence >= 0.9);
    assert_eq!(merged[0].consensus_count, 3);
}

#[test]
fn test_consensus_boost() {
    let config = MergeConfig {
        consensus_boost_per_agent: 0.05,
        max_consensus_boost: 0.2,
        enable_fuzzy_dedup: false,
    };
    let results = vec![
        make_result("a", vec![("CWE-89", "r1", 0.8)]),
        make_result("b", vec![("CWE-89", "r1", 0.7)]),
    ];
    let merged = merge_findings_with_consensus(&results, &config);
    assert_eq!(merged.len(), 1);
    // 0.8 base + 0.05 * 1 extra agent = 0.85
    assert!((merged[0].consensus_confidence - 0.85).abs() < 0.01);
    assert_eq!(merged[0].contributing_agents.len(), 2);
}

#[test]
fn test_consensus_boost_capped() {
    let config = MergeConfig {
        consensus_boost_per_agent: 0.1,
        max_consensus_boost: 0.15,
        enable_fuzzy_dedup: false,
    };
    let results = vec![
        make_result("a", vec![("CWE-89", "r1", 0.7)]),
        make_result("b", vec![("CWE-89", "r1", 0.6)]),
        make_result("c", vec![("CWE-89", "r1", 0.5)]),
        make_result("d", vec![("CWE-89", "r1", 0.4)]),
    ];
    let merged = merge_findings_with_consensus(&results, &config);
    // 0.7 + min(0.1*3, 0.15) = 0.85
    assert!((merged[0].consensus_confidence - 0.85).abs() < 0.01);
}

#[test]
fn test_evidence_aggregation() {
    let config = MergeConfig {
        enable_fuzzy_dedup: false,
        ..Default::default()
    };
    let results = vec![
        make_result("scanner", vec![("CWE-89", "r1", 0.8)]),
        make_result("analyst", vec![("CWE-89", "r1", 0.7)]),
    ];
    let merged = merge_findings_with_consensus(&results, &config);
    assert_eq!(merged[0].aggregated_evidence.len(), 2);
    assert!(
        merged[0].aggregated_evidence[0].contains("[scanner]")
            || merged[0].aggregated_evidence[0].contains("[analyst]")
    );
}

#[test]
fn test_fuzzy_dedup_cwe_family() {
    let config = MergeConfig {
        enable_fuzzy_dedup: true,
        ..Default::default()
    };
    // CWE-89 and CWE-78 are both injection family
    let results = vec![
        make_result("a", vec![("CWE-89", "r1", 0.8)]),
        make_result("b", vec![("CWE-78", "r1", 0.7)]),
    ];
    let merged = merge_findings_with_consensus(&results, &config);
    assert_eq!(merged.len(), 1); // Grouped into injection family
    assert_eq!(merged[0].consensus_count, 2);
}

#[test]
fn test_fuzzy_dedup_different_families() {
    let config = MergeConfig {
        enable_fuzzy_dedup: true,
        ..Default::default()
    };
    // CWE-89 (injection) vs CWE-284 (access) — different families
    let results = vec![
        make_result("a", vec![("CWE-89", "r1", 0.8)]),
        make_result("b", vec![("CWE-284", "r1", 0.7)]),
    ];
    let merged = merge_findings_with_consensus(&results, &config);
    assert_eq!(merged.len(), 2); // Different families
}

#[test]
fn test_severity_escalation() {
    let results = vec![
        make_result_with_severity("a", "CWE-89", "r1", 0.8, Severity::Medium),
        make_result_with_severity("b", "CWE-89", "r1", 0.7, Severity::Critical),
    ];
    let config = MergeConfig {
        enable_fuzzy_dedup: false,
        ..Default::default()
    };
    let merged = merge_findings_with_consensus(&results, &config);
    assert_eq!(merged[0].finding.severity, Severity::Critical);
}

#[test]
fn test_normalize_cwe_families() {
    assert_eq!(normalize_cwe("CWE-89"), "CWE-INJECTION");
    assert_eq!(normalize_cwe("CWE-78"), "CWE-INJECTION");
    assert_eq!(normalize_cwe("CWE-284"), "CWE-ACCESS");
    assert_eq!(normalize_cwe("CWE-311"), "CWE-CRYPTO");
    assert_eq!(normalize_cwe("CWE-200"), "CWE-DISCLOSURE");
    assert_eq!(normalize_cwe("CWE-999"), "CWE-999"); // Unmapped stays exact
}

#[test]
fn test_normalize_resource_grouping() {
    let full = "/subscriptions/abc/resourceGroups/rg1/providers/Microsoft.Compute/vms/myvm";
    let grouped = normalize_resource(full);
    // Groups by subscription + resource group (first 5 path segments)
    assert_eq!(grouped, "/subscriptions/abc/resourceGroups/rg1");
}

#[test]
fn test_backward_compat_merge_findings() {
    let results = vec![
        make_result("a", vec![("CWE-89", "r1", 0.8)]),
        make_result("b", vec![("CWE-79", "r2", 0.7)]),
    ];
    let merged = merge_findings(&results);
    assert!(!merged.is_empty());
    // Returns plain Finding vec
    assert!(merged[0].confidence >= merged.last().unwrap().confidence);
}

#[test]
fn test_consensus_count_function() {
    let results = vec![
        make_result("a", vec![("CWE-89", "r1", 0.9)]),
        make_result("b", vec![("CWE-89", "r1", 0.8)]),
        make_result("c", vec![("CWE-79", "r2", 0.7)]),
    ];
    assert_eq!(consensus_count(&results, "CWE-89", "r1"), 2);
    assert_eq!(consensus_count(&results, "CWE-79", "r2"), 1);
    assert_eq!(consensus_count(&results, "CWE-99", "r1"), 0);
}

#[test]
fn test_sorted_by_consensus_confidence() {
    let config = MergeConfig {
        enable_fuzzy_dedup: false,
        ..Default::default()
    };
    let results = vec![make_result(
        "a",
        vec![("CWE-89", "r1", 0.5), ("CWE-79", "r2", 0.9)],
    )];
    let merged = merge_findings_with_consensus(&results, &config);
    assert!(merged[0].consensus_confidence >= merged.last().unwrap().consensus_confidence);
}

#[test]
fn test_nan_confidence_defaults_to_zero() {
    let config = MergeConfig::default();
    let results = vec![make_result("a", vec![("CWE-89", "r1", f64::NAN)])];
    let merged = merge_findings_with_consensus(&results, &config);
    assert_eq!(merged.len(), 1);
    assert!(merged[0].consensus_confidence.is_finite());
    assert!(merged[0].consensus_confidence >= 0.0);
    assert!(merged[0].consensus_confidence <= 1.0);
}

#[test]
fn test_inf_confidence_defaults_to_zero() {
    let config = MergeConfig::default();
    let results = vec![make_result("a", vec![("CWE-89", "r1", f64::INFINITY)])];
    let merged = merge_findings_with_consensus(&results, &config);
    assert_eq!(merged.len(), 1);
    assert!(merged[0].consensus_confidence.is_finite());
    assert!(merged[0].consensus_confidence >= 0.0);
    assert!(merged[0].consensus_confidence <= 1.0);
}

#[test]
fn test_neg_inf_confidence_defaults_to_zero() {
    let config = MergeConfig::default();
    let results = vec![make_result("a", vec![("CWE-89", "r1", f64::NEG_INFINITY)])];
    let merged = merge_findings_with_consensus(&results, &config);
    assert_eq!(merged.len(), 1);
    assert!(merged[0].consensus_confidence.is_finite());
    assert!(merged[0].consensus_confidence >= 0.0);
}

#[test]
fn test_merged_finding_has_attack_techniques() {
    let config = MergeConfig {
        enable_fuzzy_dedup: false,
        ..Default::default()
    };
    let results = vec![make_result("a", vec![("CWE-89", "r1", 0.9)])];
    let merged = merge_findings_with_consensus(&results, &config);
    assert_eq!(merged.len(), 1);
    // CWE-89 should resolve to at least T1190 (Initial Access)
    let techs = &merged[0].finding.attack_techniques;
    assert!(!techs.is_empty(), "CWE-89 should have ATT&CK techniques");
    assert!(
        techs.iter().any(|t| t.id == "T1190"),
        "CWE-89 should map to T1190"
    );
    assert!(
        techs
            .iter()
            .any(|t| t.tactics.contains(&"Initial Access".to_string()))
    );
}

#[test]
fn test_unknown_cwe_has_no_attack_techniques() {
    let config = MergeConfig {
        enable_fuzzy_dedup: false,
        ..Default::default()
    };
    let results = vec![make_result("a", vec![("CWE-999999", "r1", 0.9)])];
    let merged = merge_findings_with_consensus(&results, &config);
    assert!(merged[0].finding.attack_techniques.is_empty());
}

#[test]
fn test_nan_does_not_shadow_valid_confidence() {
    let config = MergeConfig {
        enable_fuzzy_dedup: false,
        ..Default::default()
    };
    let results = vec![
        make_result("a", vec![("CWE-89", "r1", f64::NAN)]),
        make_result("b", vec![("CWE-89", "r1", 0.9)]),
    ];
    let merged = merge_findings_with_consensus(&results, &config);
    assert_eq!(merged.len(), 1);
    // The valid 0.9 confidence should win, not the NaN defaulting to 0.0
    assert!(merged[0].consensus_confidence >= 0.9);
}
