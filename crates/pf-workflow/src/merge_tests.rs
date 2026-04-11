//! Extra tests for merge module.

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
            evidence: "evidence".into(),
            remediation: None,
            confidence: conf,
        });
    }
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
    let results = vec![
        make_result("a", vec![("CWE-89", "r1", 0.5)]),
        make_result("b", vec![("CWE-89", "r1", 0.9)]),
        make_result("c", vec![("CWE-89", "r1", 0.7)]),
    ];
    let merged = merge_findings(&results);
    assert_eq!(merged.len(), 1);
    assert!((merged[0].confidence - 0.9).abs() < 0.01);
}

#[test]
fn test_consensus_count_empty() {
    let results: Vec<AgentResult> = vec![];
    assert_eq!(consensus_count(&results, "CWE-89", "r1"), 0);
}

#[test]
fn test_consensus_count_no_match() {
    let results = vec![make_result("a", vec![("CWE-79", "r2", 0.8)])];
    assert_eq!(consensus_count(&results, "CWE-89", "r1"), 0);
}

#[test]
fn test_consensus_count_all_agree() {
    let results = vec![
        make_result("a", vec![("CWE-89", "r1", 0.9)]),
        make_result("b", vec![("CWE-89", "r1", 0.8)]),
        make_result("c", vec![("CWE-89", "r1", 0.7)]),
    ];
    assert_eq!(consensus_count(&results, "CWE-89", "r1"), 3);
}
