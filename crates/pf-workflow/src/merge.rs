//! Finding merger — deduplicates and ranks findings from multiple agents.

use pf_agent::context::Finding;
use pf_agent::result::AgentResult;
use std::collections::HashMap;

/// Merge findings from multiple agent results, deduplicating by CWE+resource.
pub fn merge_findings(results: &[AgentResult]) -> Vec<Finding> {
    let mut seen: HashMap<String, Finding> = HashMap::new();

    for result in results {
        for finding in &result.findings {
            let key = format!("{}:{}", finding.cwe_id, finding.resource_id);
            let entry = seen.entry(key).or_insert_with(|| Finding {
                id: uuid::Uuid::new_v4().to_string(),
                cwe_id: finding.cwe_id.clone(),
                title: finding.title.clone(),
                description: finding.description.clone(),
                severity: finding.severity.clone(),
                resource_id: finding.resource_id.clone(),
                resource_type: finding.resource_type.clone(),
                evidence: finding.evidence.clone(),
                remediation: finding.remediation.clone(),
                confidence: finding.confidence,
                agent_name: result.agent_name.clone(),
            });
            // Keep highest confidence version
            if finding.confidence > entry.confidence {
                entry.confidence = finding.confidence;
                entry.evidence = finding.evidence.clone();
                entry.agent_name = result.agent_name.clone();
            }
        }
    }

    let mut findings: Vec<Finding> = seen.into_values().collect();
    findings.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    findings
}

/// Count how many agents agree on a finding (for consensus).
pub fn consensus_count(results: &[AgentResult], cwe_id: &str, resource_id: &str) -> usize {
    results
        .iter()
        .filter(|r| {
            r.findings
                .iter()
                .any(|f| f.cwe_id == cwe_id && f.resource_id == resource_id)
        })
        .count()
}

#[cfg(test)]
#[path = "merge_tests.rs"]
mod merge_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use pf_agent::result::AgentFinding;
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
    fn test_merge_dedup() {
        let results = vec![
            make_result("agent-a", vec![("CWE-89", "r1", 0.8)]),
            make_result("agent-b", vec![("CWE-89", "r1", 0.95)]),
        ];
        let merged = merge_findings(&results);
        assert_eq!(merged.len(), 1); // Deduped
        assert!((merged[0].confidence - 0.95).abs() < 0.01); // Highest confidence kept
    }

    #[test]
    fn test_merge_different_findings() {
        let results = vec![
            make_result("a", vec![("CWE-89", "r1", 0.9)]),
            make_result("b", vec![("CWE-79", "r2", 0.8)]),
        ];
        let merged = merge_findings(&results);
        assert_eq!(merged.len(), 2); // Different CWE+resource
    }

    #[test]
    fn test_consensus_count() {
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
    fn test_merge_sorted_by_confidence() {
        let results = vec![make_result(
            "a",
            vec![("CWE-89", "r1", 0.5), ("CWE-79", "r2", 0.9)],
        )];
        let merged = merge_findings(&results);
        assert!(merged[0].confidence >= merged.last().unwrap().confidence);
    }
}
