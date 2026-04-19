//! Bridge — converts investigation findings to pf-gym scoring types.
//!
//! Maps `pf_agent::context::Finding` into `pf_gym::scorer::DetectionFinding`
//! and `pf_gym::runner::CaseResult`, then computes aggregate detection metrics.

use pf_agent::context::Finding;
use pf_gym::runner::CaseResult;
use pf_gym::scorer::DetectionFinding;
use pf_types::killchain::KillchainPhase;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tracing::debug;

/// Ground truth entry for a known-vulnerable deployment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroundTruth {
    pub cwe_id: String,
    pub resource_id: String,
    pub is_negative: bool,
}

/// Aggregate scores from bridging investigation findings to gym evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeScore {
    pub total_cases: usize,
    pub cases_passed: usize,
    pub true_positive_count: usize,
    pub false_positive_count: usize,
    pub false_negative_count: usize,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
}

/// Map a CWE identifier to a default killchain phase.
///
/// Replicates the mapping from `pf-cli/src/commands.rs` so bridge consumers
/// do not need a dependency on the CLI crate.
fn cwe_to_phase(cwe_id: &str) -> KillchainPhase {
    match cwe_id {
        "CWE-532" | "CWE-200" => KillchainPhase::InitialAccess,
        "CWE-522" | "CWE-798" => KillchainPhase::CredentialAccess,
        "CWE-269" | "CWE-284" | "CWE-862" => KillchainPhase::PrivilegeEscalation,
        "CWE-94" | "CWE-79" | "CWE-89" => KillchainPhase::Execution,
        "CWE-918" => KillchainPhase::LateralMovement,
        _ => KillchainPhase::Custom(cwe_id.to_string()),
    }
}

/// Convert a single investigation [`Finding`] into a gym [`DetectionFinding`].
pub fn finding_to_detection(finding: &Finding) -> DetectionFinding {
    debug!(
        finding_id = %finding.id,
        cwe_id = %finding.cwe_id,
        "converting finding to detection"
    );

    DetectionFinding {
        cwe_id: finding.cwe_id.clone(),
        phase: cwe_to_phase(&finding.cwe_id),
        resource_refs: vec![finding.resource_id.clone()],
        severity: finding.severity.clone(),
        evidence: finding.evidence.clone(),
        step_id: None,
    }
}

/// Group findings by CWE and match against ground truth to produce [`CaseResult`]s.
pub fn findings_to_case_results(
    findings: &[Finding],
    ground_truth: &[GroundTruth],
) -> Vec<CaseResult> {
    let detections_by_cwe: HashMap<String, Vec<DetectionFinding>> =
        findings.iter().fold(HashMap::new(), |mut map, f| {
            map.entry(f.cwe_id.clone())
                .or_default()
                .push(finding_to_detection(f));
            map
        });

    debug!(
        ground_truth_count = ground_truth.len(),
        unique_cwes = detections_by_cwe.len(),
        "building case results"
    );

    ground_truth
        .iter()
        .map(|gt| {
            let case_findings = detections_by_cwe
                .get(&gt.cwe_id)
                .cloned()
                .unwrap_or_default();

            let passed = if gt.is_negative {
                case_findings.is_empty()
            } else {
                !case_findings.is_empty()
            };

            CaseResult {
                case_id: format!("{}:{}", gt.cwe_id, gt.resource_id),
                expected_cwe: gt.cwe_id.clone(),
                is_negative: gt.is_negative,
                findings: case_findings,
                passed,
            }
        })
        .collect()
}

/// Score investigation findings against known-vulnerable deployments.
pub fn score_investigation(findings: &[Finding], ground_truth: &[GroundTruth]) -> BridgeScore {
    let case_results = findings_to_case_results(findings, ground_truth);

    let total_cases = case_results.len();
    let cases_passed = case_results.iter().filter(|c| c.passed).count();

    let mut true_positive_count: usize = 0;
    let mut false_positive_count: usize = 0;
    let mut false_negative_count: usize = 0;

    for cr in &case_results {
        if cr.is_negative {
            if !cr.findings.is_empty() {
                false_positive_count += 1;
            }
        } else if cr.findings.is_empty() {
            false_negative_count += 1;
        } else {
            true_positive_count += 1;
        }
    }

    let precision = safe_div(
        true_positive_count as f64,
        (true_positive_count + false_positive_count) as f64,
    );
    let recall = safe_div(
        true_positive_count as f64,
        (true_positive_count + false_negative_count) as f64,
    );
    let f1 = safe_div(2.0 * precision * recall, precision + recall);

    debug!(
        total_cases,
        cases_passed,
        true_positive_count,
        false_positive_count,
        false_negative_count,
        precision,
        recall,
        f1,
        "investigation scoring complete"
    );

    BridgeScore {
        total_cases,
        cases_passed,
        true_positive_count,
        false_positive_count,
        false_negative_count,
        precision,
        recall,
        f1,
    }
}

fn safe_div(num: f64, den: f64) -> f64 {
    if den == 0.0 { 0.0 } else { num / den }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_types::weakness::Severity;

    fn make_finding(id: &str, cwe: &str, resource: &str, severity: Severity) -> Finding {
        Finding {
            id: id.into(),
            cwe_id: cwe.into(),
            title: format!("Finding {id}"),
            description: "test".into(),
            severity,
            resource_id: resource.into(),
            resource_type: "azurerm_mssql_server".into(),
            evidence: "test evidence".into(),
            remediation: None,
            confidence: 0.9,
            agent_name: "test-agent".into(),
            attack_techniques: vec![],
            compliance: vec![],
        }
    }

    #[test]
    fn test_empty_findings() {
        let score = score_investigation(&[], &[]);
        assert_eq!(score.total_cases, 0);
        assert_eq!(score.cases_passed, 0);
        assert_eq!(score.precision, 0.0);
        assert_eq!(score.recall, 0.0);
        assert_eq!(score.f1, 0.0);
    }

    #[test]
    fn test_single_finding_match() {
        let findings = vec![make_finding("f1", "CWE-532", "res-1", Severity::Medium)];
        let gt = vec![GroundTruth {
            cwe_id: "CWE-532".into(),
            resource_id: "res-1".into(),
            is_negative: false,
        }];

        let score = score_investigation(&findings, &gt);
        assert_eq!(score.total_cases, 1);
        assert_eq!(score.cases_passed, 1);
        assert_eq!(score.true_positive_count, 1);
        assert_eq!(score.false_positive_count, 0);
        assert_eq!(score.false_negative_count, 0);
        assert_eq!(score.precision, 1.0);
        assert_eq!(score.recall, 1.0);
        assert_eq!(score.f1, 1.0);
    }

    #[test]
    fn test_multiple_findings() {
        let findings = vec![
            make_finding("f1", "CWE-532", "res-1", Severity::Medium),
            make_finding("f2", "CWE-522", "res-2", Severity::High),
        ];
        let gt = vec![
            GroundTruth {
                cwe_id: "CWE-532".into(),
                resource_id: "res-1".into(),
                is_negative: false,
            },
            GroundTruth {
                cwe_id: "CWE-522".into(),
                resource_id: "res-2".into(),
                is_negative: false,
            },
            GroundTruth {
                cwe_id: "CWE-89".into(),
                resource_id: "res-3".into(),
                is_negative: false,
            },
        ];

        let score = score_investigation(&findings, &gt);
        assert_eq!(score.total_cases, 3);
        assert_eq!(score.true_positive_count, 2);
        assert_eq!(score.false_negative_count, 1);
        assert_eq!(score.cases_passed, 2);
        // precision = 2 / (2 + 0) = 1.0
        assert_eq!(score.precision, 1.0);
        // recall = 2 / (2 + 1) = 0.666...
        assert!((score.recall - 2.0 / 3.0).abs() < 1e-10);
    }

    #[test]
    fn test_false_positive_detection() {
        let findings = vec![make_finding("f1", "CWE-532", "res-1", Severity::Medium)];
        let gt = vec![GroundTruth {
            cwe_id: "CWE-532".into(),
            resource_id: "res-1".into(),
            is_negative: true,
        }];

        let score = score_investigation(&findings, &gt);
        assert_eq!(score.total_cases, 1);
        assert_eq!(score.cases_passed, 0);
        assert_eq!(score.false_positive_count, 1);
        assert_eq!(score.true_positive_count, 0);
        assert_eq!(score.precision, 0.0);
    }

    #[test]
    fn test_finding_to_detection_phase_mapping() {
        let f = make_finding("f1", "CWE-89", "db-1", Severity::Critical);
        let det = finding_to_detection(&f);
        assert_eq!(det.cwe_id, "CWE-89");
        assert_eq!(det.phase, KillchainPhase::Execution);
        assert_eq!(det.resource_refs, vec!["db-1"]);
        assert_eq!(det.severity, Severity::Critical);
        assert!(det.step_id.is_none());
    }

    #[test]
    fn test_finding_to_detection_custom_phase() {
        let f = make_finding("f1", "CWE-999", "r1", Severity::Low);
        let det = finding_to_detection(&f);
        assert_eq!(det.phase, KillchainPhase::Custom("CWE-999".into()));
    }

    #[test]
    fn test_findings_to_case_results_negative_pass() {
        let findings = vec![];
        let gt = vec![GroundTruth {
            cwe_id: "CWE-532".into(),
            resource_id: "res-1".into(),
            is_negative: true,
        }];

        let results = findings_to_case_results(&findings, &gt);
        assert_eq!(results.len(), 1);
        assert!(results[0].passed);
        assert!(results[0].is_negative);
        assert!(results[0].findings.is_empty());
    }

    #[test]
    fn test_mixed_positive_and_negative() {
        let findings = vec![make_finding("f1", "CWE-532", "res-1", Severity::Medium)];
        let gt = vec![
            GroundTruth {
                cwe_id: "CWE-532".into(),
                resource_id: "res-1".into(),
                is_negative: false,
            },
            GroundTruth {
                cwe_id: "CWE-522".into(),
                resource_id: "res-2".into(),
                is_negative: true,
            },
        ];

        let score = score_investigation(&findings, &gt);
        assert_eq!(score.total_cases, 2);
        assert_eq!(score.cases_passed, 2);
        assert_eq!(score.true_positive_count, 1);
        assert_eq!(score.false_positive_count, 0);
        assert_eq!(score.false_negative_count, 0);
        assert_eq!(score.precision, 1.0);
        assert_eq!(score.recall, 1.0);
        assert_eq!(score.f1, 1.0);
    }
}
