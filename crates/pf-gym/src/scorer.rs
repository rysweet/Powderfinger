//! Detection scoring model — phase coverage, connection recall, CWE F1.
//!
//! Scores detection findings against killchain ground truth using the
//! metrics defined in Issue #43 Part 3.

use pf_types::killchain::{Killchain, KillchainPhase};
use pf_types::weakness::Severity;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

use crate::case::ConnectionTriple;

/// A detection finding emitted by a detection pipeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionFinding {
    pub cwe_id: String,
    pub phase: KillchainPhase,
    pub resource_refs: Vec<String>,
    pub severity: Severity,
    pub evidence: String,
    pub step_id: Option<String>,
}

/// Aggregate scores for a gym run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GymScore {
    pub cwe_precision: f64,
    pub cwe_recall: f64,
    pub cwe_f1: f64,
    pub phase_coverage: f64,
    pub connection_recall: f64,
    pub resource_accuracy: f64,
    pub severity_accuracy: f64,
    pub false_positive_rate: f64,
    pub per_cwe: HashMap<String, CweScore>,
    pub per_phase: HashMap<String, PhaseScore>,
}

/// Per-CWE precision/recall.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CweScore {
    pub true_positives: u32,
    pub false_positives: u32,
    pub false_negatives: u32,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
}

/// Per-phase detection rate.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PhaseScore {
    pub expected: u32,
    pub detected: u32,
    pub coverage: f64,
}

/// Scores detection findings against killchain ground truth.
pub struct GymScorer;

impl GymScorer {
    /// Score findings against a killchain.
    pub fn score(
        killchain: &Killchain,
        findings: &[DetectionFinding],
        negative_findings: &[DetectionFinding],
        total_negatives: usize,
    ) -> GymScore {
        let cwe_metrics = Self::score_cwes(killchain, findings);
        let phase_cov = Self::score_phases(killchain, findings);
        let conn_recall = Self::score_connections(killchain, findings);
        let resource_acc = Self::score_resources(killchain, findings);
        let severity_acc = Self::score_severity(killchain, findings);
        let fp_rate = Self::score_false_positives(negative_findings, total_negatives);

        let (total_tp, total_fp, total_fn) =
            cwe_metrics.values().fold((0u32, 0u32, 0u32), |acc, s| {
                (
                    acc.0 + s.true_positives,
                    acc.1 + s.false_positives,
                    acc.2 + s.false_negatives,
                )
            });

        let precision = safe_div(total_tp as f64, (total_tp + total_fp) as f64);
        let recall = safe_div(total_tp as f64, (total_tp + total_fn) as f64);
        let f1 = safe_div(2.0 * precision * recall, precision + recall);

        GymScore {
            cwe_precision: precision,
            cwe_recall: recall,
            cwe_f1: f1,
            phase_coverage: phase_cov.0,
            connection_recall: conn_recall,
            resource_accuracy: resource_acc,
            severity_accuracy: severity_acc,
            false_positive_rate: fp_rate,
            per_cwe: cwe_metrics,
            per_phase: phase_cov.1,
        }
    }

    fn score_cwes(kc: &Killchain, findings: &[DetectionFinding]) -> HashMap<String, CweScore> {
        let mut scores: HashMap<String, CweScore> = HashMap::new();

        let expected: HashSet<String> = kc
            .steps
            .iter()
            .filter_map(|s| s.weakness.cwe_id.clone())
            .collect();

        let detected: HashSet<String> = findings.iter().map(|f| f.cwe_id.clone()).collect();

        for cwe in &expected {
            let entry = scores.entry(cwe.clone()).or_default();
            if detected.contains(cwe) {
                entry.true_positives += 1;
            } else {
                entry.false_negatives += 1;
            }
        }

        for cwe in &detected {
            if !expected.contains(cwe) {
                let entry = scores.entry(cwe.clone()).or_default();
                entry.false_positives += 1;
            }
        }

        for score in scores.values_mut() {
            score.precision = safe_div(
                score.true_positives as f64,
                (score.true_positives + score.false_positives) as f64,
            );
            score.recall = safe_div(
                score.true_positives as f64,
                (score.true_positives + score.false_negatives) as f64,
            );
            score.f1 = safe_div(
                2.0 * score.precision * score.recall,
                score.precision + score.recall,
            );
        }

        scores
    }

    fn score_phases(
        kc: &Killchain,
        findings: &[DetectionFinding],
    ) -> (f64, HashMap<String, PhaseScore>) {
        let mut phase_map: HashMap<String, PhaseScore> = HashMap::new();

        for step in &kc.steps {
            let key = format!("{:?}", step.phase);
            let entry = phase_map.entry(key).or_default();
            entry.expected += 1;
        }

        let detected_phases: HashSet<String> =
            findings.iter().map(|f| format!("{:?}", f.phase)).collect();

        for (key, score) in &mut phase_map {
            if detected_phases.contains(key) {
                score.detected = score.expected;
            }
            score.coverage = safe_div(score.detected as f64, score.expected as f64);
        }

        let total_expected: usize = phase_map.len();
        let total_detected = phase_map.values().filter(|s| s.detected > 0).count();
        let coverage = safe_div(total_detected as f64, total_expected as f64);

        (coverage, phase_map)
    }

    fn score_connections(kc: &Killchain, findings: &[DetectionFinding]) -> f64 {
        if kc.connections.is_empty() {
            return 1.0;
        }

        let expected: Vec<ConnectionTriple> = kc
            .connections
            .iter()
            .map(|c| ConnectionTriple {
                from_step: c.from_step.clone(),
                to_step: c.to_step.clone(),
                data_flow: c.data_flow.clone(),
            })
            .collect();

        let detected_steps: HashSet<String> =
            findings.iter().filter_map(|f| f.step_id.clone()).collect();

        let detected_count = expected
            .iter()
            .filter(|c| {
                detected_steps.contains(&c.from_step) && detected_steps.contains(&c.to_step)
            })
            .count();

        safe_div(detected_count as f64, expected.len() as f64)
    }

    fn score_resources(kc: &Killchain, findings: &[DetectionFinding]) -> f64 {
        let mut total = 0usize;
        let mut matched = 0usize;

        for step in &kc.steps {
            if step.expected_resources.is_empty() {
                continue;
            }
            let step_findings: Vec<&DetectionFinding> = findings
                .iter()
                .filter(|f| f.step_id.as_deref() == Some(&step.id))
                .collect();

            let finding_resources: HashSet<&str> = step_findings
                .iter()
                .flat_map(|f| f.resource_refs.iter().map(String::as_str))
                .collect();

            for res in &step.expected_resources {
                total += 1;
                if finding_resources.contains(res.as_str()) {
                    matched += 1;
                }
            }
        }

        safe_div(matched as f64, total as f64)
    }

    fn score_severity(kc: &Killchain, findings: &[DetectionFinding]) -> f64 {
        let mut total = 0usize;
        let mut correct = 0usize;

        for step in &kc.steps {
            let step_findings: Vec<&DetectionFinding> = findings
                .iter()
                .filter(|f| {
                    f.step_id.as_deref() == Some(&step.id)
                        || f.cwe_id == step.weakness.cwe_id.as_deref().unwrap_or("")
                })
                .collect();

            for finding in step_findings {
                total += 1;
                if finding.severity == step.weakness.severity {
                    correct += 1;
                }
            }
        }

        safe_div(correct as f64, total as f64)
    }

    fn score_false_positives(neg_findings: &[DetectionFinding], total_negatives: usize) -> f64 {
        if total_negatives == 0 {
            return 0.0;
        }
        safe_div(neg_findings.len() as f64, total_negatives as f64)
    }
}

fn safe_div(num: f64, den: f64) -> f64 {
    if den == 0.0 { 0.0 } else { num / den }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_types::killchain::{Killchain, KillchainStep, StepConnection};
    use pf_types::weakness::Weakness;

    fn test_killchain() -> Killchain {
        let mut kc = Killchain::new("test", "test chain");
        kc.add_step(KillchainStep {
            id: "s1".into(),
            weakness: Weakness::new("Log Exposure", "test").with_cwe("CWE-532"),
            phase: KillchainPhase::InitialAccess,
            prerequisites: vec![],
            outputs: vec!["secret".into()],
            order: 1,
            expected_resources: vec!["log_analytics".into()],
        });
        kc.add_step(KillchainStep {
            id: "s2".into(),
            weakness: Weakness::new("Weak Creds", "test").with_cwe("CWE-522"),
            phase: KillchainPhase::CredentialAccess,
            prerequisites: vec!["s1".into()],
            outputs: vec![],
            order: 2,
            expected_resources: vec!["key_vault".into()],
        });
        kc.add_connection(StepConnection {
            from_step: "s1".into(),
            to_step: "s2".into(),
            data_flow: "secret".into(),
            description: "test".into(),
            alternatives: vec![],
        });
        kc
    }

    #[test]
    fn test_perfect_detection() {
        let kc = test_killchain();
        let findings = vec![
            DetectionFinding {
                cwe_id: "CWE-532".into(),
                phase: KillchainPhase::InitialAccess,
                resource_refs: vec!["log_analytics".into()],
                severity: Severity::Medium,
                evidence: "found".into(),
                step_id: Some("s1".into()),
            },
            DetectionFinding {
                cwe_id: "CWE-522".into(),
                phase: KillchainPhase::CredentialAccess,
                resource_refs: vec!["key_vault".into()],
                severity: Severity::Medium,
                evidence: "found".into(),
                step_id: Some("s2".into()),
            },
        ];
        let score = GymScorer::score(&kc, &findings, &[], 0);
        assert_eq!(score.cwe_recall, 1.0);
        assert_eq!(score.cwe_precision, 1.0);
        assert_eq!(score.phase_coverage, 1.0);
        assert_eq!(score.connection_recall, 1.0);
    }

    #[test]
    fn test_partial_detection() {
        let kc = test_killchain();
        let findings = vec![DetectionFinding {
            cwe_id: "CWE-532".into(),
            phase: KillchainPhase::InitialAccess,
            resource_refs: vec![],
            severity: Severity::Medium,
            evidence: "found".into(),
            step_id: Some("s1".into()),
        }];
        let score = GymScorer::score(&kc, &findings, &[], 0);
        assert_eq!(score.cwe_recall, 0.5);
        assert_eq!(score.phase_coverage, 0.5);
    }

    #[test]
    fn test_no_detection() {
        let kc = test_killchain();
        let score = GymScorer::score(&kc, &[], &[], 0);
        assert_eq!(score.cwe_recall, 0.0);
        assert_eq!(score.cwe_f1, 0.0);
        assert_eq!(score.phase_coverage, 0.0);
    }

    #[test]
    fn test_false_positives() {
        let kc = test_killchain();
        let findings = vec![DetectionFinding {
            cwe_id: "CWE-999".into(),
            phase: KillchainPhase::Impact,
            resource_refs: vec![],
            severity: Severity::High,
            evidence: "false alarm".into(),
            step_id: None,
        }];
        let score = GymScorer::score(&kc, &findings, &[], 0);
        assert_eq!(score.cwe_precision, 0.0);
        assert!(score.per_cwe.contains_key("CWE-999"));
    }

    #[test]
    fn test_negative_case_scoring() {
        let kc = test_killchain();
        let neg_findings = vec![DetectionFinding {
            cwe_id: "CWE-532".into(),
            phase: KillchainPhase::InitialAccess,
            resource_refs: vec![],
            severity: Severity::Medium,
            evidence: "false positive on hardened".into(),
            step_id: None,
        }];
        let score = GymScorer::score(&kc, &[], &neg_findings, 10);
        assert!((score.false_positive_rate - 0.1).abs() < 0.001);
    }
}
