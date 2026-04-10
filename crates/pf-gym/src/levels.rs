//! D-series detection evaluation levels (D1–D12).
//!
//! Parallel to L-series generation levels in pf-eval.

use crate::runner::{DetectorType, GymConfig, GymRunner};
use crate::scorer::GymScore;
use pf_types::killchain::{Killchain, KillchainPhase, KillchainStep, StepConnection};
use pf_types::weakness::Weakness;
use serde::{Deserialize, Serialize};

/// Detection level identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DetectionLevel {
    D1,
    D2,
    D3,
    D4,
    D5,
    D6,
    D7,
    D8,
    D9,
    D10,
    D11,
    D12,
    D13,
    D14,
    D15,
}

/// Result of a detection level evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionLevelResult {
    pub level: DetectionLevel,
    pub passed: bool,
    pub score: GymScore,
    pub target: String,
    pub actual: String,
}

/// Run a specific D-level evaluation.
#[tracing::instrument(skip_all, fields(level = ?level))]
pub fn eval_detection_level(level: DetectionLevel) -> DetectionLevelResult {
    tracing::info!("Evaluating detection level");
    match level {
        DetectionLevel::D1 => eval_d1(),
        DetectionLevel::D2 => eval_d2(),
        DetectionLevel::D3 => eval_d3(),
        DetectionLevel::D4 => eval_d4(),
        DetectionLevel::D5 => eval_d5(),
        DetectionLevel::D6 => crate::levels_advanced::eval_d6(),
        DetectionLevel::D7 => crate::levels_advanced::eval_d7(),
        DetectionLevel::D8 => crate::levels_advanced::eval_d8(),
        DetectionLevel::D9 => crate::levels_advanced::eval_d9(),
        DetectionLevel::D10 => crate::levels_advanced::eval_d10(),
        DetectionLevel::D11 => crate::levels_advanced::eval_d11(),
        DetectionLevel::D12 => crate::levels_advanced::eval_d12(),
        DetectionLevel::D13 => crate::levels_investigation::eval_d13(),
        DetectionLevel::D14 => crate::levels_investigation::eval_d14(),
        DetectionLevel::D15 => crate::levels_investigation::eval_d15(),
    }
}

/// D1: Single-step CWE classification (≥90% accuracy).
fn eval_d1() -> DetectionLevelResult {
    let cwes = &["CWE-532", "CWE-327", "CWE-89", "CWE-79", "CWE-22"];
    let mut all_correct = 0;
    let total = cwes.len();

    for cwe_id in cwes {
        let kc = single_step_chain(cwe_id);
        let runner = GymRunner::new(GymConfig {
            suite_name: format!("D1-{cwe_id}"),
            include_negatives: false,
            detector: DetectorType::StaticHcl,
        });
        let result = runner.run(&kc);
        if result.score.cwe_recall >= 1.0 {
            all_correct += 1;
        }
    }

    let accuracy = all_correct as f64 / total as f64;
    let passed = accuracy >= 0.9;

    DetectionLevelResult {
        level: DetectionLevel::D1,
        passed,
        score: empty_score_with_recall(accuracy),
        target: "≥90% CWE classification accuracy".into(),
        actual: format!("{:.0}% ({}/{})", accuracy * 100.0, all_correct, total),
    }
}

/// D2: Resource localization (≥80% correct resource IDs).
fn eval_d2() -> DetectionLevelResult {
    let kc = single_step_chain_with_resources("CWE-532", &["log_analytics", "web_app"]);
    let runner = GymRunner::new(GymConfig {
        suite_name: "D2-resources".into(),
        include_negatives: false,
        detector: DetectorType::StaticHcl,
    });
    let result = runner.run(&kc);
    let passed = result.score.resource_accuracy >= 0.8;

    DetectionLevelResult {
        level: DetectionLevel::D2,
        passed,
        score: result.score.clone(),
        target: "≥80% resource localization".into(),
        actual: format!("{:.0}%", result.score.resource_accuracy * 100.0),
    }
}

/// D3: Phase assignment accuracy (≥85%).
fn eval_d3() -> DetectionLevelResult {
    let kc = multi_phase_chain();
    let runner = GymRunner::new(GymConfig {
        suite_name: "D3-phases".into(),
        include_negatives: false,
        detector: DetectorType::StaticHcl,
    });
    let result = runner.run(&kc);
    let passed = result.score.phase_coverage >= 0.85;

    DetectionLevelResult {
        level: DetectionLevel::D3,
        passed,
        score: result.score.clone(),
        target: "≥85% phase assignment accuracy".into(),
        actual: format!("{:.0}%", result.score.phase_coverage * 100.0),
    }
}

/// D4: Two-step connection detection (≥75% connection_recall).
fn eval_d4() -> DetectionLevelResult {
    let kc = two_step_chain();
    let runner = GymRunner::new(GymConfig {
        suite_name: "D4-connections".into(),
        include_negatives: false,
        detector: DetectorType::StaticHcl,
    });
    let result = runner.run(&kc);
    let passed = result.score.connection_recall >= 0.75;

    DetectionLevelResult {
        level: DetectionLevel::D4,
        passed,
        score: result.score.clone(),
        target: "≥75% connection recall".into(),
        actual: format!("{:.0}%", result.score.connection_recall * 100.0),
    }
}

/// D5: Full 4-step chain (≥70% connection_recall).
fn eval_d5() -> DetectionLevelResult {
    let kc = secret_chain();
    let runner = GymRunner::new(GymConfig {
        suite_name: "D5-secret-chain".into(),
        include_negatives: false,
        detector: DetectorType::StaticHcl,
    });
    let result = runner.run(&kc);
    let passed = result.score.connection_recall >= 0.70;

    DetectionLevelResult {
        level: DetectionLevel::D5,
        passed,
        score: result.score.clone(),
        target: "≥70% connection recall on 4-step chain".into(),
        actual: format!("{:.0}%", result.score.connection_recall * 100.0),
    }
}

// --- Test chain builders ---

fn single_step_chain(cwe_id: &str) -> Killchain {
    let mut kc = Killchain::new(format!("single-{cwe_id}"), format!("Single step {cwe_id}"));
    kc.add_step(KillchainStep {
        id: "s1".into(),
        weakness: Weakness::new(cwe_id, "test").with_cwe(cwe_id),
        phase: KillchainPhase::InitialAccess,
        prerequisites: vec![],
        outputs: vec![],
        order: 1,
        expected_resources: vec![],
    });
    kc
}

fn single_step_chain_with_resources(cwe_id: &str, resources: &[&str]) -> Killchain {
    let mut kc = Killchain::new(format!("res-{cwe_id}"), format!("Resources {cwe_id}"));
    kc.add_step(KillchainStep {
        id: "s1".into(),
        weakness: Weakness::new(cwe_id, "test").with_cwe(cwe_id),
        phase: KillchainPhase::InitialAccess,
        prerequisites: vec![],
        outputs: vec![],
        order: 1,
        expected_resources: resources.iter().map(|s| s.to_string()).collect(),
    });
    kc
}

fn multi_phase_chain() -> Killchain {
    let mut kc = Killchain::new("multi-phase", "Multi-phase test");
    let phases = [
        ("s1", "CWE-532", KillchainPhase::InitialAccess),
        ("s2", "CWE-522", KillchainPhase::CredentialAccess),
        ("s3", "CWE-269", KillchainPhase::PrivilegeEscalation),
    ];
    for (i, (id, cwe, phase)) in phases.iter().enumerate() {
        kc.add_step(KillchainStep {
            id: id.to_string(),
            weakness: Weakness::new(*cwe, "test").with_cwe(*cwe),
            phase: phase.clone(),
            prerequisites: vec![],
            outputs: vec![],
            order: (i + 1) as u32,
            expected_resources: vec![],
        });
    }
    kc
}

fn two_step_chain() -> Killchain {
    let mut kc = Killchain::new("two-step", "Two-step connection test");
    kc.add_step(KillchainStep {
        id: "s1".into(),
        weakness: Weakness::new("CWE-532", "test").with_cwe("CWE-532"),
        phase: KillchainPhase::InitialAccess,
        prerequisites: vec![],
        outputs: vec!["secret".into()],
        order: 1,
        expected_resources: vec![],
    });
    kc.add_step(KillchainStep {
        id: "s2".into(),
        weakness: Weakness::new("CWE-522", "test").with_cwe("CWE-522"),
        phase: KillchainPhase::CredentialAccess,
        prerequisites: vec!["s1".into()],
        outputs: vec![],
        order: 2,
        expected_resources: vec![],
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

/// The eval-c secret chain: CWE-532 → CWE-522 → CWE-269 → CWE-94
pub fn secret_chain() -> Killchain {
    let mut kc = Killchain::new("secret-chain", "4-step secret chain");
    let steps = [
        (
            "s1",
            "CWE-532",
            KillchainPhase::InitialAccess,
            "exposed_secret",
        ),
        (
            "s2",
            "CWE-522",
            KillchainPhase::CredentialAccess,
            "stolen_cred",
        ),
        (
            "s3",
            "CWE-269",
            KillchainPhase::PrivilegeEscalation,
            "elevated_access",
        ),
        ("s4", "CWE-94", KillchainPhase::Execution, "code_execution"),
    ];

    for (i, (id, cwe, phase, output)) in steps.iter().enumerate() {
        kc.add_step(KillchainStep {
            id: id.to_string(),
            weakness: Weakness::new(*cwe, "test").with_cwe(*cwe),
            phase: phase.clone(),
            prerequisites: if i > 0 {
                vec![steps[i - 1].0.into()]
            } else {
                vec![]
            },
            outputs: vec![output.to_string()],
            order: (i + 1) as u32,
            expected_resources: vec![],
        });

        if i > 0 {
            kc.add_connection(StepConnection {
                from_step: steps[i - 1].0.into(),
                to_step: id.to_string(),
                data_flow: steps[i - 1].3.into(),
                description: format!("{} feeds {}", steps[i - 1].0, id),
                alternatives: vec![],
            });
        }
    }
    kc
}

fn empty_score() -> GymScore {
    GymScore {
        cwe_precision: 0.0,
        cwe_recall: 0.0,
        cwe_f1: 0.0,
        phase_coverage: 0.0,
        connection_recall: 0.0,
        resource_accuracy: 0.0,
        severity_accuracy: 0.0,
        false_positive_rate: 0.0,
        per_cwe: std::collections::HashMap::new(),
        per_phase: std::collections::HashMap::new(),
    }
}

fn empty_score_with_recall(recall: f64) -> GymScore {
    GymScore {
        cwe_recall: recall,
        cwe_f1: recall,
        ..empty_score()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_d1_cwe_classification() {
        let result = eval_detection_level(DetectionLevel::D1);
        assert!(
            result.passed,
            "D1 should pass with static detector: {}",
            result.actual
        );
    }

    #[test]
    fn test_d2_resource_localization() {
        let result = eval_detection_level(DetectionLevel::D2);
        assert!(result.passed, "D2 should pass: {}", result.actual);
    }

    #[test]
    fn test_d3_phase_assignment() {
        let result = eval_detection_level(DetectionLevel::D3);
        assert!(result.passed, "D3 should pass: {}", result.actual);
    }

    #[test]
    fn test_d4_connection_detection() {
        let result = eval_detection_level(DetectionLevel::D4);
        assert!(result.passed, "D4 should pass: {}", result.actual);
    }

    #[test]
    fn test_d5_full_chain() {
        let result = eval_detection_level(DetectionLevel::D5);
        assert!(result.passed, "D5 should pass: {}", result.actual);
    }
}
