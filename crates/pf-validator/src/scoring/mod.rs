//! Hierarchical confidence scoring with loop-gated weighting.
//!
//! Implements the multi-loop validation scoring model:
//! - Loop 1 (static): Template syntax + resource coverage → weight 0.15
//! - Loop 2 (plan): Terraform plan analysis → weight 0.20
//! - Loop 3 (deploy): Azure resource state queries → weight 0.25
//! - Loop 4 (exploit): CWE-specific exploit probes → weight 0.30
//! - Loop 5 (adversarial): Multi-agent red/blue review → weight 0.10
//!
//! Confidence is gated: you cannot exceed `(level/5)*100` without higher loops.

mod types;

pub use types::{
    AdversarialResult, AdversarialRuling, DeployCheckResult, LeveledFeedback, LoopScores,
    ValidationLevel,
};

use pf_catalog::CatalogEntry;

use crate::exploit_probes::ExploitResult;
use crate::feedback::generate_feedback;
use crate::plan_analysis::{self, PlanAnalysisResult};

/// Compute gated confidence: you can't exceed a ceiling without higher loop levels.
fn gated_confidence(achieved_level: ValidationLevel, weighted: f64) -> f64 {
    let max_level = 5.0;
    let level_num = achieved_level as u8 as f64;
    let ceiling = (level_num / max_level) * 100.0;
    weighted.min(ceiling)
}

/// Compute exploit loop score from probe results.
fn compute_exploit_score(results: &[ExploitResult]) -> f64 {
    if results.is_empty() {
        return 0.0;
    }
    let exploitable = results.iter().filter(|r| r.exploitable).count();
    exploitable as f64 / results.len() as f64
}

/// Compute deploy loop score from deploy check results.
fn compute_deploy_score(results: &[DeployCheckResult]) -> f64 {
    if results.is_empty() {
        return 0.0;
    }
    let passed = results.iter().filter(|r| r.passed).count();
    passed as f64 / results.len() as f64
}

/// Determine the highest achieved validation level.
fn determine_level(scores: &LoopScores) -> ValidationLevel {
    if scores.adversarial_score > 0.0 {
        ValidationLevel::Adversarial
    } else if scores.exploit_score > 0.0 {
        ValidationLevel::Exploit
    } else if scores.deploy_score > 0.0 {
        ValidationLevel::DeployTime
    } else if scores.plan_score >= 0.5 {
        ValidationLevel::PlanTime
    } else {
        ValidationLevel::Static
    }
}

/// Build plan score from plan analysis result.
fn plan_score_from_result(result: &PlanAnalysisResult) -> f64 {
    if result.overall_pass {
        let resource_score = result.resource_match.coverage_pct / 100.0;
        let misconfig_score = result.misconfig_match.coverage_pct / 100.0;
        (resource_score + misconfig_score) / 2.0
    } else {
        result.resource_match.coverage_pct / 200.0
    }
}

/// Generate hierarchical leveled feedback (Loop 1 + Loop 2 only).
pub fn generate_leveled_feedback(entry: &CatalogEntry) -> LeveledFeedback {
    generate_complete_feedback(entry, Vec::new(), Vec::new(), None)
}

/// Generate full hierarchical feedback including exploit probe results (Loops 1-4).
pub fn generate_full_leveled_feedback(
    entry: &CatalogEntry,
    deploy_results: Vec<DeployCheckResult>,
    exploit_results: Vec<ExploitResult>,
) -> LeveledFeedback {
    generate_complete_feedback(entry, deploy_results, exploit_results, None)
}

/// Generate complete feedback with all 5 loops including adversarial (Loops 1-5).
pub fn generate_complete_feedback(
    entry: &CatalogEntry,
    deploy_results: Vec<DeployCheckResult>,
    exploit_results: Vec<ExploitResult>,
    adversarial_result: Option<AdversarialResult>,
) -> LeveledFeedback {
    let static_fb = generate_feedback(entry);
    let plan_result = plan_analysis::analyze_plan(entry);

    let static_score = static_fb.confidence_score / 100.0;
    let plan_score = plan_score_from_result(&plan_result);
    let deploy_score = compute_deploy_score(&deploy_results);
    let exploit_score = compute_exploit_score(&exploit_results);
    let adversarial_score = adversarial_result
        .as_ref()
        .map(|r| r.confidence)
        .unwrap_or(0.0);

    let scores = LoopScores {
        static_score,
        plan_score,
        deploy_score,
        exploit_score,
        adversarial_score,
    };

    let achieved_level = determine_level(&scores);
    let weighted = scores.weighted_confidence();
    let gated = gated_confidence(achieved_level, weighted);
    let passed = static_fb.passed && plan_result.overall_pass;

    LeveledFeedback {
        cwe_id: static_fb.cwe_id.clone(),
        achieved_level,
        loop_scores: scores,
        weighted_confidence: weighted,
        gated_confidence: gated,
        passed,
        static_feedback: static_fb,
        plan_feedback: Some(plan_result),
        deploy_results,
        exploit_results,
        adversarial_result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_catalog::flashcard_gen;

    #[test]
    fn test_leveled_feedback_known_cwe() {
        let entry = flashcard_gen::generate_flashcard("CWE-532").unwrap();
        let fb = generate_leveled_feedback(&entry);
        assert!(!fb.cwe_id.is_empty());
        assert!(fb.weighted_confidence > 0.0);
        assert!(fb.gated_confidence <= fb.weighted_confidence || fb.gated_confidence <= 40.0);
        assert!(fb.plan_feedback.is_some());
    }

    #[test]
    fn test_leveled_feedback_gating() {
        let entry = flashcard_gen::generate_flashcard("CWE-89").unwrap();
        let fb = generate_leveled_feedback(&entry);
        assert!(
            fb.gated_confidence <= 40.0,
            "gated confidence {} exceeds loop 2 ceiling",
            fb.gated_confidence
        );
    }

    #[test]
    fn test_leveled_feedback_serialization() {
        let entry = flashcard_gen::generate_flashcard("CWE-522").unwrap();
        let fb = generate_leveled_feedback(&entry);
        let json = serde_json::to_string(&fb).unwrap();
        let parsed: LeveledFeedback = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.cwe_id, fb.cwe_id);
        assert_eq!(parsed.achieved_level, fb.achieved_level);
    }

    #[test]
    fn test_validation_level_ordering() {
        assert!(ValidationLevel::Static < ValidationLevel::PlanTime);
        assert!(ValidationLevel::PlanTime < ValidationLevel::DeployTime);
        assert!(ValidationLevel::DeployTime < ValidationLevel::Exploit);
        assert!(ValidationLevel::Exploit < ValidationLevel::Adversarial);
    }

    #[test]
    fn test_loop_scores_weighted() {
        let scores = LoopScores {
            static_score: 1.0,
            plan_score: 1.0,
            deploy_score: 0.0,
            exploit_score: 0.0,
            adversarial_score: 0.0,
        };
        let w = scores.weighted_confidence();
        assert!((w - 35.0).abs() < 0.01, "weighted was {w}");
    }

    #[test]
    fn test_full_leveled_feedback_with_exploits() {
        use crate::exploit_probes::{ExploitResult, exploit_probes_for_cwe};

        let entry = flashcard_gen::generate_flashcard("CWE-532").unwrap();
        let probe = exploit_probes_for_cwe("CWE-532").remove(0);
        let exploit_result =
            ExploitResult::exploitable(&probe, vec!["secret found in logs".into()]);

        let fb = generate_full_leveled_feedback(&entry, Vec::new(), vec![exploit_result]);
        assert!(fb.loop_scores.exploit_score > 0.0);
        assert!(fb.achieved_level >= ValidationLevel::Exploit);
        assert!(fb.exploit_results.len() == 1);
    }

    #[test]
    fn test_full_leveled_feedback_with_deploy() {
        let entry = flashcard_gen::generate_flashcard("CWE-89").unwrap();
        let deploy = vec![DeployCheckResult {
            resource_id: "rg-test".into(),
            check_name: "resource_exists".into(),
            passed: true,
            detail: "Resource group found".into(),
        }];

        let fb = generate_full_leveled_feedback(&entry, deploy, Vec::new());
        assert!(fb.loop_scores.deploy_score > 0.0);
        assert!(fb.achieved_level >= ValidationLevel::DeployTime);
        assert!(fb.deploy_results.len() == 1);
    }

    #[test]
    fn test_full_leveled_feedback_all_loops() {
        use crate::exploit_probes::{ExploitResult, exploit_probes_for_cwe};

        let entry = flashcard_gen::generate_flashcard("CWE-79").unwrap();
        let deploy = vec![DeployCheckResult {
            resource_id: "rg-xss".into(),
            check_name: "webapp_exists".into(),
            passed: true,
            detail: "Web app found".into(),
        }];
        let probe = exploit_probes_for_cwe("CWE-79").remove(0);
        let exploit = ExploitResult::exploitable(&probe, vec!["XSS confirmed".into()]);

        let fb = generate_full_leveled_feedback(&entry, deploy, vec![exploit]);
        assert!(fb.loop_scores.static_score > 0.0);
        assert!(fb.loop_scores.deploy_score > 0.0);
        assert!(fb.loop_scores.exploit_score > 0.0);
        assert!(fb.achieved_level >= ValidationLevel::Exploit);
        assert!(
            fb.gated_confidence <= 80.0,
            "gated {} exceeds exploit ceiling",
            fb.gated_confidence
        );
    }

    #[test]
    fn test_exploit_score_computation() {
        use crate::exploit_probes::{ExploitResult, exploit_probes_for_cwe};

        let probe = exploit_probes_for_cwe("CWE-532").remove(0);
        let r1 = ExploitResult::exploitable(&probe, vec!["found".into()]);
        let r2 = ExploitResult::not_exploitable(&probe, "not found");

        assert!((compute_exploit_score(&[r1]) - 1.0).abs() < f64::EPSILON);
        assert!((compute_exploit_score(&[r2]) - 0.0).abs() < f64::EPSILON);
        assert!((compute_exploit_score(&[]) - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_deploy_score_computation() {
        let d1 = DeployCheckResult {
            resource_id: "a".into(),
            check_name: "exists".into(),
            passed: true,
            detail: "ok".into(),
        };
        let d2 = DeployCheckResult {
            resource_id: "b".into(),
            check_name: "config".into(),
            passed: false,
            detail: "missing".into(),
        };
        assert!((compute_deploy_score(std::slice::from_ref(&d1)) - 1.0).abs() < f64::EPSILON);
        assert!((compute_deploy_score(&[d1, d2]) - 0.5).abs() < f64::EPSILON);
        assert!((compute_deploy_score(&[]) - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_determine_level() {
        let base = LoopScores {
            static_score: 0.8,
            plan_score: 0.6,
            deploy_score: 0.0,
            exploit_score: 0.0,
            adversarial_score: 0.0,
        };
        assert_eq!(determine_level(&base), ValidationLevel::PlanTime);

        let with_deploy = LoopScores {
            deploy_score: 0.5,
            ..base.clone()
        };
        assert_eq!(determine_level(&with_deploy), ValidationLevel::DeployTime);

        let with_exploit = LoopScores {
            deploy_score: 0.5,
            exploit_score: 1.0,
            ..base.clone()
        };
        assert_eq!(determine_level(&with_exploit), ValidationLevel::Exploit);

        let with_adversarial = LoopScores {
            adversarial_score: 0.7,
            ..with_exploit
        };
        assert_eq!(
            determine_level(&with_adversarial),
            ValidationLevel::Adversarial
        );
    }

    #[test]
    fn test_deploy_check_result_serialization() {
        let d = DeployCheckResult {
            resource_id: "rg-test".into(),
            check_name: "exists".into(),
            passed: true,
            detail: "found".into(),
        };
        let json = serde_json::to_string(&d).unwrap();
        let parsed: DeployCheckResult = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.resource_id, "rg-test");
        assert!(parsed.passed);
    }

    #[test]
    fn test_complete_feedback_with_adversarial() {
        use crate::exploit_probes::{ExploitResult, exploit_probes_for_cwe};

        let entry = flashcard_gen::generate_flashcard("CWE-532").unwrap();
        let deploy = vec![DeployCheckResult {
            resource_id: "rg-log".into(),
            check_name: "webapp_exists".into(),
            passed: true,
            detail: "found".into(),
        }];
        let probe = exploit_probes_for_cwe("CWE-532").remove(0);
        let exploit = ExploitResult::exploitable(&probe, vec!["secret in logs".into()]);
        let adversarial = AdversarialResult {
            cwe_id: "CWE-532".into(),
            ruling: AdversarialRuling::Confirmed,
            confidence: 0.95,
            red_team_exploitable: true,
            blue_team_verdict: "confirmed".into(),
            reasoning: "Both teams agree secret appears in logs".into(),
        };

        let fb = generate_complete_feedback(&entry, deploy, vec![exploit], Some(adversarial));
        assert!(fb.loop_scores.adversarial_score > 0.0);
        assert_eq!(fb.achieved_level, ValidationLevel::Adversarial);
        assert!(fb.adversarial_result.is_some());
        assert!(fb.gated_confidence <= 100.0);
    }

    #[test]
    fn test_adversarial_result_serialization() {
        let ar = AdversarialResult {
            cwe_id: "CWE-79".into(),
            ruling: AdversarialRuling::Likely,
            confidence: 0.75,
            red_team_exploitable: true,
            blue_team_verdict: "partially_confirmed".into(),
            reasoning: "XSS reflected in some paths".into(),
        };
        let json = serde_json::to_string(&ar).unwrap();
        let parsed: AdversarialResult = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.cwe_id, "CWE-79");
        assert_eq!(parsed.ruling, AdversarialRuling::Likely);
        assert!((parsed.confidence - 0.75).abs() < f64::EPSILON);
    }

    #[test]
    fn test_adversarial_ruling_variants() {
        let variants = [
            AdversarialRuling::Confirmed,
            AdversarialRuling::Likely,
            AdversarialRuling::Disputed,
            AdversarialRuling::NotDemonstrated,
            AdversarialRuling::Inconclusive,
        ];
        for ruling in &variants {
            let json = serde_json::to_string(ruling).unwrap();
            let parsed: AdversarialRuling = serde_json::from_str(&json).unwrap();
            assert_eq!(&parsed, ruling);
        }
    }
}
