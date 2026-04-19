//! E2E integration test — investigation → gym bridge pipeline.
//!
//! Exercises the full flow: create mock findings → bridge to gym types → score → verify.
//! Covers the Nationfirst ground truth chain (CWE-532, CWE-522, CWE-269, CWE-284,
//! CWE-200, CWE-918) and validates scoring, false positive detection, CWE→phase
//! mapping, D13–D15 gym dispatch, and serde round-tripping.

use pf_agent::context::Finding;
use pf_gym::levels::{DetectionLevel, eval_detection_level};
use pf_investigate::bridge::{BridgeScore, GroundTruth, finding_to_detection, score_investigation};
use pf_types::killchain::KillchainPhase;
use pf_types::weakness::Severity;

/// Nationfirst ground truth CWEs.
const NATIONFIRST_CWES: &[&str] = &[
    "CWE-532", "CWE-522", "CWE-269", "CWE-284", "CWE-200", "CWE-918",
];

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn make_finding(id: &str, cwe: &str, resource: &str, severity: Severity) -> Finding {
    Finding {
        id: id.into(),
        cwe_id: cwe.into(),
        title: format!("Detected {cwe}"),
        description: format!("Investigation found {cwe} in test tenant"),
        severity,
        resource_id: resource.into(),
        resource_type: "azurerm_resource_group".into(),
        evidence: format!("Matched pattern for {cwe}"),
        remediation: Some(format!(
            "Remediate {cwe} by applying the recommended security controls \
             and reviewing resource configuration."
        )),
        confidence: 0.85,
        agent_name: "test-investigator".into(),
        attack_techniques: vec![],
        compliance: vec![],
    }
}

fn nationfirst_findings() -> Vec<Finding> {
    NATIONFIRST_CWES
        .iter()
        .enumerate()
        .map(|(i, cwe)| {
            make_finding(
                &format!("f-{i}"),
                cwe,
                &format!("resource-{cwe}"),
                Severity::Medium,
            )
        })
        .collect()
}

fn nationfirst_ground_truth() -> Vec<GroundTruth> {
    NATIONFIRST_CWES
        .iter()
        .map(|cwe| GroundTruth {
            cwe_id: cwe.to_string(),
            resource_id: format!("resource-{cwe}"),
            is_negative: false,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// 1. Full Nationfirst coverage — precision/recall = 1.0
// ---------------------------------------------------------------------------

#[test]
fn test_mock_tenant_investigation_flow() {
    let findings = nationfirst_findings();
    let gt = nationfirst_ground_truth();
    let score = score_investigation(&findings, &gt);

    assert_eq!(score.total_cases, 6);
    assert_eq!(score.cases_passed, 6);
    assert_eq!(score.true_positive_count, 6);
    assert_eq!(score.false_positive_count, 0);
    assert_eq!(score.false_negative_count, 0);
    assert_eq!(score.precision, 1.0);
    assert_eq!(score.recall, 1.0);
    assert_eq!(score.f1, 1.0);
}

// ---------------------------------------------------------------------------
// 2. Partial coverage — 3/6 findings ⇒ recall ≈ 0.5
// ---------------------------------------------------------------------------

#[test]
fn test_partial_coverage_scoring() {
    let findings: Vec<Finding> = NATIONFIRST_CWES[..3]
        .iter()
        .enumerate()
        .map(|(i, cwe)| {
            make_finding(
                &format!("f-{i}"),
                cwe,
                &format!("resource-{cwe}"),
                Severity::Medium,
            )
        })
        .collect();
    let gt = nationfirst_ground_truth();

    let score = score_investigation(&findings, &gt);

    assert_eq!(score.true_positive_count, 3);
    assert_eq!(score.false_negative_count, 3);
    assert_eq!(score.precision, 1.0);
    assert!(
        (score.recall - 0.5).abs() < 1e-10,
        "recall should be 0.5, got {}",
        score.recall
    );
}

// ---------------------------------------------------------------------------
// 3. False positives — extra findings on negative GT entries drop precision
// ---------------------------------------------------------------------------

#[test]
fn test_false_positives_detection() {
    let mut findings = nationfirst_findings();
    findings.push(make_finding(
        "fp-1",
        "CWE-999",
        "res-clean-1",
        Severity::Low,
    ));
    findings.push(make_finding(
        "fp-2",
        "CWE-998",
        "res-clean-2",
        Severity::Low,
    ));

    let mut gt = nationfirst_ground_truth();
    gt.push(GroundTruth {
        cwe_id: "CWE-999".into(),
        resource_id: "res-clean-1".into(),
        is_negative: true,
    });
    gt.push(GroundTruth {
        cwe_id: "CWE-998".into(),
        resource_id: "res-clean-2".into(),
        is_negative: true,
    });

    let score = score_investigation(&findings, &gt);

    assert_eq!(score.true_positive_count, 6);
    assert_eq!(score.false_positive_count, 2);
    // precision = 6 / (6 + 2) = 0.75
    assert!(
        (score.precision - 0.75).abs() < 1e-10,
        "precision should be 0.75, got {}",
        score.precision
    );
    assert_eq!(score.recall, 1.0);
}

// ---------------------------------------------------------------------------
// 4. Empty findings — nothing detected
// ---------------------------------------------------------------------------

#[test]
fn test_empty_findings() {
    let gt = nationfirst_ground_truth();
    let score = score_investigation(&[], &gt);

    assert_eq!(score.total_cases, 6);
    assert_eq!(score.cases_passed, 0);
    assert_eq!(score.true_positive_count, 0);
    assert_eq!(score.false_negative_count, 6);
    assert_eq!(score.precision, 0.0);
    assert_eq!(score.recall, 0.0);
    assert_eq!(score.f1, 0.0);
}

// ---------------------------------------------------------------------------
// 5. Mixed negative ground truth — some negatives pass, some trigger FP
// ---------------------------------------------------------------------------

#[test]
fn test_mixed_negative_ground_truth() {
    let findings = vec![
        make_finding("f-0", "CWE-532", "res-532", Severity::Medium),
        make_finding("f-1", "CWE-522", "res-522", Severity::High),
        make_finding("f-2", "CWE-269", "res-269", Severity::High),
        // This finding matches a negative GT entry → false positive
        make_finding("f-fp", "CWE-999", "res-clean", Severity::Low),
    ];

    let gt = vec![
        GroundTruth {
            cwe_id: "CWE-532".into(),
            resource_id: "res-532".into(),
            is_negative: false,
        },
        GroundTruth {
            cwe_id: "CWE-522".into(),
            resource_id: "res-522".into(),
            is_negative: false,
        },
        GroundTruth {
            cwe_id: "CWE-269".into(),
            resource_id: "res-269".into(),
            is_negative: false,
        },
        // Negative: findings exist for CWE-999 → FP, case fails
        GroundTruth {
            cwe_id: "CWE-999".into(),
            resource_id: "res-clean".into(),
            is_negative: true,
        },
        // Negative: no findings for CWE-998 → correctly clean, case passes
        GroundTruth {
            cwe_id: "CWE-998".into(),
            resource_id: "res-clean-2".into(),
            is_negative: true,
        },
    ];

    let score = score_investigation(&findings, &gt);

    assert_eq!(score.true_positive_count, 3);
    assert_eq!(
        score.false_positive_count, 1,
        "CWE-999 should be a false positive"
    );
    assert_eq!(score.false_negative_count, 0);
    // 3 positive passed + 1 negative passed (CWE-998) = 4
    assert_eq!(score.cases_passed, 4);
    // precision = 3 / (3 + 1) = 0.75
    assert!((score.precision - 0.75).abs() < 1e-10);
    assert_eq!(score.recall, 1.0);
}

// ---------------------------------------------------------------------------
// 6. CWE → KillchainPhase mapping via finding_to_detection
// ---------------------------------------------------------------------------

#[test]
fn test_finding_to_detection_cwe_mapping() {
    let mapping = [
        ("CWE-532", KillchainPhase::InitialAccess),
        ("CWE-522", KillchainPhase::CredentialAccess),
        ("CWE-269", KillchainPhase::PrivilegeEscalation),
        ("CWE-284", KillchainPhase::PrivilegeEscalation),
        ("CWE-200", KillchainPhase::InitialAccess),
        ("CWE-918", KillchainPhase::LateralMovement),
    ];

    for (cwe, expected_phase) in &mapping {
        let f = make_finding("f1", cwe, "r1", Severity::Medium);
        let det = finding_to_detection(&f);
        assert_eq!(det.cwe_id, *cwe);
        assert_eq!(
            det.phase, *expected_phase,
            "CWE {cwe} should map to {expected_phase:?}"
        );
        assert_eq!(det.resource_refs, vec!["r1"]);
        assert!(det.step_id.is_none());
    }

    // Unknown CWE → Custom phase
    let f = make_finding("f2", "CWE-12345", "r1", Severity::Low);
    let det = finding_to_detection(&f);
    assert_eq!(det.phase, KillchainPhase::Custom("CWE-12345".into()));
}

// ---------------------------------------------------------------------------
// 7. D13, D14, D15 gym levels dispatch and pass with sample findings
// ---------------------------------------------------------------------------

#[test]
fn test_d13_d14_d15_dispatch() {
    let d13 = eval_detection_level(DetectionLevel::D13);
    assert_eq!(d13.level, DetectionLevel::D13);
    assert!(
        d13.passed,
        "D13 should pass with sample findings: {}",
        d13.actual
    );

    let d14 = eval_detection_level(DetectionLevel::D14);
    assert_eq!(d14.level, DetectionLevel::D14);
    assert!(
        d14.passed,
        "D14 should pass with no false positives: {}",
        d14.actual
    );

    let d15 = eval_detection_level(DetectionLevel::D15);
    assert_eq!(d15.level, DetectionLevel::D15);
    assert!(
        d15.passed,
        "D15 should pass with remediation text: {}",
        d15.actual
    );
}

// ---------------------------------------------------------------------------
// 8. BridgeScore serde round-trip
// ---------------------------------------------------------------------------

#[test]
fn test_bridge_score_serialization() {
    let original = BridgeScore {
        total_cases: 8,
        cases_passed: 6,
        true_positive_count: 5,
        false_positive_count: 2,
        false_negative_count: 1,
        precision: 0.714,
        recall: 0.833,
        f1: 0.769,
    };

    let json = serde_json::to_string(&original).expect("serialize BridgeScore");
    let roundtrip: BridgeScore = serde_json::from_str(&json).expect("deserialize BridgeScore");

    assert_eq!(roundtrip.total_cases, original.total_cases);
    assert_eq!(roundtrip.cases_passed, original.cases_passed);
    assert_eq!(roundtrip.true_positive_count, original.true_positive_count);
    assert_eq!(
        roundtrip.false_positive_count,
        original.false_positive_count
    );
    assert_eq!(
        roundtrip.false_negative_count,
        original.false_negative_count
    );
    assert!((roundtrip.precision - original.precision).abs() < 1e-10);
    assert!((roundtrip.recall - original.recall).abs() < 1e-10);
    assert!((roundtrip.f1 - original.f1).abs() < 1e-10);
}
