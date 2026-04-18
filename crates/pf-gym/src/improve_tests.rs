//! Tests for [`crate::improve`]. Split out to keep the module under the
//! 400-line workspace cap.

#![cfg(test)]

use crate::improve::*;
use crate::runner::CaseResult;
use crate::scorer::DetectionFinding;
use pf_types::killchain::KillchainPhase;

fn failed_case(cwe: &str) -> CaseResult {
    CaseResult {
        case_id: format!("test-{cwe}"),
        expected_cwe: cwe.into(),
        is_negative: false,
        findings: vec![],
        passed: false,
    }
}

fn fp_case(cwe: &str) -> CaseResult {
    CaseResult {
        case_id: format!("test-{cwe}-neg"),
        expected_cwe: cwe.into(),
        is_negative: true,
        findings: vec![DetectionFinding {
            cwe_id: cwe.into(),
            phase: KillchainPhase::InitialAccess,
            resource_refs: vec![],
            severity: pf_types::weakness::Severity::Medium,
            evidence: "false alarm".into(),
            step_id: None,
        }],
        passed: false,
    }
}

#[test]
fn test_analyze_failures_missed() {
    let results = vec![failed_case("CWE-89"), failed_case("CWE-79")];
    let patterns = analyze_failures(&results);
    assert_eq!(patterns.len(), 2);
    assert!(
        patterns
            .iter()
            .all(|p| p.category == FailureCategory::MissedCwe)
    );
}

#[test]
fn test_analyze_failures_fp() {
    let results = vec![fp_case("CWE-532")];
    let patterns = analyze_failures(&results);
    assert_eq!(patterns.len(), 1);
    assert_eq!(patterns[0].category, FailureCategory::FalsePositive);
}

#[test]
fn test_generate_proposals() {
    let results = vec![failed_case("CWE-89"), failed_case("CWE-79")];
    let patterns = analyze_failures(&results);
    let proposals = generate_proposals(&patterns);
    assert_eq!(proposals.len(), 2);
    assert!(
        proposals
            .iter()
            .all(|p| p.agent_name == "misconfig-auditor")
    );
}

#[test]
fn test_generalizability_check() {
    let pattern = FailurePattern {
        category: FailureCategory::MissedCwe,
        phase: None,
        cwe_ids: vec!["CWE-89".into()],
        count: 1,
        description: "single case".into(),
    };
    let proposal = AgentPromptProposal {
        agent_name: "test".into(),
        failure_pattern: pattern,
        suggested_change: "test".into(),
        expected_improvement: "test".into(),
        affected_cases: vec!["CWE-89".into()],
        status: ProposalStatus::Proposed,
    };
    assert!(!is_generalizable(&proposal));

    let mut multi = proposal.clone();
    multi.failure_pattern.count = 3;
    assert!(is_generalizable(&multi));
}

#[test]
fn test_apply_accepted_proposals() {
    let tmp = std::env::temp_dir().join("pf-gym-apply-test");
    let _ = std::fs::create_dir_all(&tmp);
    std::fs::write(tmp.join("misconfig-auditor.md"), "# Base\n").unwrap();
    let pattern = FailurePattern {
        category: FailureCategory::MissedCwe,
        phase: None,
        cwe_ids: vec!["CWE-89".into(), "CWE-79".into()],
        count: 3,
        description: "missed".into(),
    };
    let mut proposals = vec![AgentPromptProposal {
        agent_name: "misconfig-auditor".into(),
        failure_pattern: pattern,
        suggested_change: "Add rules".into(),
        expected_improvement: "Fix 3".into(),
        affected_cases: vec!["CWE-89".into()],
        status: ProposalStatus::Accepted,
    }];
    let applied = apply_accepted_proposals(&mut proposals, &tmp);
    assert_eq!(applied, 1);
    assert_eq!(proposals[0].status, ProposalStatus::Applied);
    let content = std::fs::read_to_string(tmp.join("misconfig-auditor.md")).unwrap();
    assert!(content.contains("Gym Improvement") && content.contains("CWE-89"));
    let _ = std::fs::remove_dir_all(&tmp);
}
