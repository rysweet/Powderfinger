//! Extra tests for proposals module.

use super::*;

fn make_proposal(pt: ProposalType, impact: f64, cases: Vec<&str>) -> ImprovementProposal {
    ImprovementProposal {
        id: "p-test".into(),
        proposal_type: pt,
        rationale: "test rationale".into(),
        expected_impact: impact,
        affected_cases: cases.into_iter().map(String::from).collect(),
        status: ProposalStatus::Generated,
        holdout_validated: false,
    }
}

#[test]
fn test_all_proposal_type_variants_serde() {
    let variants: Vec<ProposalType> = vec![
        ProposalType::AgentPrompt {
            agent_name: "scanner".into(),
            section: "rules".into(),
            change: "add rule".into(),
        },
        ProposalType::NewTool {
            tool_name: "nmap-wrapper".into(),
            description: "Network scanner".into(),
        },
        ProposalType::WorkflowReorder {
            workflow: "pipeline-1".into(),
            new_order: vec!["a".into(), "b".into(), "c".into()],
        },
        ProposalType::PatternSwitch {
            from: "pipeline".into(),
            to: "swarm".into(),
            rationale: "faster".into(),
        },
        ProposalType::ThresholdTune {
            metric: "precision".into(),
            old_value: 0.8,
            new_value: 0.85,
        },
    ];
    for v in &variants {
        let json = serde_json::to_string(v).unwrap();
        let deser: ProposalType = serde_json::from_str(&json).unwrap();
        assert_eq!(&deser, v);
    }
}

#[test]
fn test_all_proposal_status_variants_serde() {
    let statuses = [
        ProposalStatus::Generated,
        ProposalStatus::UnderReview,
        ProposalStatus::Accepted,
        ProposalStatus::Applied,
        ProposalStatus::Rejected,
        ProposalStatus::RolledBack,
    ];
    for s in &statuses {
        let json = serde_json::to_string(s).unwrap();
        let deser: ProposalStatus = serde_json::from_str(&json).unwrap();
        assert_eq!(&deser, s);
    }
}

#[test]
fn test_improvement_proposal_serde_roundtrip() {
    let p = make_proposal(
        ProposalType::NewTool {
            tool_name: "trivy".into(),
            description: "container scanner".into(),
        },
        0.15,
        vec!["case-1", "case-2"],
    );
    let json = serde_json::to_string(&p).unwrap();
    let deser: ImprovementProposal = serde_json::from_str(&json).unwrap();
    assert_eq!(deser.id, "p-test");
    assert_eq!(deser.affected_cases.len(), 2);
    assert!(!deser.holdout_validated);
}

#[test]
fn test_holdout_validation_zero_impact() {
    let p = make_proposal(
        ProposalType::ThresholdTune {
            metric: "recall".into(),
            old_value: 0.9,
            new_value: 0.9,
        },
        0.0, // zero impact
        vec!["c1", "c2"],
    );
    // Even with high holdout rate, zero impact should fail
    assert!(!validate_against_holdout(&p, 0.99));
}

#[test]
fn test_holdout_validation_negative_impact() {
    let p = make_proposal(
        ProposalType::ThresholdTune {
            metric: "recall".into(),
            old_value: 0.9,
            new_value: 0.85,
        },
        -0.05, // negative impact
        vec!["c1", "c2"],
    );
    assert!(!validate_against_holdout(&p, 0.99));
}

#[test]
fn test_holdout_validation_boundary() {
    let p = make_proposal(
        ProposalType::AgentPrompt {
            agent_name: "a".into(),
            section: "s".into(),
            change: "c".into(),
        },
        0.01,
        vec!["c1"],
    );
    // Exactly at 0.95 threshold
    assert!(validate_against_holdout(&p, 0.95));
    // Just below threshold
    assert!(!validate_against_holdout(&p, 0.9499));
}

#[test]
fn test_generalizability_empty_cases() {
    let p = make_proposal(
        ProposalType::NewTool {
            tool_name: "t".into(),
            description: "d".into(),
        },
        0.1,
        vec![],
    );
    assert!(!is_generalizable(&p));
}

#[test]
fn test_generalizability_exactly_two_cases() {
    let p = make_proposal(
        ProposalType::NewTool {
            tool_name: "t".into(),
            description: "d".into(),
        },
        0.1,
        vec!["c1", "c2"],
    );
    assert!(is_generalizable(&p));
}
