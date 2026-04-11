//! Extended proposal types for self-improvement.

use serde::{Deserialize, Serialize};

/// Types of improvement proposals the system can generate.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ProposalType {
    AgentPrompt {
        agent_name: String,
        section: String,
        change: String,
    },
    NewTool {
        tool_name: String,
        description: String,
    },
    WorkflowReorder {
        workflow: String,
        new_order: Vec<String>,
    },
    PatternSwitch {
        from: String,
        to: String,
        rationale: String,
    },
    ThresholdTune {
        metric: String,
        old_value: f64,
        new_value: f64,
    },
}

/// An improvement proposal with validation status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImprovementProposal {
    pub id: String,
    pub proposal_type: ProposalType,
    pub rationale: String,
    pub expected_impact: f64,
    pub affected_cases: Vec<String>,
    pub status: ProposalStatus,
    pub holdout_validated: bool,
}

/// Status of a proposal through the review pipeline.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ProposalStatus {
    Generated,
    UnderReview,
    Accepted,
    Applied,
    Rejected,
    RolledBack,
}

/// Validate a proposal against holdout test cases.
pub fn validate_against_holdout(proposal: &ImprovementProposal, holdout_pass_rate: f64) -> bool {
    // A proposal passes holdout if it doesn't degrade performance
    // on cases not in its affected_cases set
    holdout_pass_rate >= 0.95 && proposal.expected_impact > 0.0
}

/// Check if a proposal is generalizable (not overfitting).
pub fn is_generalizable(proposal: &ImprovementProposal) -> bool {
    proposal.affected_cases.len() >= 2
}

#[cfg(test)]
#[path = "proposals_tests.rs"]
mod proposals_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proposal_types() {
        let p = ProposalType::AgentPrompt {
            agent_name: "vuln-correlator".into(),
            section: "detection-rules".into(),
            change: "Add CWE-89 SQL pattern".into(),
        };
        assert!(matches!(p, ProposalType::AgentPrompt { .. }));
    }

    #[test]
    fn test_holdout_validation() {
        let proposal = ImprovementProposal {
            id: "p1".into(),
            proposal_type: ProposalType::ThresholdTune {
                metric: "cwe_f1".into(),
                old_value: 0.7,
                new_value: 0.75,
            },
            rationale: "Tune threshold".into(),
            expected_impact: 0.05,
            affected_cases: vec!["c1".into(), "c2".into()],
            status: ProposalStatus::Generated,
            holdout_validated: false,
        };
        assert!(validate_against_holdout(&proposal, 0.98));
        assert!(!validate_against_holdout(&proposal, 0.90));
    }

    #[test]
    fn test_generalizability() {
        let mut p = ImprovementProposal {
            id: "p1".into(),
            proposal_type: ProposalType::AgentPrompt {
                agent_name: "test".into(),
                section: "rules".into(),
                change: "add rule".into(),
            },
            rationale: "test".into(),
            expected_impact: 0.1,
            affected_cases: vec!["c1".into()],
            status: ProposalStatus::Generated,
            holdout_validated: false,
        };
        assert!(!is_generalizable(&p));
        p.affected_cases.push("c2".into());
        assert!(is_generalizable(&p));
    }
}
