//! Self-improvement loop — failure analysis and agent prompt proposals (Issue #43 Part 4).

use crate::history::{RunHistory, ScoreDelta};
use crate::runner::CaseResult;
use pf_types::killchain::KillchainPhase;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A proposal to improve a detection agent's prompt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentPromptProposal {
    pub agent_name: String,
    pub failure_pattern: FailurePattern,
    pub suggested_change: String,
    pub expected_improvement: String,
    pub affected_cases: Vec<String>,
    pub status: ProposalStatus,
}

/// Classification of a failure pattern.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailurePattern {
    pub category: FailureCategory,
    pub phase: Option<KillchainPhase>,
    pub cwe_ids: Vec<String>,
    pub count: usize,
    pub description: String,
}

/// Categories of detection failures.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum FailureCategory {
    MissedCwe,
    WrongPhase,
    MissedConnection,
    WrongSeverity,
    FalsePositive,
    MissedResource,
}

/// Status of a prompt improvement proposal.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ProposalStatus {
    Proposed,
    Accepted,
    Rejected,
    Applied,
}

/// Analyze failures from a gym run and generate improvement proposals.
pub fn analyze_failures(results: &[CaseResult]) -> Vec<FailurePattern> {
    let mut patterns: HashMap<String, FailurePattern> = HashMap::new();

    for case in results {
        if case.passed {
            continue;
        }

        let key = if case.is_negative {
            format!("fp-{}", case.expected_cwe)
        } else if case.findings.is_empty() {
            format!("missed-{}", case.expected_cwe)
        } else {
            format!("wrong-{}", case.expected_cwe)
        };

        let category = if case.is_negative {
            FailureCategory::FalsePositive
        } else if case.findings.is_empty() {
            FailureCategory::MissedCwe
        } else {
            FailureCategory::WrongPhase
        };

        let entry = patterns.entry(key).or_insert_with(|| FailurePattern {
            category,
            phase: None,
            cwe_ids: vec![],
            count: 0,
            description: String::new(),
        });

        entry.count += 1;
        if !entry.cwe_ids.contains(&case.expected_cwe) {
            entry.cwe_ids.push(case.expected_cwe.clone());
        }
    }

    // Set descriptions
    for pattern in patterns.values_mut() {
        pattern.description = match pattern.category {
            FailureCategory::MissedCwe => {
                format!(
                    "Detector missed {} CWE(s): {}",
                    pattern.count,
                    pattern.cwe_ids.join(", ")
                )
            }
            FailureCategory::FalsePositive => {
                format!(
                    "False positive on {} hardened case(s): {}",
                    pattern.count,
                    pattern.cwe_ids.join(", ")
                )
            }
            _ => format!(
                "{} failure(s) on {}",
                pattern.count,
                pattern.cwe_ids.join(", ")
            ),
        };
    }

    patterns.into_values().collect()
}

/// Generate agent prompt proposals from failure patterns.
pub fn generate_proposals(patterns: &[FailurePattern]) -> Vec<AgentPromptProposal> {
    let mut proposals = Vec::new();

    for pattern in patterns {
        let (agent, change) = match pattern.category {
            FailureCategory::MissedCwe => (
                "misconfig-auditor",
                format!(
                    "Add detection rules for CWE(s): {}. \
                     These CWEs were missed in {} case(s).",
                    pattern.cwe_ids.join(", "),
                    pattern.count
                ),
            ),
            FailureCategory::WrongPhase => (
                "attack-path-synthesizer",
                format!(
                    "Improve phase assignment for CWE(s): {}. \
                     {} case(s) had incorrect phase classification.",
                    pattern.cwe_ids.join(", "),
                    pattern.count
                ),
            ),
            FailureCategory::MissedConnection => (
                "credential-chain-analyst",
                format!(
                    "Improve data-flow tracking for connections involving: {}.",
                    pattern.cwe_ids.join(", ")
                ),
            ),
            FailureCategory::FalsePositive => (
                "posture-mapper",
                format!(
                    "Reduce false positives on hardened CWE(s): {}. \
                     {} false alarm(s) on remediated infrastructure.",
                    pattern.cwe_ids.join(", "),
                    pattern.count
                ),
            ),
            FailureCategory::WrongSeverity => (
                "misconfig-auditor",
                format!("Calibrate severity for: {}", pattern.cwe_ids.join(", ")),
            ),
            FailureCategory::MissedResource => (
                "iam-path-analyst",
                format!(
                    "Improve resource identification for: {}",
                    pattern.cwe_ids.join(", ")
                ),
            ),
        };

        proposals.push(AgentPromptProposal {
            agent_name: agent.to_string(),
            failure_pattern: pattern.clone(),
            suggested_change: change,
            expected_improvement: format!(
                "Fix {} failure(s) affecting {} CWE(s)",
                pattern.count,
                pattern.cwe_ids.len()
            ),
            affected_cases: pattern.cwe_ids.clone(),
            status: ProposalStatus::Proposed,
        });
    }

    proposals
}

/// Check if a proposal is case-specific (overfitting risk) vs generalizable.
pub fn is_generalizable(proposal: &AgentPromptProposal) -> bool {
    // Reject proposals that affect only 1 case — likely overfitting
    proposal.failure_pattern.count >= 2 || proposal.failure_pattern.cwe_ids.len() >= 2
}

/// Apply accepted proposals by appending improvement notes to agent markdown files.
/// Returns the number of proposals successfully applied.
pub fn apply_accepted_proposals(
    proposals: &mut [AgentPromptProposal],
    agents_dir: &std::path::Path,
) -> usize {
    let mut applied = 0;

    for proposal in proposals.iter_mut() {
        if proposal.status != ProposalStatus::Accepted {
            continue;
        }
        if !is_generalizable(proposal) {
            proposal.status = ProposalStatus::Rejected;
            continue;
        }

        // Reject agent names with path separators to prevent directory traversal.
        if proposal.agent_name.contains('/')
            || proposal.agent_name.contains('\\')
            || proposal.agent_name.contains("..")
        {
            tracing::warn!(
                agent_name = %proposal.agent_name,
                "skipping proposal with invalid agent_name: path traversal rejected"
            );
            proposal.status = ProposalStatus::Rejected;
            continue;
        }
        let agent_file = agents_dir.join(format!("{}.md", proposal.agent_name));
        if !agent_file.exists() {
            continue;
        }

        let existing = match std::fs::read_to_string(&agent_file) {
            Ok(c) => c,
            Err(e) => {
                eprintln!(
                    "warning: cannot read agent file {} for improvement annotation: {e}",
                    agent_file.display()
                );
                continue;
            }
        };

        let improvement_section = format!(
            "\n\n## Gym Improvement ({})\n\n\
             **Pattern**: {:?} — {} occurrence(s)\n\
             **CWEs**: {}\n\
             **Change**: {}\n\
             **Expected**: {}\n",
            chrono::Utc::now().format("%Y-%m-%d"),
            proposal.failure_pattern.category,
            proposal.failure_pattern.count,
            proposal.failure_pattern.cwe_ids.join(", "),
            proposal.suggested_change,
            proposal.expected_improvement,
        );

        let updated = format!("{existing}{improvement_section}");
        if std::fs::write(&agent_file, updated).is_ok() {
            proposal.status = ProposalStatus::Applied;
            applied += 1;
        }
    }

    applied
}

/// Evaluate improvement delta from a gym cycle.
pub fn evaluate_cycle(
    history: &RunHistory,
    before_id: &str,
    after_id: &str,
) -> Option<CycleEvaluation> {
    let delta = history.delta(before_id, after_id)?;
    let regression = history.has_regression(before_id, after_id)?;

    let verdict = if regression {
        CycleVerdict::Regressed
    } else if delta.cwe_f1_delta >= 0.03 {
        CycleVerdict::Improved
    } else {
        CycleVerdict::Stable
    };

    Some(CycleEvaluation {
        delta,
        has_regression: regression,
        verdict,
    })
}

/// Result of evaluating a gym improvement cycle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CycleEvaluation {
    pub delta: ScoreDelta,
    pub has_regression: bool,
    pub verdict: CycleVerdict,
}

/// Verdict for an improvement cycle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum CycleVerdict {
    Improved,
    Stable,
    Regressed,
}
