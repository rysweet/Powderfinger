//! Overfitting reviewer — structured review of improvement proposals.
//!
//! Goes beyond the simple `is_generalizable()` heuristic by applying
//! multi-criteria review: cross-CWE coverage, failure-pattern breadth,
//! severity distribution, and specificity analysis.

use crate::improve::{AgentPromptProposal, FailureCategory, ProposalStatus, is_generalizable};
use crate::runner::CaseResult;
use serde::{Deserialize, Serialize};

/// Verdict from the overfitting reviewer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ReviewVerdict {
    /// Proposal is generalizable — safe to apply.
    Approve,
    /// Proposal is likely overfitting — reject.
    Reject,
    /// Proposal needs human review (borderline).
    NeedsReview,
}

/// Detailed review of a single proposal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposalReview {
    pub proposal_agent: String,
    pub verdict: ReviewVerdict,
    pub reasons: Vec<String>,
    pub generalizability_score: f64,
    pub cwe_breadth: usize,
    pub failure_count: usize,
}

/// Overfitting reviewer that evaluates improvement proposals.
pub struct OverfittingReviewer {
    /// Minimum CWE breadth for auto-approval.
    min_cwe_breadth: usize,
    /// Minimum failure count for auto-approval.
    min_failure_count: usize,
    /// Minimum generalizability score (0.0-1.0).
    min_score: f64,
}

impl Default for OverfittingReviewer {
    fn default() -> Self {
        Self {
            min_cwe_breadth: 2,
            min_failure_count: 2,
            min_score: 0.4,
        }
    }
}

impl OverfittingReviewer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Review a single proposal.
    pub fn review(&self, proposal: &AgentPromptProposal) -> ProposalReview {
        let mut reasons = Vec::new();
        let mut score = 0.0;
        let pattern = &proposal.failure_pattern;

        // Criterion 1: Heuristic check
        if is_generalizable(proposal) {
            score += 0.25;
            reasons.push("Heuristic: generalizable (multi-case/multi-CWE)".into());
        } else {
            reasons.push("Heuristic: single-case, possible overfitting".into());
        }

        // Criterion 2: CWE breadth
        let cwe_breadth = pattern.cwe_ids.len();
        if cwe_breadth >= self.min_cwe_breadth {
            score += 0.25;
            reasons.push(format!("CWE breadth: {cwe_breadth} (sufficient)"));
        } else {
            reasons.push(format!("CWE breadth: {cwe_breadth} (narrow)"));
        }

        // Criterion 3: Failure count
        if pattern.count >= self.min_failure_count {
            score += 0.25;
            reasons.push(format!("Failure count: {} (sufficient)", pattern.count));
        } else {
            reasons.push(format!("Failure count: {} (low)", pattern.count));
        }

        // Criterion 4: Category-based analysis
        score += category_weight(&pattern.category);
        reasons.push(format!(
            "Category: {:?} (weight {:.2})",
            pattern.category,
            category_weight(&pattern.category)
        ));

        let verdict = if score >= 0.75 {
            ReviewVerdict::Approve
        } else if score >= self.min_score {
            ReviewVerdict::NeedsReview
        } else {
            ReviewVerdict::Reject
        };

        ProposalReview {
            proposal_agent: proposal.agent_name.clone(),
            verdict,
            reasons,
            generalizability_score: score,
            cwe_breadth,
            failure_count: pattern.count,
        }
    }

    /// Review all proposals and return accepted ones (auto-filtered).
    pub fn review_all(&self, proposals: &[AgentPromptProposal]) -> Vec<ProposalReview> {
        proposals.iter().map(|p| self.review(p)).collect()
    }

    /// Apply review verdicts to proposals, setting status accordingly.
    pub fn apply_verdicts(
        &self,
        proposals: &mut [AgentPromptProposal],
        reviews: &[ProposalReview],
    ) -> ReviewSummary {
        let mut approved = 0;
        let mut rejected = 0;
        let mut needs_review = 0;

        for (proposal, review) in proposals.iter_mut().zip(reviews.iter()) {
            match review.verdict {
                ReviewVerdict::Approve => {
                    proposal.status = ProposalStatus::Accepted;
                    approved += 1;
                }
                ReviewVerdict::Reject => {
                    proposal.status = ProposalStatus::Rejected;
                    rejected += 1;
                }
                ReviewVerdict::NeedsReview => {
                    needs_review += 1;
                    // Leave status as Proposed for human review
                }
            }
        }

        ReviewSummary {
            total: proposals.len(),
            approved,
            rejected,
            needs_review,
        }
    }

    /// Full pipeline: analyze failures → generate proposals → review → filter.
    pub fn review_from_failures(
        &self,
        case_results: &[CaseResult],
    ) -> (Vec<AgentPromptProposal>, Vec<ProposalReview>, ReviewSummary) {
        use crate::improve::{analyze_failures, generate_proposals};

        let patterns = analyze_failures(case_results);
        let mut proposals = generate_proposals(&patterns);
        let reviews = self.review_all(&proposals);
        let summary = self.apply_verdicts(&mut proposals, &reviews);

        (proposals, reviews, summary)
    }
}

/// Summary of a review batch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewSummary {
    pub total: usize,
    pub approved: usize,
    pub rejected: usize,
    pub needs_review: usize,
}

/// Category-specific weight for generalizability scoring.
fn category_weight(category: &FailureCategory) -> f64 {
    match category {
        // Missed CWEs are often structural — higher generalizability
        FailureCategory::MissedCwe => 0.20,
        // Wrong phase is often a classification issue — moderately generalizable
        FailureCategory::WrongPhase => 0.15,
        // False positives on hardened cases — important to fix broadly
        FailureCategory::FalsePositive => 0.20,
        // Missed connections — structural, generalizable
        FailureCategory::MissedConnection => 0.15,
        // Severity calibration — often case-specific
        FailureCategory::WrongSeverity => 0.10,
        // Missed resources — moderately generalizable
        FailureCategory::MissedResource => 0.15,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::improve::FailurePattern;

    fn make_pattern(category: FailureCategory, count: usize, cwes: Vec<&str>) -> FailurePattern {
        FailurePattern {
            category,
            phase: None,
            cwe_ids: cwes.into_iter().map(String::from).collect(),
            count,
            description: "test".into(),
        }
    }

    fn make_proposal(pattern: FailurePattern) -> AgentPromptProposal {
        AgentPromptProposal {
            agent_name: "test-agent".into(),
            failure_pattern: pattern,
            suggested_change: "test change".into(),
            expected_improvement: "test improvement".into(),
            affected_cases: vec![],
            status: ProposalStatus::Proposed,
        }
    }

    #[test]
    fn test_reviewer_approves_broad_proposal() {
        let reviewer = OverfittingReviewer::new();
        let pattern = make_pattern(
            FailureCategory::MissedCwe,
            5,
            vec!["CWE-89", "CWE-79", "CWE-22"],
        );
        let proposal = make_proposal(pattern);
        let review = reviewer.review(&proposal);

        assert_eq!(review.verdict, ReviewVerdict::Approve);
        assert!(review.generalizability_score >= 0.75);
        assert_eq!(review.cwe_breadth, 3);
    }

    #[test]
    fn test_reviewer_rejects_narrow_proposal() {
        let reviewer = OverfittingReviewer::new();
        let pattern = make_pattern(FailureCategory::WrongSeverity, 1, vec!["CWE-89"]);
        let proposal = make_proposal(pattern);
        let review = reviewer.review(&proposal);

        assert_eq!(review.verdict, ReviewVerdict::Reject);
        assert!(review.generalizability_score < 0.4);
    }

    #[test]
    fn test_reviewer_borderline_needs_review() {
        let reviewer = OverfittingReviewer::new();
        let pattern = make_pattern(FailureCategory::MissedCwe, 3, vec!["CWE-89"]);
        let proposal = make_proposal(pattern);
        let review = reviewer.review(&proposal);

        assert_eq!(review.verdict, ReviewVerdict::NeedsReview);
    }

    #[test]
    fn test_apply_verdicts() {
        let reviewer = OverfittingReviewer::new();
        let broad = make_proposal(make_pattern(
            FailureCategory::MissedCwe,
            5,
            vec!["CWE-89", "CWE-79", "CWE-22"],
        ));
        let narrow = make_proposal(make_pattern(
            FailureCategory::WrongSeverity,
            1,
            vec!["CWE-89"],
        ));
        let mut proposals = vec![broad, narrow];
        let reviews = reviewer.review_all(&proposals);
        let summary = reviewer.apply_verdicts(&mut proposals, &reviews);

        assert_eq!(summary.approved, 1);
        assert_eq!(summary.rejected, 1);
        assert_eq!(proposals[0].status, ProposalStatus::Accepted);
        assert_eq!(proposals[1].status, ProposalStatus::Rejected);
    }

    #[test]
    fn test_review_from_failures() {
        let reviewer = OverfittingReviewer::new();
        let cases = vec![
            CaseResult {
                case_id: "c1".into(),
                expected_cwe: "CWE-89".into(),
                findings: vec![],
                passed: false,
                is_negative: false,
            },
            CaseResult {
                case_id: "c2".into(),
                expected_cwe: "CWE-79".into(),
                findings: vec![],
                passed: false,
                is_negative: false,
            },
        ];
        let (proposals, reviews, summary) = reviewer.review_from_failures(&cases);
        assert_eq!(proposals.len(), reviews.len());
        assert_eq!(summary.total, proposals.len());
    }

    #[test]
    fn test_category_weights() {
        assert!(
            category_weight(&FailureCategory::MissedCwe)
                > category_weight(&FailureCategory::WrongSeverity)
        );
        assert!(
            category_weight(&FailureCategory::FalsePositive)
                > category_weight(&FailureCategory::WrongSeverity)
        );
    }
}
