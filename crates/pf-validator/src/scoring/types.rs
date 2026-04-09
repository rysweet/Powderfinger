//! Types for hierarchical confidence scoring.

use serde::{Deserialize, Serialize};

use crate::exploit_probes::ExploitResult;
use crate::feedback::ValidationFeedback;
use crate::plan_analysis::PlanAnalysisResult;

/// Validation loop levels for hierarchical confidence scoring.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ValidationLevel {
    /// Loop 1: Static analysis only (template syntax, resource coverage, CWE refs)
    Static = 1,
    /// Loop 2: Plan-time validation (terraform plan, resource graph, misconfigs)
    PlanTime = 2,
    /// Loop 3: Deploy-time validation (Azure state queries, resource checks)
    DeployTime = 3,
    /// Loop 4: Exploit validation (CWE-specific exploit probes)
    Exploit = 4,
    /// Loop 5: Adversarial multi-agent review (red/blue/arbiter)
    Adversarial = 5,
}

/// Hierarchical feedback with loop-gated confidence scoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeveledFeedback {
    pub cwe_id: String,
    pub achieved_level: ValidationLevel,
    pub loop_scores: LoopScores,
    pub weighted_confidence: f64,
    pub gated_confidence: f64,
    pub passed: bool,
    pub static_feedback: ValidationFeedback,
    pub plan_feedback: Option<PlanAnalysisResult>,
    pub deploy_results: Vec<DeployCheckResult>,
    pub exploit_results: Vec<ExploitResult>,
    pub adversarial_result: Option<AdversarialResult>,
}

/// Result of a deploy-time resource check (Loop 3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployCheckResult {
    pub resource_id: String,
    pub check_name: String,
    pub passed: bool,
    pub detail: String,
}

/// Result of adversarial multi-agent validation (Loop 5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdversarialResult {
    pub cwe_id: String,
    pub ruling: AdversarialRuling,
    pub confidence: f64,
    pub red_team_exploitable: bool,
    pub blue_team_verdict: String,
    pub reasoning: String,
}

/// Arbiter ruling from adversarial validation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AdversarialRuling {
    Confirmed,
    Likely,
    Disputed,
    NotDemonstrated,
    Inconclusive,
}

/// Individual loop scores for the hierarchical model.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopScores {
    pub static_score: f64,
    pub plan_score: f64,
    pub deploy_score: f64,
    pub exploit_score: f64,
    pub adversarial_score: f64,
}

impl LoopScores {
    /// Compute weighted confidence from loop scores.
    pub fn weighted_confidence(&self) -> f64 {
        (self.static_score * 0.15
            + self.plan_score * 0.20
            + self.deploy_score * 0.25
            + self.exploit_score * 0.30
            + self.adversarial_score * 0.10)
            * 100.0
    }
}
