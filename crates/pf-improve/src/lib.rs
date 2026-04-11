//! pf-improve — Self-improvement loop for Powderfinger investigation agents.
//!
//! Implements the gym-climbing cycle: deploy known-vulnerable infrastructure,
//! run investigation workflows, score against ground truth, analyze failures,
//! generate and apply improvement proposals, verify no regressions.

pub mod climber;
pub mod knowledge;
pub mod proposals;

use serde::{Deserialize, Serialize};

/// Result of a single improvement cycle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CycleResult {
    pub cycle_id: String,
    pub before_score: f64,
    pub after_score: f64,
    pub proposals_generated: usize,
    pub proposals_applied: usize,
    pub proposals_rejected: usize,
    pub regressions_detected: bool,
    pub verdict: CycleVerdict,
    pub duration_ms: u64,
    pub cost_usd: f64,
}

/// Verdict for an improvement cycle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum CycleVerdict {
    Improved,
    Stable,
    Regressed,
    RolledBack,
}

/// Configuration for gym-climbing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClimbConfig {
    pub target_d_level: u32,
    pub max_cycles: u32,
    pub min_improvement_per_cycle: f64,
    pub agents_dir: String,
    pub knowledge_dir: String,
    pub rollback_on_regression: bool,
}

impl Default for ClimbConfig {
    fn default() -> Self {
        Self {
            target_d_level: 12,
            max_cycles: 10,
            min_improvement_per_cycle: 0.01,
            agents_dir: "agents".into(),
            knowledge_dir: "data/knowledge".into(),
            rollback_on_regression: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let cfg = ClimbConfig::default();
        assert_eq!(cfg.target_d_level, 12);
        assert_eq!(cfg.max_cycles, 10);
        assert!(cfg.rollback_on_regression);
    }

    #[test]
    fn test_cycle_verdict() {
        assert_ne!(CycleVerdict::Improved, CycleVerdict::Regressed);
        assert_eq!(CycleVerdict::Stable, CycleVerdict::Stable);
    }
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod lib_tests;
