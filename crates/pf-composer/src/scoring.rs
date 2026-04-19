//! Exploitability scoring for attack graph edges (#220).
//!
//! Computes scores based on weakness severity, complexity, and
//! attack technique characteristics.

use pf_types::attack_graph::{AttackComplexity, ExploitabilityScore};
use pf_types::weakness::Severity;

/// Compute an exploitability score from weakness attributes.
///
/// SEC-GRAPH-4: Result is always in [0.0, 10.0]; non-finite → 0.0.
pub fn compute_exploitability(
    severity: &Severity,
    complexity: &AttackComplexity,
    has_public_exploit: bool,
) -> ExploitabilityScore {
    let base = match severity {
        Severity::Critical => 9.0,
        Severity::High => 7.0,
        Severity::Medium => 5.0,
        Severity::Low => 3.0,
    };
    let complexity_factor = match complexity {
        AttackComplexity::Low => 1.0,
        AttackComplexity::Medium => 0.7,
        AttackComplexity::High => 0.4,
    };
    let exploit_bonus = if has_public_exploit { 1.0 } else { 0.0 };

    ExploitabilityScore::new(base * complexity_factor + exploit_bonus)
}

/// Aggregate a path score from edge scores.
///
/// Uses minimum score (weakest link determines path difficulty).
pub fn aggregate_path_score(edge_scores: &[ExploitabilityScore]) -> f64 {
    if edge_scores.is_empty() {
        return 0.0;
    }
    edge_scores
        .iter()
        .map(|s| s.value())
        .fold(f64::INFINITY, f64::min)
}

#[cfg(test)]
#[path = "scoring_tests.rs"]
mod scoring_tests;
