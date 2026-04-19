//! Convergence tracking for iterative investigation passes.
//!
//! A pass is considered converged when consecutive passes produce the same
//! finding set (no new findings, no resolved findings).

use pf_workflow::merge::MergedFinding;
use serde::{Deserialize, Serialize};

/// Convergence tracker for iterative investigation passes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvergenceTracker {
    pub passes: Vec<PassMetrics>,
}

/// Metrics for a single investigation pass.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassMetrics {
    pub pass_number: usize,
    pub finding_count: usize,
    pub avg_confidence: f64,
    pub avg_consensus: f64,
    pub new_findings: usize,
    pub resolved_findings: usize,
}

impl ConvergenceTracker {
    pub fn new() -> Self {
        Self { passes: Vec::new() }
    }

    /// Record metrics from a triage pass.
    pub fn record_pass(&mut self, triaged: &[MergedFinding], prev_keys: &[String]) {
        let current_keys = Self::finding_keys(triaged);
        let new_count = current_keys
            .iter()
            .filter(|k| !prev_keys.contains(k))
            .count();
        let resolved = prev_keys
            .iter()
            .filter(|k| !current_keys.contains(k))
            .count();
        let (avg_conf, avg_cons) = if triaged.is_empty() {
            (0.0, 0.0)
        } else {
            let n = triaged.len() as f64;
            (
                triaged.iter().map(|f| f.consensus_confidence).sum::<f64>() / n,
                triaged
                    .iter()
                    .map(|f| f.consensus_count as f64)
                    .sum::<f64>()
                    / n,
            )
        };
        self.passes.push(PassMetrics {
            pass_number: self.passes.len(),
            finding_count: triaged.len(),
            avg_confidence: avg_conf,
            avg_consensus: avg_cons,
            new_findings: new_count,
            resolved_findings: resolved,
        });
    }

    /// Check if findings have converged (no change in last pass).
    pub fn has_converged(&self) -> bool {
        self.passes.len() >= 2
            && self
                .passes
                .last()
                .is_some_and(|p| p.new_findings == 0 && p.resolved_findings == 0)
    }

    /// Extract finding keys for tracking across passes.
    pub fn finding_keys(triaged: &[MergedFinding]) -> Vec<String> {
        triaged
            .iter()
            .map(|f| format!("{}::{}", f.finding.cwe_id, f.finding.resource_id))
            .collect()
    }
}

impl Default for ConvergenceTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_agent::context::Finding;
    use pf_types::weakness::Severity;

    fn make_merged(cwe: &str, sev: Severity, conf: f64, agents: usize) -> MergedFinding {
        MergedFinding {
            finding: Finding {
                id: "test".into(),
                cwe_id: cwe.into(),
                title: format!("{cwe} test"),
                description: "test".into(),
                severity: sev,
                resource_id: "/sub/rg/vm1".into(),
                resource_type: "vm".into(),
                evidence: "test evidence".into(),
                remediation: None,
                confidence: conf,
                agent_name: "agent-a".into(),
                attack_techniques: vec![],
                compliance: vec![],
            },
            consensus_count: agents,
            contributing_agents: (0..agents).map(|i| format!("agent-{i}")).collect(),
            aggregated_evidence: vec!["e1".into()],
            consensus_confidence: conf,
        }
    }

    #[test]
    fn test_convergence_tracker_basic() {
        let mut tracker = ConvergenceTracker::new();
        assert!(!tracker.has_converged());
        let pass1 = vec![make_merged("CWE-89", Severity::High, 0.8, 2)];
        tracker.record_pass(&pass1, &[]);
        assert!(!tracker.has_converged()); // Only 1 pass
        let keys = ConvergenceTracker::finding_keys(&pass1);
        tracker.record_pass(&pass1, &keys);
        assert!(tracker.has_converged()); // Same findings = converged
    }

    #[test]
    fn test_convergence_tracker_not_converged() {
        let mut tracker = ConvergenceTracker::new();
        let pass1 = vec![make_merged("CWE-89", Severity::High, 0.8, 2)];
        tracker.record_pass(&pass1, &[]);
        let keys1 = ConvergenceTracker::finding_keys(&pass1);
        let pass2 = vec![
            make_merged("CWE-89", Severity::High, 0.9, 3),
            make_merged("CWE-79", Severity::Medium, 0.7, 1),
        ];
        tracker.record_pass(&pass2, &keys1);
        assert!(!tracker.has_converged()); // New finding appeared
    }

    #[test]
    fn test_convergence_metrics() {
        let mut tracker = ConvergenceTracker::new();
        let pass1 = vec![
            make_merged("CWE-89", Severity::High, 0.8, 2),
            make_merged("CWE-79", Severity::Medium, 0.6, 1),
        ];
        tracker.record_pass(&pass1, &[]);
        assert_eq!(tracker.passes[0].finding_count, 2);
        assert_eq!(tracker.passes[0].new_findings, 2);
        assert!((tracker.passes[0].avg_confidence - 0.7).abs() < 0.01);
    }
}
