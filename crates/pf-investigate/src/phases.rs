//! Multi-phase investigation pipeline.
//!
//! Implements the 5-loop validation architecture:
//! 1. Static scan — pattern-based finding detection
//! 2. Agentic swarm — LLM agents analyze resources in parallel
//! 3. Targeted deep-dive — specialist agents investigate top findings
//! 4. Cross-validation — agents validate each other's findings
//! 5. Triage & synthesis — deduplicate, score, and prioritize

use pf_agent::result::AgentResult;
use pf_workflow::merge::{MergeConfig, MergedFinding, merge_findings_with_consensus};
use serde::{Deserialize, Serialize};

/// Phase of the investigation pipeline.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum InvestigationPhase {
    StaticScan,
    AgenticSwarm,
    TargetedDeepDive,
    CrossValidation,
    TriageSynthesis,
}

impl std::fmt::Display for InvestigationPhase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StaticScan => write!(f, "static-scan"),
            Self::AgenticSwarm => write!(f, "agentic-swarm"),
            Self::TargetedDeepDive => write!(f, "targeted-deep-dive"),
            Self::CrossValidation => write!(f, "cross-validation"),
            Self::TriageSynthesis => write!(f, "triage-synthesis"),
        }
    }
}

/// Result of a single investigation phase.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhaseResult {
    pub phase: InvestigationPhase,
    pub agent_results: Vec<AgentResult>,
    pub findings_before: usize,
    pub findings_after: usize,
    pub duration_ms: u64,
}

/// Result of the full multi-phase pipeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineResult {
    pub phases: Vec<PhaseResult>,
    pub merged_findings: Vec<MergedFinding>,
    pub total_duration_ms: u64,
    pub total_findings_raw: usize,
    pub total_findings_deduped: usize,
}

/// Select which CWEs/resources to deep-dive based on initial findings.
pub fn select_deepdive_targets(
    findings: &[MergedFinding],
    max_targets: usize,
) -> Vec<DeepDiveTarget> {
    findings
        .iter()
        .filter(|f| {
            f.finding.severity == pf_types::weakness::Severity::Critical
                || f.finding.severity == pf_types::weakness::Severity::High
        })
        .take(max_targets)
        .map(|f| DeepDiveTarget {
            cwe_id: f.finding.cwe_id.clone(),
            resource_id: f.finding.resource_id.clone(),
            initial_confidence: f.consensus_confidence,
            consensus_count: f.consensus_count,
        })
        .collect()
}

/// A finding that needs specialist deep-dive investigation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepDiveTarget {
    pub cwe_id: String,
    pub resource_id: String,
    pub initial_confidence: f64,
    pub consensus_count: usize,
}

/// Run the triage/synthesis phase: merge, deduplicate, consensus-score.
pub fn run_triage(all_agent_results: &[AgentResult]) -> Vec<MergedFinding> {
    let config = MergeConfig {
        consensus_boost_per_agent: 0.05,
        max_consensus_boost: 0.25,
        enable_fuzzy_dedup: true,
    };
    merge_findings_with_consensus(all_agent_results, &config)
}

/// Build a context supplement for deep-dive agents from prior findings.
pub fn findings_as_context(findings: &[MergedFinding]) -> String {
    let mut ctx = String::from("Prior investigation findings:\n\n");
    for (i, f) in findings.iter().take(20).enumerate() {
        let evidence: String = f.finding.evidence.chars().take(200).collect();
        ctx.push_str(&format!(
            "{}. [{:?}] {} — {} (confidence: {:.0}%, {} agents agree)\n   Resource: {}\n   Evidence: {}\n\n",
            i + 1,
            f.finding.severity,
            f.finding.cwe_id,
            f.finding.title,
            f.consensus_confidence * 100.0,
            f.consensus_count,
            f.finding.resource_id,
            evidence,
        ));
    }
    ctx
}

/// Identify findings that should be cross-validated (high value, low consensus).
pub fn needs_cross_validation(findings: &[MergedFinding]) -> Vec<&MergedFinding> {
    findings
        .iter()
        .filter(|f| {
            // High severity but only 1 agent found it — needs validation
            (f.finding.severity == pf_types::weakness::Severity::Critical
                || f.finding.severity == pf_types::weakness::Severity::High)
                && f.consensus_count == 1
        })
        .collect()
}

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
    use pf_agent::result::AgentFinding;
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
            },
            consensus_count: agents,
            contributing_agents: (0..agents).map(|i| format!("agent-{i}")).collect(),
            aggregated_evidence: vec!["e1".into()],
            consensus_confidence: conf,
        }
    }

    #[test]
    fn test_select_deepdive_targets() {
        let findings = vec![
            make_merged("CWE-89", Severity::Critical, 0.9, 3),
            make_merged("CWE-79", Severity::Low, 0.5, 1),
            make_merged("CWE-284", Severity::High, 0.8, 2),
        ];
        let targets = select_deepdive_targets(&findings, 5);
        assert_eq!(targets.len(), 2); // Only Critical + High
        assert_eq!(targets[0].cwe_id, "CWE-89");
        assert_eq!(targets[1].cwe_id, "CWE-284");
    }

    #[test]
    fn test_needs_cross_validation() {
        let findings = vec![
            make_merged("CWE-89", Severity::Critical, 0.9, 1), // Single agent, critical
            make_merged("CWE-79", Severity::Critical, 0.9, 3), // 3 agents agree
            make_merged("CWE-284", Severity::Low, 0.5, 1),     // Low severity
        ];
        let needs_xval = needs_cross_validation(&findings);
        assert_eq!(needs_xval.len(), 1);
        assert_eq!(needs_xval[0].finding.cwe_id, "CWE-89");
    }

    #[test]
    fn test_findings_as_context() {
        let findings = vec![make_merged("CWE-89", Severity::High, 0.85, 2)];
        let ctx = findings_as_context(&findings);
        assert!(ctx.contains("CWE-89"));
        assert!(ctx.contains("85%"));
        assert!(ctx.contains("2 agents"));
    }

    #[test]
    fn test_findings_as_context_multibyte() {
        let mut f = make_merged("CWE-79", Severity::High, 0.9, 1);
        // 300 CJK chars — each is 3 bytes, so byte-slicing at 200 would panic
        f.finding.evidence = "漢".repeat(300);
        let ctx = findings_as_context(&[f]);
        assert!(ctx.contains("CWE-79"));
        // Should have truncated to 200 chars, not panicked
        assert!(ctx.len() < "漢".repeat(300).len() + 500);
    }

    #[test]
    fn test_run_triage() {
        let mut r1 = AgentResult::empty("scanner", "gpt-4o");
        r1.findings.push(AgentFinding {
            cwe_id: "CWE-89".into(),
            title: "SQL injection".into(),
            description: "test".into(),
            severity: Severity::High,
            resource_id: "r1".into(),
            resource_type: "webapp".into(),
            evidence: "found sqli".into(),
            remediation: None,
            confidence: 0.8,
        });
        let mut r2 = AgentResult::empty("analyst", "gpt-4o");
        r2.findings.push(AgentFinding {
            cwe_id: "CWE-89".into(),
            title: "SQL injection vuln".into(),
            description: "test".into(),
            severity: Severity::Critical,
            resource_id: "r1".into(),
            resource_type: "webapp".into(),
            evidence: "confirmed sqli".into(),
            remediation: Some("parameterize queries".into()),
            confidence: 0.9,
        });
        let triaged = run_triage(&[r1, r2]);
        assert_eq!(triaged.len(), 1);
        assert!(triaged[0].consensus_confidence > 0.9);
        assert_eq!(triaged[0].consensus_count, 2);
    }

    #[test]
    fn test_select_deepdive_respects_max() {
        let findings: Vec<MergedFinding> = (0..10)
            .map(|i| make_merged(&format!("CWE-{i}"), Severity::Critical, 0.9, 1))
            .collect();
        let targets = select_deepdive_targets(&findings, 3);
        assert_eq!(targets.len(), 3);
    }

    #[test]
    fn test_pipeline_result_serde() {
        let result = PipelineResult {
            phases: vec![],
            merged_findings: vec![],
            total_duration_ms: 1000,
            total_findings_raw: 100,
            total_findings_deduped: 50,
        };
        let json = serde_json::to_string(&result).unwrap();
        let parsed: PipelineResult = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.total_findings_raw, 100);
        assert_eq!(parsed.total_findings_deduped, 50);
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
