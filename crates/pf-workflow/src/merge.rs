//! Finding merger — deduplicates, consensus-scores, and ranks findings.
//!
//! Supports exact dedup (CWE+resource), fuzzy dedup (CWE family + resource group),
//! multi-agent consensus scoring, and evidence aggregation.

use pf_agent::context::Finding;
use pf_agent::result::AgentResult;
use pf_cwe::{attack_techniques_for_cwe, compliance_for_cwe};
use std::collections::HashMap;

/// A merged finding with consensus metadata from multiple agents.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MergedFinding {
    pub finding: Finding,
    pub consensus_count: usize,
    pub contributing_agents: Vec<String>,
    pub aggregated_evidence: Vec<String>,
    pub consensus_confidence: f64,
}

/// Configuration for the merge strategy.
#[derive(Debug, Clone)]
pub struct MergeConfig {
    pub consensus_boost_per_agent: f64,
    pub max_consensus_boost: f64,
    pub enable_fuzzy_dedup: bool,
}

impl Default for MergeConfig {
    fn default() -> Self {
        Self {
            consensus_boost_per_agent: 0.05,
            max_consensus_boost: 0.2,
            enable_fuzzy_dedup: true,
        }
    }
}

/// Merge findings with consensus scoring and evidence aggregation.
pub fn merge_findings_with_consensus(
    results: &[AgentResult],
    config: &MergeConfig,
) -> Vec<MergedFinding> {
    let mut groups: HashMap<String, Vec<(String, &pf_agent::result::AgentFinding)>> =
        HashMap::new();

    for result in results {
        for finding in &result.findings {
            let key = dedup_key(finding, config.enable_fuzzy_dedup);
            groups
                .entry(key)
                .or_default()
                .push((result.agent_name.clone(), finding));
        }
    }

    let mut merged: Vec<MergedFinding> = groups
        .into_values()
        .map(|group| build_merged_finding(&group, config))
        .collect();

    merged.sort_by(|a, b| {
        b.consensus_confidence
            .partial_cmp(&a.consensus_confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    merged
}

/// Backward-compatible merge (returns plain Finding vec).
pub fn merge_findings(results: &[AgentResult]) -> Vec<Finding> {
    merge_findings_with_consensus(results, &MergeConfig::default())
        .into_iter()
        .map(|m| m.finding)
        .collect()
}

fn dedup_key(f: &pf_agent::result::AgentFinding, fuzzy: bool) -> String {
    if fuzzy {
        let cwe_family = normalize_cwe(&f.cwe_id);
        let resource_group = normalize_resource(&f.resource_id);
        format!("{cwe_family}:{resource_group}")
    } else {
        format!("{}:{}", f.cwe_id, f.resource_id)
    }
}

fn normalize_cwe(cwe: &str) -> String {
    // Map related CWEs to their parent family for fuzzy grouping
    let id: u32 = cwe.trim_start_matches("CWE-").parse().unwrap_or(0);
    match id {
        // Injection family
        89 | 78 | 77 | 94 | 917 => "CWE-INJECTION".into(),
        // Auth/access family
        284 | 285 | 269 | 276 | 287 | 306 | 862 | 863 => "CWE-ACCESS".into(),
        // Crypto/secrets family
        311 | 312 | 319 | 326 | 327 | 522 | 798 => "CWE-CRYPTO".into(),
        // Info disclosure family
        200 | 209 | 532 | 497 => "CWE-DISCLOSURE".into(),
        _ => cwe.to_string(),
    }
}

fn normalize_resource(resource_id: &str) -> String {
    // Group by subscription + resource group (ignore specific resource name)
    let parts: Vec<&str> = resource_id.split('/').collect();
    if parts.len() >= 5 {
        parts[..5].join("/")
    } else {
        resource_id.to_string()
    }
}

fn build_merged_finding(
    group: &[(String, &pf_agent::result::AgentFinding)],
    config: &MergeConfig,
) -> MergedFinding {
    let (best_agent, best) = group
        .iter()
        .max_by(|a, b| {
            a.1.confidence
                .partial_cmp(&b.1.confidence)
                .unwrap_or_else(|| {
                    // NaN: prefer whichever side is finite
                    if a.1.confidence.is_finite() {
                        std::cmp::Ordering::Greater
                    } else if b.1.confidence.is_finite() {
                        std::cmp::Ordering::Less
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
        })
        .expect("group is non-empty");

    let unique_agents: Vec<String> = {
        let mut agents: Vec<String> = group.iter().map(|(a, _)| a.clone()).collect();
        agents.sort();
        agents.dedup();
        agents
    };
    let consensus_count = unique_agents.len();

    let evidence: Vec<String> = group
        .iter()
        .filter(|(_, f)| !f.evidence.is_empty())
        .map(|(agent, f)| format!("[{agent}] {}", f.evidence))
        .collect();

    let boost = (config.consensus_boost_per_agent * (consensus_count as f64 - 1.0))
        .min(config.max_consensus_boost);
    let base = if best.confidence.is_finite() {
        best.confidence
    } else {
        0.0
    };
    let consensus_confidence = (base + boost).min(1.0);

    // Use highest severity from the group
    let severity = group
        .iter()
        .map(|(_, f)| &f.severity)
        .max_by_key(|s| severity_rank(s))
        .unwrap_or(&best.severity)
        .clone();

    let attack_techniques = attack_techniques_for_cwe(&best.cwe_id);
    let compliance = compliance_for_cwe(&best.cwe_id);

    MergedFinding {
        finding: Finding {
            id: uuid::Uuid::new_v4().to_string(),
            cwe_id: best.cwe_id.clone(),
            title: best.title.clone(),
            description: best.description.clone(),
            severity,
            resource_id: best.resource_id.clone(),
            resource_type: best.resource_type.clone(),
            evidence: evidence.join("\n---\n"),
            remediation: best.remediation.clone(),
            confidence: consensus_confidence,
            agent_name: best_agent.clone(),
            attack_techniques,
            compliance,
        },
        consensus_count,
        contributing_agents: unique_agents,
        aggregated_evidence: evidence,
        consensus_confidence,
    }
}

fn severity_rank(s: &pf_types::weakness::Severity) -> u8 {
    use pf_types::weakness::Severity;
    match s {
        Severity::Critical => 4,
        Severity::High => 3,
        Severity::Medium => 2,
        Severity::Low => 1,
    }
}

/// Count how many agents agree on a finding (for consensus).
pub fn consensus_count(results: &[AgentResult], cwe_id: &str, resource_id: &str) -> usize {
    results
        .iter()
        .filter(|r| {
            r.findings
                .iter()
                .any(|f| f.cwe_id == cwe_id && f.resource_id == resource_id)
        })
        .count()
}

#[cfg(test)]
#[path = "merge_tests.rs"]
mod merge_tests;
