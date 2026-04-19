//! Learning extraction from investigation findings.
//!
//! Analyzes findings to produce higher-order memory entries: recurring CWE
//! patterns, resource-type severity trends, and low-confidence false-positive
//! indicators. These complement the per-finding entries created by
//! [`super::memory_format`] with aggregate observations.

use std::collections::HashMap;

use chrono::Utc;

use super::memory::{MemoryCategory, MemoryEntry};
use pf_agent::context::Finding;
use pf_types::weakness::Severity;

/// Minimum number of findings for the same CWE before we emit a "recurring"
/// learning entry.
const RECURRING_CWE_THRESHOLD: usize = 2;

/// Findings at or below this confidence are flagged as potential false
/// positives so future runs can cross-reference.
const LOW_CONFIDENCE_THRESHOLD: f64 = 0.4;

/// Extract aggregate learnings from a set of investigation findings.
///
/// Returns memory entries tagged as [`MemoryCategory::AgentLearning`] covering:
/// - **Recurring CWEs** — CWE IDs that appear across multiple resources.
/// - **High-severity resource types** — resource types with Critical/High findings.
/// - **False-positive indicators** — low-confidence findings that may be noise.
pub fn extract_learnings(tenant_id: &str, findings: &[Finding]) -> Vec<MemoryEntry> {
    if findings.is_empty() || tenant_id.is_empty() {
        return Vec::new();
    }

    let mut entries = Vec::new();
    entries.extend(extract_recurring_cwes(tenant_id, findings));
    entries.extend(extract_severity_patterns(tenant_id, findings));
    entries.extend(extract_false_positive_indicators(tenant_id, findings));
    entries
}

/// Identify CWE IDs that recur across multiple distinct resources.
fn extract_recurring_cwes(tenant_id: &str, findings: &[Finding]) -> Vec<MemoryEntry> {
    let mut cwe_resources: HashMap<&str, Vec<&str>> = HashMap::new();
    for f in findings {
        cwe_resources
            .entry(f.cwe_id.as_str())
            .or_default()
            .push(f.resource_type.as_str());
    }

    let mut entries = Vec::new();
    for (cwe_id, resources) in &cwe_resources {
        if resources.len() >= RECURRING_CWE_THRESHOLD {
            let unique_types: Vec<&str> = {
                let mut v: Vec<&str> = resources.to_vec();
                v.sort_unstable();
                v.dedup();
                v
            };
            let content = format!(
                "Recurring: {} found across {} resources (types: {})",
                cwe_id,
                resources.len(),
                unique_types.join(", ")
            );
            entries.push(MemoryEntry {
                tenant_id: tenant_id.to_string(),
                cwe_id: (*cwe_id).to_string(),
                resource_type: String::new(),
                category: MemoryCategory::AgentLearning,
                content,
                confidence: confidence_from_count(resources.len()),
                created_at: Utc::now(),
            });
        }
    }
    entries
}

/// Identify resource types that consistently produce high-severity findings.
fn extract_severity_patterns(tenant_id: &str, findings: &[Finding]) -> Vec<MemoryEntry> {
    let mut rt_severities: HashMap<&str, Vec<&Severity>> = HashMap::new();
    for f in findings {
        rt_severities
            .entry(f.resource_type.as_str())
            .or_default()
            .push(&f.severity);
    }

    let mut entries = Vec::new();
    for (rt, sevs) in &rt_severities {
        let high_sev_count = sevs
            .iter()
            .filter(|s| matches!(s, Severity::Critical | Severity::High))
            .count();
        if high_sev_count == 0 {
            continue;
        }
        let content = format!(
            "High-severity pattern: {} has {}/{} Critical/High findings",
            rt,
            high_sev_count,
            sevs.len()
        );
        entries.push(MemoryEntry {
            tenant_id: tenant_id.to_string(),
            cwe_id: String::new(),
            resource_type: (*rt).to_string(),
            category: MemoryCategory::AgentLearning,
            content,
            confidence: high_sev_count as f64 / sevs.len() as f64,
            created_at: Utc::now(),
        });
    }
    entries
}

/// Flag low-confidence findings as potential false positives for future runs.
fn extract_false_positive_indicators(tenant_id: &str, findings: &[Finding]) -> Vec<MemoryEntry> {
    findings
        .iter()
        .filter(|f| f.confidence <= LOW_CONFIDENCE_THRESHOLD)
        .map(|f| MemoryEntry {
            tenant_id: tenant_id.to_string(),
            cwe_id: f.cwe_id.clone(),
            resource_type: f.resource_type.clone(),
            category: MemoryCategory::FalsePositive,
            content: format!(
                "Low-confidence ({:.2}): {} — {}",
                f.confidence, f.title, f.description
            ),
            confidence: 1.0 - f.confidence,
            created_at: Utc::now(),
        })
        .collect()
}

/// Map occurrence count to a confidence score (asymptotic toward 1.0).
fn confidence_from_count(count: usize) -> f64 {
    // 2→0.5, 3→0.67, 5→0.8, 10→0.9
    1.0 - 1.0 / count as f64
}

#[cfg(test)]
#[path = "memory_extract_tests.rs"]
mod tests;
