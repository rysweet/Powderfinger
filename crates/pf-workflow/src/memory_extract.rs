//! Learning extraction from investigation findings.
//!
//! Analyzes findings to produce higher-order memory entries: recurring CWE
//! patterns, resource-type severity trends, and low-confidence false-positive
//! indicators. These complement the per-finding entries created by
//! [`super::memory_format`] with aggregate observations.

use std::collections::{HashMap, HashSet};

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

    let mut entries = Vec::with_capacity(findings.len());
    entries.extend(extract_recurring_cwes(tenant_id, findings));
    entries.extend(extract_severity_patterns(tenant_id, findings));
    entries.extend(extract_false_positive_indicators(tenant_id, findings));
    entries
}

/// Identify CWE IDs that recur across multiple distinct resources.
fn extract_recurring_cwes(tenant_id: &str, findings: &[Finding]) -> Vec<MemoryEntry> {
    // Track both total count and unique resource types per CWE
    let mut cwe_data: HashMap<&str, (usize, HashSet<&str>)> = HashMap::new();
    for f in findings {
        let entry = cwe_data.entry(f.cwe_id.as_str()).or_default();
        entry.0 += 1;
        entry.1.insert(f.resource_type.as_str());
    }

    let mut entries = Vec::new();
    for (cwe_id, (count, unique_types)) in &cwe_data {
        if *count >= RECURRING_CWE_THRESHOLD {
            let mut sorted_types: Vec<&str> = unique_types.iter().copied().collect();
            sorted_types.sort_unstable();
            let content = format!(
                "Recurring: {} found across {} resources (types: {})",
                cwe_id,
                count,
                sorted_types.join(", ")
            );
            entries.push(MemoryEntry {
                tenant_id: tenant_id.to_string(),
                cwe_id: (*cwe_id).to_string(),
                resource_type: String::new(),
                category: MemoryCategory::AgentLearning,
                content,
                confidence: confidence_from_count(*count),
                created_at: Utc::now(),
            });
        }
    }
    entries
}

/// Identify resource types that consistently produce high-severity findings.
fn extract_severity_patterns(tenant_id: &str, findings: &[Finding]) -> Vec<MemoryEntry> {
    // Track (total_count, high_sev_count) per resource type — no heap alloc per type
    let mut rt_counts: HashMap<&str, (usize, usize)> = HashMap::new();
    for f in findings {
        let entry = rt_counts.entry(f.resource_type.as_str()).or_default();
        entry.0 += 1;
        if matches!(f.severity, Severity::Critical | Severity::High) {
            entry.1 += 1;
        }
    }

    let mut entries = Vec::new();
    for (rt, (total, high_sev)) in &rt_counts {
        if *high_sev == 0 {
            continue;
        }
        let content = format!(
            "High-severity pattern: {} has {}/{} Critical/High findings",
            rt, high_sev, total
        );
        entries.push(MemoryEntry {
            tenant_id: tenant_id.to_string(),
            cwe_id: String::new(),
            resource_type: (*rt).to_string(),
            category: MemoryCategory::AgentLearning,
            content,
            confidence: *high_sev as f64 / *total as f64,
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
pub(crate) fn confidence_from_count(count: usize) -> f64 {
    // 2->0.5, 3->0.67, 5->0.8, 10->0.9
    1.0 - 1.0 / count as f64
}
