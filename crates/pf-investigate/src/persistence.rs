//! Investigation persistence — save, load, compare investigation runs.
//!
//! Stores investigation results as timestamped JSON snapshots in a
//! configurable directory. Supports loading past runs and producing
//! a diff showing new, resolved, and changed findings between runs.

use crate::InvestigationSummary;
use pf_agent::context::Finding;
use pf_types::weakness::Severity;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// A persisted investigation snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvestigationSnapshot {
    pub id: String,
    pub timestamp: String,
    pub config_summary: ConfigSummary,
    pub summary: InvestigationSummary,
    pub findings: Vec<Finding>,
    pub total_agents: usize,
    pub total_tokens: u64,
}

/// Minimal config metadata stored with each snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigSummary {
    pub tenant_id: String,
    pub pattern: String,
    pub subscription_filter: Option<Vec<String>>,
    pub max_depth: u32,
}

/// Diff between two investigation snapshots.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvestigationDiff {
    pub baseline_id: String,
    pub current_id: String,
    pub new_findings: Vec<Finding>,
    pub resolved_findings: Vec<Finding>,
    pub severity_changes: Vec<SeverityChange>,
    pub summary_delta: SummaryDelta,
}

/// A finding whose severity changed between runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeverityChange {
    pub cwe_id: String,
    pub resource_id: String,
    pub old_severity: Severity,
    pub new_severity: Severity,
}

/// Numeric deltas between two investigation summaries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SummaryDelta {
    pub findings_delta: i64,
    pub critical_delta: i64,
    pub high_delta: i64,
    pub resources_delta: i64,
}

/// Store for investigation snapshots on disk.
pub struct InvestigationStore {
    dir: PathBuf,
}

impl InvestigationStore {
    pub fn new(dir: &Path) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    /// Save a snapshot and return the generated file path.
    ///
    /// Validates the snapshot ID to prevent directory traversal.
    pub fn save(&self, snapshot: &InvestigationSnapshot) -> std::io::Result<PathBuf> {
        validate_snapshot_id(&snapshot.id)?;
        let filename = format!("{}.json", snapshot.id);
        let path = self.dir.join(&filename);
        let json = serde_json::to_string_pretty(snapshot).map_err(std::io::Error::other)?;
        std::fs::write(&path, json)?;
        Ok(path)
    }

    /// Load a snapshot by ID.
    ///
    /// Rejects IDs containing path separators or `..` to prevent directory
    /// traversal when `id` originates from CLI arguments.
    pub fn load(&self, id: &str) -> std::io::Result<InvestigationSnapshot> {
        validate_snapshot_id(id)?;
        let path = self.dir.join(format!("{id}.json"));
        let json = std::fs::read_to_string(&path)?;
        serde_json::from_str(&json).map_err(std::io::Error::other)
    }

    /// List all saved snapshot IDs, most recent first.
    ///
    /// Sorts by file modification time so that results are correct even when
    /// snapshots come from different tenants (whose filename prefixes differ).
    pub fn list(&self) -> std::io::Result<Vec<String>> {
        let mut entries: Vec<_> = std::fs::read_dir(&self.dir)?
            .filter_map(|e| {
                let e = e.ok()?;
                if e.path().extension().is_some_and(|ext| ext == "json") {
                    Some(e)
                } else {
                    None
                }
            })
            .collect();
        // Sort by modification time (newest first), falling back to filename.
        entries.sort_by(|a, b| {
            let mtime = |e: &std::fs::DirEntry| e.metadata().ok().and_then(|m| m.modified().ok());
            mtime(b).cmp(&mtime(a))
        });
        Ok(entries
            .into_iter()
            .filter_map(|e| {
                e.path()
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(String::from)
            })
            .collect())
    }

    /// Load the most recent snapshot, if any.
    pub fn latest(&self) -> std::io::Result<Option<InvestigationSnapshot>> {
        let ids = self.list()?;
        match ids.first() {
            Some(id) => Ok(Some(self.load(id)?)),
            None => Ok(None),
        }
    }
}

/// Validate that a snapshot ID is safe for use as a filename component.
///
/// Rejects empty IDs and IDs containing path separators or `..` to prevent
/// directory traversal attacks when the ID originates from external input.
fn validate_snapshot_id(id: &str) -> std::io::Result<()> {
    if id.is_empty() || id.contains('/') || id.contains('\\') || id.contains("..") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Invalid snapshot ID: {id:?}"),
        ));
    }
    Ok(())
}

/// Generate a unique snapshot ID from timestamp.
///
/// Uses millisecond precision plus a 4-hex random suffix to avoid collisions
/// when two investigations start within the same second.  Tenant prefix is
/// truncated on char boundaries to avoid panics on multi-byte UTF-8 input.
pub fn snapshot_id(tenant_id: &str) -> String {
    let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S%.3f");
    let short_tenant: String = tenant_id.chars().take(12).collect();
    let nonce: u16 = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos()
        & 0xFFFF) as u16;
    format!("{short_tenant}-{ts}-{nonce:04x}")
}

/// Build a snapshot from investigation results.
pub fn build_snapshot(
    config: &crate::InvestigationConfig,
    summary: &InvestigationSummary,
    findings: &[Finding],
    total_agents: usize,
    total_tokens: u64,
) -> InvestigationSnapshot {
    InvestigationSnapshot {
        id: snapshot_id(&config.tenant_id),
        timestamp: chrono::Utc::now().to_rfc3339(),
        config_summary: ConfigSummary {
            tenant_id: config.tenant_id.clone(),
            pattern: config.pattern.to_string(),
            subscription_filter: config.subscription_filter.clone(),
            max_depth: config.max_depth,
        },
        summary: summary.clone(),
        findings: findings.to_vec(),
        total_agents,
        total_tokens,
    }
}

/// Compare two snapshots and produce a diff.
pub fn diff_snapshots(
    baseline: &InvestigationSnapshot,
    current: &InvestigationSnapshot,
) -> InvestigationDiff {
    let baseline_keys = finding_keys(&baseline.findings);
    let current_keys = finding_keys(&current.findings);

    let new_findings: Vec<Finding> = current
        .findings
        .iter()
        .filter(|f| !baseline_keys.contains_key(&finding_key(f)))
        .cloned()
        .collect();

    let resolved_findings: Vec<Finding> = baseline
        .findings
        .iter()
        .filter(|f| !current_keys.contains_key(&finding_key(f)))
        .cloned()
        .collect();

    let severity_changes: Vec<SeverityChange> = current
        .findings
        .iter()
        .filter_map(|f| {
            let key = finding_key(f);
            baseline_keys.get(&key).and_then(|old_sev| {
                if *old_sev != f.severity {
                    Some(SeverityChange {
                        cwe_id: f.cwe_id.clone(),
                        resource_id: f.resource_id.clone(),
                        old_severity: old_sev.clone(),
                        new_severity: f.severity.clone(),
                    })
                } else {
                    None
                }
            })
        })
        .collect();

    let b = &baseline.summary;
    let c = &current.summary;
    InvestigationDiff {
        baseline_id: baseline.id.clone(),
        current_id: current.id.clone(),
        new_findings,
        resolved_findings,
        severity_changes,
        summary_delta: SummaryDelta {
            findings_delta: c.findings_count as i64 - b.findings_count as i64,
            critical_delta: c.critical_count as i64 - b.critical_count as i64,
            high_delta: c.high_count as i64 - b.high_count as i64,
            resources_delta: c.resources_scanned as i64 - b.resources_scanned as i64,
        },
    }
}

/// Create a key for dedup: (cwe_id, resource_id).
fn finding_key(f: &Finding) -> String {
    format!("{}::{}", f.cwe_id, f.resource_id)
}

/// Build a map of finding keys → severity for quick lookup.
///
/// When duplicate keys exist (same CWE + resource), the first occurrence wins
/// so that the baseline severity is stable regardless of finding order.
fn finding_keys(findings: &[Finding]) -> HashMap<String, Severity> {
    let mut map = HashMap::with_capacity(findings.len());
    for f in findings {
        map.entry(finding_key(f))
            .or_insert_with(|| f.severity.clone());
    }
    map
}

#[cfg(test)]
#[path = "persistence_tests.rs"]
mod tests;
