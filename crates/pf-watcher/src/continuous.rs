//! Continuous validation loop — schedule-driven investigation re-runs with delta reports.
//!
//! Runs `powderfinger investigate run` on a fixed interval, persists each
//! result as a JSON snapshot, and diffs consecutive runs to produce a delta
//! report showing new findings, resolved findings, and regressions.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{info, warn};

// ── Configuration ───────────────────────────────────────────────────

/// Configuration for continuous validation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContinuousConfig {
    pub tenant_id: String,
    pub subscription: Option<String>,
    pub pattern: String,
    #[serde(default = "default_interval")]
    pub interval_seconds: u64,
    pub snapshot_dir: PathBuf,
    /// Maximum snapshots to retain (oldest pruned). 0 = unlimited.
    #[serde(default = "default_max_snapshots")]
    pub max_snapshots: usize,
}

fn default_interval() -> u64 {
    3600
}
fn default_max_snapshots() -> usize {
    100
}

impl ContinuousConfig {
    pub fn interval(&self) -> Duration {
        Duration::from_secs(self.interval_seconds)
    }
}

// ── Finding + Snapshot types ────────────────────────────────────────

/// A simplified finding for diffing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct ValidationFinding {
    pub cwe_id: String,
    pub resource_id: String,
    pub severity: String,
    pub title: String,
}

impl ValidationFinding {
    /// Dedup key: `cwe_id::resource_id`.
    pub fn key(&self) -> String {
        format!("{}::{}", self.cwe_id, self.resource_id)
    }
}

/// Result of a single validation run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationSnapshot {
    pub run_id: String,
    pub timestamp: DateTime<Utc>,
    pub tenant_id: String,
    pub findings: Vec<ValidationFinding>,
    pub resources_scanned: usize,
    pub duration_ms: u64,
}

// ── Delta report ────────────────────────────────────────────────────

/// Diff between consecutive validation runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeltaReport {
    pub current_run: String,
    pub baseline_run: String,
    pub timestamp: DateTime<Utc>,
    pub new_findings: Vec<ValidationFinding>,
    pub resolved_findings: Vec<ValidationFinding>,
    pub regressions: Vec<ValidationFinding>,
    pub unchanged_count: usize,
}

impl DeltaReport {
    /// True when no new findings or regressions were detected.
    pub fn is_clean(&self) -> bool {
        self.new_findings.is_empty() && self.regressions.is_empty()
    }
}

// ── Errors ──────────────────────────────────────────────────────────

#[derive(Debug, Error)]
pub enum ContinuousError {
    #[error("investigation failed: {0}")]
    Investigation(String),
    #[error("config error: {0}")]
    Config(String),
    #[error("snapshot I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("snapshot JSON: {0}")]
    Json(#[from] serde_json::Error),
}

// ── Investigation runner trait ──────────────────────────────────────

/// Trait for running an investigation (implemented in pf-cli).
#[async_trait]
pub trait InvestigationRunner: Send + Sync {
    async fn run_investigation(
        &self,
        tenant_id: &str,
        subscription: Option<&str>,
        pattern: &str,
    ) -> Result<ValidationSnapshot, ContinuousError>;
}

// ── Snapshot store ──────────────────────────────────────────────────

/// On-disk JSON snapshot store.
pub struct SnapshotStore {
    dir: PathBuf,
}

impl SnapshotStore {
    pub fn new(dir: &Path) -> Result<Self, ContinuousError> {
        std::fs::create_dir_all(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    /// Validate that a run/snapshot ID contains no path separators or traversal.
    fn validate_id(id: &str) -> Result<(), ContinuousError> {
        if id.contains('/') || id.contains('\\') || id.contains("..") || id.is_empty() {
            return Err(ContinuousError::Config(format!(
                "invalid snapshot ID '{id}': must not contain path separators, '..', or be empty"
            )));
        }
        Ok(())
    }

    pub fn save(&self, snapshot: &ValidationSnapshot) -> Result<PathBuf, ContinuousError> {
        Self::validate_id(&snapshot.run_id)?;
        let path = self.dir.join(format!("{}.json", snapshot.run_id));
        let json = serde_json::to_string_pretty(snapshot)?;
        std::fs::write(&path, json)?;
        Ok(path)
    }

    pub fn load(&self, run_id: &str) -> Result<ValidationSnapshot, ContinuousError> {
        Self::validate_id(run_id)?;
        let path = self.dir.join(format!("{run_id}.json"));
        let json = std::fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&json)?)
    }

    /// List run IDs sorted by modification time (newest first).
    pub fn list(&self) -> Result<Vec<String>, ContinuousError> {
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
        entries.sort_by(|a, b| {
            let mtime = |e: &std::fs::DirEntry| e.metadata().ok().and_then(|m| m.modified().ok());
            mtime(b).cmp(&mtime(a))
        });
        Ok(entries
            .into_iter()
            .filter_map(|e| {
                let stem = e.path().file_stem()?.to_str().map(String::from)?;
                if Self::validate_id(&stem).is_err() {
                    tracing::warn!(id = %stem, "skipping snapshot with invalid ID on disk");
                    return None;
                }
                Some(stem)
            })
            .collect())
    }

    /// Load the most recent snapshot, if any.
    pub fn latest(&self) -> Result<Option<ValidationSnapshot>, ContinuousError> {
        let ids = self.list()?;
        match ids.first() {
            Some(id) => Ok(Some(self.load(id)?)),
            None => Ok(None),
        }
    }

    /// Prune old snapshots beyond `max_keep` (deletes oldest first).
    pub fn prune(&self, max_keep: usize) -> Result<usize, ContinuousError> {
        if max_keep == 0 {
            return Ok(0);
        }
        let ids = self.list()?;
        let mut pruned = 0;
        if ids.len() > max_keep {
            for id in &ids[max_keep..] {
                let path = self.dir.join(format!("{id}.json"));
                if std::fs::remove_file(&path).is_ok() {
                    pruned += 1;
                }
            }
        }
        Ok(pruned)
    }
}

// ── Diffing ─────────────────────────────────────────────────────────

/// Diff two snapshots.
///
/// `resolved_history` contains keys of findings that were resolved in
/// prior diffs. A "new" finding whose key appears in this set is
/// classified as a regression.
pub fn diff_snapshots(
    baseline: &ValidationSnapshot,
    current: &ValidationSnapshot,
    resolved_history: &HashSet<String>,
) -> DeltaReport {
    let baseline_keys: HashMap<String, &ValidationFinding> =
        baseline.findings.iter().map(|f| (f.key(), f)).collect();
    let current_keys: HashMap<String, &ValidationFinding> =
        current.findings.iter().map(|f| (f.key(), f)).collect();

    let new_findings: Vec<ValidationFinding> = current
        .findings
        .iter()
        .filter(|f| !baseline_keys.contains_key(&f.key()))
        .cloned()
        .collect();

    let resolved_findings: Vec<ValidationFinding> = baseline
        .findings
        .iter()
        .filter(|f| !current_keys.contains_key(&f.key()))
        .cloned()
        .collect();

    let regressions: Vec<ValidationFinding> = new_findings
        .iter()
        .filter(|f| resolved_history.contains(&f.key()))
        .cloned()
        .collect();

    let unchanged_count = current
        .findings
        .iter()
        .filter(|f| baseline_keys.contains_key(&f.key()))
        .count();

    DeltaReport {
        current_run: current.run_id.clone(),
        baseline_run: baseline.run_id.clone(),
        timestamp: Utc::now(),
        new_findings,
        resolved_findings,
        regressions,
        unchanged_count,
    }
}

/// Generate a unique run ID from tenant and timestamp.
pub fn generate_run_id(tenant_id: &str) -> String {
    let ts = Utc::now().format("%Y%m%d-%H%M%S");
    let short: String = tenant_id.chars().take(12).collect();
    let nonce: u16 = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos()
        & 0xFFFF) as u16;
    format!("{short}-{ts}-{nonce:04x}")
}

// ── Continuous validator ────────────────────────────────────────────

/// Orchestrates the schedule → investigate → snapshot → diff loop.
pub struct ContinuousValidator<R: InvestigationRunner> {
    config: ContinuousConfig,
    runner: R,
    store: SnapshotStore,
    resolved_history: HashSet<String>,
}

impl<R: InvestigationRunner> ContinuousValidator<R> {
    pub fn new(config: ContinuousConfig, runner: R) -> Result<Self, ContinuousError> {
        let store = SnapshotStore::new(&config.snapshot_dir)?;
        Ok(Self {
            config,
            runner,
            store,
            resolved_history: HashSet::new(),
        })
    }

    /// Run one validation cycle: investigate → snapshot → diff.
    pub async fn run_once(
        &mut self,
    ) -> Result<(ValidationSnapshot, Option<DeltaReport>), ContinuousError> {
        let previous = self.store.latest()?;

        let snapshot = self
            .runner
            .run_investigation(
                &self.config.tenant_id,
                self.config.subscription.as_deref(),
                &self.config.pattern,
            )
            .await?;

        self.store.save(&snapshot)?;

        let delta = previous.map(|baseline| {
            let d = diff_snapshots(&baseline, &snapshot, &self.resolved_history);
            for f in &d.resolved_findings {
                self.resolved_history.insert(f.key());
            }
            d
        });

        if self.config.max_snapshots > 0
            && let Err(e) = self.store.prune(self.config.max_snapshots)
        {
            warn!(error = %e, "snapshot pruning failed, old snapshots may accumulate");
        }

        Ok((snapshot, delta))
    }

    /// Run the continuous loop until cancelled.
    pub async fn run(&mut self) -> Result<(), ContinuousError> {
        info!(
            tenant = %self.config.tenant_id,
            interval_s = self.config.interval_seconds,
            "starting continuous validation"
        );
        loop {
            match self.run_once().await {
                Ok((snap, delta)) => {
                    info!(
                        run_id = %snap.run_id,
                        findings = snap.findings.len(),
                        "validation run complete"
                    );
                    if let Some(ref d) = delta {
                        info!(
                            new = d.new_findings.len(),
                            resolved = d.resolved_findings.len(),
                            regressions = d.regressions.len(),
                            unchanged = d.unchanged_count,
                            "delta report"
                        );
                    }
                }
                Err(e) => {
                    warn!(error = %e, "validation run failed, retrying next interval");
                }
            }
            tokio::time::sleep(self.config.interval()).await;
        }
    }
}

#[cfg(test)]
#[path = "continuous_tests.rs"]
mod tests;
