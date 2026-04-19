//! Tests for the continuous validation loop.

use super::*;
use std::sync::Mutex;
use tempfile::TempDir;

// ── Mock runner ─────────────────────────────────────────────────────

/// A mock investigation runner that returns pre-configured snapshots.
struct MockRunner {
    snapshots: Mutex<Vec<ValidationSnapshot>>,
    call_count: Mutex<usize>,
}

impl MockRunner {
    fn new(snapshots: Vec<ValidationSnapshot>) -> Self {
        Self {
            snapshots: Mutex::new(snapshots),
            call_count: Mutex::new(0),
        }
    }
}

#[async_trait]
impl InvestigationRunner for MockRunner {
    async fn run_investigation(
        &self,
        _tenant_id: &str,
        _subscription: Option<&str>,
        _pattern: &str,
    ) -> Result<ValidationSnapshot, ContinuousError> {
        let mut count = self.call_count.lock().unwrap();
        let snaps = self.snapshots.lock().unwrap();
        let idx = *count;
        *count += 1;
        if idx < snaps.len() {
            Ok(snaps[idx].clone())
        } else {
            Err(ContinuousError::Investigation("no more snapshots".into()))
        }
    }
}

// ── Helpers ─────────────────────────────────────────────────────────

fn finding(cwe: &str, resource: &str, sev: &str) -> ValidationFinding {
    ValidationFinding {
        cwe_id: cwe.into(),
        resource_id: resource.into(),
        severity: sev.into(),
        title: format!("{cwe} on {resource}"),
    }
}

fn snapshot(run_id: &str, findings: Vec<ValidationFinding>) -> ValidationSnapshot {
    ValidationSnapshot {
        run_id: run_id.into(),
        timestamp: Utc::now(),
        tenant_id: "test-tenant".into(),
        findings,
        resources_scanned: 10,
        duration_ms: 500,
    }
}

fn test_config(dir: &Path) -> ContinuousConfig {
    ContinuousConfig {
        tenant_id: "test-tenant".into(),
        subscription: Some("sub-1".into()),
        pattern: "pipeline".into(),
        interval_seconds: 60,
        snapshot_dir: dir.to_path_buf(),
        max_snapshots: 10,
    }
}

// ── diff_snapshots tests ────────────────────────────────────────────

#[test]
fn diff_identifies_new_findings() {
    let baseline = snapshot("run-1", vec![finding("CWE-89", "/rg/db", "high")]);
    let current = snapshot(
        "run-2",
        vec![
            finding("CWE-89", "/rg/db", "high"),
            finding("CWE-79", "/rg/app", "medium"),
        ],
    );
    let delta = diff_snapshots(&baseline, &current, &HashSet::new());
    assert_eq!(delta.new_findings.len(), 1);
    assert_eq!(delta.new_findings[0].cwe_id, "CWE-79");
    assert_eq!(delta.resolved_findings.len(), 0);
    assert_eq!(delta.unchanged_count, 1);
}

#[test]
fn diff_identifies_resolved_findings() {
    let baseline = snapshot(
        "run-1",
        vec![
            finding("CWE-89", "/rg/db", "high"),
            finding("CWE-79", "/rg/app", "medium"),
        ],
    );
    let current = snapshot("run-2", vec![finding("CWE-89", "/rg/db", "high")]);
    let delta = diff_snapshots(&baseline, &current, &HashSet::new());
    assert_eq!(delta.new_findings.len(), 0);
    assert_eq!(delta.resolved_findings.len(), 1);
    assert_eq!(delta.resolved_findings[0].cwe_id, "CWE-79");
    assert_eq!(delta.unchanged_count, 1);
}

#[test]
fn diff_detects_regressions() {
    let baseline = snapshot("run-2", vec![finding("CWE-89", "/rg/db", "high")]);
    let current = snapshot(
        "run-3",
        vec![
            finding("CWE-89", "/rg/db", "high"),
            finding("CWE-79", "/rg/app", "medium"),
        ],
    );
    // CWE-79::/rg/app was resolved in a prior diff
    let mut history = HashSet::new();
    history.insert("CWE-79::/rg/app".into());
    let delta = diff_snapshots(&baseline, &current, &history);
    assert_eq!(delta.regressions.len(), 1);
    assert_eq!(delta.regressions[0].cwe_id, "CWE-79");
    assert_eq!(delta.new_findings.len(), 1); // regressions are a subset of new
}

#[test]
fn diff_empty_runs() {
    let baseline = snapshot("run-1", vec![]);
    let current = snapshot("run-2", vec![]);
    let delta = diff_snapshots(&baseline, &current, &HashSet::new());
    assert!(delta.is_clean());
    assert_eq!(delta.unchanged_count, 0);
}

#[test]
fn delta_is_clean_when_no_new_or_regressions() {
    let s = snapshot("run-1", vec![finding("CWE-89", "/rg/db", "high")]);
    let delta = diff_snapshots(&s, &s, &HashSet::new());
    assert!(delta.is_clean());
    assert_eq!(delta.unchanged_count, 1);
}

// ── ValidationFinding tests ─────────────────────────────────────────

#[test]
fn finding_key_format() {
    let f = finding("CWE-89", "/rg/db", "high");
    assert_eq!(f.key(), "CWE-89::/rg/db");
}

// ── SnapshotStore tests ─────────────────────────────────────────────

#[test]
fn store_save_and_load() {
    let tmp = TempDir::new().unwrap();
    let store = SnapshotStore::new(tmp.path()).unwrap();
    let snap = snapshot("run-1", vec![finding("CWE-89", "/rg/db", "high")]);
    store.save(&snap).unwrap();
    let loaded = store.load("run-1").unwrap();
    assert_eq!(loaded.run_id, "run-1");
    assert_eq!(loaded.findings.len(), 1);
}

#[test]
fn store_list_newest_first() {
    let tmp = TempDir::new().unwrap();
    let store = SnapshotStore::new(tmp.path()).unwrap();
    let s1 = snapshot("aaa-run", vec![]);
    store.save(&s1).unwrap();
    // Small sleep to ensure different mtime
    std::thread::sleep(std::time::Duration::from_millis(50));
    let s2 = snapshot("bbb-run", vec![]);
    store.save(&s2).unwrap();
    let ids = store.list().unwrap();
    assert_eq!(ids.len(), 2);
    assert_eq!(ids[0], "bbb-run"); // newest first
}

#[test]
fn store_latest_returns_newest() {
    let tmp = TempDir::new().unwrap();
    let store = SnapshotStore::new(tmp.path()).unwrap();
    assert!(store.latest().unwrap().is_none());
    store.save(&snapshot("run-1", vec![])).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(50));
    store.save(&snapshot("run-2", vec![])).unwrap();
    let latest = store.latest().unwrap().unwrap();
    assert_eq!(latest.run_id, "run-2");
}

#[test]
fn store_prune_keeps_max() {
    let tmp = TempDir::new().unwrap();
    let store = SnapshotStore::new(tmp.path()).unwrap();
    for i in 0..5 {
        let s = snapshot(&format!("run-{i}"), vec![]);
        store.save(&s).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let pruned = store.prune(3).unwrap();
    assert_eq!(pruned, 2);
    assert_eq!(store.list().unwrap().len(), 3);
}

#[test]
fn store_prune_zero_is_noop() {
    let tmp = TempDir::new().unwrap();
    let store = SnapshotStore::new(tmp.path()).unwrap();
    store.save(&snapshot("run-1", vec![])).unwrap();
    assert_eq!(store.prune(0).unwrap(), 0);
    assert_eq!(store.list().unwrap().len(), 1);
}

#[test]
fn store_load_missing_returns_error() {
    let tmp = TempDir::new().unwrap();
    let store = SnapshotStore::new(tmp.path()).unwrap();
    assert!(store.load("nonexistent").is_err());
}

// ── generate_run_id tests ───────────────────────────────────────────

#[test]
fn run_id_contains_tenant_prefix() {
    let id = generate_run_id("my-tenant-abc");
    assert!(id.starts_with("my-tenant-ab"));
}

#[test]
fn run_ids_are_unique() {
    let a = generate_run_id("t");
    std::thread::sleep(std::time::Duration::from_millis(5));
    let b = generate_run_id("t");
    assert_ne!(a, b);
}

// ── ContinuousConfig tests ──────────────────────────────────────────

#[test]
fn config_interval_conversion() {
    let cfg = ContinuousConfig {
        tenant_id: "t".into(),
        subscription: None,
        pattern: "p".into(),
        interval_seconds: 120,
        snapshot_dir: PathBuf::from("/tmp"),
        max_snapshots: 10,
    };
    assert_eq!(cfg.interval(), Duration::from_secs(120));
}

// ── ContinuousValidator tests ───────────────────────────────────────

#[tokio::test]
async fn validator_first_run_no_delta() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());
    let snaps = vec![snapshot("run-1", vec![finding("CWE-89", "/rg/db", "high")])];
    let runner = MockRunner::new(snaps);
    let mut validator = ContinuousValidator::new(cfg, runner).unwrap();
    let (snap, delta) = validator.run_once().await.unwrap();
    assert_eq!(snap.run_id, "run-1");
    assert!(delta.is_none()); // no baseline
}

#[tokio::test]
async fn validator_second_run_produces_delta() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());
    let snaps = vec![
        snapshot("run-1", vec![finding("CWE-89", "/rg/db", "high")]),
        snapshot(
            "run-2",
            vec![
                finding("CWE-89", "/rg/db", "high"),
                finding("CWE-79", "/rg/app", "medium"),
            ],
        ),
    ];
    let runner = MockRunner::new(snaps);
    let mut validator = ContinuousValidator::new(cfg, runner).unwrap();

    let (_s1, d1) = validator.run_once().await.unwrap();
    assert!(d1.is_none());

    let (_s2, d2) = validator.run_once().await.unwrap();
    let delta = d2.unwrap();
    assert_eq!(delta.new_findings.len(), 1);
    assert_eq!(delta.resolved_findings.len(), 0);
    assert_eq!(delta.unchanged_count, 1);
}

#[tokio::test]
async fn validator_tracks_regressions_across_runs() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());
    let f_db = finding("CWE-89", "/rg/db", "high");
    let f_app = finding("CWE-79", "/rg/app", "medium");

    // Run 1: both findings present
    // Run 2: f_app resolved
    // Run 3: f_app reappears → regression
    let snaps = vec![
        snapshot("run-1", vec![f_db.clone(), f_app.clone()]),
        snapshot("run-2", vec![f_db.clone()]),
        snapshot("run-3", vec![f_db.clone(), f_app.clone()]),
    ];
    let runner = MockRunner::new(snaps);
    let mut validator = ContinuousValidator::new(cfg, runner).unwrap();

    let _ = validator.run_once().await.unwrap(); // run-1: no baseline
    let (_, d2) = validator.run_once().await.unwrap(); // run-2: f_app resolved
    let delta2 = d2.unwrap();
    assert_eq!(delta2.resolved_findings.len(), 1);

    let (_, d3) = validator.run_once().await.unwrap(); // run-3: f_app regressed
    let delta3 = d3.unwrap();
    assert_eq!(delta3.regressions.len(), 1);
    assert_eq!(delta3.regressions[0].cwe_id, "CWE-79");
}

#[tokio::test]
async fn validator_handles_runner_error() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());
    let runner = MockRunner::new(vec![]); // no snapshots → error on first call
    let mut validator = ContinuousValidator::new(cfg, runner).unwrap();
    let result = validator.run_once().await;
    assert!(result.is_err());
}

#[tokio::test]
async fn validator_prunes_old_snapshots() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = test_config(tmp.path());
    cfg.max_snapshots = 2;
    let snaps = vec![
        snapshot("run-1", vec![]),
        snapshot("run-2", vec![]),
        snapshot("run-3", vec![]),
    ];
    let runner = MockRunner::new(snaps);
    let mut validator = ContinuousValidator::new(cfg, runner).unwrap();
    for _ in 0..3 {
        let _ = validator.run_once().await;
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let store = SnapshotStore::new(tmp.path()).unwrap();
    assert!(store.list().unwrap().len() <= 2);
}

// ── Acceptance: mid-run finding detected in subsequent diff ─────────

#[tokio::test]
async fn acceptance_new_finding_detected_in_subsequent_snapshot() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());

    // Simulate: run-1 has no findings, run-2 a vulnerable resource appears
    let snaps = vec![
        snapshot("run-1", vec![]),
        snapshot(
            "run-2",
            vec![finding("CWE-522", "/rg/keyvault", "critical")],
        ),
    ];
    let runner = MockRunner::new(snaps);
    let mut validator = ContinuousValidator::new(cfg, runner).unwrap();

    let (_, d1) = validator.run_once().await.unwrap();
    assert!(d1.is_none());

    let (_, d2) = validator.run_once().await.unwrap();
    let delta = d2.unwrap();
    assert_eq!(delta.new_findings.len(), 1);
    assert_eq!(delta.new_findings[0].cwe_id, "CWE-522");
    assert_eq!(delta.new_findings[0].resource_id, "/rg/keyvault");
    assert!(!delta.is_clean());
}
