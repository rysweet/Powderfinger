use super::*;
use pf_workflow::WorkflowPattern;
use tempfile::TempDir;

fn make_finding(cwe: &str, resource: &str, sev: Severity) -> Finding {
    Finding {
        id: format!("{cwe}-{resource}"),
        cwe_id: cwe.into(),
        title: format!("{cwe} on {resource}"),
        description: "test".into(),
        severity: sev,
        resource_id: resource.into(),
        resource_type: "vm".into(),
        evidence: "test evidence".into(),
        remediation: None,
        confidence: 0.8,
        agent_name: "test-agent".into(),
        attack_techniques: vec![],
        compliance: vec![],
    }
}

fn make_snapshot(id: &str, findings: Vec<Finding>) -> InvestigationSnapshot {
    InvestigationSnapshot {
        id: id.into(),
        timestamp: "2024-01-01T00:00:00Z".into(),
        config_summary: ConfigSummary {
            tenant_id: "test-tenant".into(),
            pattern: "swarm".into(),
            subscription_filter: None,
            max_depth: 3,
        },
        summary: InvestigationSummary {
            tenant_id: "test-tenant".into(),
            pattern: WorkflowPattern::Swarm,
            resources_scanned: 10,
            findings_count: findings.len(),
            critical_count: findings
                .iter()
                .filter(|f| f.severity == Severity::Critical)
                .count(),
            high_count: findings
                .iter()
                .filter(|f| f.severity == Severity::High)
                .count(),
            medium_count: findings
                .iter()
                .filter(|f| f.severity == Severity::Medium)
                .count(),
            low_count: findings
                .iter()
                .filter(|f| f.severity == Severity::Low)
                .count(),
            total_cost_usd: 0.0,
            duration_ms: 1000,
            agentic_success_rate: None,
        },
        findings,
        total_agents: 5,
        total_tokens: 1000,
    }
}

#[test]
fn test_store_save_and_load() {
    let dir = TempDir::new().unwrap();
    let store = InvestigationStore::new(dir.path()).unwrap();
    let snap = make_snapshot(
        "test-001",
        vec![make_finding("CWE-89", "/sub/rg/vm1", Severity::High)],
    );
    let path = store.save(&snap).unwrap();
    assert!(path.exists());
    let loaded = store.load("test-001").unwrap();
    assert_eq!(loaded.id, "test-001");
    assert_eq!(loaded.findings.len(), 1);
}

#[test]
fn test_store_list() {
    let dir = TempDir::new().unwrap();
    let store = InvestigationStore::new(dir.path()).unwrap();
    store.save(&make_snapshot("aaa-001", vec![])).unwrap();
    store.save(&make_snapshot("bbb-002", vec![])).unwrap();
    let ids = store.list().unwrap();
    assert_eq!(ids.len(), 2);
}

#[test]
fn test_store_latest() {
    let dir = TempDir::new().unwrap();
    let store = InvestigationStore::new(dir.path()).unwrap();
    assert!(store.latest().unwrap().is_none());
    store.save(&make_snapshot("snap-001", vec![])).unwrap();
    let latest = store.latest().unwrap().unwrap();
    assert_eq!(latest.id, "snap-001");
}

#[test]
fn test_diff_new_findings() {
    let baseline = make_snapshot("base", vec![make_finding("CWE-89", "r1", Severity::High)]);
    let current = make_snapshot(
        "curr",
        vec![
            make_finding("CWE-89", "r1", Severity::High),
            make_finding("CWE-79", "r2", Severity::Medium),
        ],
    );
    let diff = diff_snapshots(&baseline, &current);
    assert_eq!(diff.new_findings.len(), 1);
    assert_eq!(diff.new_findings[0].cwe_id, "CWE-79");
    assert!(diff.resolved_findings.is_empty());
}

#[test]
fn test_diff_resolved_findings() {
    let baseline = make_snapshot(
        "base",
        vec![
            make_finding("CWE-89", "r1", Severity::High),
            make_finding("CWE-79", "r2", Severity::Medium),
        ],
    );
    let current = make_snapshot("curr", vec![make_finding("CWE-89", "r1", Severity::High)]);
    let diff = diff_snapshots(&baseline, &current);
    assert!(diff.new_findings.is_empty());
    assert_eq!(diff.resolved_findings.len(), 1);
    assert_eq!(diff.resolved_findings[0].cwe_id, "CWE-79");
}

#[test]
fn test_diff_severity_changes() {
    let baseline = make_snapshot("base", vec![make_finding("CWE-89", "r1", Severity::Medium)]);
    let current = make_snapshot(
        "curr",
        vec![make_finding("CWE-89", "r1", Severity::Critical)],
    );
    let diff = diff_snapshots(&baseline, &current);
    assert_eq!(diff.severity_changes.len(), 1);
    assert_eq!(diff.severity_changes[0].old_severity, Severity::Medium);
    assert_eq!(diff.severity_changes[0].new_severity, Severity::Critical);
}

#[test]
fn test_diff_summary_delta() {
    let baseline = make_snapshot(
        "base",
        vec![make_finding("CWE-89", "r1", Severity::Critical)],
    );
    let current = make_snapshot(
        "curr",
        vec![
            make_finding("CWE-89", "r1", Severity::Critical),
            make_finding("CWE-79", "r2", Severity::High),
            make_finding("CWE-284", "r3", Severity::Medium),
        ],
    );
    let diff = diff_snapshots(&baseline, &current);
    assert_eq!(diff.summary_delta.findings_delta, 2);
    assert_eq!(diff.summary_delta.high_delta, 1);
}

#[test]
fn test_diff_empty_to_empty() {
    let baseline = make_snapshot("base", vec![]);
    let current = make_snapshot("curr", vec![]);
    let diff = diff_snapshots(&baseline, &current);
    assert!(diff.new_findings.is_empty());
    assert!(diff.resolved_findings.is_empty());
    assert!(diff.severity_changes.is_empty());
    assert_eq!(diff.summary_delta.findings_delta, 0);
}

#[test]
fn test_snapshot_id_format() {
    let id = snapshot_id("test-tenant-123");
    assert!(id.starts_with("test-tenant-"));
    // Format: {tenant12}-{YYYYMMDD-HHMMSS.mmm}-{xxxx}
    assert!(id.len() > 25, "ID too short: {id}");
    // Must not panic on multi-byte tenant IDs
    let id2 = snapshot_id("漢字テナントIDです");
    assert!(id2.starts_with("漢字テナントIDです"));
}

#[test]
fn test_snapshot_serde_roundtrip() {
    let snap = make_snapshot(
        "serde-test",
        vec![make_finding("CWE-89", "r1", Severity::High)],
    );
    let json = serde_json::to_string(&snap).unwrap();
    let deser: InvestigationSnapshot = serde_json::from_str(&json).unwrap();
    assert_eq!(deser.id, "serde-test");
    assert_eq!(deser.findings.len(), 1);
}

#[test]
fn test_diff_serde_roundtrip() {
    let baseline = make_snapshot("base", vec![make_finding("CWE-89", "r1", Severity::High)]);
    let current = make_snapshot("curr", vec![]);
    let diff = diff_snapshots(&baseline, &current);
    let json = serde_json::to_string(&diff).unwrap();
    let deser: InvestigationDiff = serde_json::from_str(&json).unwrap();
    assert_eq!(deser.resolved_findings.len(), 1);
}

#[test]
fn test_load_rejects_path_traversal() {
    let dir = TempDir::new().unwrap();
    let store = InvestigationStore::new(dir.path()).unwrap();
    assert!(store.load("../etc/passwd").is_err());
    assert!(store.load("foo/../../bar").is_err());
    assert!(store.load("foo\\bar").is_err());
    assert!(store.load("..").is_err());
    assert!(store.load("").is_err());
}

#[test]
fn test_save_rejects_path_traversal() {
    let dir = TempDir::new().unwrap();
    let store = InvestigationStore::new(dir.path()).unwrap();
    let mut snap = make_snapshot("valid-id", vec![]);
    snap.id = "../escape".into();
    assert!(store.save(&snap).is_err());
    snap.id = "".into();
    assert!(store.save(&snap).is_err());
}

#[test]
fn test_validate_snapshot_id_accepts_valid() {
    assert!(validate_snapshot_id("test-tenant-20240101-120000.000-abcd").is_ok());
    assert!(validate_snapshot_id("snap-001").is_ok());
    assert!(validate_snapshot_id("漢字テナント-20240101").is_ok());
}
