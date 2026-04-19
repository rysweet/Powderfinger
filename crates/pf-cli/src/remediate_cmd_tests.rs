use super::*;
use pf_agent::context::Finding;
use pf_types::weakness::Severity;
use tempfile::TempDir;

fn mk_finding(cwe: &str, resource_type: &str, id: &str) -> Finding {
    Finding {
        id: id.into(),
        cwe_id: cwe.into(),
        title: format!("{cwe} finding"),
        description: "test".into(),
        severity: Severity::High,
        resource_id: format!("/subs/0/rg/x/{id}"),
        resource_type: resource_type.into(),
        evidence: "e".into(),
        remediation: Some("fix".into()),
        confidence: 0.9,
        agent_name: "t".into(),
        attack_techniques: vec![],
        compliance: vec![],
    }
}

#[test]
fn validate_run_id_accepts_alphanum_and_dash() {
    assert!(validate_run_id("abc123").is_ok());
    assert!(validate_run_id("run_01-02").is_ok());
}

#[test]
fn validate_run_id_rejects_traversal() {
    assert!(validate_run_id("../etc").is_err());
    assert!(validate_run_id("").is_err());
    assert!(validate_run_id("a b").is_err());
    assert!(validate_run_id(&"x".repeat(65)).is_err());
}

#[test]
fn discover_picks_correct_sibling() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("CWE-532-abc123")).unwrap();
    std::fs::create_dir_all(root.join("CWE-798-def456")).unwrap();
    let found = discover_run_dir(root, "abc123").unwrap();
    assert!(found.ends_with("CWE-532-abc123"));
    let id = extract_cwe_id(&found, "abc123").unwrap();
    assert_eq!(id, "CWE-532");
}

#[test]
fn discover_errors_on_no_match() {
    let tmp = TempDir::new().unwrap();
    assert!(discover_run_dir(tmp.path(), "missing").is_err());
}

#[test]
fn discover_errors_on_ambiguous() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("CWE-1-abc")).unwrap();
    std::fs::create_dir_all(root.join("CWE-2-abc")).unwrap();
    assert!(discover_run_dir(root, "abc").is_err());
}

#[test]
fn load_findings_prefers_findings_json() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let findings = vec![mk_finding("CWE-532", "Storage", "a")];
    std::fs::write(
        root.join("findings.json"),
        serde_json::to_vec(&findings).unwrap(),
    )
    .unwrap();
    let loaded = load_findings(root).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].cwe_id, "CWE-532");
}

#[test]
fn load_findings_falls_back_to_investigation_report() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let findings = vec![mk_finding("CWE-89", "Microsoft.Sql/servers", "b")];
    let report = serde_json::json!({ "findings": findings });
    std::fs::write(
        root.join("investigation-report.json"),
        serde_json::to_vec(&report).unwrap(),
    )
    .unwrap();
    let loaded = load_findings(root).unwrap();
    assert_eq!(loaded[0].cwe_id, "CWE-89");
}

#[test]
fn load_findings_fails_when_absent() {
    let tmp = TempDir::new().unwrap();
    assert!(load_findings(tmp.path()).is_err());
}

#[test]
fn compose_hcl_emits_covered_and_tracks_uncovered() {
    let findings = vec![
        mk_finding("CWE-284", "Microsoft.Storage/accounts", "s1"),
        mk_finding("CWE-9999", "Unknown/Type", "u1"),
    ];
    let (hcl, uncovered) = compose_remediation_hcl(&findings);
    assert!(hcl.contains("allow_nested_items_to_be_public"));
    assert_eq!(uncovered, vec!["CWE-9999"]);
}

#[test]
fn synthetic_after_drops_covered_findings() {
    let findings = vec![
        mk_finding("CWE-284", "Microsoft.Storage/accounts", "s1"),
        mk_finding("CWE-9999", "Unknown/Type", "u1"),
    ];
    let after = synthetic_after(&findings);
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].cwe_id, "CWE-9999");
}

#[test]
fn build_report_sorts_and_counts() {
    let before = vec![
        mk_finding("CWE-284", "Microsoft.Storage/accounts", "s1"),
        mk_finding("CWE-89", "Microsoft.Sql/servers", "q1"),
        mk_finding("CWE-9999", "Unknown/Type", "u1"),
    ];
    let after = vec![mk_finding("CWE-9999", "Unknown/Type", "u1")];
    let report = build_report(ReportInputs {
        run_id: "r1",
        run_dir: Path::new("/tmp/r"),
        cwe_or_chain_id: "chain-A",
        before: &before,
        after: &after,
        uncovered: &["CWE-9999".into()],
        terraform_applied: false,
        rescanned_live: false,
    });
    assert_eq!(report.before_count, 3);
    assert_eq!(report.after_count, 1);
    assert_eq!(report.fixed_cwes, vec!["CWE-284", "CWE-89"]);
    assert_eq!(report.remaining_cwes, vec!["CWE-9999"]);
    assert!(!report.terraform_applied);
    assert!(!report.rescanned_live);
}

#[test]
fn end_to_end_remediate_writes_tf_and_returns_report() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let run_dir = root.join("CWE-284-e2e1");
    std::fs::create_dir_all(&run_dir).unwrap();
    let findings = vec![
        mk_finding("CWE-284", "Microsoft.Storage/accounts", "s1"),
        mk_finding("CWE-9999", "Unknown/Type", "u1"),
    ];
    std::fs::write(
        run_dir.join("findings.json"),
        serde_json::to_vec(&findings).unwrap(),
    )
    .unwrap();

    let report = remediate_with_db(
        "e2e1",
        root.to_str().unwrap(),
        None,
        true, // json output: keep stdout noise minimal
        Some(&tmp.path().join("history.db")),
    )
    .unwrap();

    assert_eq!(report.before_count, 2);
    assert_eq!(report.after_count, 1);
    assert_eq!(report.fixed_cwes, vec!["CWE-284"]);
    assert_eq!(report.remaining_cwes, vec!["CWE-9999"]);
    assert_eq!(report.templates_without_coverage, vec!["CWE-9999"]);
    let tf = std::fs::read_to_string(run_dir.join("remediation.tf")).unwrap();
    assert!(tf.contains("allow_nested_items_to_be_public"));
}

#[test]
fn remediate_writes_history_row() {
    use crate::remediate_history::{open_db, stats_by_cwe};

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let run_dir = root.join("CWE-284-hist1");
    std::fs::create_dir_all(&run_dir).unwrap();
    let findings = vec![mk_finding("CWE-284", "Microsoft.Storage/accounts", "s1")];
    std::fs::write(
        run_dir.join("findings.json"),
        serde_json::to_vec(&findings).unwrap(),
    )
    .unwrap();

    let db = tmp.path().join("hist.db");
    remediate_with_db("hist1", root.to_str().unwrap(), None, true, Some(&db)).unwrap();

    let conn = open_db(&db).unwrap();
    let stats = stats_by_cwe(&conn, Some("CWE-284")).unwrap();
    assert_eq!(stats.len(), 1);
    assert_eq!(stats[0].total_runs, 1);
    assert_eq!(stats[0].successful_runs, 1);
    assert_eq!(stats[0].distinct_templates, 1);
}
