use super::*;
use tempfile::TempDir;

fn tmp_db() -> (TempDir, Connection) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("h.db");
    let conn = open_db(&path).unwrap();
    (dir, conn)
}

#[test]
fn schema_creates_expected_tables() {
    let (_d, c) = tmp_db();
    let names: Vec<String> = c
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert!(names.contains(&"runs".into()));
    assert!(names.contains(&"templates".into()));
}

#[test]
fn hash_is_deterministic_and_different() {
    assert_eq!(hash_hcl("a"), hash_hcl("a"));
    assert_ne!(hash_hcl("a"), hash_hcl("b"));
    assert_eq!(hash_hcl("a").len(), 64);
}

#[test]
fn record_run_inserts_and_dedupes_template() {
    let (_d, c) = tmp_db();
    let hcl = "resource \"x\" \"y\" {}";
    let r = RunRecord {
        run_id: "r1",
        cwe_id: "CWE-89",
        before_count: 5,
        after_count: 3,
        terraform_applied: true,
        hcl,
    };
    let h1 = record_run(&c, &r).unwrap();
    let h2 = record_run(&c, &r).unwrap();
    assert_eq!(h1, h2);
    let tcount: i64 = c
        .query_row("SELECT COUNT(*) FROM templates", [], |r| r.get(0))
        .unwrap();
    assert_eq!(tcount, 1);
    let rcount: i64 = c
        .query_row("SELECT COUNT(*) FROM runs", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rcount, 2);
}

fn mk<'a>(cwe: &'a str, before: usize, after: usize, hcl: &'a str) -> RunRecord<'a> {
    RunRecord {
        run_id: "r",
        cwe_id: cwe,
        before_count: before,
        after_count: after,
        terraform_applied: true,
        hcl,
    }
}

#[test]
fn stats_by_cwe_aggregates_success_rate() {
    let (_d, c) = tmp_db();
    record_run(&c, &mk("CWE-89", 3, 1, "a")).unwrap();
    record_run(&c, &mk("CWE-89", 4, 4, "a")).unwrap();
    record_run(&c, &mk("CWE-89", 2, 0, "b")).unwrap();
    record_run(&c, &mk("CWE-79", 1, 1, "c")).unwrap();

    let all = stats_by_cwe(&c, None).unwrap();
    assert_eq!(all.len(), 2);
    let s = all.iter().find(|s| s.cwe_id == "CWE-89").unwrap();
    assert_eq!(s.total_runs, 3);
    assert_eq!(s.successful_runs, 2);
    assert!((s.success_rate - 2.0 / 3.0).abs() < 1e-9);
    assert_eq!(s.distinct_templates, 2);

    let only = stats_by_cwe(&c, Some("CWE-79")).unwrap();
    assert_eq!(only.len(), 1);
    assert_eq!(only[0].successful_runs, 0);
}

#[test]
fn stats_by_template_groups_by_hash() {
    let (_d, c) = tmp_db();
    let a = RunRecord {
        run_id: "r",
        cwe_id: "CWE-89",
        before_count: 2,
        after_count: 1,
        terraform_applied: true,
        hcl: "hcl-a",
    };
    record_run(&c, &a).unwrap();
    record_run(&c, &a).unwrap();
    let per = stats_by_template(&c, Some("CWE-89")).unwrap();
    assert_eq!(per.len(), 1);
    assert_eq!(per[0].total_runs, 2);
    assert_eq!(per[0].successful_runs, 2);
}

#[test]
fn cwes_with_templates_and_latest_template() {
    let (_d, c) = tmp_db();
    let r = RunRecord {
        run_id: "r",
        cwe_id: "CWE-284",
        before_count: 1,
        after_count: 0,
        terraform_applied: false,
        hcl: "first",
    };
    record_run(&c, &r).unwrap();
    assert_eq!(
        cwes_with_templates(&c).unwrap(),
        vec!["CWE-284".to_string()]
    );
    assert_eq!(
        latest_template_for(&c, "CWE-284").unwrap().as_deref(),
        Some("first")
    );
    assert!(latest_template_for(&c, "CWE-999").unwrap().is_none());
}
