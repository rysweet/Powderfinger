//! `powderfinger remediate stats` — summarise success rates across runs.

use crate::remediate_history::{self, CweStats, TemplateStats};
use anyhow::Result;
use rusqlite::Connection;
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Serialize)]
struct StatsReport {
    by_cwe: Vec<CweStats>,
    by_template: Vec<TemplateStats>,
}

pub fn run(db_path: &Path, cwe: Option<&str>, format: &str) -> Result<()> {
    let conn = remediate_history::open_db(db_path)?;
    let report = build_report(&conn, cwe)?;
    match format {
        "json" => println!("{}", serde_json::to_string_pretty(&report)?),
        "table" | "" => print_table(&report),
        other => anyhow::bail!("unknown --format {other} (want table|json)"),
    }
    Ok(())
}

fn build_report(conn: &Connection, cwe: Option<&str>) -> Result<StatsReport> {
    Ok(StatsReport {
        by_cwe: remediate_history::stats_by_cwe(conn, cwe)?,
        by_template: remediate_history::stats_by_template(conn, cwe)?,
    })
}

fn print_table(r: &StatsReport) {
    println!("── Remediation Stats ──────────────────────────────────────────────────");
    if r.by_cwe.is_empty() {
        println!("(no runs recorded yet)");
        return;
    }
    println!(
        "{:<10} {:>5} {:>5} {:>7}  {:>7} {:>7}  {:>5}",
        "CWE", "runs", "ok", "rate", "avg_bef", "avg_aft", "tmpls"
    );
    for s in &r.by_cwe {
        println!(
            "{:<10} {:>5} {:>5} {:>6.1}%  {:>7.2} {:>7.2}  {:>5}",
            s.cwe_id,
            s.total_runs,
            s.successful_runs,
            s.success_rate * 100.0,
            s.avg_before,
            s.avg_after,
            s.distinct_templates
        );
    }
    println!();
    println!("── Per-template ───────────────────────────────────────────────────────");
    println!(
        "{:<10} {:<16} {:>5} {:>5} {:>7}",
        "CWE", "template", "runs", "ok", "rate"
    );
    for t in &r.by_template {
        let short = t.template_hash.chars().take(12).collect::<String>();
        println!(
            "{:<10} {:<16} {:>5} {:>5} {:>6.1}%",
            t.cwe_id,
            short,
            t.total_runs,
            t.successful_runs,
            t.success_rate * 100.0
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remediate_history::{RunRecord, open_db, record_run};
    use tempfile::TempDir;

    #[test]
    fn empty_db_renders_without_panic() {
        let d = TempDir::new().unwrap();
        let path = d.path().join("h.db");
        assert!(run(&path, None, "table").is_ok());
        assert!(run(&path, None, "json").is_ok());
    }

    #[test]
    fn build_report_is_filtered_by_cwe() {
        let d = TempDir::new().unwrap();
        let path = d.path().join("h.db");
        let conn = open_db(&path).unwrap();
        record_run(
            &conn,
            &RunRecord {
                run_id: "r",
                cwe_id: "CWE-89",
                before_count: 2,
                after_count: 1,
                terraform_applied: true,
                hcl: "hcl",
            },
        )
        .unwrap();
        record_run(
            &conn,
            &RunRecord {
                run_id: "r",
                cwe_id: "CWE-79",
                before_count: 1,
                after_count: 0,
                terraform_applied: true,
                hcl: "hcl2",
            },
        )
        .unwrap();
        let all = build_report(&conn, None).unwrap();
        assert_eq!(all.by_cwe.len(), 2);
        let only = build_report(&conn, Some("CWE-89")).unwrap();
        assert_eq!(only.by_cwe.len(), 1);
        assert_eq!(only.by_cwe[0].cwe_id, "CWE-89");
    }

    #[test]
    fn rejects_unknown_format() {
        let d = TempDir::new().unwrap();
        let path = d.path().join("h.db");
        assert!(run(&path, None, "yaml").is_err());
    }
}
