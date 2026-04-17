//! SQLite-backed history for `powderfinger remediate` runs.
//!
//! Every remediate run logs a row in `runs` and (idempotently) stores the
//! applied HCL in `templates`, keyed by SHA-256 hash. The on-disk DB lives at
//! `~/.powderfinger/remediation-history.db` by default; tests inject a
//! custom path.
//!
//! Schema:
//! ```sql
//! CREATE TABLE runs (
//!     id                INTEGER PRIMARY KEY AUTOINCREMENT,
//!     timestamp         TEXT    NOT NULL,   -- RFC3339
//!     run_id            TEXT    NOT NULL,
//!     cwe_id            TEXT    NOT NULL,
//!     before_count      INTEGER NOT NULL,
//!     after_count       INTEGER NOT NULL,
//!     terraform_applied INTEGER NOT NULL,   -- 0/1
//!     template_hash     TEXT    NOT NULL
//! );
//! CREATE TABLE templates (
//!     hash       TEXT PRIMARY KEY,
//!     cwe_id     TEXT NOT NULL,
//!     hcl        TEXT NOT NULL,
//!     created_at TEXT NOT NULL
//! );
//! ```

use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Default location under the user's home directory.
pub fn default_db_path() -> Result<PathBuf> {
    let home = std::env::var("HOME").context("HOME not set; cannot resolve default DB path")?;
    Ok(PathBuf::from(home)
        .join(".powderfinger")
        .join("remediation-history.db"))
}

/// Open (creating as needed) the history database and apply schema migrations.
pub fn open_db(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating history dir {}", parent.display()))?;
    }
    let conn = Connection::open(path)
        .with_context(|| format!("opening history DB at {}", path.display()))?;
    apply_schema(&conn)?;
    Ok(conn)
}

fn apply_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS runs (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp         TEXT    NOT NULL,
            run_id            TEXT    NOT NULL,
            cwe_id            TEXT    NOT NULL,
            before_count      INTEGER NOT NULL,
            after_count       INTEGER NOT NULL,
            terraform_applied INTEGER NOT NULL,
            template_hash     TEXT    NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_runs_cwe ON runs(cwe_id);
         CREATE TABLE IF NOT EXISTS templates (
            hash       TEXT PRIMARY KEY,
            cwe_id     TEXT NOT NULL,
            hcl        TEXT NOT NULL,
            created_at TEXT NOT NULL
         );",
    )
    .context("applying history DB schema")?;
    Ok(())
}

/// Compute the canonical template hash (SHA-256 hex of UTF-8 HCL bytes).
pub fn hash_hcl(hcl: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(hcl.as_bytes());
    hex::encode(hasher.finalize())
}

/// A single run record to persist.
#[derive(Debug, Clone)]
pub struct RunRecord<'a> {
    pub run_id: &'a str,
    pub cwe_id: &'a str,
    pub before_count: usize,
    pub after_count: usize,
    pub terraform_applied: bool,
    pub hcl: &'a str,
}

/// Insert a run and (idempotently) its template. Returns the template hash.
pub fn record_run(conn: &Connection, rec: &RunRecord<'_>) -> Result<String> {
    let hash = hash_hcl(rec.hcl);
    let now = Utc::now().to_rfc3339();

    // Idempotent template insert.
    let existing: Option<String> = conn
        .query_row(
            "SELECT hash FROM templates WHERE hash = ?1",
            params![hash],
            |r| r.get(0),
        )
        .optional()
        .context("checking templates")?;
    if existing.is_none() {
        conn.execute(
            "INSERT INTO templates (hash, cwe_id, hcl, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![hash, rec.cwe_id, rec.hcl, now],
        )
        .context("inserting template")?;
    }

    conn.execute(
        "INSERT INTO runs (timestamp, run_id, cwe_id, before_count, after_count,
                           terraform_applied, template_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            now,
            rec.run_id,
            rec.cwe_id,
            rec.before_count as i64,
            rec.after_count as i64,
            rec.terraform_applied as i64,
            hash,
        ],
    )
    .context("inserting run")?;

    Ok(hash)
}

/// Per-CWE aggregated statistics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CweStats {
    pub cwe_id: String,
    pub total_runs: u64,
    pub successful_runs: u64,
    pub success_rate: f64,
    pub avg_before: f64,
    pub avg_after: f64,
    pub distinct_templates: u64,
}

/// Per-template aggregated statistics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TemplateStats {
    pub template_hash: String,
    pub cwe_id: String,
    pub total_runs: u64,
    pub successful_runs: u64,
    pub success_rate: f64,
}

/// Compute per-CWE stats. A run is counted "successful" iff `after_count < before_count`.
pub fn stats_by_cwe(conn: &Connection, cwe_filter: Option<&str>) -> Result<Vec<CweStats>> {
    let base = "SELECT cwe_id,
                    COUNT(*) AS total,
                    SUM(CASE WHEN after_count < before_count THEN 1 ELSE 0 END) AS ok,
                    AVG(before_count * 1.0) AS ab,
                    AVG(after_count * 1.0)  AS aa,
                    COUNT(DISTINCT template_hash) AS t
             FROM runs";
    let sql = if cwe_filter.is_some() {
        format!("{base} WHERE cwe_id = ?1 GROUP BY cwe_id ORDER BY cwe_id")
    } else {
        format!("{base} GROUP BY cwe_id ORDER BY cwe_id")
    };
    let mut stmt = conn.prepare(&sql).context("prepare stats_by_cwe")?;

    let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<CweStats> {
        let cwe_id: String = row.get(0)?;
        let total: i64 = row.get(1)?;
        let ok: i64 = row.get::<_, Option<i64>>(2)?.unwrap_or(0);
        let ab: f64 = row.get::<_, Option<f64>>(3)?.unwrap_or(0.0);
        let aa: f64 = row.get::<_, Option<f64>>(4)?.unwrap_or(0.0);
        let t: i64 = row.get(5)?;
        let success_rate = if total > 0 {
            ok as f64 / total as f64
        } else {
            0.0
        };
        Ok(CweStats {
            cwe_id,
            total_runs: total as u64,
            successful_runs: ok as u64,
            success_rate,
            avg_before: ab,
            avg_after: aa,
            distinct_templates: t as u64,
        })
    };

    let rows = if let Some(cwe) = cwe_filter {
        stmt.query_map(params![cwe], map_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?
    } else {
        stmt.query_map([], map_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    Ok(rows)
}

/// Compute per-template stats, optionally filtered to one CWE.
pub fn stats_by_template(
    conn: &Connection,
    cwe_filter: Option<&str>,
) -> Result<Vec<TemplateStats>> {
    let base = "SELECT template_hash, cwe_id,
                    COUNT(*) AS total,
                    SUM(CASE WHEN after_count < before_count THEN 1 ELSE 0 END) AS ok
             FROM runs";
    let sql = if cwe_filter.is_some() {
        format!(
            "{base} WHERE cwe_id = ?1 \
             GROUP BY template_hash, cwe_id ORDER BY cwe_id, template_hash"
        )
    } else {
        format!("{base} GROUP BY template_hash, cwe_id ORDER BY cwe_id, template_hash")
    };
    let mut stmt = conn.prepare(&sql).context("prepare stats_by_template")?;

    let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<TemplateStats> {
        let hash: String = row.get(0)?;
        let cwe_id: String = row.get(1)?;
        let total: i64 = row.get(2)?;
        let ok: i64 = row.get::<_, Option<i64>>(3)?.unwrap_or(0);
        let success_rate = if total > 0 {
            ok as f64 / total as f64
        } else {
            0.0
        };
        Ok(TemplateStats {
            template_hash: hash,
            cwe_id,
            total_runs: total as u64,
            successful_runs: ok as u64,
            success_rate,
        })
    };

    let rows = if let Some(cwe) = cwe_filter {
        stmt.query_map(params![cwe], map_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?
    } else {
        stmt.query_map([], map_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    Ok(rows)
}

/// Distinct CWE ids that have at least one stored template.
#[allow(dead_code)]
pub fn cwes_with_templates(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare("SELECT DISTINCT cwe_id FROM templates ORDER BY cwe_id")?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Fetch the most-recent stored HCL for a CWE, if any.
#[allow(dead_code)]
pub fn latest_template_for(conn: &Connection, cwe_id: &str) -> Result<Option<String>> {
    let row = conn
        .query_row(
            "SELECT hcl FROM templates WHERE cwe_id = ?1 ORDER BY created_at DESC LIMIT 1",
            params![cwe_id],
            |r| r.get::<_, String>(0),
        )
        .optional()?;
    Ok(row)
}

#[cfg(test)]
#[path = "remediate_history_tests.rs"]
mod tests;
