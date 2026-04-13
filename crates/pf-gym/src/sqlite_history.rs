//! SQLite-backed persistent run history (Issue #43 Part 4 hard prerequisite).
//!
//! Stores GymRunRecords in a SQLite database keyed to eval ID + detector
//! version + timestamp. Enables regression tracking across gym cycles.

use crate::history::{GymRunRecord, ScoreDelta};
use crate::scorer::GymScore;
use chrono::{DateTime, Utc};
use rusqlite::{Connection, params};
use std::collections::HashMap;
use std::path::Path;

/// SQLite-backed gym history store.
pub struct SqliteHistory {
    conn: Connection,
}

impl SqliteHistory {
    /// Open or create a SQLite history database.
    pub fn open(path: &Path) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.init_tables()?;
        Ok(store)
    }

    /// Create an in-memory store (for testing).
    pub fn in_memory() -> Result<Self, rusqlite::Error> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.init_tables()?;
        Ok(store)
    }

    fn init_tables(&self) -> Result<(), rusqlite::Error> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS gym_runs (
                id TEXT PRIMARY KEY,
                eval_id TEXT NOT NULL,
                detector_version TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                case_count INTEGER NOT NULL,
                positive_count INTEGER NOT NULL,
                negative_count INTEGER NOT NULL,
                cwe_precision REAL NOT NULL,
                cwe_recall REAL NOT NULL,
                cwe_f1 REAL NOT NULL,
                phase_coverage REAL NOT NULL,
                connection_recall REAL NOT NULL,
                resource_accuracy REAL NOT NULL,
                severity_accuracy REAL NOT NULL,
                false_positive_rate REAL NOT NULL,
                score_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_gym_runs_eval ON gym_runs(eval_id);
            CREATE INDEX IF NOT EXISTS idx_gym_runs_ts ON gym_runs(timestamp);",
        )
    }

    /// Insert a gym run record.
    pub fn insert(&self, record: &GymRunRecord) -> Result<(), rusqlite::Error> {
        let score_json = serde_json::to_string(&record.score).unwrap_or_else(|_| "{}".to_string());
        self.conn.execute(
            "INSERT OR REPLACE INTO gym_runs
             (id, eval_id, detector_version, timestamp, case_count,
              positive_count, negative_count, cwe_precision, cwe_recall,
              cwe_f1, phase_coverage, connection_recall, resource_accuracy,
              severity_accuracy, false_positive_rate, score_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                record.id,
                record.eval_id,
                record.detector_version,
                record.timestamp.to_rfc3339(),
                record.case_count as i64,
                record.positive_count as i64,
                record.negative_count as i64,
                record.score.cwe_precision,
                record.score.cwe_recall,
                record.score.cwe_f1,
                record.score.phase_coverage,
                record.score.connection_recall,
                record.score.resource_accuracy,
                record.score.severity_accuracy,
                record.score.false_positive_rate,
                score_json,
            ],
        )?;
        Ok(())
    }

    /// Get a record by ID.
    pub fn get(&self, id: &str) -> Result<Option<GymRunRecord>, rusqlite::Error> {
        let mut stmt = self.conn.prepare("SELECT * FROM gym_runs WHERE id = ?1")?;
        let mut rows = stmt.query_map(params![id], |row| self.row_to_record(row))?;
        match rows.next() {
            Some(Ok(r)) => Ok(Some(r)),
            Some(Err(e)) => Err(e),
            None => Ok(None),
        }
    }

    /// Get all runs for a specific eval, ordered by timestamp.
    pub fn runs_for_eval(&self, eval_id: &str) -> Result<Vec<GymRunRecord>, rusqlite::Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT * FROM gym_runs WHERE eval_id = ?1 ORDER BY timestamp")?;
        let rows = stmt.query_map(params![eval_id], |row| self.row_to_record(row))?;
        rows.collect()
    }

    /// Get all records ordered by timestamp descending.
    pub fn all(&self) -> Result<Vec<GymRunRecord>, rusqlite::Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT * FROM gym_runs ORDER BY timestamp DESC")?;
        let rows = stmt.query_map([], |row| self.row_to_record(row))?;
        rows.collect()
    }

    /// Compute delta between two runs.
    pub fn delta(
        &self,
        older_id: &str,
        newer_id: &str,
    ) -> Result<Option<ScoreDelta>, rusqlite::Error> {
        let older = self.get(older_id)?;
        let newer = self.get(newer_id)?;
        match (older, newer) {
            (Some(o), Some(n)) => Ok(Some(ScoreDelta {
                cwe_f1_delta: n.score.cwe_f1 - o.score.cwe_f1,
                phase_coverage_delta: n.score.phase_coverage - o.score.phase_coverage,
                connection_recall_delta: n.score.connection_recall - o.score.connection_recall,
                fp_rate_delta: n.score.false_positive_rate - o.score.false_positive_rate,
            })),
            _ => Ok(None),
        }
    }

    /// Check regression between runs.
    pub fn has_regression(
        &self,
        older_id: &str,
        newer_id: &str,
    ) -> Result<Option<bool>, rusqlite::Error> {
        Ok(self.delta(older_id, newer_id)?.map(|d| {
            d.cwe_f1_delta < -0.01
                || d.phase_coverage_delta < -0.01
                || d.connection_recall_delta < -0.01
                || d.fp_rate_delta > 0.01
        }))
    }

    /// Total run count.
    pub fn count(&self) -> Result<usize, rusqlite::Error> {
        self.conn
            .query_row("SELECT COUNT(*) FROM gym_runs", [], |row| {
                row.get::<_, i64>(0).map(|n| n as usize)
            })
    }

    fn row_to_record(&self, row: &rusqlite::Row) -> Result<GymRunRecord, rusqlite::Error> {
        let ts_str: String = row.get("timestamp")?;
        let timestamp = DateTime::parse_from_rfc3339(&ts_str)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|e| {
                eprintln!("Warning: corrupt timestamp '{ts_str}' in gym history: {e}");
                Utc::now()
            });

        let score_json: String = row.get("score_json")?;
        let score: GymScore = serde_json::from_str(&score_json).unwrap_or_else(|_| GymScore {
            cwe_precision: row.get("cwe_precision").unwrap_or(0.0),
            cwe_recall: row.get("cwe_recall").unwrap_or(0.0),
            cwe_f1: row.get("cwe_f1").unwrap_or(0.0),
            phase_coverage: row.get("phase_coverage").unwrap_or(0.0),
            connection_recall: row.get("connection_recall").unwrap_or(0.0),
            resource_accuracy: row.get("resource_accuracy").unwrap_or(0.0),
            severity_accuracy: row.get("severity_accuracy").unwrap_or(0.0),
            false_positive_rate: row.get("false_positive_rate").unwrap_or(0.0),
            per_cwe: HashMap::new(),
            per_phase: HashMap::new(),
        });

        Ok(GymRunRecord {
            id: row.get("id")?,
            eval_id: row.get("eval_id")?,
            detector_version: row.get("detector_version")?,
            timestamp,
            score,
            case_count: row.get::<_, i64>("case_count")? as usize,
            positive_count: row.get::<_, i64>("positive_count")? as usize,
            negative_count: row.get::<_, i64>("negative_count")? as usize,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_score(f1: f64, phase: f64, conn: f64, fp: f64) -> GymScore {
        GymScore {
            cwe_precision: f1,
            cwe_recall: f1,
            cwe_f1: f1,
            phase_coverage: phase,
            connection_recall: conn,
            resource_accuracy: 0.0,
            severity_accuracy: 0.0,
            false_positive_rate: fp,
            per_cwe: HashMap::new(),
            per_phase: HashMap::new(),
        }
    }

    fn mock_record(id: &str, eval: &str, score: GymScore) -> GymRunRecord {
        GymRunRecord {
            id: id.into(),
            eval_id: eval.into(),
            detector_version: "v1".into(),
            timestamp: Utc::now(),
            score,
            case_count: 10,
            positive_count: 8,
            negative_count: 2,
        }
    }

    #[test]
    fn test_sqlite_insert_and_get() {
        let store = SqliteHistory::in_memory().unwrap();
        let rec = mock_record("r1", "eval-a", mock_score(0.8, 0.9, 0.7, 0.03));
        store.insert(&rec).unwrap();
        let loaded = store.get("r1").unwrap().unwrap();
        assert_eq!(loaded.id, "r1");
        assert!((loaded.score.cwe_f1 - 0.8).abs() < 0.001);
    }

    #[test]
    fn test_sqlite_runs_for_eval() {
        let store = SqliteHistory::in_memory().unwrap();
        store
            .insert(&mock_record(
                "r1",
                "eval-a",
                mock_score(0.7, 0.8, 0.6, 0.05),
            ))
            .unwrap();
        store
            .insert(&mock_record(
                "r2",
                "eval-a",
                mock_score(0.85, 0.9, 0.75, 0.03),
            ))
            .unwrap();
        store
            .insert(&mock_record("r3", "eval-b", mock_score(0.6, 0.7, 0.5, 0.1)))
            .unwrap();
        let runs = store.runs_for_eval("eval-a").unwrap();
        assert_eq!(runs.len(), 2);
    }

    #[test]
    fn test_sqlite_delta() {
        let store = SqliteHistory::in_memory().unwrap();
        store
            .insert(&mock_record(
                "r1",
                "eval-a",
                mock_score(0.7, 0.8, 0.6, 0.05),
            ))
            .unwrap();
        store
            .insert(&mock_record(
                "r2",
                "eval-a",
                mock_score(0.85, 0.9, 0.75, 0.03),
            ))
            .unwrap();
        let delta = store.delta("r1", "r2").unwrap().unwrap();
        assert!((delta.cwe_f1_delta - 0.15).abs() < 0.001);
        assert!(delta.improved());
    }

    #[test]
    fn test_sqlite_regression() {
        let store = SqliteHistory::in_memory().unwrap();
        store
            .insert(&mock_record(
                "r1",
                "eval-a",
                mock_score(0.9, 0.9, 0.8, 0.02),
            ))
            .unwrap();
        store
            .insert(&mock_record(
                "r2",
                "eval-a",
                mock_score(0.85, 0.7, 0.8, 0.02),
            ))
            .unwrap();
        assert_eq!(store.has_regression("r1", "r2").unwrap(), Some(true));
    }

    #[test]
    fn test_sqlite_count() {
        let store = SqliteHistory::in_memory().unwrap();
        assert_eq!(store.count().unwrap(), 0);
        store
            .insert(&mock_record("r1", "e", mock_score(0.5, 0.5, 0.5, 0.1)))
            .unwrap();
        assert_eq!(store.count().unwrap(), 1);
    }

    #[test]
    fn test_sqlite_file_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("gym-history.db");
        {
            let store = SqliteHistory::open(&db_path).unwrap();
            store
                .insert(&mock_record(
                    "r1",
                    "eval-a",
                    mock_score(0.8, 0.9, 0.7, 0.03),
                ))
                .unwrap();
        }
        // Reopen and verify persistence
        let store = SqliteHistory::open(&db_path).unwrap();
        let loaded = store.get("r1").unwrap().unwrap();
        assert_eq!(loaded.id, "r1");
        assert_eq!(store.count().unwrap(), 1);
    }
}
