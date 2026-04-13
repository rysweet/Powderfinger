//! SQLite-backed persistent eval history for L1-L12 results.
//!
//! Stores EvalResult records so that eval runs can be tracked across sessions,
//! enabling regression detection and progress monitoring over time.

use crate::levels::EvalLevel;
use crate::runner::EvalResult;
use chrono::Utc;
use rusqlite::{Connection, params};

/// SQLite-backed eval history store.
pub struct EvalHistory {
    conn: Connection,
}

impl EvalHistory {
    /// Open or create a SQLite eval history database.
    pub fn open(path: &std::path::Path) -> Result<Self, rusqlite::Error> {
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
            "CREATE TABLE IF NOT EXISTS eval_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                level TEXT NOT NULL,
                passed INTEGER NOT NULL,
                total_tests INTEGER NOT NULL,
                passed_tests INTEGER NOT NULL,
                failed_tests INTEGER NOT NULL,
                details_json TEXT NOT NULL,
                timestamp TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_eval_runs_run ON eval_runs(run_id);
            CREATE INDEX IF NOT EXISTS idx_eval_runs_level ON eval_runs(level);
            CREATE INDEX IF NOT EXISTS idx_eval_runs_ts ON eval_runs(timestamp);",
        )
    }

    /// Insert an eval result with a run identifier.
    pub fn insert(&self, run_id: &str, result: &EvalResult) -> Result<(), rusqlite::Error> {
        let details_json =
            serde_json::to_string(&result.details).unwrap_or_else(|_| "[]".to_string());
        self.conn.execute(
            "INSERT INTO eval_runs
             (run_id, level, passed, total_tests, passed_tests, failed_tests, details_json, timestamp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                run_id,
                format!("{:?}", result.level),
                result.passed as i32,
                result.total_tests as i64,
                result.passed_tests as i64,
                result.failed_tests as i64,
                details_json,
                result.timestamp.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    /// Get all results for a specific run.
    pub fn results_for_run(&self, run_id: &str) -> Result<Vec<EvalResult>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT level, passed, total_tests, passed_tests, failed_tests, details_json, timestamp
             FROM eval_runs WHERE run_id = ?1 ORDER BY id",
        )?;
        let rows = stmt.query_map(params![run_id], |row| {
            let level_str: String = row.get(0)?;
            let level = parse_eval_level(&level_str);
            let passed: bool = row.get::<_, i32>(1)? != 0;
            let total_tests = row.get::<_, i64>(2)? as usize;
            let passed_tests = row.get::<_, i64>(3)? as usize;
            let failed_tests = row.get::<_, i64>(4)? as usize;
            let details_json: String = row.get(5)?;
            let ts_str: String = row.get(6)?;
            let timestamp = chrono::DateTime::parse_from_rfc3339(&ts_str)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let details: Vec<String> = serde_json::from_str(&details_json).unwrap_or_default();

            Ok(EvalResult {
                level,
                passed,
                total_tests,
                passed_tests,
                failed_tests,
                details,
                timestamp,
            })
        })?;
        rows.collect()
    }

    /// Get the highest passing level from a run.
    pub fn highest_passing(&self, run_id: &str) -> Result<Option<EvalLevel>, rusqlite::Error> {
        let results = self.results_for_run(run_id)?;
        Ok(results
            .into_iter()
            .filter(|r| r.passed)
            .map(|r| r.level)
            .max())
    }

    /// List all distinct run IDs ordered by most recent first.
    pub fn run_ids(&self) -> Result<Vec<String>, rusqlite::Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT run_id FROM eval_runs GROUP BY run_id ORDER BY MAX(timestamp) DESC")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        rows.collect()
    }

    /// Compare two runs and return (improved_levels, regressed_levels).
    pub fn compare_runs(
        &self,
        older_run: &str,
        newer_run: &str,
    ) -> Result<(Vec<EvalLevel>, Vec<EvalLevel>), rusqlite::Error> {
        let older = self.results_for_run(older_run)?;
        let newer = self.results_for_run(newer_run)?;

        let mut improved = Vec::new();
        let mut regressed = Vec::new();

        for new_r in &newer {
            if let Some(old_r) = older.iter().find(|o| o.level == new_r.level) {
                if new_r.passed && !old_r.passed {
                    improved.push(new_r.level);
                } else if !new_r.passed && old_r.passed {
                    regressed.push(new_r.level);
                }
            }
        }

        Ok((improved, regressed))
    }

    /// Total result count.
    pub fn count(&self) -> Result<usize, rusqlite::Error> {
        self.conn
            .query_row("SELECT COUNT(*) FROM eval_runs", [], |row| {
                row.get::<_, i64>(0).map(|n| n as usize)
            })
    }
}

fn parse_eval_level(s: &str) -> EvalLevel {
    match s {
        "L1CweLookup" => EvalLevel::L1CweLookup,
        "L2CweAnalysis" => EvalLevel::L2CweAnalysis,
        "L3ResourcePlanning" => EvalLevel::L3ResourcePlanning,
        "L4MisconfigReasoning" => EvalLevel::L4MisconfigReasoning,
        "L5TerraformGeneration" => EvalLevel::L5TerraformGeneration,
        "L6TemplateValidation" => EvalLevel::L6TemplateValidation,
        "L7SingleWeaknessDeploy" => EvalLevel::L7SingleWeaknessDeploy,
        "L8WeaknessVerification" => EvalLevel::L8WeaknessVerification,
        "L9KillchainComposition" => EvalLevel::L9KillchainComposition,
        "L10KillchainDeploy" => EvalLevel::L10KillchainDeploy,
        "L11EndToEndValidation" => EvalLevel::L11EndToEndValidation,
        "L12ReferenceMatch" => EvalLevel::L12ReferenceMatch,
        _ => EvalLevel::L1CweLookup,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_result(level: EvalLevel, passed: bool) -> EvalResult {
        EvalResult {
            level,
            passed,
            total_tests: 10,
            passed_tests: if passed { 10 } else { 5 },
            failed_tests: if passed { 0 } else { 5 },
            details: vec!["test detail".into()],
            timestamp: Utc::now(),
        }
    }

    #[test]
    fn test_eval_history_insert_and_query() {
        let store = EvalHistory::in_memory().unwrap();
        store
            .insert("run-1", &make_result(EvalLevel::L1CweLookup, true))
            .unwrap();
        store
            .insert("run-1", &make_result(EvalLevel::L2CweAnalysis, true))
            .unwrap();
        store
            .insert("run-1", &make_result(EvalLevel::L3ResourcePlanning, false))
            .unwrap();

        let results = store.results_for_run("run-1").unwrap();
        assert_eq!(results.len(), 3);
        assert!(results[0].passed);
        assert!(!results[2].passed);
    }

    #[test]
    fn test_eval_history_highest_passing() {
        let store = EvalHistory::in_memory().unwrap();
        store
            .insert("run-1", &make_result(EvalLevel::L1CweLookup, true))
            .unwrap();
        store
            .insert("run-1", &make_result(EvalLevel::L2CweAnalysis, true))
            .unwrap();
        store
            .insert("run-1", &make_result(EvalLevel::L3ResourcePlanning, false))
            .unwrap();

        let highest = store.highest_passing("run-1").unwrap();
        assert_eq!(highest, Some(EvalLevel::L2CweAnalysis));
    }

    #[test]
    fn test_eval_history_compare_runs() {
        let store = EvalHistory::in_memory().unwrap();
        store
            .insert("run-1", &make_result(EvalLevel::L1CweLookup, true))
            .unwrap();
        store
            .insert("run-1", &make_result(EvalLevel::L2CweAnalysis, false))
            .unwrap();
        store
            .insert("run-2", &make_result(EvalLevel::L1CweLookup, true))
            .unwrap();
        store
            .insert("run-2", &make_result(EvalLevel::L2CweAnalysis, true))
            .unwrap();

        let (improved, regressed) = store.compare_runs("run-1", "run-2").unwrap();
        assert_eq!(improved, vec![EvalLevel::L2CweAnalysis]);
        assert!(regressed.is_empty());
    }

    #[test]
    fn test_eval_history_run_ids() {
        let store = EvalHistory::in_memory().unwrap();
        store
            .insert("run-a", &make_result(EvalLevel::L1CweLookup, true))
            .unwrap();
        store
            .insert("run-b", &make_result(EvalLevel::L1CweLookup, true))
            .unwrap();

        let ids = store.run_ids().unwrap();
        assert_eq!(ids.len(), 2);
    }

    #[test]
    fn test_eval_history_count() {
        let store = EvalHistory::in_memory().unwrap();
        assert_eq!(store.count().unwrap(), 0);
        store
            .insert("run-1", &make_result(EvalLevel::L1CweLookup, true))
            .unwrap();
        assert_eq!(store.count().unwrap(), 1);
    }
}
