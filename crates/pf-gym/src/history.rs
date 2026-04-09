//! Run history tracking — persistent records keyed to eval ID + detector version.

use crate::scorer::GymScore;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// A persistent record of a gym run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GymRunRecord {
    pub id: String,
    pub eval_id: String,
    pub detector_version: String,
    pub timestamp: DateTime<Utc>,
    pub score: GymScore,
    pub case_count: usize,
    pub positive_count: usize,
    pub negative_count: usize,
}

/// In-memory run history store (can be serialized to JSON/SQLite).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RunHistory {
    pub records: Vec<GymRunRecord>,
}

impl RunHistory {
    pub fn new() -> Self {
        Self {
            records: Vec::new(),
        }
    }

    /// Add a run record.
    pub fn add(&mut self, record: GymRunRecord) {
        self.records.push(record);
    }

    /// Get all runs for a specific eval.
    pub fn runs_for_eval(&self, eval_id: &str) -> Vec<&GymRunRecord> {
        self.records
            .iter()
            .filter(|r| r.eval_id == eval_id)
            .collect()
    }

    /// Compute delta between two runs (newer - older).
    pub fn delta(&self, older_id: &str, newer_id: &str) -> Option<ScoreDelta> {
        let older = self.records.iter().find(|r| r.id == older_id)?;
        let newer = self.records.iter().find(|r| r.id == newer_id)?;

        Some(ScoreDelta {
            cwe_f1_delta: newer.score.cwe_f1 - older.score.cwe_f1,
            phase_coverage_delta: newer.score.phase_coverage - older.score.phase_coverage,
            connection_recall_delta: newer.score.connection_recall - older.score.connection_recall,
            fp_rate_delta: newer.score.false_positive_rate - older.score.false_positive_rate,
        })
    }

    /// Check if there was regression between runs (any metric got worse).
    pub fn has_regression(&self, older_id: &str, newer_id: &str) -> Option<bool> {
        let delta = self.delta(older_id, newer_id)?;
        Some(
            delta.cwe_f1_delta < -0.01
                || delta.phase_coverage_delta < -0.01
                || delta.connection_recall_delta < -0.01
                || delta.fp_rate_delta > 0.01,
        )
    }

    /// Save history to JSON file.
    pub fn save(&self, path: &str) -> Result<(), std::io::Error> {
        let json = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        std::fs::write(path, json)
    }

    /// Load history from JSON file.
    pub fn load(path: &str) -> Result<Self, std::io::Error> {
        let json = std::fs::read_to_string(path)?;
        serde_json::from_str(&json).map_err(std::io::Error::other)
    }
}

/// Delta between two gym runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreDelta {
    pub cwe_f1_delta: f64,
    pub phase_coverage_delta: f64,
    pub connection_recall_delta: f64,
    /// Positive = FP rate increased (worse), negative = improved
    pub fp_rate_delta: f64,
}

impl ScoreDelta {
    pub fn improved(&self) -> bool {
        self.cwe_f1_delta >= 0.0
            && self.phase_coverage_delta >= 0.0
            && self.connection_recall_delta >= 0.0
            && self.fp_rate_delta <= 0.0
    }
}

/// Hash detector agent content for versioning.
pub fn detector_version_hash(agent_prompts: &HashMap<String, String>) -> String {
    let mut hasher = Sha256::new();
    let mut keys: Vec<&String> = agent_prompts.keys().collect();
    keys.sort();
    for key in keys {
        hasher.update(key.as_bytes());
        hasher.update(agent_prompts[key].as_bytes());
    }
    hex::encode(hasher.finalize())[..16].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap as StdHashMap;

    fn mock_score(f1: f64, phase_cov: f64, conn_recall: f64, fp: f64) -> GymScore {
        GymScore {
            cwe_precision: f1,
            cwe_recall: f1,
            cwe_f1: f1,
            phase_coverage: phase_cov,
            connection_recall: conn_recall,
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
    fn test_run_history_delta() {
        let mut history = RunHistory::new();
        history.add(mock_record("r1", "eval-a", mock_score(0.7, 0.8, 0.6, 0.05)));
        history.add(mock_record(
            "r2",
            "eval-a",
            mock_score(0.85, 0.9, 0.75, 0.03),
        ));

        let delta = history.delta("r1", "r2").unwrap();
        assert!((delta.cwe_f1_delta - 0.15).abs() < 0.001);
        assert!(delta.improved());
    }

    #[test]
    fn test_regression_detection() {
        let mut history = RunHistory::new();
        history.add(mock_record("r1", "eval-a", mock_score(0.9, 0.9, 0.8, 0.02)));
        history.add(mock_record(
            "r2",
            "eval-a",
            mock_score(0.85, 0.7, 0.8, 0.02),
        ));

        assert_eq!(history.has_regression("r1", "r2"), Some(true));
    }

    #[test]
    fn test_detector_version_hash() {
        let mut prompts = StdHashMap::new();
        prompts.insert("agent-a".into(), "prompt content A".into());
        prompts.insert("agent-b".into(), "prompt content B".into());

        let hash = detector_version_hash(&prompts);
        assert_eq!(hash.len(), 16);

        let hash2 = detector_version_hash(&prompts);
        assert_eq!(hash, hash2);
    }

    #[test]
    fn test_save_load_history() {
        let mut history = RunHistory::new();
        history.add(mock_record("r1", "eval-a", mock_score(0.8, 0.9, 0.7, 0.03)));

        let path = std::env::temp_dir()
            .join("pf-gym-history-test.json")
            .to_string_lossy()
            .to_string();
        history.save(&path).unwrap();

        let loaded = RunHistory::load(&path).unwrap();
        assert_eq!(loaded.records.len(), 1);
        assert_eq!(loaded.records[0].id, "r1");

        let _ = std::fs::remove_file(&path);
    }
}
