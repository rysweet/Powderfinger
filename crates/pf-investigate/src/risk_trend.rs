//! Historical risk score tracking and trend detection.
//!
//! Persists risk scores to a JSON file per tenant and computes
//! trend direction (Improving / Worsening / Stable) from recent history.

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::risk_score::RiskScore;

/// Errors from trend operations.
#[derive(Error, Debug)]
pub enum RiskTrendError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Direction the risk score is moving.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TrendDirection {
    Improving,
    Worsening,
    Stable,
}

/// A compact snapshot stored in the history file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreSnapshot {
    pub score: u32,
    pub timestamp: DateTime<Utc>,
    pub investigation_id: String,
}

impl From<&RiskScore> for ScoreSnapshot {
    fn from(rs: &RiskScore) -> Self {
        Self {
            score: rs.score,
            timestamp: rs.timestamp,
            investigation_id: rs.investigation_id.clone(),
        }
    }
}

/// Trend summary for a tenant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskTrend {
    pub tenant_id: String,
    pub scores: Vec<ScoreSnapshot>,
    pub direction: TrendDirection,
    pub latest_score: Option<u32>,
    pub score_delta: Option<i64>,
}

/// On-disk history of risk scores for one tenant.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct HistoryFile {
    tenant_id: String,
    snapshots: Vec<ScoreSnapshot>,
}

/// Manages risk score history backed by a JSON file.
#[derive(Debug)]
pub struct RiskHistory {
    path: PathBuf,
}

impl RiskHistory {
    /// Create a handle to a history file. The file need not exist yet.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Load existing history from disk, or return empty if the file is missing.
    fn load(&self, tenant_id: &str) -> Result<HistoryFile, RiskTrendError> {
        if !self.path.exists() {
            return Ok(HistoryFile {
                tenant_id: tenant_id.to_string(),
                snapshots: Vec::new(),
            });
        }
        let data = std::fs::read_to_string(&self.path)?;
        let file: HistoryFile = serde_json::from_str(&data)?;
        Ok(file)
    }

    /// Append a score to the history and persist to disk.
    pub fn append(&self, score: &RiskScore) -> Result<(), RiskTrendError> {
        let mut history = self.load(&score.tenant_id)?;
        history.snapshots.push(ScoreSnapshot::from(score));
        let json = serde_json::to_string_pretty(&history)?;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&self.path, json)?;
        Ok(())
    }

    /// Compute the trend for a tenant from the stored history.
    pub fn trend(&self, tenant_id: &str) -> Result<RiskTrend, RiskTrendError> {
        let history = self.load(tenant_id)?;
        Ok(compute_trend(tenant_id, &history.snapshots))
    }

    /// Return the path to the backing file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Determine trend direction from the last 3 scores.
///
/// - All decreasing → Improving
/// - All increasing → Worsening
/// - Otherwise → Stable
fn compute_trend(tenant_id: &str, snapshots: &[ScoreSnapshot]) -> RiskTrend {
    let direction = detect_direction(snapshots);
    let latest_score = snapshots.last().map(|s| s.score);
    let score_delta = if snapshots.len() >= 2 {
        let last = snapshots[snapshots.len() - 1].score as i64;
        let prev = snapshots[snapshots.len() - 2].score as i64;
        Some(last - prev)
    } else {
        None
    };

    RiskTrend {
        tenant_id: tenant_id.to_string(),
        scores: snapshots.to_vec(),
        direction,
        latest_score,
        score_delta,
    }
}

fn detect_direction(snapshots: &[ScoreSnapshot]) -> TrendDirection {
    let recent: Vec<u32> = snapshots.iter().rev().take(3).map(|s| s.score).collect();
    if recent.len() < 2 {
        return TrendDirection::Stable;
    }
    // recent is newest-first; check if scores are monotonically decreasing
    // (i.e., each older score is higher → improving)
    let all_improving = recent.windows(2).all(|w| w[0] < w[1]);
    let all_worsening = recent.windows(2).all(|w| w[0] > w[1]);

    if all_improving {
        TrendDirection::Improving
    } else if all_worsening {
        TrendDirection::Worsening
    } else {
        TrendDirection::Stable
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::risk_score::{RiskLevel, SeverityBreakdown};
    use tempfile::TempDir;

    fn make_risk_score(score: u32, inv_id: &str) -> RiskScore {
        RiskScore {
            score,
            level: RiskLevel::from_score(score),
            breakdown: SeverityBreakdown::default(),
            total_resources: 10,
            critical_ratio: 0.0,
            high_ratio: 0.0,
            resource_exposure_pct: 0.0,
            timestamp: Utc::now(),
            investigation_id: inv_id.to_string(),
            tenant_id: "t-1".to_string(),
        }
    }

    #[test]
    fn trend_improving() {
        let snapshots = vec![
            ScoreSnapshot {
                score: 80,
                timestamp: Utc::now(),
                investigation_id: "a".into(),
            },
            ScoreSnapshot {
                score: 60,
                timestamp: Utc::now(),
                investigation_id: "b".into(),
            },
            ScoreSnapshot {
                score: 40,
                timestamp: Utc::now(),
                investigation_id: "c".into(),
            },
        ];
        let trend = compute_trend("t-1", &snapshots);
        assert_eq!(trend.direction, TrendDirection::Improving);
        assert_eq!(trend.score_delta, Some(-20));
    }

    #[test]
    fn trend_worsening() {
        let snapshots = vec![
            ScoreSnapshot {
                score: 20,
                timestamp: Utc::now(),
                investigation_id: "a".into(),
            },
            ScoreSnapshot {
                score: 50,
                timestamp: Utc::now(),
                investigation_id: "b".into(),
            },
            ScoreSnapshot {
                score: 80,
                timestamp: Utc::now(),
                investigation_id: "c".into(),
            },
        ];
        let trend = compute_trend("t-1", &snapshots);
        assert_eq!(trend.direction, TrendDirection::Worsening);
        assert_eq!(trend.score_delta, Some(30));
    }

    #[test]
    fn trend_stable_mixed() {
        let snapshots = vec![
            ScoreSnapshot {
                score: 50,
                timestamp: Utc::now(),
                investigation_id: "a".into(),
            },
            ScoreSnapshot {
                score: 40,
                timestamp: Utc::now(),
                investigation_id: "b".into(),
            },
            ScoreSnapshot {
                score: 60,
                timestamp: Utc::now(),
                investigation_id: "c".into(),
            },
        ];
        let trend = compute_trend("t-1", &snapshots);
        assert_eq!(trend.direction, TrendDirection::Stable);
    }

    #[test]
    fn trend_single_score_stable() {
        let snapshots = vec![ScoreSnapshot {
            score: 50,
            timestamp: Utc::now(),
            investigation_id: "a".into(),
        }];
        let trend = compute_trend("t-1", &snapshots);
        assert_eq!(trend.direction, TrendDirection::Stable);
        assert_eq!(trend.latest_score, Some(50));
        assert_eq!(trend.score_delta, None);
    }

    #[test]
    fn trend_empty_snapshots() {
        let trend = compute_trend("t-1", &[]);
        assert_eq!(trend.direction, TrendDirection::Stable);
        assert_eq!(trend.latest_score, None);
        assert_eq!(trend.score_delta, None);
    }

    #[test]
    fn history_persistence_round_trip() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("history.json");
        let history = RiskHistory::new(&path);

        let s1 = make_risk_score(70, "inv-1");
        let s2 = make_risk_score(50, "inv-2");
        history.append(&s1).unwrap();
        history.append(&s2).unwrap();

        let trend = history.trend("t-1").unwrap();
        assert_eq!(trend.scores.len(), 2);
        assert_eq!(trend.latest_score, Some(50));
        assert_eq!(trend.direction, TrendDirection::Improving);
    }

    #[test]
    fn history_load_missing_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nonexistent.json");
        let history = RiskHistory::new(&path);
        let trend = history.trend("t-1").unwrap();
        assert!(trend.scores.is_empty());
    }

    #[test]
    fn serialization_round_trip() {
        let trend = RiskTrend {
            tenant_id: "t-1".into(),
            scores: vec![],
            direction: TrendDirection::Stable,
            latest_score: None,
            score_delta: None,
        };
        let json = serde_json::to_string(&trend).unwrap();
        let parsed: RiskTrend = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.direction, TrendDirection::Stable);
        assert_eq!(parsed.tenant_id, "t-1");
    }
}
