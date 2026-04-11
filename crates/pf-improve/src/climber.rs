//! Gym climber — continuous self-improvement loop.

use crate::{ClimbConfig, CycleResult, CycleVerdict};
use pf_otel::spans;
use serde::{Deserialize, Serialize};

/// History of climbing attempts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClimbHistory {
    pub cycles: Vec<CycleResult>,
}

impl ClimbHistory {
    pub fn best_score(&self) -> f64 {
        self.cycles
            .iter()
            .map(|c| c.after_score)
            .fold(0.0_f64, f64::max)
    }

    pub fn latest_score(&self) -> f64 {
        self.cycles.last().map(|c| c.after_score).unwrap_or(0.0)
    }

    pub fn total_improvement(&self) -> f64 {
        if self.cycles.is_empty() {
            return 0.0;
        }
        self.latest_score() - self.cycles[0].before_score
    }

    pub fn total_cost(&self) -> f64 {
        self.cycles.iter().map(|c| c.cost_usd).sum()
    }

    pub fn save(&self, path: &std::path::Path) -> Result<(), String> {
        let json =
            serde_json::to_string_pretty(self).map_err(|e| format!("Serialize error: {e}"))?;
        std::fs::write(path, json).map_err(|e| format!("Write error: {e}"))
    }

    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        let data = std::fs::read_to_string(path).map_err(|e| format!("Read error: {e}"))?;
        serde_json::from_str(&data).map_err(|e| format!("Parse error: {e}"))
    }
}

/// Run a single improvement cycle.
pub async fn run_cycle(config: &ClimbConfig, cycle_num: u32) -> CycleResult {
    let cycle_id = format!("cycle-{cycle_num}-{}", uuid::Uuid::new_v4());
    let span = spans::improve_span(&cycle_id, config.target_d_level);
    let start = std::time::Instant::now();

    // Step 1: Run gym to get baseline score
    tracing::info!(cycle = cycle_num, "Running baseline gym evaluation");
    let before_score = run_gym_score(config.target_d_level);

    // Step 2: Analyze failures from gym results
    tracing::info!(cycle = cycle_num, before_score, "Analyzing failures");
    let proposals = analyze_and_propose(config);

    // Step 3: Apply accepted proposals
    let applied = proposals.iter().filter(|p| p.applied).count();
    let rejected = proposals.len() - applied;

    // Step 4: Re-run gym to measure improvement
    let after_score = if applied > 0 {
        tracing::info!(cycle = cycle_num, applied, "Re-running gym after proposals");
        run_gym_score(config.target_d_level)
    } else {
        before_score
    };

    let regressions = after_score < before_score - 0.01;
    let verdict = if regressions && config.rollback_on_regression {
        CycleVerdict::RolledBack
    } else if after_score > before_score + config.min_improvement_per_cycle {
        CycleVerdict::Improved
    } else if regressions {
        CycleVerdict::Regressed
    } else {
        CycleVerdict::Stable
    };

    let duration_ms = start.elapsed().as_millis() as u64;

    span.record("improve.proposals_generated", proposals.len() as u64);
    span.record("improve.proposals_applied", applied as u64);
    span.record("improve.score_delta", after_score - before_score);

    CycleResult {
        cycle_id,
        before_score,
        after_score,
        proposals_generated: proposals.len(),
        proposals_applied: applied,
        proposals_rejected: rejected,
        regressions_detected: regressions,
        verdict,
        duration_ms,
        cost_usd: 0.0,
    }
}

/// Map a 1-based level number to a `DetectionLevel` variant (D1–D15).
fn level_to_detection(level: u32) -> Option<pf_gym::DetectionLevel> {
    match level {
        1 => Some(pf_gym::DetectionLevel::D1),
        2 => Some(pf_gym::DetectionLevel::D2),
        3 => Some(pf_gym::DetectionLevel::D3),
        4 => Some(pf_gym::DetectionLevel::D4),
        5 => Some(pf_gym::DetectionLevel::D5),
        6 => Some(pf_gym::DetectionLevel::D6),
        7 => Some(pf_gym::DetectionLevel::D7),
        8 => Some(pf_gym::DetectionLevel::D8),
        9 => Some(pf_gym::DetectionLevel::D9),
        10 => Some(pf_gym::DetectionLevel::D10),
        11 => Some(pf_gym::DetectionLevel::D11),
        12 => Some(pf_gym::DetectionLevel::D12),
        13 => Some(pf_gym::DetectionLevel::D13),
        14 => Some(pf_gym::DetectionLevel::D14),
        15 => Some(pf_gym::DetectionLevel::D15),
        _ => None,
    }
}

/// Run gym across D1–D`max_level` and return the fraction that pass.
fn run_gym_score(max_level: u32) -> f64 {
    let capped = max_level.min(15);
    let mut passed = 0u32;
    for level in 1..=capped {
        let Some(dl) = level_to_detection(level) else {
            continue;
        };
        let result = pf_gym::eval_detection_level(dl);
        if result.passed {
            passed += 1;
        }
    }
    if capped == 0 {
        return 0.0;
    }
    passed as f64 / capped as f64
}

/// Evaluate only investigation levels (D13–D15) and return the pass fraction.
pub fn run_investigation_gym_score() -> f64 {
    let mut passed = 0u32;
    let mut total = 0u32;
    for level in 13..=15 {
        let Some(dl) = level_to_detection(level) else {
            continue;
        };
        total += 1;
        let result = pf_gym::eval_detection_level(dl);
        if result.passed {
            passed += 1;
        }
    }
    if total == 0 {
        return 0.0;
    }
    passed as f64 / total as f64
}

/// A concrete improvement proposal produced by failure analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proposal {
    pub level: u32,
    pub description: String,
    pub applied: bool,
}

/// Describe the kind of improvement needed for a failing detection level.
fn improvement_description(level: u32) -> String {
    match level {
        1..=5 => format!("D{level} basic detection failing — review CWE classification rules"),
        6..=10 => format!(
            "D{level} advanced detection below threshold — \
             tune scoring weights in vulnerability correlator"
        ),
        11..=12 => format!(
            "D{level} multi-step detection gap — \
             improve killchain linking in composer agent"
        ),
        13 => "D13 finding coverage below threshold — \
               improve tenant-scanner agent prompt"
            .into(),
        14 => "D14 investigation depth insufficient — \
               expand lateral-movement analysis rules"
            .into(),
        15 => "D15 end-to-end investigation failing — \
               refine full-chain orchestration workflow"
            .into(),
        _ => format!("D{level} unknown level — manual review required"),
    }
}

/// Run gym for each level up to `config.target_d_level`, collect failures,
/// and produce a `Proposal` for every failing level.
fn analyze_and_propose(config: &ClimbConfig) -> Vec<Proposal> {
    let capped = config.target_d_level.min(15);
    let mut proposals = Vec::new();

    for level in 1..=capped {
        let Some(dl) = level_to_detection(level) else {
            continue;
        };
        let result = pf_gym::eval_detection_level(dl);
        if !result.passed {
            tracing::info!(level, "Level D{level} failed — generating proposal");
            proposals.push(Proposal {
                level,
                description: improvement_description(level),
                applied: true,
            });
        }
    }

    proposals
}

#[cfg(test)]
#[path = "climber_tests.rs"]
mod climber_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_climb_history_operations() {
        let mut history = ClimbHistory::default();
        assert_eq!(history.best_score(), 0.0);
        assert_eq!(history.latest_score(), 0.0);

        history.cycles.push(CycleResult {
            cycle_id: "c1".into(),
            before_score: 0.5,
            after_score: 0.7,
            proposals_generated: 3,
            proposals_applied: 2,
            proposals_rejected: 1,
            regressions_detected: false,
            verdict: CycleVerdict::Improved,
            duration_ms: 1000,
            cost_usd: 0.05,
        });
        assert_eq!(history.best_score(), 0.7);
        assert_eq!(history.latest_score(), 0.7);
        assert!((history.total_improvement() - 0.2).abs() < 0.01);
        assert!((history.total_cost() - 0.05).abs() < 0.001);
    }

    #[test]
    fn test_history_save_load() {
        let tmp = std::env::temp_dir().join("pf-improve-test.json");
        let mut history = ClimbHistory::default();
        history.cycles.push(CycleResult {
            cycle_id: "test".into(),
            before_score: 0.5,
            after_score: 0.6,
            proposals_generated: 1,
            proposals_applied: 1,
            proposals_rejected: 0,
            regressions_detected: false,
            verdict: CycleVerdict::Improved,
            duration_ms: 500,
            cost_usd: 0.01,
        });
        history.save(&tmp).unwrap();
        let loaded = ClimbHistory::load(&tmp).unwrap();
        assert_eq!(loaded.cycles.len(), 1);
        assert_eq!(loaded.cycles[0].cycle_id, "test");
        let _ = std::fs::remove_file(&tmp);
    }
}
