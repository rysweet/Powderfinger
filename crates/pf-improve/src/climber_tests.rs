//! Extra tests for climber module.

use super::*;
use crate::{CycleResult, CycleVerdict};

fn make_cycle(id: &str, before: f64, after: f64, cost: f64) -> CycleResult {
    CycleResult {
        cycle_id: id.into(),
        before_score: before,
        after_score: after,
        proposals_generated: 1,
        proposals_applied: 1,
        proposals_rejected: 0,
        regressions_detected: false,
        verdict: CycleVerdict::Improved,
        duration_ms: 100,
        cost_usd: cost,
    }
}

#[test]
fn test_empty_history_defaults() {
    let h = ClimbHistory::default();
    assert!(h.cycles.is_empty());
    assert_eq!(h.best_score(), 0.0);
    assert_eq!(h.latest_score(), 0.0);
    assert_eq!(h.total_improvement(), 0.0);
    assert_eq!(h.total_cost(), 0.0);
}

#[test]
fn test_single_cycle_history() {
    let mut h = ClimbHistory::default();
    h.cycles.push(make_cycle("c1", 0.3, 0.5, 0.10));
    assert!((h.best_score() - 0.5).abs() < f64::EPSILON);
    assert!((h.latest_score() - 0.5).abs() < f64::EPSILON);
    assert!((h.total_improvement() - 0.2).abs() < 0.01);
    assert!((h.total_cost() - 0.10).abs() < f64::EPSILON);
}

#[test]
fn test_multi_cycle_best_score() {
    let mut h = ClimbHistory::default();
    h.cycles.push(make_cycle("c1", 0.2, 0.6, 0.05));
    h.cycles.push(make_cycle("c2", 0.6, 0.4, 0.05)); // regression
    h.cycles.push(make_cycle("c3", 0.4, 0.55, 0.05));
    assert!((h.best_score() - 0.6).abs() < f64::EPSILON);
    assert!((h.latest_score() - 0.55).abs() < f64::EPSILON);
}

#[test]
fn test_total_cost_accumulates() {
    let mut h = ClimbHistory::default();
    h.cycles.push(make_cycle("c1", 0.1, 0.2, 0.50));
    h.cycles.push(make_cycle("c2", 0.2, 0.3, 0.75));
    h.cycles.push(make_cycle("c3", 0.3, 0.4, 0.25));
    assert!((h.total_cost() - 1.50).abs() < f64::EPSILON);
}

#[test]
fn test_total_improvement_from_first_before() {
    let mut h = ClimbHistory::default();
    h.cycles.push(make_cycle("c1", 0.1, 0.3, 0.01));
    h.cycles.push(make_cycle("c2", 0.3, 0.7, 0.01));
    // total_improvement = latest_score - first.before_score = 0.7 - 0.1
    assert!((h.total_improvement() - 0.6).abs() < 0.01);
}

#[test]
fn test_climb_history_serde_roundtrip() {
    let mut h = ClimbHistory::default();
    h.cycles.push(make_cycle("c1", 0.2, 0.4, 0.05));
    h.cycles.push(make_cycle("c2", 0.4, 0.6, 0.10));
    let json = serde_json::to_string(&h).unwrap();
    let deser: ClimbHistory = serde_json::from_str(&json).unwrap();
    assert_eq!(deser.cycles.len(), 2);
    assert_eq!(deser.cycles[0].cycle_id, "c1");
    assert_eq!(deser.cycles[1].cycle_id, "c2");
}

#[test]
fn test_load_nonexistent_file() {
    let result = ClimbHistory::load(std::path::Path::new("/nonexistent/path.json"));
    assert!(result.is_err());
}

#[test]
fn test_level_to_detection_valid_range() {
    for level in 1..=15 {
        assert!(
            level_to_detection(level).is_some(),
            "level {level} should map to a DetectionLevel"
        );
    }
}

#[test]
fn test_level_to_detection_out_of_range() {
    assert!(level_to_detection(0).is_none());
    assert!(level_to_detection(16).is_none());
    assert!(level_to_detection(100).is_none());
}

#[test]
fn test_improvement_description_basic_levels() {
    for level in 1..=5 {
        let desc = improvement_description(level);
        assert!(desc.contains(&format!("D{level}")));
        assert!(desc.contains("basic detection"));
    }
}

#[test]
fn test_improvement_description_advanced_levels() {
    for level in 6..=10 {
        let desc = improvement_description(level);
        assert!(desc.contains(&format!("D{level}")));
        assert!(desc.contains("advanced detection"));
    }
}

#[test]
fn test_improvement_description_investigation_levels() {
    assert!(improvement_description(13).contains("D13"));
    assert!(improvement_description(14).contains("D14"));
    assert!(improvement_description(15).contains("D15"));
}

#[test]
fn test_improvement_description_unknown_level() {
    let desc = improvement_description(99);
    assert!(desc.contains("D99"));
    assert!(desc.contains("unknown level"));
}

#[test]
fn test_proposal_serde_roundtrip() {
    let p = Proposal {
        level: 5,
        description: "Fix D5 detection".into(),
        applied: true,
    };
    let json = serde_json::to_string(&p).unwrap();
    let deser: Proposal = serde_json::from_str(&json).unwrap();
    assert_eq!(deser.level, 5);
    assert_eq!(deser.description, "Fix D5 detection");
    assert!(deser.applied);
}
