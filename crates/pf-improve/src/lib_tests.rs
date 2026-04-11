//! Extra tests for pf-improve top-level types.

use super::*;

#[test]
fn test_climb_config_default_values() {
    let cfg = ClimbConfig::default();
    assert_eq!(cfg.target_d_level, 12);
    assert_eq!(cfg.max_cycles, 10);
    assert!((cfg.min_improvement_per_cycle - 0.01).abs() < f64::EPSILON);
    assert_eq!(cfg.agents_dir, "agents");
    assert_eq!(cfg.knowledge_dir, "data/knowledge");
    assert!(cfg.rollback_on_regression);
}

#[test]
fn test_climb_config_serde_roundtrip() {
    let cfg = ClimbConfig {
        target_d_level: 8,
        max_cycles: 5,
        min_improvement_per_cycle: 0.05,
        agents_dir: "custom/agents".into(),
        knowledge_dir: "custom/knowledge".into(),
        rollback_on_regression: false,
    };
    let json = serde_json::to_string(&cfg).unwrap();
    let deser: ClimbConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(deser.target_d_level, 8);
    assert_eq!(deser.max_cycles, 5);
    assert!(!deser.rollback_on_regression);
    assert_eq!(deser.agents_dir, "custom/agents");
}

#[test]
fn test_cycle_result_serde_roundtrip() {
    let cr = CycleResult {
        cycle_id: "cycle-42".into(),
        before_score: 0.4,
        after_score: 0.65,
        proposals_generated: 5,
        proposals_applied: 3,
        proposals_rejected: 2,
        regressions_detected: false,
        verdict: CycleVerdict::Improved,
        duration_ms: 12345,
        cost_usd: 1.23,
    };
    let json = serde_json::to_string(&cr).unwrap();
    let deser: CycleResult = serde_json::from_str(&json).unwrap();
    assert_eq!(deser.cycle_id, "cycle-42");
    assert!((deser.before_score - 0.4).abs() < f64::EPSILON);
    assert!((deser.after_score - 0.65).abs() < f64::EPSILON);
    assert_eq!(deser.proposals_generated, 5);
    assert_eq!(deser.proposals_applied, 3);
    assert_eq!(deser.proposals_rejected, 2);
    assert!(!deser.regressions_detected);
    assert_eq!(deser.verdict, CycleVerdict::Improved);
    assert_eq!(deser.duration_ms, 12345);
}

#[test]
fn test_cycle_verdict_all_variants_serde() {
    let variants = [
        CycleVerdict::Improved,
        CycleVerdict::Stable,
        CycleVerdict::Regressed,
        CycleVerdict::RolledBack,
    ];
    for v in &variants {
        let json = serde_json::to_string(v).unwrap();
        let deser: CycleVerdict = serde_json::from_str(&json).unwrap();
        assert_eq!(&deser, v);
    }
}

#[test]
fn test_cycle_verdict_equality() {
    assert_eq!(CycleVerdict::Improved, CycleVerdict::Improved);
    assert_ne!(CycleVerdict::Improved, CycleVerdict::Stable);
    assert_ne!(CycleVerdict::Regressed, CycleVerdict::RolledBack);
}
