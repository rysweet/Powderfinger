//! TDD tests for exploitability scoring (#220).

use super::*;
use pf_types::attack_graph::{AttackComplexity, ExploitabilityScore};
use pf_types::weakness::Severity;

// ─── compute_exploitability ─────────────────────────────────────────

#[test]
fn critical_low_complexity_scores_high() {
    let score = compute_exploitability(&Severity::Critical, &AttackComplexity::Low, false);
    assert!(
        score.value() >= 8.0,
        "critical+low should score >= 8.0, got {}",
        score.value()
    );
}

#[test]
fn low_high_complexity_scores_low() {
    let score = compute_exploitability(&Severity::Low, &AttackComplexity::High, false);
    assert!(
        score.value() <= 3.0,
        "low+high should score <= 3.0, got {}",
        score.value()
    );
}

#[test]
fn public_exploit_adds_bonus() {
    let without = compute_exploitability(&Severity::Medium, &AttackComplexity::Medium, false);
    let with = compute_exploitability(&Severity::Medium, &AttackComplexity::Medium, true);
    assert!(
        with.value() > without.value(),
        "public exploit should increase score"
    );
}

#[test]
fn score_always_in_valid_range() {
    let combos = [
        (Severity::Critical, AttackComplexity::Low, true),
        (Severity::Critical, AttackComplexity::Low, false),
        (Severity::Low, AttackComplexity::High, false),
        (Severity::Low, AttackComplexity::High, true),
        (Severity::Medium, AttackComplexity::Medium, false),
        (Severity::High, AttackComplexity::Medium, true),
    ];
    for (sev, comp, exploit) in &combos {
        let score = compute_exploitability(sev, comp, *exploit);
        assert!(
            score.value() >= 0.0 && score.value() <= 10.0,
            "score out of range: {}, severity={sev:?}, complexity={comp:?}",
            score.value(),
        );
    }
}

// ─── aggregate_path_score ───────────────────────────────────────────

#[test]
fn aggregate_empty_is_zero() {
    assert!((aggregate_path_score(&[]) - 0.0).abs() < f64::EPSILON);
}

#[test]
fn aggregate_single_score() {
    let scores = vec![ExploitabilityScore::new(7.0)];
    assert!((aggregate_path_score(&scores) - 7.0).abs() < f64::EPSILON);
}

#[test]
fn aggregate_takes_minimum() {
    let scores = vec![
        ExploitabilityScore::new(9.0),
        ExploitabilityScore::new(3.0),
        ExploitabilityScore::new(7.0),
    ];
    assert!((aggregate_path_score(&scores) - 3.0).abs() < f64::EPSILON);
}

#[test]
fn aggregate_handles_nan_scores() {
    // NaN scores become 0.0 via ExploitabilityScore::new
    let scores = vec![
        ExploitabilityScore::new(7.0),
        ExploitabilityScore::new(f64::NAN),
    ];
    assert!((aggregate_path_score(&scores) - 0.0).abs() < f64::EPSILON);
}
