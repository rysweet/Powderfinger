use super::*;

// ── D6: Nationfirst scenario ──────────────────────────────────────

#[test]
fn test_d6_nationfirst_returns_result() {
    let result = eval_d6();
    assert_eq!(result.level, DetectionLevel::D6);
    assert!(
        result.target.contains("nationfirst") || result.target.contains("Nationfirst"),
        "D6 target should mention nationfirst: {}",
        result.target
    );
}

#[test]
fn test_d6_nationfirst_score_bounded() {
    let result = eval_d6();
    assert!(
        (0.0..=1.0).contains(&result.score.phase_coverage),
        "D6 phase_coverage out of range: {}",
        result.score.phase_coverage
    );
    assert!(
        (0.0..=1.0).contains(&result.score.cwe_f1),
        "D6 cwe_f1 out of range: {}",
        result.score.cwe_f1
    );
}

#[test]
fn test_d6_nationfirst_actual_nonempty() {
    let result = eval_d6();
    assert!(!result.actual.is_empty(), "D6 actual should not be empty");
}

// ── D7: Ridgeline scenario ────────────────────────────────────────

#[test]
fn test_d7_ridgeline_returns_result() {
    let result = eval_d7();
    assert_eq!(result.level, DetectionLevel::D7);
    assert!(
        result.target.contains("ridgeline") || result.target.contains("Ridgeline"),
        "D7 target should mention ridgeline: {}",
        result.target
    );
}

#[test]
fn test_d7_ridgeline_score_bounded() {
    let result = eval_d7();
    assert!(
        (0.0..=1.0).contains(&result.score.phase_coverage),
        "D7 phase_coverage out of range: {}",
        result.score.phase_coverage
    );
    assert!(
        (0.0..=1.0).contains(&result.score.cwe_f1),
        "D7 cwe_f1 out of range: {}",
        result.score.cwe_f1
    );
}

#[test]
fn test_d7_ridgeline_actual_nonempty() {
    let result = eval_d7();
    assert!(!result.actual.is_empty(), "D7 actual should not be empty");
}

// ── D8: Negative specificity ──────────────────────────────────────

#[test]
fn test_d8_negative_specificity() {
    let result = eval_d8();
    assert!(result.passed, "D8 should pass: {}", result.actual);
}

#[test]
fn test_d8_fp_rate_bounded() {
    let result = eval_d8();
    assert!(
        (0.0..=1.0).contains(&result.score.false_positive_rate),
        "D8 FP rate out of range: {}",
        result.score.false_positive_rate
    );
}

// ── D9: Severity calibration ──────────────────────────────────────

#[test]
fn test_d9_severity() {
    let result = eval_d9();
    assert!(!result.actual.is_empty());
}

#[test]
fn test_d9_severity_accuracy_bounded() {
    let result = eval_d9();
    assert!(
        (0.0..=1.0).contains(&result.score.severity_accuracy),
        "D9 severity_accuracy out of range: {}",
        result.score.severity_accuracy
    );
}

// ── D10: Cross-scenario consistency ───────────────────────────────

#[test]
fn test_d10_cross_scenario_returns_result() {
    let result = eval_d10();
    assert_eq!(result.level, DetectionLevel::D10);
    assert!(
        result.target.contains("Nationfirst") || result.target.contains("Ridgeline"),
        "D10 target should mention both scenarios: {}",
        result.target
    );
}

#[test]
fn test_d10_cross_scenario_averages_scores() {
    let d6 = eval_d6();
    let d7 = eval_d7();
    let d10 = eval_d10();

    let expected_phase = (d6.score.phase_coverage + d7.score.phase_coverage) / 2.0;
    let expected_f1 = (d6.score.cwe_f1 + d7.score.cwe_f1) / 2.0;
    assert!(
        (d10.score.phase_coverage - expected_phase).abs() < 1e-6,
        "D10 phase_coverage should be average of D6+D7"
    );
    assert!(
        (d10.score.cwe_f1 - expected_f1).abs() < 1e-6,
        "D10 cwe_f1 should be average of D6+D7"
    );
}

#[test]
fn test_d10_cross_scenario_actual_has_percentages() {
    let result = eval_d10();
    assert!(
        result.actual.contains("NF=") && result.actual.contains("RG="),
        "D10 actual should show NF and RG: {}",
        result.actual
    );
}

// ── D11: Self-improvement delta ───────────────────────────────────

#[test]
fn test_d11_needs_history() {
    let result = eval_d11();
    assert!(!result.passed);
    assert!(
        result.actual.contains("history") || result.actual.contains("runs"),
        "D11 actual: {}",
        result.actual
    );
}

// ── D12: Corpus generalization ────────────────────────────────────

#[test]
fn test_d12_needs_history_file() {
    let result = eval_d12();
    assert!(!result.passed, "D12 should not pass without history");
    assert!(
        result.actual.contains("history") || result.actual.contains("runs"),
        "D12 actual: {}",
        result.actual
    );
}

#[test]
fn test_d12_level_is_correct() {
    let result = eval_d12();
    assert_eq!(result.level, DetectionLevel::D12);
}

#[test]
fn test_d12_target_mentions_consistency() {
    let result = eval_d12();
    assert!(
        result.target.contains("onsistent") || result.target.contains("runs"),
        "D12 target: {}",
        result.target
    );
}

// ── Helper: empty_score correctness ───────────────────────────────

#[test]
fn test_empty_score_all_zero() {
    let s = empty_score();
    assert_eq!(s.cwe_f1, 0.0);
    assert_eq!(s.phase_coverage, 0.0);
    assert_eq!(s.connection_recall, 0.0);
    assert_eq!(s.false_positive_rate, 0.0);
    assert!(s.per_cwe.is_empty());
    assert!(s.per_phase.is_empty());
}

#[test]
fn test_score_with_fp_sets_rate() {
    let s = score_with_fp(0.03);
    assert!((s.false_positive_rate - 0.03).abs() < 1e-9);
    assert_eq!(s.cwe_f1, 0.0);
}
