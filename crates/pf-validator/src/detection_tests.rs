use super::*;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn make_deployed(cwe: &str, resource: &str, name: &str) -> DeployedWeakness {
    DeployedWeakness {
        cwe_id: cwe.into(),
        resource_id: resource.into(),
        weakness_name: name.into(),
        description: format!("Test weakness for {cwe}"),
    }
}

fn simulated_config() -> DetectionConfig {
    DetectionConfig {
        simulated: true,
        ..DetectionConfig::default()
    }
}

// ---------------------------------------------------------------------------
// Config defaults
// ---------------------------------------------------------------------------

#[test]
fn test_config_defaults() {
    let cfg = DetectionConfig::default();
    assert_eq!(cfg.wait_interval_secs, 300);
    assert_eq!(cfg.max_retries, 3);
    assert!(cfg.tenant_id.is_empty());
    assert!(cfg.subscription_id.is_empty());
    assert!(cfg.simulated);
}

// ---------------------------------------------------------------------------
// Full detection (all CWEs detected)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_full_detection() {
    // Simulated alerts detect every even-indexed item. With a single weakness
    // at index 0 it will be detected.
    let deployed = vec![make_deployed("CWE-79", "rg/web-app", "XSS")];
    let validator = DetectionValidator::new(simulated_config());

    let report = validator.validate_detections(&deployed).await.unwrap();

    assert_eq!(report.total_deployed, 1);
    assert_eq!(report.total_detected, 1);
    assert!((report.coverage_score() - 100.0).abs() < f64::EPSILON);
    assert!(report.gap_analysis().is_empty());
}

// ---------------------------------------------------------------------------
// Partial detection (coverage score correctness)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_partial_detection() {
    // Index 0 → detected, index 1 → not detected
    let deployed = vec![
        make_deployed("CWE-79", "rg/web-app", "XSS"),
        make_deployed("CWE-89", "rg/sql-db", "SQLi"),
    ];
    let validator = DetectionValidator::new(simulated_config());

    let report = validator.validate_detections(&deployed).await.unwrap();

    assert_eq!(report.total_deployed, 2);
    assert_eq!(report.total_detected, 1);
    assert!((report.coverage_score() - 50.0).abs() < f64::EPSILON);
    assert_eq!(report.gap_analysis().len(), 1);
    assert_eq!(report.gap_analysis()[0].cwe_id, "CWE-89");
}

// ---------------------------------------------------------------------------
// Zero detections
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_zero_detections() {
    // Only odd-indexed items are undetected; a single item at index 1 would
    // need two items. Instead use live-mode which returns no alerts.
    let deployed = vec![
        make_deployed("CWE-79", "rg/web-app", "XSS"),
        make_deployed("CWE-89", "rg/sql-db", "SQLi"),
    ];
    let mut cfg = simulated_config();
    cfg.simulated = false; // live mode returns empty alerts
    let validator = DetectionValidator::new(cfg);

    let report = validator.validate_detections(&deployed).await.unwrap();

    assert_eq!(report.total_deployed, 2);
    assert_eq!(report.total_detected, 0);
    assert!((report.coverage_score()).abs() < f64::EPSILON);
    assert_eq!(report.gap_analysis().len(), 2);
}

// ---------------------------------------------------------------------------
// Gap analysis output
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_gap_analysis_output() {
    let deployed = vec![
        make_deployed("CWE-79", "rg/web-app", "XSS"),
        make_deployed("CWE-89", "rg/sql-db", "SQLi"),
        make_deployed("CWE-22", "rg/storage", "Path Traversal"),
    ];
    let validator = DetectionValidator::new(simulated_config());

    let report = validator.validate_detections(&deployed).await.unwrap();

    // Index 0,2 detected; index 1 not detected
    let gaps = report.gap_analysis();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].cwe_id, "CWE-89");
    assert!(!gaps[0].recommendation.is_empty());
    assert!(!gaps[0].description.is_empty());
}

// ---------------------------------------------------------------------------
// Empty input returns error
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_empty_deployed_returns_error() {
    let validator = DetectionValidator::new(simulated_config());
    let result = validator.validate_detections(&[]).await;
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), DetectionError::NoWeaknesses));
}

// ---------------------------------------------------------------------------
// Report from_results with empty vec
// ---------------------------------------------------------------------------

#[test]
fn test_report_from_empty_results() {
    let report = DetectionReport::from_results(vec![]);
    assert_eq!(report.total_deployed, 0);
    assert_eq!(report.total_detected, 0);
    assert!((report.coverage_score()).abs() < f64::EPSILON);
    assert!(report.gap_analysis().is_empty());
}

// ---------------------------------------------------------------------------
// Serialization round-trip
// ---------------------------------------------------------------------------

#[test]
fn test_detection_result_serialization() {
    let result = DetectionResult {
        cwe_id: "CWE-79".into(),
        resource_id: "rg/web-app".into(),
        detected: true,
        alert_ids: vec!["alert-0".into()],
        detection_source: Some(DetectionSource::MicrosoftDefender),
        latency_secs: Some(120),
    };
    let json = serde_json::to_string(&result).unwrap();
    let parsed: DetectionResult = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.cwe_id, "CWE-79");
    assert!(parsed.detected);
}

#[test]
fn test_detection_report_serialization() {
    let report = DetectionReport::from_results(vec![DetectionResult {
        cwe_id: "CWE-79".into(),
        resource_id: "rg/web-app".into(),
        detected: true,
        alert_ids: vec!["alert-0".into()],
        detection_source: Some(DetectionSource::MicrosoftDefender),
        latency_secs: Some(120),
    }]);
    let json = serde_json::to_string(&report).unwrap();
    let parsed: DetectionReport = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.total_deployed, 1);
    assert_eq!(parsed.total_detected, 1);
}

// ---------------------------------------------------------------------------
// DetectionGap serialization
// ---------------------------------------------------------------------------

#[test]
fn test_detection_gap_serialization() {
    let gap = DetectionGap {
        cwe_id: "CWE-89".into(),
        description: "not detected".into(),
        recommendation: "add rule".into(),
    };
    let json = serde_json::to_string(&gap).unwrap();
    let parsed: DetectionGap = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.cwe_id, "CWE-89");
}

// ---------------------------------------------------------------------------
// Config serialization
// ---------------------------------------------------------------------------

#[test]
fn test_config_serialization() {
    let cfg = DetectionConfig::default();
    let json = serde_json::to_string(&cfg).unwrap();
    let parsed: DetectionConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.wait_interval_secs, 300);
    assert_eq!(parsed.max_retries, 3);
    assert!(parsed.simulated);
}
