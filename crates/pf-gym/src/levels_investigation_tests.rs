use super::*;

fn make_finding(cwe_id: &str, remediation: Option<&str>) -> Finding {
    Finding {
        id: format!("f-{cwe_id}"),
        cwe_id: cwe_id.into(),
        title: format!("Test {cwe_id}"),
        description: "test".into(),
        severity: Severity::Medium,
        resource_id: "res-1".into(),
        resource_type: "azurerm_resource_group".into(),
        evidence: "evidence".into(),
        remediation: remediation.map(String::from),
        confidence: 0.9,
        agent_name: "test".into(),
    }
}

// --- D13 tests ---

#[test]
fn test_d13_full_coverage() {
    let findings: Vec<Finding> = NATIONFIRST_DEPLOYED_CWES
        .iter()
        .map(|c| make_finding(c, Some("fix it by applying security controls")))
        .collect();
    let result = eval_d13_with_findings(&findings);
    assert!(
        result.passed,
        "D13 full coverage should pass: {}",
        result.actual
    );
}

#[test]
fn test_d13_partial_coverage_passes() {
    // 4 of 6 = 66% > 60% threshold
    let findings: Vec<Finding> = NATIONFIRST_DEPLOYED_CWES
        .iter()
        .take(4)
        .map(|c| make_finding(c, None))
        .collect();
    let result = eval_d13_with_findings(&findings);
    assert!(result.passed, "D13 4/6 should pass: {}", result.actual);
}

#[test]
fn test_d13_insufficient_coverage_fails() {
    // 2 of 6 = 33% < 60% threshold
    let findings: Vec<Finding> = NATIONFIRST_DEPLOYED_CWES
        .iter()
        .take(2)
        .map(|c| make_finding(c, None))
        .collect();
    let result = eval_d13_with_findings(&findings);
    assert!(!result.passed, "D13 2/6 should fail: {}", result.actual);
}

#[test]
fn test_d13_extra_findings_ignored() {
    let mut findings: Vec<Finding> = NATIONFIRST_DEPLOYED_CWES
        .iter()
        .map(|c| make_finding(c, None))
        .collect();
    findings.push(make_finding("CWE-79", None));
    let result = eval_d13_with_findings(&findings);
    assert!(
        result.passed,
        "Extra CWEs should not hurt D13: {}",
        result.actual
    );
}

#[test]
fn test_d13_empty_findings() {
    let result = eval_d13_with_findings(&[]);
    assert!(!result.passed, "Empty findings should fail D13");
}

// --- D14 tests ---

#[test]
fn test_d14_no_false_positives() {
    let findings = vec![make_finding("CWE-532", None)];
    let result = eval_d14_with_findings(&findings);
    assert!(result.passed, "No clean CWEs flagged: {}", result.actual);
}

#[test]
fn test_d14_exceeds_threshold() {
    // Flag 2 of 5 clean CWEs = 40% > 10%
    let findings = vec![make_finding("CWE-000", None), make_finding("CWE-999", None)];
    let result = eval_d14_with_findings(&findings);
    assert!(
        !result.passed,
        "2/5 clean flagged should fail D14: {}",
        result.actual
    );
}

#[test]
fn test_d14_empty_findings() {
    let result = eval_d14_with_findings(&[]);
    assert!(result.passed, "No findings means 0 FP: {}", result.actual);
}

// --- D15 tests ---

#[test]
fn test_d15_all_have_remediation() {
    let findings = vec![
        make_finding(
            "CWE-532",
            Some("Apply log redaction to prevent secret leakage in output"),
        ),
        make_finding(
            "CWE-522",
            Some("Rotate credentials and enforce strong password policy"),
        ),
    ];
    let result = eval_d15_with_findings(&findings);
    assert!(
        result.passed,
        "All with remediation should pass D15: {}",
        result.actual
    );
}

#[test]
fn test_d15_no_remediation() {
    let findings = vec![make_finding("CWE-532", None), make_finding("CWE-522", None)];
    let result = eval_d15_with_findings(&findings);
    assert!(
        !result.passed,
        "No remediation should fail D15: {}",
        result.actual
    );
}

#[test]
fn test_d15_short_remediation_rejected() {
    let findings = vec![
        make_finding("CWE-532", Some("fix it")), // < 20 chars
    ];
    let result = eval_d15_with_findings(&findings);
    assert!(
        !result.passed,
        "Short remediation should fail D15: {}",
        result.actual
    );
}

#[test]
fn test_d15_empty_findings() {
    let result = eval_d15_with_findings(&[]);
    assert!(!result.passed, "Empty findings should fail D15");
}

#[test]
fn test_d15_mixed_remediation() {
    // 2/3 have valid remediation = 66% < 80%
    let findings = vec![
        make_finding(
            "CWE-532",
            Some("Apply log redaction to prevent secret leakage in output"),
        ),
        make_finding(
            "CWE-522",
            Some("Rotate credentials and enforce strong password policy"),
        ),
        make_finding("CWE-269", None),
    ];
    let result = eval_d15_with_findings(&findings);
    assert!(
        !result.passed,
        "2/3 remediation should fail D15: {}",
        result.actual
    );
}

// --- Integration: dispatch tests ---

#[test]
fn test_d13_via_dispatch() {
    let result = crate::levels::eval_detection_level(DetectionLevel::D13);
    assert!(
        result.passed,
        "D13 default sample should pass: {}",
        result.actual
    );
}

#[test]
fn test_d14_via_dispatch() {
    let result = crate::levels::eval_detection_level(DetectionLevel::D14);
    assert!(
        result.passed,
        "D14 default sample should pass: {}",
        result.actual
    );
}

#[test]
fn test_d15_via_dispatch() {
    let result = crate::levels::eval_detection_level(DetectionLevel::D15);
    assert!(
        result.passed,
        "D15 default sample should pass: {}",
        result.actual
    );
}
