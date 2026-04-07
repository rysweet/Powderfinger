use pf_cwe::embedded_catalog;
use pf_eval::levels::EvalLevel;
use pf_eval::runner::{EvalResult, EvalRunner};

/// L1: Given CWE-ID → return structured CWE data
/// Tests that the embedded catalog can look up all critical CWEs
#[test]
fn eval_l1_cwe_lookup_all_critical() {
    let catalog = embedded_catalog();
    let critical_cwes = vec![
        "CWE-532", "CWE-522", "CWE-269", "CWE-94", "CWE-79", "CWE-89", "CWE-200", "CWE-284",
        "CWE-287", "CWE-306", "CWE-311", "CWE-326", "CWE-352", "CWE-434", "CWE-502", "CWE-611",
        "CWE-732", "CWE-798", "CWE-862", "CWE-918",
    ];

    let mut passed = 0;
    let mut failed_ids = vec![];

    for cwe_id in &critical_cwes {
        if let Some(entry) = catalog.get(cwe_id) {
            // Verify it has meaningful data
            assert!(!entry.name.is_empty(), "{cwe_id} has empty name");
            assert!(
                !entry.description.is_empty(),
                "{cwe_id} has empty description"
            );
            assert!(entry.severity.is_some(), "{cwe_id} missing severity");
            passed += 1;
        } else {
            failed_ids.push(*cwe_id);
        }
    }

    assert!(
        failed_ids.is_empty(),
        "L1 FAIL: Missing CWEs: {:?}",
        failed_ids
    );

    let mut runner = EvalRunner::new();
    runner.record_result(EvalResult {
        level: EvalLevel::L1CweLookup,
        passed: true,
        total_tests: critical_cwes.len(),
        passed_tests: passed,
        failed_tests: 0,
        details: vec![format!("All {passed} CWE lookups succeeded")],
        timestamp: chrono::Utc::now(),
    });
    assert_eq!(runner.highest_passing_level(), Some(EvalLevel::L1CweLookup));
}

/// L1: CWE entries have related CWEs populated
#[test]
fn eval_l1_cwe_relationships() {
    let catalog = embedded_catalog();
    let entry = catalog.get("CWE-532").expect("CWE-532 must exist");
    assert!(
        !entry.related_cwes.is_empty(),
        "CWE-532 should have related CWEs"
    );
}

/// L1: CWE entries have CAPEC mappings
#[test]
fn eval_l1_cwe_capec_mapping() {
    let catalog = embedded_catalog();
    let entry = catalog.get("CWE-79").expect("CWE-79 must exist");
    assert!(
        !entry.capec_ids.is_empty(),
        "CWE-79 should have CAPEC mappings"
    );
}

/// L1: CWE entries have ATT&CK technique mappings
#[test]
fn eval_l1_mitre_techniques() {
    let catalog = embedded_catalog();
    let entry = catalog.get("CWE-522").expect("CWE-522 must exist");
    assert!(
        !entry.mitre_techniques.is_empty(),
        "CWE-522 should have ATT&CK techniques"
    );
}
