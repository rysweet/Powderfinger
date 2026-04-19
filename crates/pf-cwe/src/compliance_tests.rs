//! TDD tests for pf-cwe compliance lookup API.
//!
//! Tests define the contract for:
//! - compliance_for_cwe(): CWE → Vec<ComplianceMapping>
//! - cwes_for_framework(): ComplianceFramework → Vec<CWE ID>
//! - summarize_compliance(): framework + finding CWEs → ComplianceSummary

use super::*;
use pf_types::compliance::ComplianceFramework;

// ---------------------------------------------------------------------------
// compliance_for_cwe()
// ---------------------------------------------------------------------------

#[test]
fn compliance_for_known_cwe_returns_three_frameworks() {
    let mappings = compliance_for_cwe("CWE-89");
    assert_eq!(mappings.len(), 3, "CWE-89 should map to all 3 frameworks");
    let frameworks: Vec<_> = mappings.iter().map(|m| &m.framework).collect();
    assert!(frameworks.contains(&&ComplianceFramework::CisAzure));
    assert!(frameworks.contains(&&ComplianceFramework::Nist80053));
    assert!(frameworks.contains(&&ComplianceFramework::Soc2));
}

#[test]
fn compliance_for_cwe_returns_correct_control_ids() {
    let mappings = compliance_for_cwe("CWE-89");
    let nist = mappings
        .iter()
        .find(|m| m.framework == ComplianceFramework::Nist80053)
        .unwrap();
    assert_eq!(nist.control_id, "SI-10");
    assert_eq!(nist.control_title, "Information Input Validation");
}

#[test]
fn compliance_for_unknown_cwe_returns_empty() {
    let mappings = compliance_for_cwe("CWE-99999");
    assert!(mappings.is_empty());
}

#[test]
fn compliance_for_empty_string_returns_empty() {
    let mappings = compliance_for_cwe("");
    assert!(mappings.is_empty());
}

#[test]
fn compliance_for_cwe_79_has_cis_azure_9_1() {
    let mappings = compliance_for_cwe("CWE-79");
    let cis = mappings
        .iter()
        .find(|m| m.framework == ComplianceFramework::CisAzure)
        .unwrap();
    assert_eq!(cis.control_id, "9.1");
}

#[test]
fn compliance_for_cwe_798_has_key_vault_control() {
    let mappings = compliance_for_cwe("CWE-798");
    let cis = mappings
        .iter()
        .find(|m| m.framework == ComplianceFramework::CisAzure)
        .unwrap();
    assert_eq!(cis.control_id, "8.1");
    assert!(cis.control_title.contains("Key Vault"));
}

// ---------------------------------------------------------------------------
// cwes_for_framework()
// ---------------------------------------------------------------------------

#[test]
fn cwes_for_cis_azure_contains_known_cwes() {
    let cwes = cwes_for_framework(&ComplianceFramework::CisAzure);
    assert!(cwes.contains(&"CWE-89".to_string()));
    assert!(cwes.contains(&"CWE-79".to_string()));
    assert!(cwes.contains(&"CWE-798".to_string()));
}

#[test]
fn cwes_for_nist_returns_nonempty() {
    let cwes = cwes_for_framework(&ComplianceFramework::Nist80053);
    assert!(!cwes.is_empty());
    // At least 10 CWEs should be mapped
    assert!(cwes.len() >= 10, "expected >= 10, got {}", cwes.len());
}

#[test]
fn cwes_for_soc2_returns_nonempty() {
    let cwes = cwes_for_framework(&ComplianceFramework::Soc2);
    assert!(!cwes.is_empty());
}

#[test]
fn cwes_for_framework_are_sorted() {
    for fw in ComplianceFramework::all() {
        let cwes = cwes_for_framework(fw);
        let mut sorted = cwes.clone();
        sorted.sort();
        assert_eq!(cwes, sorted, "CWEs for {fw} should be sorted");
    }
}

#[test]
fn cwes_for_framework_has_no_duplicates() {
    for fw in ComplianceFramework::all() {
        let cwes = cwes_for_framework(fw);
        let unique: std::collections::HashSet<_> = cwes.iter().collect();
        assert_eq!(cwes.len(), unique.len(), "duplicates in {fw}");
    }
}

// ---------------------------------------------------------------------------
// summarize_compliance()
// ---------------------------------------------------------------------------

#[test]
fn summarize_empty_findings_returns_zero_controls_with_findings() {
    let summary = summarize_compliance(&ComplianceFramework::Nist80053, &[]);
    assert_eq!(summary.controls_with_findings, 0);
    assert!(summary.controls.is_empty());
}

#[test]
fn summarize_with_findings_counts_correctly() {
    let findings = vec!["CWE-89".to_string(), "CWE-79".to_string()];
    let summary = summarize_compliance(&ComplianceFramework::Nist80053, &findings);

    // CWE-89 and CWE-79 both map to NIST SI-10, so they should share a control
    assert!(summary.controls_with_findings > 0);

    // Check that SI-10 control is present
    let si10 = summary.controls.iter().find(|c| c.control_id == "SI-10");
    assert!(si10.is_some(), "SI-10 should be in the summary");
    let si10 = si10.unwrap();
    assert_eq!(si10.finding_count, 2, "Both CWE-89 and CWE-79 map to SI-10");
    assert!(si10.cwe_ids.contains(&"CWE-89".to_string()));
    assert!(si10.cwe_ids.contains(&"CWE-79".to_string()));
}

#[test]
fn summarize_unknown_cwes_returns_empty_controls() {
    let findings = vec!["CWE-99999".to_string()];
    let summary = summarize_compliance(&ComplianceFramework::CisAzure, &findings);
    assert_eq!(summary.controls_with_findings, 0);
    assert!(summary.controls.is_empty());
}

#[test]
fn summarize_deduplicates_cwe_ids_in_controls() {
    // Same CWE twice in findings
    let findings = vec!["CWE-89".to_string(), "CWE-89".to_string()];
    let summary = summarize_compliance(&ComplianceFramework::Nist80053, &findings);

    let si10 = summary
        .controls
        .iter()
        .find(|c| c.control_id == "SI-10")
        .unwrap();
    // finding_count should be 2 (each finding counts), but cwe_ids should have 1 unique
    assert_eq!(si10.finding_count, 2);
    assert_eq!(
        si10.cwe_ids.len(),
        1,
        "CWE-89 should appear only once in cwe_ids"
    );
}

#[test]
fn summarize_framework_field_matches_input() {
    for fw in ComplianceFramework::all() {
        let summary = summarize_compliance(fw, &[]);
        assert_eq!(summary.framework, *fw);
    }
}

// ---------------------------------------------------------------------------
// Cross-validation: compliance_for_cwe ↔ cwes_for_framework consistency
// ---------------------------------------------------------------------------

#[test]
fn compliance_map_is_bidirectionally_consistent() {
    for fw in ComplianceFramework::all() {
        let cwes = cwes_for_framework(fw);
        for cwe_id in &cwes {
            let mappings = compliance_for_cwe(cwe_id);
            assert!(
                mappings.iter().any(|m| m.framework == *fw),
                "{cwe_id} listed under {fw} but compliance_for_cwe doesn't include it"
            );
        }
    }
}

#[test]
fn at_least_10_cwes_have_compliance_mappings() {
    let all_mapped: std::collections::HashSet<String> = ComplianceFramework::all()
        .iter()
        .flat_map(cwes_for_framework)
        .collect();
    assert!(
        all_mapped.len() >= 10,
        "Expected >= 10 CWEs with compliance mappings, got {}",
        all_mapped.len()
    );
}
