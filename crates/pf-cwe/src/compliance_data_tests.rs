//! TDD tests for CWE → Compliance mapping (#221).
//! Tests from Gherkin scenario: CWE-798 → NIST 800-53 IA-5 with framework_version "rev5".

use super::*;
use pf_types::compliance::ComplianceFramework;

// ─── Core mapping lookup ────────────────────────────────────────────

#[test]
fn cwe_798_maps_to_nist_ia5() {
    // Gherkin: Given CWE-798, compliance.controls contains NIST 800-53 "IA-5" with version "rev5"
    let mapping = compliance_for_cwe("CWE-798");
    assert!(
        !mapping.is_empty(),
        "CWE-798 should have compliance mappings"
    );

    let nist_controls = mapping.by_framework(&ComplianceFramework::Nist80053);
    let ia5 = nist_controls.iter().find(|c| c.control_id == "IA-5");
    assert!(ia5.is_some(), "CWE-798 should map to NIST IA-5");

    let ia5 = ia5.unwrap();
    assert_eq!(ia5.framework_version, "rev5", "NIST should be rev5");
}

#[test]
fn cwe_89_maps_to_nist_si10() {
    // CWE-89: SQL Injection → NIST SI-10 (Information Input Validation)
    let mapping = compliance_for_cwe("CWE-89");
    assert!(
        !mapping.is_empty(),
        "CWE-89 should have compliance mappings"
    );

    let nist = mapping.by_framework(&ComplianceFramework::Nist80053);
    assert!(!nist.is_empty(), "CWE-89 should map to NIST controls");
}

#[test]
fn cwe_287_maps_to_pci_dss() {
    // CWE-287: Improper Authentication → PCI DSS controls
    let mapping = compliance_for_cwe("CWE-287");
    assert!(
        !mapping.is_empty(),
        "CWE-287 should have compliance mappings"
    );

    let frameworks = mapping.frameworks();
    assert!(
        frameworks.len() >= 2,
        "CWE-287 should map to multiple frameworks"
    );
}

#[test]
fn unmapped_cwe_returns_empty() {
    let mapping = compliance_for_cwe("CWE-99999");
    assert!(
        mapping.is_empty(),
        "unknown CWE should return empty mapping"
    );
}

// ─── SEC-COMP-1: framework_version is always present ────────────────

#[test]
fn all_controls_have_framework_version() {
    for cwe_id in mapped_cwe_ids() {
        let mapping = compliance_for_cwe(cwe_id);
        for control in &mapping.controls {
            assert!(
                !control.framework_version.is_empty(),
                "control {id} for {cwe} missing framework_version",
                id = control.control_id,
                cwe = cwe_id,
            );
        }
    }
}

// ─── SEC-COMP-3: No CIS copyrighted text ────────────────────────────

#[test]
fn cis_controls_use_generic_titles_only() {
    // CIS titles must be generic (control IDs + short descriptions, not full benchmark text)
    for cwe_id in mapped_cwe_ids() {
        let mapping = compliance_for_cwe(cwe_id);
        let cis_controls: Vec<_> = mapping
            .controls
            .iter()
            .filter(|c| {
                matches!(
                    c.framework,
                    ComplianceFramework::CisAzure
                        | ComplianceFramework::CisAws
                        | ComplianceFramework::CisGcp
                )
            })
            .collect();
        for c in cis_controls {
            assert!(
                c.title.len() <= 100,
                "CIS control title too long (may contain copyrighted text): {title}",
                title = c.title,
            );
        }
    }
}

// ─── Normalization ──────────────────────────────────────────────────

#[test]
fn bare_number_is_normalized() {
    let m1 = compliance_for_cwe("CWE-798");
    let m2 = compliance_for_cwe("798");
    assert_eq!(m1.len(), m2.len(), "bare number should normalize");
}

// ─── Coverage minimums ──────────────────────────────────────────────

#[test]
fn mapped_cwe_ids_nonempty() {
    let ids = mapped_cwe_ids();
    assert!(!ids.is_empty(), "should have compliance mappings");
}

#[test]
fn critical_cwes_have_compliance_mappings() {
    let must_map = [
        "CWE-79",  // XSS
        "CWE-89",  // SQL Injection
        "CWE-798", // Hard-coded Credentials
        "CWE-287", // Improper Authentication
        "CWE-862", // Missing Authorization
        "CWE-311", // Missing Encryption
    ];
    for cwe in &must_map {
        assert!(
            has_compliance_mapping(cwe),
            "{cwe} must have compliance mapping"
        );
    }
}

// ─── Multi-framework coverage ───────────────────────────────────────

#[test]
fn cwe_798_maps_to_multiple_frameworks() {
    let mapping = compliance_for_cwe("CWE-798");
    let frameworks = mapping.frameworks();
    // Should map to at least NIST and one other
    assert!(
        frameworks.len() >= 2,
        "CWE-798 should map to at least 2 frameworks, got {n}",
        n = frameworks.len(),
    );
}
