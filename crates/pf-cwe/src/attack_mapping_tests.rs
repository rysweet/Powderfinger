//! TDD tests for CWE → ATT&CK mapping (#218).
//! These tests define the expected mapping behavior.

use super::*;
use pf_types::attack::AttackTactic;
// ─── Core mapping lookup ────────────────────────────────────────────

#[test]
fn cwe_798_maps_to_credential_techniques() {
    // CWE-798: Use of Hard-coded Credentials → T1552.001, T1078.004
    let techniques = techniques_for_cwe("CWE-798");
    assert!(
        !techniques.is_empty(),
        "CWE-798 should map to ATT&CK techniques"
    );
    let ids: Vec<&str> = techniques.iter().map(|t| t.technique_id.as_str()).collect();
    assert!(
        ids.contains(&"T1552.001"),
        "should include Credentials In Files"
    );
    assert!(
        ids.contains(&"T1078.004"),
        "should include Valid Accounts: Cloud Accounts"
    );
}

#[test]
fn cwe_89_maps_to_exploitation_techniques() {
    // CWE-89: SQL Injection → T1190 (Exploit Public-Facing Application)
    let techniques = techniques_for_cwe("CWE-89");
    assert!(!techniques.is_empty(), "CWE-89 should have ATT&CK mappings");
    let ids: Vec<&str> = techniques.iter().map(|t| t.technique_id.as_str()).collect();
    assert!(ids.contains(&"T1190"), "SQL injection should map to T1190");
}

#[test]
fn cwe_79_maps_to_techniques() {
    // CWE-79: XSS → T1059.007 (JavaScript)
    let techniques = techniques_for_cwe("CWE-79");
    assert!(!techniques.is_empty(), "CWE-79 should have ATT&CK mappings");
}

#[test]
fn cwe_522_maps_to_credential_access() {
    // CWE-522: Insufficiently Protected Credentials
    let techniques = techniques_for_cwe("CWE-522");
    assert!(
        !techniques.is_empty(),
        "CWE-522 should map to credential access techniques"
    );
    // Should include credential access tactics
    let has_credential_tactic = techniques
        .iter()
        .any(|t| t.tactics.contains(&AttackTactic::CredentialAccess));
    assert!(
        has_credential_tactic,
        "CWE-522 techniques should include CredentialAccess tactic"
    );
}

#[test]
fn unmapped_cwe_returns_empty() {
    let techniques = techniques_for_cwe("CWE-99999");
    assert!(techniques.is_empty(), "unknown CWE should return empty vec");
}

// ─── CWE ID normalization ───────────────────────────────────────────

#[test]
fn bare_number_is_normalized() {
    // Should handle "798" as "CWE-798"
    let t1 = techniques_for_cwe("CWE-798");
    let t2 = techniques_for_cwe("798");
    assert_eq!(
        t1.len(),
        t2.len(),
        "bare number should normalize to CWE- prefix"
    );
}

// ─── Technique validity ─────────────────────────────────────────────

#[test]
fn all_returned_techniques_have_valid_ids() {
    for cwe_id in mapped_cwe_ids() {
        let techniques = techniques_for_cwe(cwe_id);
        for t in &techniques {
            assert!(
                AttackTechnique::is_valid_id(&t.technique_id),
                "technique {id} for {cwe} has invalid ID",
                id = t.technique_id,
                cwe = cwe_id,
            );
        }
    }
}

#[test]
fn all_returned_techniques_have_tactics() {
    for cwe_id in mapped_cwe_ids() {
        let techniques = techniques_for_cwe(cwe_id);
        for t in &techniques {
            assert!(
                !t.tactics.is_empty(),
                "technique {id} for {cwe} has no tactics",
                id = t.technique_id,
                cwe = cwe_id,
            );
        }
    }
}

// ─── Coverage minimums ──────────────────────────────────────────────

#[test]
fn has_mappings_for_mitre_top_25_critical() {
    // Top critical CWEs that MUST have ATT&CK mappings
    let must_map = [
        "CWE-79",  // XSS
        "CWE-89",  // SQL Injection
        "CWE-798", // Hard-coded Credentials
        "CWE-522", // Insufficiently Protected Credentials
        "CWE-287", // Improper Authentication
        "CWE-862", // Missing Authorization
        "CWE-78",  // OS Command Injection
        "CWE-269", // Improper Privilege Management
        "CWE-200", // Exposure of Sensitive Info
        "CWE-306", // Missing Authentication for Critical Function
    ];
    for cwe in &must_map {
        assert!(has_attack_mapping(cwe), "{cwe} must have ATT&CK mapping");
    }
}

// ─── Utility functions ──────────────────────────────────────────────

#[test]
fn mapped_cwe_ids_is_nonempty() {
    let ids = mapped_cwe_ids();
    assert!(
        !ids.is_empty(),
        "should have at least some CWE→ATT&CK mappings"
    );
}

#[test]
fn has_attack_mapping_positive() {
    assert!(has_attack_mapping("CWE-798"));
}

#[test]
fn has_attack_mapping_negative() {
    assert!(!has_attack_mapping("CWE-99999"));
}
