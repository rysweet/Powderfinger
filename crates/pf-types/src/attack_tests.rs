//! TDD tests for MITRE ATT&CK types (#218).
//! These tests define the contract for AttackTechnique and AttackTactic.

use super::*;

// ─── SEC-ATT-1: Technique ID validation ────────────────────────────

#[test]
fn valid_technique_id_base() {
    assert!(AttackTechnique::is_valid_id("T1552"));
}

#[test]
fn valid_technique_id_with_subtechnique() {
    assert!(AttackTechnique::is_valid_id("T1078.004"));
}

#[test]
fn invalid_technique_id_missing_t_prefix() {
    assert!(!AttackTechnique::is_valid_id("1552"));
}

#[test]
fn invalid_technique_id_wrong_prefix() {
    assert!(!AttackTechnique::is_valid_id("X1552"));
}

#[test]
fn invalid_technique_id_too_few_digits() {
    assert!(!AttackTechnique::is_valid_id("T155"));
}

#[test]
fn invalid_technique_id_too_many_digits() {
    assert!(!AttackTechnique::is_valid_id("T15520"));
}

#[test]
fn invalid_technique_id_bad_subtechnique() {
    assert!(!AttackTechnique::is_valid_id("T1552.04"));
}

#[test]
fn invalid_technique_id_empty() {
    assert!(!AttackTechnique::is_valid_id(""));
}

#[test]
fn invalid_technique_id_just_t() {
    assert!(!AttackTechnique::is_valid_id("T"));
}

#[test]
fn invalid_technique_id_letters_in_digits() {
    assert!(!AttackTechnique::is_valid_id("T15a2"));
}

// ─── Constructor ────────────────────────────────────────────────────

#[test]
fn new_returns_some_for_valid_id() {
    let t = AttackTechnique::new(
        "T1552",
        "Unsecured Credentials",
        vec![AttackTactic::CredentialAccess],
    );
    assert!(t.is_some());
    let t = t.unwrap();
    assert_eq!(t.technique_id, "T1552");
    assert_eq!(t.name, "Unsecured Credentials");
    assert_eq!(t.tactics, vec![AttackTactic::CredentialAccess]);
}

#[test]
fn new_returns_none_for_invalid_id() {
    let t = AttackTechnique::new("INVALID", "Bad", vec![]);
    assert!(t.is_none());
}

#[test]
fn new_with_subtechnique() {
    let t = AttackTechnique::new(
        "T1078.004",
        "Valid Accounts: Cloud Accounts",
        vec![AttackTactic::InitialAccess, AttackTactic::Persistence],
    );
    assert!(t.is_some());
    let t = t.unwrap();
    assert_eq!(t.tactics.len(), 2);
}

// ─── URL generation ─────────────────────────────────────────────────

#[test]
fn mitre_url_base_technique() {
    let t = AttackTechnique::new("T1552", "test", vec![]).unwrap();
    assert_eq!(t.mitre_url(), "https://attack.mitre.org/techniques/T1552/");
}

#[test]
fn mitre_url_subtechnique() {
    let t = AttackTechnique::new("T1078.004", "test", vec![]).unwrap();
    assert_eq!(
        t.mitre_url(),
        "https://attack.mitre.org/techniques/T1078/004/"
    );
}

// ─── SEC-ATT-2: Known tactic values ────────────────────────────────

#[test]
fn all_tactics_serialize_to_kebab_case() {
    let tactics = vec![
        AttackTactic::Reconnaissance,
        AttackTactic::ResourceDevelopment,
        AttackTactic::InitialAccess,
        AttackTactic::Execution,
        AttackTactic::Persistence,
        AttackTactic::PrivilegeEscalation,
        AttackTactic::DefenseEvasion,
        AttackTactic::CredentialAccess,
        AttackTactic::Discovery,
        AttackTactic::LateralMovement,
        AttackTactic::Collection,
        AttackTactic::CommandAndControl,
        AttackTactic::Exfiltration,
        AttackTactic::Impact,
    ];
    for tactic in &tactics {
        let json = serde_json::to_string(tactic).unwrap();
        // kebab-case: must contain hyphens or lowercase (no underscores, no PascalCase)
        let s = json.trim_matches('"');
        assert!(
            s.chars().all(|c| c.is_ascii_lowercase() || c == '-'),
            "tactic {tactic:?} serialized as {json} is not kebab-case"
        );
    }
    // Verify we covered all 14 ATT&CK tactics
    assert_eq!(tactics.len(), 14);
}

#[test]
fn tactic_roundtrip() {
    let tactic = AttackTactic::CredentialAccess;
    let json = serde_json::to_string(&tactic).unwrap();
    let parsed: AttackTactic = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, tactic);
}

#[test]
fn unknown_tactic_fails_deserialization() {
    let result = serde_json::from_str::<AttackTactic>("\"not-a-tactic\"");
    assert!(
        result.is_err(),
        "unknown tactic should fail deserialization"
    );
}

// ─── Serialization ──────────────────────────────────────────────────

#[test]
fn technique_roundtrip_json() {
    let t = AttackTechnique::new(
        "T1552.001",
        "Credentials In Files",
        vec![AttackTactic::CredentialAccess],
    )
    .unwrap();
    let json = serde_json::to_string(&t).unwrap();
    let parsed: AttackTechnique = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, t);
}

#[test]
fn technique_url_field_skipped_when_none() {
    let t = AttackTechnique::new("T1552", "test", vec![]).unwrap();
    let json = serde_json::to_string(&t).unwrap();
    assert!(!json.contains("url"), "url should be skipped when None");
}

#[test]
fn technique_with_url() {
    let mut t = AttackTechnique::new("T1552", "test", vec![]).unwrap();
    t.url = Some("https://example.com".into());
    let json = serde_json::to_string(&t).unwrap();
    assert!(json.contains("url"));
    let parsed: AttackTechnique = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.url, Some("https://example.com".into()));
}
