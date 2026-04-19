//! TDD tests for compliance framework types (#221).
//! Covers ComplianceFramework, ComplianceControl, ComplianceMapping.

use super::*;

// ─── ComplianceFramework ────────────────────────────────────────────

#[test]
fn framework_serialization_snake_case() {
    let cases = vec![
        (ComplianceFramework::Nist80053, "\"nist80053\""),
        (ComplianceFramework::CisAzure, "\"cis_azure\""),
        (ComplianceFramework::CisAws, "\"cis_aws\""),
        (ComplianceFramework::CisGcp, "\"cis_gcp\""),
        (ComplianceFramework::PciDss, "\"pci_dss\""),
        (ComplianceFramework::Soc2, "\"soc2\""),
        (ComplianceFramework::Iso27001, "\"iso27001\""),
    ];
    for (f, expected) in cases {
        let json = serde_json::to_string(&f).unwrap();
        assert_eq!(json, expected, "Framework {f:?} serialization mismatch");
    }
}

#[test]
fn framework_roundtrip() {
    let f = ComplianceFramework::Nist80053;
    let json = serde_json::to_string(&f).unwrap();
    let parsed: ComplianceFramework = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, f);
}

#[test]
fn framework_display() {
    assert_eq!(ComplianceFramework::Nist80053.to_string(), "NIST 800-53");
    assert_eq!(ComplianceFramework::CisAzure.to_string(), "CIS Azure");
    assert_eq!(ComplianceFramework::PciDss.to_string(), "PCI DSS");
    assert_eq!(ComplianceFramework::Soc2.to_string(), "SOC 2");
    assert_eq!(ComplianceFramework::Iso27001.to_string(), "ISO 27001");
}

#[test]
fn framework_eq_and_hash() {
    use std::collections::HashSet;
    let mut set = HashSet::new();
    set.insert(ComplianceFramework::Nist80053);
    set.insert(ComplianceFramework::Nist80053); // duplicate
    set.insert(ComplianceFramework::PciDss);
    assert_eq!(set.len(), 2);
}

#[test]
fn unknown_framework_fails_deserialization() {
    let result = serde_json::from_str::<ComplianceFramework>("\"not_a_framework\"");
    assert!(
        result.is_err(),
        "unknown framework should fail deserialization"
    );
}

// ─── ComplianceControl ──────────────────────────────────────────────

fn make_nist_control() -> ComplianceControl {
    ComplianceControl {
        framework: ComplianceFramework::Nist80053,
        control_id: "IA-5".into(),
        title: "Authenticator Management".into(),
        family: Some("Identification and Authentication".into()),
        framework_version: "rev5".into(),
    }
}

#[test]
fn control_roundtrip() {
    let c = make_nist_control();
    let json = serde_json::to_string(&c).unwrap();
    let parsed: ComplianceControl = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, c);
}

#[test]
fn control_framework_version_present() {
    let c = make_nist_control();
    assert_eq!(c.framework_version, "rev5");
}

#[test]
fn control_empty_version_skipped_in_json() {
    let c = ComplianceControl {
        framework: ComplianceFramework::PciDss,
        control_id: "8.2.1".into(),
        title: "Strong Cryptography".into(),
        family: None,
        framework_version: String::new(),
    };
    let json = serde_json::to_string(&c).unwrap();
    assert!(
        !json.contains("framework_version"),
        "empty version should be skipped"
    );
}

#[test]
fn control_none_family_skipped_in_json() {
    let c = ComplianceControl {
        framework: ComplianceFramework::PciDss,
        control_id: "8.2.1".into(),
        title: "test".into(),
        family: None,
        framework_version: "4.0".into(),
    };
    let json = serde_json::to_string(&c).unwrap();
    assert!(!json.contains("family"), "None family should be skipped");
}

// SEC-COMP-1: backward compat — old JSON without framework_version deserializes
#[test]
fn control_backward_compat_no_version() {
    let json = r#"{"framework":"nist80053","control_id":"AC-2","title":"Account Management"}"#;
    let c: ComplianceControl = serde_json::from_str(json).unwrap();
    assert_eq!(c.control_id, "AC-2");
    assert!(c.framework_version.is_empty());
    assert!(c.family.is_none());
}

// ─── ComplianceMapping ──────────────────────────────────────────────

#[test]
fn mapping_new_is_empty() {
    let m = ComplianceMapping::new();
    assert!(m.is_empty());
    assert_eq!(m.len(), 0);
}

#[test]
fn mapping_add_and_count() {
    let mut m = ComplianceMapping::new();
    m.add_control(make_nist_control());
    m.add_control(ComplianceControl {
        framework: ComplianceFramework::PciDss,
        control_id: "8.2.1".into(),
        title: "Strong Crypto".into(),
        family: None,
        framework_version: "4.0".into(),
    });
    assert!(!m.is_empty());
    assert_eq!(m.len(), 2);
}

#[test]
fn mapping_frameworks_returns_unique() {
    let mut m = ComplianceMapping::new();
    m.add_control(make_nist_control());
    m.add_control(ComplianceControl {
        framework: ComplianceFramework::Nist80053,
        control_id: "AC-2".into(),
        title: "Account Management".into(),
        family: Some("Access Control".into()),
        framework_version: "rev5".into(),
    });
    m.add_control(ComplianceControl {
        framework: ComplianceFramework::PciDss,
        control_id: "8.2.1".into(),
        title: "Strong Crypto".into(),
        family: None,
        framework_version: "4.0".into(),
    });
    let frameworks = m.frameworks();
    assert_eq!(frameworks.len(), 2); // NIST + PCI, not 3
}

#[test]
fn mapping_by_framework() {
    let mut m = ComplianceMapping::new();
    m.add_control(make_nist_control());
    m.add_control(ComplianceControl {
        framework: ComplianceFramework::PciDss,
        control_id: "8.2.1".into(),
        title: "test".into(),
        family: None,
        framework_version: "4.0".into(),
    });
    let nist = m.by_framework(&ComplianceFramework::Nist80053);
    assert_eq!(nist.len(), 1);
    assert_eq!(nist[0].control_id, "IA-5");

    let pci = m.by_framework(&ComplianceFramework::PciDss);
    assert_eq!(pci.len(), 1);

    let cis = m.by_framework(&ComplianceFramework::CisAzure);
    assert_eq!(cis.len(), 0);
}

#[test]
fn mapping_roundtrip_json() {
    let mut m = ComplianceMapping::new();
    m.add_control(make_nist_control());
    let json = serde_json::to_string(&m).unwrap();
    let parsed: ComplianceMapping = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed.controls[0].control_id, "IA-5");
}

#[test]
fn mapping_empty_skipped_via_is_empty() {
    let m = ComplianceMapping::new();
    // This tests the skip_serializing_if = "ComplianceMapping::is_empty" pattern
    assert!(m.is_empty());
}

#[test]
fn mapping_default_is_empty() {
    let m = ComplianceMapping::default();
    assert!(m.is_empty());
}
