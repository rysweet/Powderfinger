//! TDD tests for compliance domain types.
//!
//! These tests define the behavioral contract for ComplianceFramework,
//! ComplianceMapping, ComplianceSummary, and ControlDetail.

use super::*;

// ---------------------------------------------------------------------------
// ComplianceFramework
// ---------------------------------------------------------------------------

#[test]
fn framework_display_names_are_human_readable() {
    assert_eq!(
        ComplianceFramework::CisAzure.display_name(),
        "CIS Azure Benchmark"
    );
    assert_eq!(ComplianceFramework::Nist80053.display_name(), "NIST 800-53");
    assert_eq!(ComplianceFramework::Soc2.display_name(), "SOC 2");
}

#[test]
fn framework_all_returns_three_variants() {
    let all = ComplianceFramework::all();
    assert_eq!(all.len(), 3);
    assert!(all.contains(&ComplianceFramework::CisAzure));
    assert!(all.contains(&ComplianceFramework::Nist80053));
    assert!(all.contains(&ComplianceFramework::Soc2));
}

#[test]
fn framework_display_matches_display_name() {
    for fw in ComplianceFramework::all() {
        assert_eq!(format!("{fw}"), fw.display_name());
    }
}

#[test]
fn framework_serde_roundtrip() {
    for fw in ComplianceFramework::all() {
        let json = serde_json::to_string(fw).unwrap();
        let parsed: ComplianceFramework = serde_json::from_str(&json).unwrap();
        assert_eq!(&parsed, fw);
    }
}

#[test]
fn framework_serde_uses_kebab_case() {
    let json = serde_json::to_string(&ComplianceFramework::CisAzure).unwrap();
    assert_eq!(json, "\"cis-azure\"");
    let json = serde_json::to_string(&ComplianceFramework::Nist80053).unwrap();
    assert_eq!(json, "\"nist80053\"");
    let json = serde_json::to_string(&ComplianceFramework::Soc2).unwrap();
    assert_eq!(json, "\"soc2\"");
}

#[test]
fn framework_eq_and_hash() {
    use std::collections::HashSet;
    let mut set = HashSet::new();
    set.insert(ComplianceFramework::CisAzure);
    set.insert(ComplianceFramework::CisAzure);
    assert_eq!(set.len(), 1);
    set.insert(ComplianceFramework::Nist80053);
    assert_eq!(set.len(), 2);
}

// ---------------------------------------------------------------------------
// ComplianceMapping
// ---------------------------------------------------------------------------

#[test]
fn compliance_mapping_construction() {
    let m = ComplianceMapping {
        cwe_id: "CWE-89".into(),
        framework: ComplianceFramework::Nist80053,
        control_id: "SI-10".into(),
        control_title: "Information Input Validation".into(),
    };
    assert_eq!(m.cwe_id, "CWE-89");
    assert_eq!(m.framework, ComplianceFramework::Nist80053);
    assert_eq!(m.control_id, "SI-10");
}

#[test]
fn compliance_mapping_serde_roundtrip() {
    let m = ComplianceMapping {
        cwe_id: "CWE-79".into(),
        framework: ComplianceFramework::CisAzure,
        control_id: "9.1".into(),
        control_title: "Ensure App Service Authentication is set".into(),
    };
    let json = serde_json::to_string(&m).unwrap();
    let parsed: ComplianceMapping = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, m);
}

#[test]
fn compliance_mapping_clone() {
    let m = ComplianceMapping {
        cwe_id: "CWE-200".into(),
        framework: ComplianceFramework::Soc2,
        control_id: "CC6.1".into(),
        control_title: "Logical and Physical Access Controls".into(),
    };
    let cloned = m.clone();
    assert_eq!(cloned, m);
}

// ---------------------------------------------------------------------------
// ControlDetail
// ---------------------------------------------------------------------------

#[test]
fn control_detail_construction() {
    let d = ControlDetail {
        control_id: "AC-6".into(),
        control_title: "Least Privilege".into(),
        framework: ComplianceFramework::Nist80053,
        finding_count: 3,
        cwe_ids: vec!["CWE-250".into(), "CWE-732".into(), "CWE-269".into()],
    };
    assert_eq!(d.finding_count, 3);
    assert_eq!(d.cwe_ids.len(), 3);
}

#[test]
fn control_detail_serde_roundtrip() {
    let d = ControlDetail {
        control_id: "CC6.1".into(),
        control_title: "Access Controls".into(),
        framework: ComplianceFramework::Soc2,
        finding_count: 1,
        cwe_ids: vec!["CWE-200".into()],
    };
    let json = serde_json::to_string(&d).unwrap();
    let parsed: ControlDetail = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, d);
}

// ---------------------------------------------------------------------------
// ComplianceSummary
// ---------------------------------------------------------------------------

#[test]
fn compliance_summary_construction() {
    let s = ComplianceSummary {
        framework: ComplianceFramework::CisAzure,
        total_controls_mapped: 10,
        controls_with_findings: 2,
        controls: vec![ControlDetail {
            control_id: "9.1".into(),
            control_title: "App auth".into(),
            framework: ComplianceFramework::CisAzure,
            finding_count: 1,
            cwe_ids: vec!["CWE-79".into()],
        }],
    };
    assert_eq!(s.total_controls_mapped, 10);
    assert_eq!(s.controls_with_findings, 2);
    assert_eq!(s.controls.len(), 1);
}

#[test]
fn compliance_summary_serde_roundtrip() {
    let s = ComplianceSummary {
        framework: ComplianceFramework::Nist80053,
        total_controls_mapped: 5,
        controls_with_findings: 0,
        controls: vec![],
    };
    let json = serde_json::to_string(&s).unwrap();
    let parsed: ComplianceSummary = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, s);
}

#[test]
fn compliance_summary_empty_controls() {
    let s = ComplianceSummary {
        framework: ComplianceFramework::Soc2,
        total_controls_mapped: 0,
        controls_with_findings: 0,
        controls: vec![],
    };
    assert!(s.controls.is_empty());
    assert_eq!(s.total_controls_mapped, 0);
}
