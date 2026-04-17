//! Dry-run scaffolding integration test.
//!
//! Copies a minimal fake repository layout into a temp dir, runs
//! `ScaffoldPlan::dry_run`, then confirms each `edits[*].new_contents`
//! parses as valid Rust via `syn::parse_file`. This gives us confidence the
//! generated snippet compiles in-situ.

use std::fs;
use std::path::PathBuf;

use pf_rule_scaffold::{ScaffoldPlan, ScaffoldRequest, Severity};

const EXT_SKELETON: &str = r#"use pf_types::resource::AzureResourceType;

use super::super::{TerrainRule, mc, res, rg};

pub fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    match cwe_id {
        "CWE-1" => Some(cwe_1()),
        _ => None,
    }
}

fn cwe_1() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-1".into(),
        description: "stub".into(),
        resources: vec![rg("cwe1")],
        misconfig_descriptions: vec!["stub".into()],
    }
}
"#;

const GAP_SKELETON: &str = r#"use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

pub fn gap9_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-1",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "demo".into(),
                expected: serde_json::Value::String("secure".into()),
            },
            severity: Severity::Low,
            title: "demo",
            description: "demo",
            remediation: Some("demo"),
        },
    ]
}
"#;

const RULES_MOD_SKELETON: &str = r#"pub fn rule_for_cwe(_cwe_id: &str) -> Option<()> { None }

pub fn supported_cwes() -> Vec<&'static str> {
    vec![
        "CWE-1",
    ]
}
"#;

fn build_fake_repo() -> tempfile::TempDir {
    let td = tempfile::tempdir().unwrap();
    let root: PathBuf = td.path().to_path_buf();
    let terrain_cat = root.join("crates/pf-terrain/src/rules/catalog");
    let invest = root.join("crates/pf-investigate/src");
    fs::create_dir_all(&terrain_cat).unwrap();
    fs::create_dir_all(&invest).unwrap();
    fs::write(terrain_cat.join("ext_demo.rs"), EXT_SKELETON).unwrap();
    fs::write(invest.join("scanner_rules_gap_demo.rs"), GAP_SKELETON).unwrap();
    fs::write(
        root.join("crates/pf-terrain/src/rules/mod.rs"),
        RULES_MOD_SKELETON,
    )
    .unwrap();
    td
}

#[test]
fn dry_run_for_cwe_94_produces_parseable_rust() {
    let td = build_fake_repo();
    let req = ScaffoldRequest {
        cwe_id: "CWE-94".into(),
        resource: "web_app".into(),
        description: Some("Code injection via unvalidated input".into()),
        severity: Severity::High,
        repo_root: td.path().to_path_buf(),
        skip_catalog_check: true,
        force: true,
    };
    let plan = ScaffoldPlan::dry_run(&req).expect("plan");

    assert_eq!(plan.edits.len(), 3, "expected 3 edits");
    assert_eq!(plan.creates.len(), 3);

    for edit in &plan.edits {
        syn::parse_file(&edit.new_contents).unwrap_or_else(|e| {
            panic!(
                "generated file {:?} does not parse as Rust: {e}\n---\n{}\n---",
                edit.path, edit.new_contents
            )
        });
        assert!(
            edit.new_contents.contains("CWE-94"),
            "CWE-94 missing from {:?}",
            edit.path
        );
    }

    assert!(!plan.checklist.is_empty());
    let terrain_ext = td
        .path()
        .join("crates/pf-terrain/src/rules/catalog/ext_demo.rs");
    let on_disk = fs::read_to_string(&terrain_ext).unwrap();
    assert!(!on_disk.contains("CWE-94"), "dry-run wrote to disk");
}

#[test]
fn dry_run_rejects_unknown_resource() {
    let td = build_fake_repo();
    let req = ScaffoldRequest {
        cwe_id: "CWE-94".into(),
        resource: "nonexistent_service".into(),
        description: None,
        severity: Severity::Medium,
        repo_root: td.path().to_path_buf(),
        skip_catalog_check: true,
        force: true,
    };
    let err = ScaffoldPlan::dry_run(&req).unwrap_err();
    assert!(err.to_string().contains("unknown resource"));
}

#[test]
fn dry_run_rejects_bad_cwe_id() {
    let td = build_fake_repo();
    let req = ScaffoldRequest {
        cwe_id: "not-a-cwe".into(),
        resource: "web_app".into(),
        description: None,
        severity: Severity::Low,
        repo_root: td.path().to_path_buf(),
        skip_catalog_check: true,
        force: true,
    };
    let err = ScaffoldPlan::dry_run(&req).unwrap_err();
    assert!(err.to_string().contains("invalid CWE id"));
}

#[test]
fn apply_writes_files() {
    let td = build_fake_repo();
    let req = ScaffoldRequest {
        cwe_id: "CWE-9999".into(),
        resource: "storage_account".into(),
        description: Some("Demo".into()),
        severity: Severity::Medium,
        repo_root: td.path().to_path_buf(),
        skip_catalog_check: true,
        force: true,
    };
    let plan = ScaffoldPlan::dry_run(&req).expect("plan");
    plan.apply().expect("apply");
    let terrain_ext = td
        .path()
        .join("crates/pf-terrain/src/rules/catalog/ext_demo.rs");
    let on_disk = fs::read_to_string(&terrain_ext).unwrap();
    assert!(on_disk.contains("CWE-9999"));
    let fixture = td
        .path()
        .join("crates/pf-investigate/tests/fixtures/CWE-9999/positive.json");
    assert!(fixture.exists());
}
