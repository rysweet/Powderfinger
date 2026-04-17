//! Integration + unit tests for `powderfinger scan-plan` (Workstream B / TDD).
//!
//! These tests are written **before** the implementation and define the
//! behavioral contract for the scan-plan subcommand. They MUST fail until
//! the stubs in `src/scan_plan_cmd.rs`, `src/scan_plan_normalize.rs`, and
//! `src/scan_plan_format.rs` are implemented.
//!
//! Test categories:
//! 1. CLI integration (assert_cmd) — exit codes, format flag, output flag.
//! 2. Per-fixture CWE detection — sqli, missing-encryption, hardcoded-creds, clean.
//! 3. Normalize unit tests — snake_to_camel, alias table, action filtering.
//! 4. Format unit tests — text, json, sarif, github-pr-comment shape.
//! 5. SARIF schema validation — output validates against SARIF 2.1.0 schema.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use pf_agent::context::{AzureResource, Finding};
use pf_cli::scan_plan_format::{self, OutputFormat, PR_COMMENT_MAX_FINDINGS};
use pf_cli::scan_plan_normalize::{
    self, alias_for, change_to_resource, is_in_scope_action, plan_to_resources, rekey_value,
    snake_to_camel,
};
use pf_types::weakness::Severity;
use predicates::prelude::*;
use serde_json::json;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("tfplan")
}

fn fixture(name: &str) -> PathBuf {
    fixtures_dir().join(name)
}

fn load_plan(name: &str) -> serde_json::Value {
    let path = fixture(name);
    let bytes = std::fs::read(&path).expect("fixture must exist");
    serde_json::from_slice(&bytes).expect("fixture must be valid JSON")
}

fn run_scan_plan(args: &[&str]) -> assert_cmd::assert::Assert {
    Command::cargo_bin("powderfinger")
        .expect("binary must be built")
        .arg("scan-plan")
        .args(args)
        .assert()
}

// ---------------------------------------------------------------------------
// 1. CLI integration — exit codes & flags
// ---------------------------------------------------------------------------

#[test]
fn cli_clean_plan_exits_zero() {
    let path = fixture("clean-plan.json");
    run_scan_plan(&[path.to_str().unwrap(), "--fail-on", "high"]).success();
}

#[test]
fn cli_sqli_plan_exits_nonzero_on_default_fail_on() {
    // CWE-89 finding has High severity — default --fail-on high must trigger nonzero.
    let path = fixture("sqli-plan.json");
    run_scan_plan(&[path.to_str().unwrap()])
        .failure()
        .code(predicate::eq(2));
}

#[test]
fn cli_sqli_plan_exits_zero_when_fail_on_critical() {
    // CWE-89 finding is High; raising threshold to critical must clear gate.
    let path = fixture("sqli-plan.json");
    run_scan_plan(&[path.to_str().unwrap(), "--fail-on", "critical"]).success();
}

#[test]
fn cli_hardcoded_creds_plan_exits_nonzero() {
    // CWE-798 is Critical → must fail under any default threshold.
    let path = fixture("hardcoded-creds-plan.json");
    run_scan_plan(&[path.to_str().unwrap(), "--fail-on", "critical"])
        .failure()
        .code(predicate::eq(2));
}

#[test]
fn cli_missing_encryption_plan_detects_cwe_311() {
    let path = fixture("missing-encryption-plan.json");
    run_scan_plan(&[
        path.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "critical",
    ])
    .success() // CWE-311 is High, threshold critical → no gate
    .stdout(predicate::str::contains("CWE-311"));
}

#[test]
fn cli_text_format_includes_finding_count() {
    let path = fixture("sqli-plan.json");
    run_scan_plan(&[
        path.to_str().unwrap(),
        "--format",
        "text",
        "--fail-on",
        "critical",
    ])
    .success()
    .stdout(predicate::str::contains("CWE-89"));
}

#[test]
fn cli_json_format_emits_array() {
    let path = fixture("sqli-plan.json");
    run_scan_plan(&[
        path.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "critical",
    ])
    .success()
    .stdout(predicate::str::starts_with("["));
}

#[test]
fn cli_sarif_format_emits_sarif_log() {
    let path = fixture("sqli-plan.json");
    run_scan_plan(&[
        path.to_str().unwrap(),
        "--format",
        "sarif",
        "--fail-on",
        "critical",
    ])
    .success()
    .stdout(predicate::str::contains("\"$schema\""))
    .stdout(predicate::str::contains("\"version\": \"2.1.0\""));
}

#[test]
fn cli_github_pr_comment_format_emits_markdown_table() {
    let path = fixture("sqli-plan.json");
    run_scan_plan(&[
        path.to_str().unwrap(),
        "--format",
        "github-pr-comment",
        "--fail-on",
        "critical",
    ])
    .success()
    .stdout(predicate::str::contains("| Severity |"))
    .stdout(predicate::str::contains("| CWE |"));
}

#[test]
fn cli_clean_plan_text_says_no_findings() {
    let path = fixture("clean-plan.json");
    run_scan_plan(&[path.to_str().unwrap(), "--format", "text"])
        .success()
        .stdout(predicate::str::contains("No findings").or(predicate::str::contains("0 finding")));
}

#[test]
fn cli_invalid_format_returns_error() {
    let path = fixture("clean-plan.json");
    run_scan_plan(&[path.to_str().unwrap(), "--format", "yaml"]).failure();
}

#[test]
fn cli_missing_plan_file_returns_error() {
    run_scan_plan(&["/nonexistent/plan.json"]).failure();
}

#[test]
fn cli_output_flag_writes_to_file() {
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    let plan = fixture("sqli-plan.json");
    run_scan_plan(&[
        plan.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "critical",
        "--output",
        tmp.path().to_str().unwrap(),
    ])
    .success();
    let written = std::fs::read_to_string(tmp.path()).unwrap();
    assert!(
        written.contains("CWE-89"),
        "output file should contain finding: {written}"
    );
}

// ---------------------------------------------------------------------------
// 2. Per-fixture CWE detection — drive normalize+scanner directly
// ---------------------------------------------------------------------------

fn scan_fixture(name: &str) -> Vec<Finding> {
    let plan = load_plan(name);
    let resources = plan_to_resources(&plan).expect("normalize ok");
    let scanner = pf_investigate::scanner::StaticScanner::new();
    scanner.scan(&resources)
}

#[test]
fn fixture_clean_plan_yields_no_findings() {
    let findings = scan_fixture("clean-plan.json");
    assert!(
        findings.is_empty(),
        "clean plan must produce zero findings, got: {:?}",
        findings.iter().map(|f| &f.cwe_id).collect::<Vec<_>>()
    );
}

#[test]
fn fixture_sqli_plan_detects_cwe_89() {
    let findings = scan_fixture("sqli-plan.json");
    assert!(
        findings.iter().any(|f| f.cwe_id == "CWE-89"),
        "sqli plan must detect CWE-89, got: {:?}",
        findings.iter().map(|f| &f.cwe_id).collect::<Vec<_>>()
    );
}

#[test]
fn fixture_missing_encryption_plan_detects_cwe_311() {
    let findings = scan_fixture("missing-encryption-plan.json");
    assert!(
        findings.iter().any(|f| f.cwe_id == "CWE-311"),
        "missing-encryption plan must detect CWE-311, got: {:?}",
        findings.iter().map(|f| &f.cwe_id).collect::<Vec<_>>()
    );
}

#[test]
fn fixture_hardcoded_creds_plan_detects_cwe_798() {
    let findings = scan_fixture("hardcoded-creds-plan.json");
    assert!(
        findings.iter().any(|f| f.cwe_id == "CWE-798"),
        "hardcoded-creds plan must detect CWE-798, got: {:?}",
        findings.iter().map(|f| &f.cwe_id).collect::<Vec<_>>()
    );
}

#[test]
fn fixture_severities_align_with_design() {
    // CWE-89 (sqli rule): High; CWE-311 (storage TLS): High; CWE-798 (creds): Critical.
    let s = scan_fixture("sqli-plan.json");
    assert_eq!(
        s.iter()
            .find(|f| f.cwe_id == "CWE-89")
            .map(|f| f.severity.clone()),
        Some(Severity::High)
    );
    let m = scan_fixture("missing-encryption-plan.json");
    assert_eq!(
        m.iter()
            .find(|f| f.cwe_id == "CWE-311")
            .map(|f| f.severity.clone()),
        Some(Severity::High)
    );
    let h = scan_fixture("hardcoded-creds-plan.json");
    assert_eq!(
        h.iter()
            .find(|f| f.cwe_id == "CWE-798")
            .map(|f| f.severity.clone()),
        Some(Severity::Critical)
    );
}

// ---------------------------------------------------------------------------
// 3. Normalize unit tests
// ---------------------------------------------------------------------------

#[test]
fn snake_to_camel_basic() {
    assert_eq!(snake_to_camel("min_tls_version"), "minTlsVersion");
    assert_eq!(
        snake_to_camel("supports_https_traffic_only"),
        "supportsHttpsTrafficOnly"
    );
    assert_eq!(snake_to_camel("simple"), "simple");
    assert_eq!(snake_to_camel(""), "");
}

#[test]
fn snake_to_camel_idempotent_on_already_camel() {
    assert_eq!(snake_to_camel("alreadyCamel"), "alreadyCamel");
}

#[test]
fn alias_table_maps_known_terraform_to_arm() {
    // The design names enable_https_traffic_only → supportsHttpsTrafficOnly
    // and min_tls_version → minimumTlsVersion (ARM).
    assert_eq!(
        alias_for("enable_https_traffic_only"),
        Some("supportsHttpsTrafficOnly")
    );
    assert_eq!(alias_for("min_tls_version"), Some("minimumTlsVersion"));
}

#[test]
fn alias_table_returns_none_for_unknown() {
    assert_eq!(alias_for("totally_unknown_property"), None);
}

#[test]
fn action_filter_includes_create_and_update() {
    assert!(is_in_scope_action(&["create".into()]));
    assert!(is_in_scope_action(&["update".into()]));
    assert!(is_in_scope_action(&["delete".into(), "create".into()])); // replace
    assert!(!is_in_scope_action(&["delete".into()]));
    assert!(!is_in_scope_action(&["no-op".into()]));
    assert!(!is_in_scope_action(&["read".into()]));
}

#[test]
fn rekey_preserves_snake_and_adds_camel() {
    let v = json!({"min_tls_version": "TLS1_0"});
    let rekeyed = rekey_value(&v);
    let obj = rekeyed.as_object().expect("object");
    // Either alias-mapped key or mechanical camel must be present.
    assert!(
        obj.contains_key("minimumTlsVersion") || obj.contains_key("minTlsVersion"),
        "rekeyed object must contain camel form: {:?}",
        obj
    );
}

#[test]
fn rekey_recurses_into_nested_objects() {
    let v = json!({
        "outer_key": {
            "inner_key": "x"
        }
    });
    let rekeyed = rekey_value(&v);
    let outer = rekeyed
        .get("outerKey")
        .or_else(|| rekeyed.get("outer_key"))
        .expect("outer present");
    assert!(
        outer.get("innerKey").is_some() || outer.get("inner_key").is_some(),
        "inner camel form must exist"
    );
}

#[test]
fn change_to_resource_skips_delete() {
    let change = json!({
        "address": "azurerm_resource_group.x",
        "type": "azurerm_resource_group",
        "name": "x",
        "change": {
            "actions": ["delete"],
            "before": {"name": "x"},
            "after": null
        }
    });
    assert!(change_to_resource(&change).is_none());
}

#[test]
fn change_to_resource_emits_for_create() {
    let change = json!({
        "address": "azurerm_storage_account.s",
        "type": "azurerm_storage_account",
        "name": "s",
        "change": {
            "actions": ["create"],
            "before": null,
            "after": {
                "name": "stg",
                "location": "eastus",
                "resource_group_name": "rg-x"
            }
        }
    });
    let r: AzureResource = change_to_resource(&change).expect("must produce resource");
    assert_eq!(r.resource_type, "azurerm_storage_account");
    assert_eq!(r.name, "stg");
    assert_eq!(r.resource_group, "rg-x");
}

#[test]
fn plan_to_resources_filters_no_op_changes() {
    let plan = json!({
        "format_version": "1.2",
        "resource_changes": [
            {
                "address": "x.y",
                "type": "azurerm_resource_group",
                "name": "y",
                "change": {"actions": ["no-op"], "before": null, "after": null}
            },
            {
                "address": "x.z",
                "type": "azurerm_resource_group",
                "name": "z",
                "change": {
                    "actions": ["create"],
                    "before": null,
                    "after": {"name": "z", "location": "eastus", "resource_group_name": "rg"}
                }
            }
        ]
    });
    let resources = plan_to_resources(&plan).expect("ok");
    assert_eq!(resources.len(), 1, "only create should be kept");
}

#[test]
fn plan_to_resources_missing_resource_changes_errors() {
    let plan = json!({"format_version": "1.2"});
    let result = plan_to_resources(&plan);
    assert!(matches!(
        result,
        Err(scan_plan_normalize::NormalizeError::MissingResourceChanges)
    ));
}

// ---------------------------------------------------------------------------
// 4. Format unit tests
// ---------------------------------------------------------------------------

fn sample_finding(cwe: &str, severity: Severity) -> Finding {
    Finding {
        id: format!("f-{cwe}"),
        cwe_id: cwe.to_string(),
        title: format!("Test finding {cwe}"),
        description: format!("desc for {cwe}"),
        severity,
        resource_id: "rid".into(),
        resource_type: "azurerm_storage_account".into(),
        evidence: "sample evidence".into(),
        remediation: Some("fix it".into()),
        confidence: 0.85,
        agent_name: "static-scanner".into(),
    }
}

#[test]
fn output_format_from_str_accepts_all_variants() {
    use std::str::FromStr;
    assert_eq!(OutputFormat::from_str("text").unwrap(), OutputFormat::Text);
    assert_eq!(OutputFormat::from_str("json").unwrap(), OutputFormat::Json);
    assert_eq!(
        OutputFormat::from_str("sarif").unwrap(),
        OutputFormat::Sarif
    );
    assert_eq!(
        OutputFormat::from_str("github-pr-comment").unwrap(),
        OutputFormat::GithubPrComment
    );
    assert!(OutputFormat::from_str("yaml").is_err());
}

#[test]
fn render_text_lists_each_finding() {
    let findings = vec![
        sample_finding("CWE-89", Severity::High),
        sample_finding("CWE-798", Severity::Critical),
    ];
    let out = scan_plan_format::render_text(&findings);
    assert!(out.contains("CWE-89"));
    assert!(out.contains("CWE-798"));
}

#[test]
fn render_text_clean_says_no_findings() {
    let out = scan_plan_format::render_text(&[]);
    assert!(out.to_lowercase().contains("no finding") || out.contains("0 finding"));
}

#[test]
fn render_json_is_valid_array() {
    let findings = vec![sample_finding("CWE-89", Severity::High)];
    let out = scan_plan_format::render_json(&findings);
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
    assert!(parsed.is_array());
    assert_eq!(parsed.as_array().unwrap().len(), 1);
}

#[test]
fn render_pr_comment_has_markdown_table_header() {
    let findings = vec![sample_finding("CWE-89", Severity::High)];
    let out = scan_plan_format::render_pr_comment(&findings);
    assert!(out.contains("| Severity |"));
    assert!(out.contains("| CWE |"));
    assert!(out.contains("| --- |") || out.contains("|---"));
    assert!(out.contains("CWE-89"));
}

#[test]
fn render_pr_comment_truncates_at_max_findings() {
    let findings: Vec<Finding> = (0..(PR_COMMENT_MAX_FINDINGS + 5))
        .map(|i| sample_finding(&format!("CWE-{i}"), Severity::Medium))
        .collect();
    let out = scan_plan_format::render_pr_comment(&findings);
    assert!(
        out.to_lowercase().contains("truncat") || out.contains("more finding"),
        "must indicate truncation when exceeding cap: {out}"
    );
}

#[test]
fn format_dispatch_routes_to_correct_renderer() {
    let findings = vec![sample_finding("CWE-89", Severity::High)];
    let text = scan_plan_format::format(OutputFormat::Text, &findings);
    let json = scan_plan_format::format(OutputFormat::Json, &findings);
    let sarif = scan_plan_format::format(OutputFormat::Sarif, &findings);
    let pr = scan_plan_format::format(OutputFormat::GithubPrComment, &findings);
    assert!(text.contains("CWE-89"));
    assert!(serde_json::from_str::<serde_json::Value>(&json).is_ok());
    assert!(sarif.contains("\"version\": \"2.1.0\""));
    assert!(pr.contains("| Severity |"));
}

// ---------------------------------------------------------------------------
// 5. SARIF schema validation
// ---------------------------------------------------------------------------

fn load_sarif_schema() -> serde_json::Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("sarif-schema-2.1.0.json");
    let bytes = std::fs::read(&path).expect("vendored SARIF schema must exist");
    serde_json::from_slice(&bytes).expect("schema must be valid JSON")
}

#[test]
fn sarif_output_validates_against_vendored_schema() {
    let findings = vec![
        sample_finding("CWE-89", Severity::High),
        sample_finding("CWE-798", Severity::Critical),
    ];
    let sarif_str = scan_plan_format::format(OutputFormat::Sarif, &findings);
    let sarif_value: serde_json::Value =
        serde_json::from_str(&sarif_str).expect("sarif output must be valid JSON");
    let schema = load_sarif_schema();
    let compiled = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft4)
        .compile(&schema)
        .expect("SARIF schema must compile");
    let result = compiled.validate(&sarif_value);
    if let Err(errors) = result {
        let messages: Vec<String> = errors.map(|e| e.to_string()).collect();
        panic!(
            "SARIF output failed schema validation:\n{}",
            messages.join("\n")
        );
    }
}

#[test]
fn empty_findings_sarif_is_still_schema_valid() {
    let sarif_str = scan_plan_format::format(OutputFormat::Sarif, &[]);
    let sarif_value: serde_json::Value = serde_json::from_str(&sarif_str).expect("valid JSON");
    let schema = load_sarif_schema();
    let compiled = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft4)
        .compile(&schema)
        .expect("schema compiles");
    if let Err(errors) = compiled.validate(&sarif_value) {
        let messages: Vec<String> = errors.map(|e| e.to_string()).collect();
        panic!("Empty SARIF must validate:\n{}", messages.join("\n"));
    }
}
