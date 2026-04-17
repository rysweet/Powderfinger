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

use std::path::PathBuf;

use assert_cmd::Command;
use pf_agent::context::Finding;
use pf_cli::scan_plan_normalize::{plan_to_resources, snake_to_camel};
use pf_types::weakness::Severity;
use predicates::prelude::*;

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
