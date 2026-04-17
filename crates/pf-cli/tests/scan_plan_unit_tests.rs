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

use std::path::Path;

use pf_agent::context::{AzureResource, Finding};
use pf_cli::scan_plan_format::{self, OutputFormat, PR_COMMENT_MAX_FINDINGS};
use pf_cli::scan_plan_normalize::{
    self, alias_for, change_to_resource, is_in_scope_action, plan_to_resources, rekey_value,
    snake_to_camel,
};
use pf_types::weakness::Severity;
use serde_json::json;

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
    let rekeyed = rekey_value(v.clone()).expect("ok");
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
    let rekeyed = rekey_value(v.clone()).expect("ok");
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
    assert!(change_to_resource(&change).expect("ok").is_none());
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
    let r: AzureResource = change_to_resource(&change)
        .expect("ok")
        .expect("must produce resource");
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

// ---------------------------------------------------------------------------
// 6. Security hardening (SECURITY_REQUIREMENTS §2 / §4)
// ---------------------------------------------------------------------------

#[test]
fn rekey_value_rejects_excessive_nesting() {
    // Build a JSON object nested ~200 levels deep.
    let mut v = serde_json::json!("leaf");
    for _ in 0..200 {
        v = serde_json::json!({ "n": v });
    }
    let result = rekey_value(v);
    assert!(matches!(
        result,
        Err(scan_plan_normalize::NormalizeError::TooDeep(_))
    ));
}

#[test]
fn render_text_strips_ansi_escapes_from_findings() {
    let mut f = sample_finding("CWE-89", Severity::High);
    // Attacker controlled resource id with ANSI red + reset.
    f.resource_id = "\x1B[31mEVIL\x1B[0m".into();
    f.title = "ti\x1B[7mtle".into();
    let out = scan_plan_format::render_text(&[f]);
    assert!(!out.contains('\x1B'), "ANSI ESC must be stripped: {out:?}");
    assert!(out.contains("EVIL"));
}

#[test]
fn render_pr_comment_escapes_markdown_metacharacters() {
    let mut f = sample_finding("CWE-89", Severity::High);
    f.resource_id = "rid|with`backtick".into();
    f.title = "Bad <script>alert(1)</script>".into();
    f.evidence = "evil | row\nsecond line".into();
    let out = scan_plan_format::render_pr_comment(&[f]);
    // No raw pipe inside cell content (other than the row delimiters).
    assert!(
        !out.contains("rid|with"),
        "pipe in id must be escaped: {out}"
    );
    // Backticks in code-span cell must be neutralized so the span doesn't
    // close prematurely.
    assert!(!out.contains("rid|with`backtick"));
    // Angle brackets in non-code cells must be HTML-escaped.
    assert!(out.contains("&lt;script&gt;"));
    // Newline in evidence must not break the row.
    assert!(!out.contains("evil | row\nsecond"));
}

#[test]
fn render_pr_comment_truncates_long_evidence() {
    let mut f = sample_finding("CWE-89", Severity::High);
    f.evidence = "x".repeat(2_000);
    let out = scan_plan_format::render_pr_comment(&[f]);
    // Truncation marker present and full 2000 chars are not.
    assert!(out.contains('…'), "must mark truncation: {out}");
    assert!(!out.contains(&"x".repeat(2_000)));
}
