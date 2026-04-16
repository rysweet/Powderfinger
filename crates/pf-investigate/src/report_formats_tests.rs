//! Tests for `report_formats` — SARIF 2.1.0 and HTML output.

use super::*;
use pf_agent::context::Finding;
use pf_types::weakness::Severity;

fn mk(id: &str, cwe: &str, sev: Severity, resource: &str) -> Finding {
    Finding {
        id: id.into(),
        cwe_id: cwe.into(),
        title: format!("Title for {cwe}"),
        description: format!("Description for {id} & <details>"),
        severity: sev,
        resource_id: resource.into(),
        resource_type: "Microsoft.Storage/storageAccounts".into(),
        evidence: "evidence blob".into(),
        remediation: Some("Apply patch".into()),
        confidence: 0.9,
        agent_name: "test-agent".into(),
    }
}

fn sample() -> Vec<Finding> {
    vec![
        mk("f1", "CWE-89", Severity::Critical, "/sub/a/rg/x/db"),
        mk("f2", "CWE-200", Severity::High, "/sub/a/rg/x/kv"),
        mk("f3", "CWE-732", Severity::Medium, "/sub/a/rg/x/kv"),
        mk("f4", "CWE-521", Severity::Low, "/sub/a/rg/y/sa"),
    ]
}

#[test]
fn sarif_has_required_top_level_fields() {
    let v = to_sarif(&sample());
    assert_eq!(v["version"], "2.1.0");
    assert!(
        v["$schema"]
            .as_str()
            .unwrap()
            .contains("sarif-schema-2.1.0")
    );
    assert!(v["runs"].is_array());
    assert_eq!(v["runs"].as_array().unwrap().len(), 1);
}

#[test]
fn sarif_tool_driver_populated() {
    let v = to_sarif(&sample());
    let driver = &v["runs"][0]["tool"]["driver"];
    assert_eq!(driver["name"], "powderfinger");
    assert!(!driver["version"].as_str().unwrap().is_empty());
    let rules = driver["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 4);
    for r in rules {
        assert!(r["id"].as_str().unwrap().starts_with("CWE-"));
        assert!(r["helpUri"].as_str().unwrap().contains("cwe.mitre.org"));
        assert!(
            ["error", "warning", "note"]
                .contains(&r["defaultConfiguration"]["level"].as_str().unwrap())
        );
    }
}

#[test]
fn sarif_level_mapping() {
    assert_eq!(sarif_level(&Severity::Critical), "error");
    assert_eq!(sarif_level(&Severity::High), "error");
    assert_eq!(sarif_level(&Severity::Medium), "warning");
    assert_eq!(sarif_level(&Severity::Low), "note");
}

#[test]
fn sarif_results_map_severity_to_level() {
    let v = to_sarif(&sample());
    let results = v["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 4);
    assert_eq!(results[0]["level"], "error");
    assert_eq!(results[1]["level"], "error");
    assert_eq!(results[2]["level"], "warning");
    assert_eq!(results[3]["level"], "note");
}

#[test]
fn sarif_result_has_rule_id_message_location() {
    let v = to_sarif(&sample());
    let r0 = &v["runs"][0]["results"][0];
    assert_eq!(r0["ruleId"], "CWE-89");
    assert!(!r0["message"]["text"].as_str().unwrap().is_empty());
    assert_eq!(
        r0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "/sub/a/rg/x/db"
    );
}

#[test]
fn sarif_empty_findings_is_valid() {
    let v = to_sarif(&[]);
    assert_eq!(v["version"], "2.1.0");
    let run = &v["runs"][0];
    assert_eq!(run["results"].as_array().unwrap().len(), 0);
    assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 0);
}

#[test]
fn sarif_roundtrip_typed() {
    let log = build_sarif_log(&sample());
    let json = serde_json::to_string(&log).expect("serialize");
    let decoded: SarifLog = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(decoded.version, "2.1.0");
    assert_eq!(decoded.runs.len(), 1);
    assert_eq!(decoded.runs[0].results.len(), 4);
    assert_eq!(decoded.runs[0].tool.driver.name, "powderfinger");
    for r in &decoded.runs[0].results {
        assert!(["error", "warning", "note"].contains(&r.level.as_str()));
    }
}

#[test]
fn sarif_string_is_pretty_json() {
    let s = to_sarif_string(&sample());
    assert!(s.contains("\n  "));
    let v: serde_json::Value = serde_json::from_str(&s).expect("valid JSON");
    assert_eq!(v["version"], "2.1.0");
}

#[test]
fn html_contains_all_findings() {
    let findings = sample();
    let html = to_html(&findings);
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("<title>Powderfinger Investigation Report</title>"));
    for f in &findings {
        assert!(html.contains(&f.cwe_id), "missing {}", f.cwe_id);
        assert!(html.contains(&f.resource_id), "missing {}", f.resource_id);
    }
    assert!(html.contains("Critical"));
    assert!(html.contains("High"));
    assert!(html.contains("Medium"));
    assert!(html.contains("Low"));
}

#[test]
fn html_escapes_unsafe_chars() {
    let html = to_html(&sample());
    assert!(html.contains("&amp;"));
    assert!(html.contains("&lt;details&gt;"));
    assert!(!html.contains("Description for f1 & <details>"));
}

#[test]
fn html_groups_by_resource() {
    let html = to_html(&sample());
    let occurrences = html.matches("/sub/a/rg/x/kv</code>").count();
    assert_eq!(occurrences, 1);
}

#[test]
fn html_empty_findings_renders_empty_message() {
    let html = to_html(&[]);
    assert!(html.contains("No findings."));
}
