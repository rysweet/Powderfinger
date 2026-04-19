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
        attack_techniques: vec![],
        compliance: vec![],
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
    // The grouped section uses <details><summary><code>resource_id</code>...
    let occurrences = html.matches("<summary><code>/sub/a/rg/x/kv</code>").count();
    assert_eq!(occurrences, 1);
}

#[test]
fn html_empty_findings_renders_empty_message() {
    let html = to_html(&[]);
    assert!(html.contains("No findings."));
}

// --- ATT&CK mapping ---------------------------------------------------------

fn sample_with_attack_cwes() -> Vec<Finding> {
    vec![
        mk("a1", "CWE-79", Severity::High, "/sub/x/app"),
        mk("a2", "CWE-89", Severity::Critical, "/sub/x/db"),
        mk("a3", "CWE-798", Severity::Critical, "/sub/x/kv"),
    ]
}

#[test]
fn sarif_result_has_attack_properties_for_known_cwes() {
    let v = to_sarif(&sample_with_attack_cwes());
    let results = v["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    for r in results {
        let attack = &r["properties"]["attack"];
        assert!(attack.is_object(), "missing attack on {}", r["ruleId"]);
        let techs = attack["techniques"].as_array().unwrap();
        let tacs = attack["tactics"].as_array().unwrap();
        assert!(!techs.is_empty(), "no techniques for {}", r["ruleId"]);
        assert!(!tacs.is_empty(), "no tactics for {}", r["ruleId"]);
        for t in techs {
            assert!(
                t.as_str().unwrap().starts_with('T'),
                "bad technique id: {t}"
            );
        }
    }
}

#[test]
fn sarif_attack_cwe_89_initial_access() {
    let v = to_sarif(&sample_with_attack_cwes());
    let r = v["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["ruleId"] == "CWE-89")
        .expect("CWE-89 result present");
    let attack = &r["properties"]["attack"];
    let techs: Vec<&str> = attack["techniques"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let tacs: Vec<&str> = attack["tactics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(techs.contains(&"T1190"));
    assert!(tacs.contains(&"Initial Access"));
}

#[test]
fn sarif_attack_cwe_79_execution() {
    let v = to_sarif(&sample_with_attack_cwes());
    let r = v["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["ruleId"] == "CWE-79")
        .expect("CWE-79 result present");
    let attack = &r["properties"]["attack"];
    let techs: Vec<String> = attack["techniques"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(techs.iter().any(|t| t.starts_with("T1059")));
    let tacs: Vec<&str> = attack["tactics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(tacs.contains(&"Execution"));
}

#[test]
fn sarif_attack_cwe_798_credential_access() {
    let v = to_sarif(&sample_with_attack_cwes());
    let r = v["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["ruleId"] == "CWE-798")
        .expect("CWE-798 result present");
    let attack = &r["properties"]["attack"];
    let techs: Vec<String> = attack["techniques"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(techs.iter().any(|t| t.starts_with("T1078")));
    assert!(techs.iter().any(|t| t.starts_with("T1552")));
    let tacs: Vec<&str> = attack["tactics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(tacs.contains(&"Credential Access"));
}

#[test]
fn html_table_has_attack_column_with_mitre_links() {
    let html = to_html(&sample_with_attack_cwes());
    assert!(html.contains("<th>Severity</th>"));
    assert!(html.contains("ATT&amp;CK"));
    assert!(html.contains("https://attack.mitre.org/techniques/T1190/"));
    assert!(html.contains("https://attack.mitre.org/techniques/T1078/001/"));
    assert!(html.contains("class=\"attack-tid\""));
}

// ---------------------------------------------------------------------------
// Workstream H — SARIF rule-level metadata enrichment
// ---------------------------------------------------------------------------

#[test]
fn sarif_security_severity_score_buckets() {
    assert_eq!(security_severity_score(&Severity::Critical), "9.5");
    assert_eq!(security_severity_score(&Severity::High), "7.5");
    assert_eq!(security_severity_score(&Severity::Medium), "5.0");
    assert_eq!(security_severity_score(&Severity::Low), "2.0");
}

#[test]
fn sarif_rule_carries_security_severity_property() {
    let v = to_sarif(&sample());
    let rules = v["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
    for r in rules {
        let sev = r["properties"]["security-severity"]
            .as_str()
            .expect("security-severity present");
        let f: f64 = sev.parse().expect("parses as float");
        assert!(
            (0.0..=10.0).contains(&f),
            "security-severity {sev} out of CVSS 0-10 range"
        );
    }
}

#[test]
fn sarif_rule_help_markdown_contains_remediation_and_references() {
    let v = to_sarif(&sample());
    let rule = &v["runs"][0]["tool"]["driver"]["rules"][0];
    let md = rule["help"]["markdown"]
        .as_str()
        .expect("help.markdown present");
    assert!(md.contains("### References"));
    assert!(md.contains("cwe.mitre.org"));
    let txt = rule["help"]["text"].as_str().expect("help.text present");
    assert!(
        txt.contains("Apply patch"),
        "remediation propagated to text"
    );
}

#[test]
fn sarif_rule_tags_include_security_marker() {
    let v = to_sarif(&sample());
    for r in v["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap() {
        let tags = r["properties"]["tags"].as_array().expect("tags present");
        assert!(
            tags.iter().any(|t| t.as_str() == Some("security")),
            "every SARIF rule must carry the 'security' tag for Code-Scanning"
        );
    }
}

#[test]
fn sarif_round_trip_typed_struct_preserves_metadata() {
    let s = to_sarif_string(&sample());
    let log: SarifLog = serde_json::from_str(&s).expect("deserialize SarifLog");
    let rule = &log.runs[0].tool.driver.rules[0];
    assert!(
        rule.properties.is_some(),
        "properties present after round-trip"
    );
    let props = rule.properties.as_ref().unwrap();
    assert!(props.security_severity.is_some());
    assert!(rule.help.is_some());
    assert!(rule.help.as_ref().unwrap().markdown.is_some());
}
