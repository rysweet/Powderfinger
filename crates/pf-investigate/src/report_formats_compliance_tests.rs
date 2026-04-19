//! Compliance mapping integration tests — SARIF rule tags carry compliance controls.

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

fn sample_with_compliance() -> Vec<Finding> {
    let mut findings = vec![
        mk("c1", "CWE-89", Severity::Critical, "/sub/x/db"),
        mk("c2", "CWE-79", Severity::High, "/sub/x/app"),
        mk("c3", "CWE-798", Severity::Critical, "/sub/x/kv"),
    ];
    for f in &mut findings {
        f.enrich_compliance();
    }
    findings
}

#[test]
fn enriched_findings_have_compliance_data() {
    let findings = sample_with_compliance();
    for f in &findings {
        assert!(
            !f.compliance.is_empty(),
            "{} should have compliance mappings",
            f.cwe_id
        );
    }
}

#[test]
fn sarif_rule_tags_include_compliance_controls() {
    let v = to_sarif(&sample_with_compliance());
    let rules = v["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();

    let cwe89_rule = rules.iter().find(|r| r["id"] == "CWE-89").unwrap();
    let tags: Vec<&str> = cwe89_rule["properties"]["tags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    assert!(
        tags.iter().any(|t| t.contains("nist:SI-10")),
        "CWE-89 should have nist:SI-10 tag, got: {tags:?}"
    );
}

#[test]
fn sarif_rule_tags_include_cis_azure_control() {
    let v = to_sarif(&sample_with_compliance());
    let rules = v["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();

    let cwe798_rule = rules.iter().find(|r| r["id"] == "CWE-798").unwrap();
    let tags: Vec<&str> = cwe798_rule["properties"]["tags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    assert!(
        tags.iter().any(|t| t.contains("cis-azure:8.1")),
        "CWE-798 should have cis-azure:8.1 tag, got: {tags:?}"
    );
}

#[test]
fn sarif_result_properties_include_compliance_for_enriched_finding() {
    let v = to_sarif(&sample_with_compliance());
    let results = v["runs"][0]["results"].as_array().unwrap();

    let cwe89_result = results.iter().find(|r| r["ruleId"] == "CWE-89").unwrap();
    let compliance = &cwe89_result["properties"]["compliance"];
    assert!(
        compliance.is_array(),
        "compliance should be an array in SARIF result properties"
    );
    let controls = compliance.as_array().unwrap();
    assert!(
        !controls.is_empty(),
        "CWE-89 should have compliance controls"
    );
}
