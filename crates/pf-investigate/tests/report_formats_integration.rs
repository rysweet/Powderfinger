//! Integration test: run a synthetic investigation fixture through the
//! SARIF and HTML formatters and verify output correctness / parseability.

use pf_agent::context::Finding;
use pf_investigate::report_formats::{SarifLog, build_sarif_log, to_html, to_sarif_string};
use pf_types::weakness::Severity;

fn fixture() -> Vec<Finding> {
    vec![
        Finding {
            id: "F-001".into(),
            cwe_id: "CWE-798".into(),
            title: "Hardcoded credential in storage account".into(),
            description: "Storage account keys are checked into source control.".into(),
            severity: Severity::Critical,
            resource_id: "/subscriptions/abc/resourceGroups/prod/providers/Microsoft.Storage/storageAccounts/sa1".into(),
            resource_type: "Microsoft.Storage/storageAccounts".into(),
            evidence: "kv secret 'SA1-KEY' present".into(),
            remediation: Some("Rotate keys and use managed identity".into()),
            confidence: 0.95,
            agent_name: "iam-analyst".into(),
            attack_techniques: vec![],
            compliance: vec![],
        },
        Finding {
            id: "F-002".into(),
            cwe_id: "CWE-284".into(),
            title: "Public network access enabled".into(),
            description: "SQL server allows 0.0.0.0/0 ingress.".into(),
            severity: Severity::High,
            resource_id: "/subscriptions/abc/resourceGroups/prod/providers/Microsoft.Sql/servers/db1".into(),
            resource_type: "Microsoft.Sql/servers".into(),
            evidence: "firewall rule AllowAll present".into(),
            remediation: None,
            confidence: 0.9,
            agent_name: "network-analyst".into(),
            attack_techniques: vec![],
            compliance: vec![],
        },
        Finding {
            id: "F-003".into(),
            cwe_id: "CWE-732".into(),
            title: "Incorrect permission assignment".into(),
            description: "Contributor granted to guest user.".into(),
            severity: Severity::Medium,
            resource_id: "/subscriptions/abc".into(),
            resource_type: "Microsoft.Authorization/roleAssignments".into(),
            evidence: "role=Contributor principalType=Guest".into(),
            remediation: Some("Downgrade to Reader".into()),
            confidence: 0.7,
            agent_name: "iam-analyst".into(),
            attack_techniques: vec![],
            compliance: vec![],
        },
    ]
}

#[test]
fn sarif_output_is_valid_and_parseable() {
    let findings = fixture();
    let sarif = to_sarif_string(&findings);

    // Must parse as JSON.
    let v: serde_json::Value =
        serde_json::from_str(&sarif).expect("SARIF output is not valid JSON");

    // Top-level SARIF 2.1.0 fields.
    assert_eq!(v["version"], "2.1.0");
    assert!(
        v["$schema"]
            .as_str()
            .unwrap()
            .contains("sarif-schema-2.1.0.json")
    );

    // Exactly one run with the correct driver.
    let runs = v["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["tool"]["driver"]["name"], "powderfinger");

    // 3 results, 3 rules (3 distinct CWEs in fixture).
    assert_eq!(runs[0]["results"].as_array().unwrap().len(), 3);
    assert_eq!(
        runs[0]["tool"]["driver"]["rules"].as_array().unwrap().len(),
        3
    );

    // Strongly-typed round-trip also succeeds.
    let typed: SarifLog = serde_json::from_str(&sarif).expect("typed round-trip failed");
    assert_eq!(typed.runs[0].results.len(), 3);
    let levels: Vec<&str> = typed.runs[0]
        .results
        .iter()
        .map(|r| r.level.as_str())
        .collect();
    assert!(levels.contains(&"error"));
    assert!(levels.contains(&"warning"));
}

#[test]
fn sarif_result_locations_are_azure_resource_ids() {
    let findings = fixture();
    let log = build_sarif_log(&findings);
    for (i, r) in log.runs[0].results.iter().enumerate() {
        let uri = &r.locations[0].physical_location.artifact_location.uri;
        assert!(
            uri.starts_with("/subscriptions/"),
            "result {i} URI should be an Azure resource ID, got {uri}"
        );
    }
}

#[test]
fn html_output_contains_all_finding_metadata() {
    let findings = fixture();
    let html = to_html(&findings);

    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.ends_with("</html>"));

    for f in &findings {
        assert!(html.contains(&f.cwe_id), "HTML missing CWE {}", f.cwe_id);
        assert!(
            html.contains(&f.resource_id),
            "HTML missing resource {}",
            f.resource_id
        );
        assert!(html.contains(&f.title), "HTML missing title {}", f.title);
    }
}
