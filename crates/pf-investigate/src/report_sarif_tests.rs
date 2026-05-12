use super::*;
use pf_agent::context::Finding;
use pf_types::weakness::Severity;
use pf_workflow::{WorkflowPattern, WorkflowStatus};

fn make_summary() -> InvestigationSummary {
    InvestigationSummary {
        tenant_id: "t1".into(),
        pattern: WorkflowPattern::Pipeline,
        resources_scanned: 100,
        findings_count: 5,
        critical_count: 2,
        high_count: 2,
        medium_count: 1,
        low_count: 0,
        total_cost_usd: 0.0,
        duration_ms: 500,
        agentic_success_rate: None,
    }
}

fn make_findings() -> Vec<Finding> {
    vec![
        Finding {
            id: "f1".into(),
            cwe_id: "CWE-284".into(),
            title: "Public blob access".into(),
            description: "desc".into(),
            severity: Severity::Critical,
            resource_id: "/subscriptions/sub1/resourceGroups/rg1/providers/Storage/sa1".into(),
            resource_type: "Microsoft.Storage/storageAccounts".into(),
            evidence: "allowBlobPublicAccess is true".into(),
            remediation: Some("Disable public blob access".into()),
            confidence: 0.9,
            agent_name: "static-scanner".into(),
            attack_techniques: vec![],
            compliance: vec![],
        },
        Finding {
            id: "f2".into(),
            cwe_id: "CWE-522".into(),
            title: "KV purge protection".into(),
            description: "desc".into(),
            severity: Severity::High,
            resource_id: "/subscriptions/sub1/resourceGroups/rg1/providers/KeyVault/kv1".into(),
            resource_type: "Microsoft.KeyVault/vaults".into(),
            evidence: "enablePurgeProtection not set".into(),
            remediation: Some("Enable purge protection".into()),
            confidence: 0.85,
            agent_name: "static-scanner".into(),
            attack_techniques: vec![],
            compliance: vec![],
        },
    ]
}

fn make_result(findings: Vec<Finding>) -> WorkflowResult {
    WorkflowResult {
        workflow_id: "wf1".into(),
        pattern: WorkflowPattern::Pipeline,
        agent_results: vec![],
        merged_findings: findings,
        total_cost_usd: 0.0,
        total_tokens: 0,
        duration_ms: 500,
        status: WorkflowStatus::Complete,
    }
}

fn make_attack_findings() -> Vec<Finding> {
    use pf_types::attack::AttackTechnique;
    vec![
        Finding {
            id: "atk1".into(),
            cwe_id: "CWE-89".into(),
            title: "SQL Injection".into(),
            description: "SQL injection via user input".into(),
            severity: Severity::Critical,
            resource_id: "/subscriptions/sub1/resourceGroups/rg1/providers/Sql/db1".into(),
            resource_type: "Microsoft.Sql/servers".into(),
            evidence: "unsanitized input".into(),
            remediation: Some("Use parameterized queries".into()),
            confidence: 0.95,
            agent_name: "test-agent".into(),
            attack_techniques: vec![AttackTechnique::new("T1190", vec!["Initial Access".into()])],
            compliance: vec![],
        },
        Finding {
            id: "atk2".into(),
            cwe_id: "CWE-798".into(),
            title: "Hard-coded credentials".into(),
            description: "Credentials embedded in source".into(),
            severity: Severity::Critical,
            resource_id: "/subscriptions/sub1/resourceGroups/rg1/providers/KeyVault/kv1".into(),
            resource_type: "Microsoft.KeyVault/vaults".into(),
            evidence: "password in config".into(),
            remediation: Some("Use Key Vault references".into()),
            confidence: 0.9,
            agent_name: "test-agent".into(),
            attack_techniques: vec![
                AttackTechnique::new("T1078", vec!["Credential Access".into()]),
                AttackTechnique::new("T1552", vec!["Credential Access".into()]),
            ],
            compliance: vec![],
        },
    ]
}

#[test]
fn test_report_to_sarif_attack_has_tactics() {
    let findings = make_attack_findings();
    let result = make_result(findings);
    let report = generate_report(&make_summary(), &result);
    let sarif = report_to_sarif(&report);
    let parsed: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    let results = parsed["runs"][0]["results"].as_array().unwrap();

    for r in results {
        let attack = &r["properties"]["attack"];
        assert!(
            attack["tactics"].is_array(),
            "tactics must be present for {}",
            r["ruleId"]
        );
        assert!(
            !attack["tactics"].as_array().unwrap().is_empty(),
            "tactics must not be empty for {}",
            r["ruleId"]
        );
    }
}

// ---------------------------------------------------------------------------
// Compliance mappings (CIS Azure, NIST 800-53) flow through report_to_sarif()
// ---------------------------------------------------------------------------

fn make_compliance_findings() -> Vec<Finding> {
    let mut findings = vec![
        Finding {
            id: "cmp1".into(),
            cwe_id: "CWE-89".into(),
            title: "SQL Injection".into(),
            description: "SQL injection finding".into(),
            severity: Severity::Critical,
            resource_id: "/subscriptions/sub1/resourceGroups/rg1/providers/Sql/db1".into(),
            resource_type: "Microsoft.Sql/servers".into(),
            evidence: "unsanitized input".into(),
            remediation: Some("Parameterize queries".into()),
            confidence: 0.9,
            agent_name: "test-agent".into(),
            attack_techniques: vec![],
            compliance: vec![],
        },
        Finding {
            id: "cmp2".into(),
            cwe_id: "CWE-798".into(),
            title: "Hard-coded credentials".into(),
            description: "Credentials in source".into(),
            severity: Severity::Critical,
            resource_id: "/subscriptions/sub1/resourceGroups/rg1/providers/KeyVault/kv1".into(),
            resource_type: "Microsoft.KeyVault/vaults".into(),
            evidence: "password literal".into(),
            remediation: Some("Use Key Vault".into()),
            confidence: 0.9,
            agent_name: "test-agent".into(),
            attack_techniques: vec![],
            compliance: vec![],
        },
    ];
    for f in &mut findings {
        f.enrich_compliance();
    }
    findings
}

#[test]
fn test_report_to_sarif_includes_compliance_in_result_properties() {
    let findings = make_compliance_findings();
    let result = make_result(findings);
    let report = generate_report(&make_summary(), &result);
    let sarif = report_to_sarif(&report);
    let parsed: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    let results = parsed["runs"][0]["results"].as_array().unwrap();

    let cwe89 = results.iter().find(|r| r["ruleId"] == "CWE-89").unwrap();
    let compliance = &cwe89["properties"]["compliance"];
    assert!(
        compliance.is_array(),
        "compliance array must be present in result properties"
    );
    assert!(
        !compliance.as_array().unwrap().is_empty(),
        "CWE-89 should have compliance controls"
    );
}

#[test]
fn test_report_to_sarif_rule_tags_carry_nist_controls() {
    let findings = make_compliance_findings();
    let result = make_result(findings);
    let report = generate_report(&make_summary(), &result);
    let sarif = report_to_sarif(&report);
    let parsed: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    let rules = parsed["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();

    let cwe89_rule = rules.iter().find(|r| r["id"] == "CWE-89").unwrap();
    let tags: Vec<&str> = cwe89_rule["properties"]["tags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    assert!(
        tags.iter().any(|t| t.starts_with("nist:")),
        "CWE-89 rule tags must include NIST 800-53 controls via report_to_sarif, got: {tags:?}"
    );
}

#[test]
fn test_report_to_sarif_rule_tags_carry_cis_azure_controls() {
    let findings = make_compliance_findings();
    let result = make_result(findings);
    let report = generate_report(&make_summary(), &result);
    let sarif = report_to_sarif(&report);
    let parsed: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    let rules = parsed["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();

    let cwe798_rule = rules.iter().find(|r| r["id"] == "CWE-798").unwrap();
    let tags: Vec<&str> = cwe798_rule["properties"]["tags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    assert!(
        tags.iter().any(|t| t.starts_with("cis-azure:")),
        "CWE-798 rule tags must include CIS Azure controls via report_to_sarif, got: {tags:?}"
    );
}

// ---------------------------------------------------------------------------
// SARIF rule-level metadata enrichment via report_to_sarif()
// ---------------------------------------------------------------------------

#[test]
fn test_report_to_sarif_rule_has_name_and_full_description() {
    let findings = make_findings();
    let result = make_result(findings);
    let report = generate_report(&make_summary(), &result);
    let sarif = report_to_sarif(&report);
    let parsed: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    let rules = parsed["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();

    for rule in rules {
        let name = rule["name"].as_str().expect("rule.name must be a string");
        assert!(
            !name.is_empty(),
            "rule.name must not be empty for {}",
            rule["id"]
        );
        assert!(
            rule["fullDescription"].is_object(),
            "rule.fullDescription must be present for {}",
            rule["id"]
        );
        assert!(
            !rule["fullDescription"]["text"].as_str().unwrap().is_empty(),
            "rule.fullDescription.text must not be empty for {}",
            rule["id"]
        );
    }
}

#[test]
fn test_report_to_sarif_rule_has_default_configuration() {
    let findings = make_findings();
    let result = make_result(findings);
    let report = generate_report(&make_summary(), &result);
    let sarif = report_to_sarif(&report);
    let parsed: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    let rules = parsed["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();

    for rule in rules {
        let config = &rule["defaultConfiguration"];
        assert!(
            config.is_object(),
            "defaultConfiguration must be present for {}",
            rule["id"]
        );
        let level = config["level"]
            .as_str()
            .expect("defaultConfiguration.level must be string");
        assert!(
            ["error", "warning", "note"].contains(&level),
            "defaultConfiguration.level must be error/warning/note, got {level}"
        );
    }
}

#[test]
fn test_report_to_sarif_result_has_properties() {
    let findings = make_findings();
    let result = make_result(findings);
    let report = generate_report(&make_summary(), &result);
    let sarif = report_to_sarif(&report);
    let parsed: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    let results = parsed["runs"][0]["results"].as_array().unwrap();

    for r in results {
        let props = &r["properties"];
        assert!(
            props.is_object(),
            "result.properties must be present for {}",
            r["ruleId"]
        );
        assert!(
            props["severity"].is_string(),
            "result.properties.severity must be present for {}",
            r["ruleId"]
        );
        assert!(
            props["remediation"].is_string(),
            "result.properties.remediation must be present for {}",
            r["ruleId"]
        );
    }
}
