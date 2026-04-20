use super::*;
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
        Finding {
            id: "f3".into(),
            cwe_id: "CWE-284".into(),
            title: "Public blob access".into(),
            description: "desc".into(),
            severity: Severity::Critical,
            resource_id: "/subscriptions/sub1/resourceGroups/rg2/providers/Storage/sa2".into(),
            resource_type: "Microsoft.Storage/storageAccounts".into(),
            evidence: "allowBlobPublicAccess is true".into(),
            remediation: Some("Disable public blob access".into()),
            confidence: 0.9,
            agent_name: "static-scanner".into(),
            attack_techniques: vec![],
            compliance: vec![],
        },
        Finding {
            id: "f4".into(),
            cwe_id: "CWE-532".into(),
            title: "Low retention".into(),
            description: "desc".into(),
            severity: Severity::Medium,
            resource_id: "/subscriptions/sub1/resourceGroups/rg2/providers/Insights/ws1".into(),
            resource_type: "Microsoft.OperationalInsights/workspaces".into(),
            evidence: "retentionInDays is 30".into(),
            remediation: Some("Increase retention to 90 days".into()),
            confidence: 0.85,
            agent_name: "static-scanner".into(),
            attack_techniques: vec![],
            compliance: vec![],
        },
        Finding {
            id: "f5".into(),
            cwe_id: "CWE-200".into(),
            title: "Static public IP".into(),
            description: "desc".into(),
            severity: Severity::Low,
            resource_id: "/subscriptions/sub1/resourceGroups/rg1/providers/Network/pip1".into(),
            resource_type: "Microsoft.Network/publicIPAddresses".into(),
            evidence: "Static IP".into(),
            remediation: Some("Review NSG rules".into()),
            confidence: 0.7,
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

#[test]
fn test_generate_empty_report() {
    let summary = make_summary();
    let result = make_result(vec![]);
    let report = generate_report(&summary, &result);
    assert!(report.findings.is_empty());
    assert!(report.by_cwe.is_empty());
    assert!(report.by_resource_group.is_empty());
    let json = report_to_json(&report);
    assert!(json.contains("t1"));
}

#[test]
fn test_severity_breakdown() {
    let findings = make_findings();
    let result = make_result(findings);
    let report = generate_report(&make_summary(), &result);
    assert_eq!(report.by_severity.critical.len(), 2);
    assert_eq!(report.by_severity.high.len(), 1);
    assert_eq!(report.by_severity.medium.len(), 1);
    assert_eq!(report.by_severity.low.len(), 1);
}

#[test]
fn test_cwe_groups() {
    let findings = make_findings();
    let result = make_result(findings);
    let report = generate_report(&make_summary(), &result);
    assert_eq!(report.by_cwe.len(), 4); // CWE-284, CWE-522, CWE-532, CWE-200
    assert_eq!(report.by_cwe[0].count, 2); // CWE-284 has 2 findings (sorted by count)
    assert_eq!(report.by_cwe[0].cwe_id, "CWE-284");
}

#[test]
fn test_resource_group_summaries() {
    let findings = make_findings();
    let result = make_result(findings);
    let report = generate_report(&make_summary(), &result);
    assert_eq!(report.by_resource_group.len(), 2); // rg1 and rg2
    let total: usize = report
        .by_resource_group
        .iter()
        .map(|r| r.finding_count)
        .sum();
    assert_eq!(total, 5);
}

#[test]
fn test_extract_resource_group() {
    assert_eq!(
        extract_resource_group("/subscriptions/sub1/resourceGroups/MyRG/providers/x"),
        "MyRG"
    );
    assert_eq!(extract_resource_group("/no/rg/here"), "unknown");
}

#[test]
fn test_sarif_output() {
    let findings = make_findings();
    let result = make_result(findings);
    let report = generate_report(&make_summary(), &result);
    let sarif = report_to_sarif(&report);
    assert!(sarif.contains("\"version\": \"2.1.0\""));
    assert!(sarif.contains("powderfinger"));
    assert!(sarif.contains("CWE-284"));
    assert!(sarif.contains("\"level\": \"error\""));
    assert!(sarif.contains("\"level\": \"warning\""));
    assert!(sarif.contains("\"level\": \"note\""));
    // Verify canonical fields are present
    let parsed: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    let rule = &parsed["runs"][0]["tool"]["driver"]["rules"][0];
    assert!(rule["name"].is_string(), "rule.name must be present");
    assert!(
        rule["fullDescription"].is_object(),
        "rule.fullDescription must be present"
    );
    assert!(
        rule["defaultConfiguration"].is_object(),
        "rule.defaultConfiguration must be present"
    );
}

#[test]
fn test_sarif_rules_match_cwe_groups() {
    let findings = make_findings();
    let result = make_result(findings);
    let report = generate_report(&make_summary(), &result);
    let sarif = report_to_sarif(&report);
    let parsed: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    let rules = parsed["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    assert_eq!(rules.len(), report.by_cwe.len());
}

#[test]
fn test_remediation_plan_priority() {
    let findings = make_findings();
    let result = make_result(findings);
    let report = generate_report(&make_summary(), &result);
    assert_eq!(report.remediation_plan.len(), 5);
    assert_eq!(report.remediation_plan[0].priority, 1);
    assert_eq!(report.remediation_plan[4].priority, 5);
}

#[test]
fn test_report_json_roundtrip() {
    let findings = make_findings();
    let result = make_result(findings);
    let report = generate_report(&make_summary(), &result);
    let json = report_to_json(&report);
    let parsed: InvestigationReport = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.findings.len(), 5);
    assert_eq!(parsed.by_cwe.len(), 4);
}

// ---------------------------------------------------------------------------
// Delegation equivalence: report_to_sarif() ≡ to_sarif_string() on same findings
// ---------------------------------------------------------------------------

#[test]
fn test_report_to_sarif_delegates_to_canonical_to_sarif_string() {
    let findings = make_findings();
    let result = make_result(findings.clone());
    let report = generate_report(&make_summary(), &result);
    let via_report = report_to_sarif(&report);
    let via_canonical = crate::report_formats::to_sarif_string(&findings);
    assert_eq!(
        via_report, via_canonical,
        "report_to_sarif must delegate to to_sarif_string"
    );
}

// ---------------------------------------------------------------------------
// ATT&CK techniques flow through report_to_sarif() delegation path
// ---------------------------------------------------------------------------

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
fn test_report_to_sarif_includes_attack_techniques() {
    let findings = make_attack_findings();
    let result = make_result(findings);
    let report = generate_report(&make_summary(), &result);
    let sarif = report_to_sarif(&report);
    let parsed: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    let results = parsed["runs"][0]["results"].as_array().unwrap();

    let cwe89 = results.iter().find(|r| r["ruleId"] == "CWE-89").unwrap();
    let attack = &cwe89["properties"]["attack"];
    assert!(
        attack.is_object(),
        "CWE-89 result must have attack properties via report_to_sarif"
    );
    let techs: Vec<&str> = attack["techniques"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        techs.contains(&"T1190"),
        "T1190 technique must flow through delegation"
    );

    let cwe798 = results.iter().find(|r| r["ruleId"] == "CWE-798").unwrap();
    let attack798 = &cwe798["properties"]["attack"];
    let techs798: Vec<&str> = attack798["techniques"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        techs798.contains(&"T1078"),
        "T1078 must flow through delegation"
    );
    assert!(
        techs798.contains(&"T1552"),
        "T1552 must flow through delegation"
    );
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
