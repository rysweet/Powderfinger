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
