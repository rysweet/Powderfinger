use super::*;
use crate::InvestigationConfig;
use helpers::{count_severity, findings_to_agent_result, sample_resources};
use pf_agent::result::AgentStatus;

#[tokio::test]
async fn test_run_investigation_no_agents_dir() {
    let config = InvestigationConfig {
        tenant_id: "test-tenant".into(),
        subscription_filter: None,
        resource_group_filter: None,
        pattern: pf_workflow::WorkflowPattern::Pipeline,
        agents_dir: "/nonexistent/agents".into(),
        max_depth: 1,
        azure_config_dir: None,
        message_bus: None,
        demo_mode: false,
    };
    let result = run_investigation(&config).await;
    assert!(result.is_err());
}

#[test]
fn test_sample_resources_returns_six() {
    let resources = sample_resources();
    assert_eq!(resources.len(), 6);
    // Each resource must have a non-empty id, type, and name
    for r in &resources {
        assert!(!r.resource_id.is_empty());
        assert!(!r.resource_type.is_empty());
        assert!(!r.name.is_empty());
    }
}

#[test]
fn test_sample_resources_have_properties() {
    let resources = sample_resources();
    for r in &resources {
        assert!(
            !r.properties.is_empty(),
            "Resource {} should have properties for scanner rules",
            r.name
        );
    }
}

#[test]
fn test_sample_resources_cover_key_types() {
    let resources = sample_resources();
    let types: Vec<&str> = resources.iter().map(|r| r.resource_type.as_str()).collect();
    assert!(types.contains(&"Microsoft.Storage/storageAccounts"));
    assert!(types.contains(&"Microsoft.Sql/servers"));
    assert!(types.contains(&"Microsoft.KeyVault/vaults"));
    assert!(types.contains(&"Microsoft.Network/networkSecurityGroups"));
}

#[tokio::test]
async fn test_check_az_auth_returns_bool() {
    // In CI / most test environments az is not authenticated, so expect false.
    // The important thing is it doesn't panic or hang.
    let result = check_az_auth(None).await;
    // result is a bool — either true or false is acceptable
    let _ = result;
}

#[test]
fn test_findings_to_agent_result_empty() {
    let result = findings_to_agent_result("test-agent", &[]);
    assert_eq!(result.agent_name, "test-agent");
    assert!(result.findings.is_empty());
    assert_eq!(result.confidence, 0.0);
    assert_eq!(result.status, AgentStatus::Success);
}

#[test]
fn test_findings_to_agent_result_maps_fields() {
    use pf_agent::context::Finding;
    let findings = vec![Finding {
        id: "f1".into(),
        cwe_id: "CWE-311".into(),
        title: "Missing encryption".into(),
        description: "Storage not encrypted".into(),
        severity: Severity::High,
        resource_id: "/sub/rg/storage".into(),
        resource_type: "Microsoft.Storage/storageAccounts".into(),
        evidence: "httpsOnly=false".into(),
        remediation: Some("Enable HTTPS".into()),
        confidence: 0.85,
        agent_name: "scanner".into(),
        attack_techniques: vec![],
        compliance: vec![],
    }];

    let result = findings_to_agent_result("scanner", &findings);
    assert_eq!(result.findings.len(), 1);
    assert_eq!(result.findings[0].cwe_id, "CWE-311");
    assert_eq!(result.findings[0].severity, Severity::High);
    assert!((result.confidence - 0.85).abs() < f64::EPSILON);
}

#[test]
fn test_count_severity() {
    use pf_agent::context::Finding;
    let findings = vec![
        Finding {
            id: "1".into(),
            cwe_id: "CWE-1".into(),
            title: "t".into(),
            description: "d".into(),
            severity: Severity::Critical,
            resource_id: "r".into(),
            resource_type: "t".into(),
            evidence: "e".into(),
            remediation: None,
            confidence: 0.9,
            agent_name: "a".into(),
            attack_techniques: vec![],
            compliance: vec![],
        },
        Finding {
            id: "2".into(),
            cwe_id: "CWE-2".into(),
            title: "t".into(),
            description: "d".into(),
            severity: Severity::Critical,
            resource_id: "r".into(),
            resource_type: "t".into(),
            evidence: "e".into(),
            remediation: None,
            confidence: 0.8,
            agent_name: "a".into(),
            attack_techniques: vec![],
            compliance: vec![],
        },
        Finding {
            id: "3".into(),
            cwe_id: "CWE-3".into(),
            title: "t".into(),
            description: "d".into(),
            severity: Severity::Low,
            resource_id: "r".into(),
            resource_type: "t".into(),
            evidence: "e".into(),
            remediation: None,
            confidence: 0.5,
            agent_name: "a".into(),
            attack_techniques: vec![],
            compliance: vec![],
        },
    ];
    assert_eq!(count_severity(&findings, Severity::Critical), 2);
    assert_eq!(count_severity(&findings, Severity::Low), 1);
    assert_eq!(count_severity(&findings, Severity::High), 0);
}

#[tokio::test]
async fn test_enumerate_all_subscriptions_no_az() {
    // When az CLI is not available, should return empty vec without panicking.
    let result = enumerate_all_subscriptions(Some("/nonexistent/config/dir")).await;
    assert!(result.is_empty());
}

#[tokio::test]
async fn test_resolve_subscriptions_uses_filter() {
    let config = InvestigationConfig {
        tenant_id: "t".into(),
        subscription_filter: Some(vec!["sub-1".into(), "sub-2".into()]),
        resource_group_filter: None,
        pattern: pf_workflow::WorkflowPattern::Pipeline,
        agents_dir: "agents".into(),
        max_depth: 1,
        azure_config_dir: None,
        message_bus: None,
        demo_mode: false,
    };
    let subs = resolve_subscriptions(&config, None).await;
    assert_eq!(subs, vec!["sub-1", "sub-2"]);
}

#[test]
fn test_publish_agent_results_to_bus() {
    use pf_agent::result::{AgentFinding, AgentResult};
    use pf_workflow::bus::MessageBus;

    let bus = MessageBus::new();
    let results = vec![AgentResult {
        agent_name: "test-agent".into(),
        model: "test".into(),
        status: AgentStatus::Success,
        findings: vec![AgentFinding {
            cwe_id: "CWE-89".into(),
            title: "SQL injection".into(),
            description: "test".into(),
            severity: pf_types::weakness::Severity::High,
            resource_id: "r1".into(),
            resource_type: "vm".into(),
            evidence: "e".into(),
            remediation: None,
            confidence: 0.9,
        }],
        confidence: 0.9,
        prompt_tokens: 0,
        completion_tokens: 0,
        cost_usd: 0.0,
        duration_ms: 100,
        reasoning: None,
    }];
    helpers::publish_agent_results(&Some(bus.clone()), &results, "test-phase");
    assert_eq!(bus.message_count(), 2); // 1 finding + 1 complete
    assert_eq!(bus.findings().len(), 1);
    assert_eq!(bus.findings()[0].cwe_id, "CWE-89");
}
