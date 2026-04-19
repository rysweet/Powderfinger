use super::*;
use pf_types::weakness::Severity;

fn sample_finding(cwe: &str, resource_type: &str, resource_id: &str) -> Finding {
    Finding {
        id: format!("f-{cwe}"),
        cwe_id: cwe.into(),
        title: format!("{cwe} finding"),
        description: "test".into(),
        severity: Severity::High,
        resource_id: resource_id.into(),
        resource_type: resource_type.into(),
        evidence: "test evidence".into(),
        remediation: Some("Fix it".into()),
        confidence: 0.9,
        agent_name: "test".into(),
        attack_techniques: vec![],
        compliance: vec![],
    }
}

#[test]
fn test_plan_storage_public_access() {
    let f = sample_finding(
        "CWE-284",
        "Microsoft.Storage/storageAccounts",
        "/subs/1/sa1",
    );
    let plan = plan_remediation(&f).unwrap();
    assert_eq!(plan.status, RemediationStatus::Planned);
    assert!(plan.terraform_fix.is_some());
    assert!(!plan.az_cli_commands.is_empty());
    assert!(
        plan.terraform_fix
            .unwrap()
            .contains("allow_nested_items_to_be_public")
    );
}

#[test]
fn test_plan_sql_injection() {
    let f = sample_finding("CWE-89", "Microsoft.Sql/servers", "/subs/1/sql1");
    let plan = plan_remediation(&f).unwrap();
    assert!(
        plan.terraform_fix
            .unwrap()
            .contains("security_alert_policy")
    );
}

#[test]
fn test_plan_keyvault_protection() {
    let f = sample_finding("CWE-693", "Microsoft.KeyVault/vaults", "/subs/1/kv1");
    let plan = plan_remediation(&f).unwrap();
    assert!(
        plan.az_cli_commands
            .iter()
            .any(|c| c.contains("purge-protection"))
    );
}

#[test]
fn test_plan_generic_fallback() {
    let f = sample_finding("CWE-999", "Unknown/Type", "/subs/1/unknown");
    let plan = plan_remediation(&f).unwrap();
    assert!(plan.terraform_fix.is_none());
    assert!(plan.az_cli_commands[0].starts_with("# Manual:"));
}

#[test]
fn test_plan_no_remediation_text() {
    let mut f = sample_finding("CWE-999", "Unknown/Type", "/subs/1/unknown");
    f.remediation = None;
    assert!(plan_remediation(&f).is_none());
}

#[test]
fn test_finding_resolved() {
    let original = sample_finding("CWE-284", "Storage", "/sa1");
    let post_findings = vec![sample_finding("CWE-326", "Storage", "/sa1")];
    assert!(is_finding_resolved(&original, &post_findings));
}

#[test]
fn test_finding_not_resolved() {
    let original = sample_finding("CWE-284", "Storage", "/sa1");
    let post_findings = vec![sample_finding("CWE-284", "Storage", "/sa1")];
    assert!(!is_finding_resolved(&original, &post_findings));
}

#[test]
fn test_validate_batch() {
    let plans = vec![
        RemediationPlan {
            finding_id: "f1".into(),
            cwe_id: "CWE-284".into(),
            resource_id: "/sa1".into(),
            resource_type: "Storage".into(),
            description: "Fix public access".into(),
            terraform_fix: None,
            az_cli_commands: vec![],
            status: RemediationStatus::Applied,
        },
        RemediationPlan {
            finding_id: "f2".into(),
            cwe_id: "CWE-326".into(),
            resource_id: "/sa1".into(),
            resource_type: "Storage".into(),
            description: "Fix TLS".into(),
            terraform_fix: None,
            az_cli_commands: vec![],
            status: RemediationStatus::Applied,
        },
    ];
    // Only CWE-326 still present
    let post = vec![sample_finding("CWE-326", "Storage", "/sa1")];
    let results = validate_remediations(&plans, &post);
    assert_eq!(results[0], ("f1".into(), true)); // resolved
    assert_eq!(results[1], ("f2".into(), false)); // still present
}

#[test]
fn test_status_display() {
    assert_eq!(RemediationStatus::Planned.to_string(), "planned");
    assert_eq!(RemediationStatus::Verified.to_string(), "verified");
    assert_eq!(RemediationStatus::Failed.to_string(), "failed");
    assert_eq!(RemediationStatus::RolledBack.to_string(), "rolled-back");
}

#[test]
fn test_plan_webapp_https() {
    let f = sample_finding("CWE-319", "Microsoft.Web/sites", "/subs/1/web1");
    let plan = plan_remediation(&f).unwrap();
    assert!(plan.terraform_fix.unwrap().contains("https_only"));
}

#[test]
fn test_plan_nsg_inbound() {
    let f = sample_finding("CWE-284", "Microsoft.Network/nsg", "/subs/1/nsg1");
    let plan = plan_remediation(&f).unwrap();
    assert!(plan.terraform_fix.unwrap().contains("Deny"));
}

#[test]
fn test_plan_path_traversal() {
    let f = sample_finding(
        "CWE-22",
        "Microsoft.Storage/storageAccounts/blobServices",
        "/subs/1/sa1/c1",
    );
    let plan = plan_remediation(&f).unwrap();
    assert!(
        plan.terraform_fix
            .unwrap()
            .contains("container_access_type")
    );
}

#[test]
fn test_plan_xss_waf() {
    let f = sample_finding("CWE-79", "Microsoft.Web/sites", "/subs/1/web1");
    let plan = plan_remediation(&f).unwrap();
    assert!(plan.terraform_fix.unwrap().contains("OWASP"));
}

#[test]
fn test_plan_information_exposure() {
    let f = sample_finding(
        "CWE-200",
        "Microsoft.Compute/virtualMachines",
        "/subs/1/vm1",
    );
    let plan = plan_remediation(&f).unwrap();
    assert!(
        plan.terraform_fix
            .unwrap()
            .contains("azurerm_monitor_diagnostic_setting")
    );
}
