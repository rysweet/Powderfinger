use super::*;
use std::collections::HashMap;

fn make_resource(resource_type: &str, props: Vec<(&str, serde_json::Value)>) -> AzureResource {
    let mut properties = HashMap::new();
    for (k, v) in props {
        properties.insert(k.to_string(), v);
    }
    AzureResource {
        resource_id: format!("/subscriptions/sub1/resourceGroups/rg1/providers/{resource_type}"),
        resource_type: resource_type.to_string(),
        name: "test-resource".to_string(),
        resource_group: "rg1".to_string(),
        location: "eastus".to_string(),
        properties,
    }
}

#[test]
fn test_scanner_has_default_rules() {
    let scanner = StaticScanner::new();
    assert!(
        scanner.rule_count() >= 20,
        "expected at least 20 rules, got {}",
        scanner.rule_count()
    );
}

#[test]
fn test_log_retention_too_low() {
    let scanner = StaticScanner::new();
    let r = make_resource(
        "azurerm_log_analytics_workspace",
        vec![("retentionInDays", serde_json::json!(30))],
    );
    let findings = scanner.scan(&[r]);
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-532"));
}

#[test]
fn test_log_retention_ok() {
    let scanner = StaticScanner::new();
    let r = make_resource(
        "azurerm_log_analytics_workspace",
        vec![("retentionInDays", serde_json::json!(90))],
    );
    let findings = scanner.scan(&[r]);
    assert!(!findings.iter().any(|f| f.cwe_id == "CWE-532"));
}

#[test]
fn test_key_vault_soft_delete_disabled() {
    let scanner = StaticScanner::new();
    let r = make_resource(
        "azurerm_key_vault",
        vec![
            ("enableSoftDelete", serde_json::json!(false)),
            ("enablePurgeProtection", serde_json::json!(true)),
        ],
    );
    let findings = scanner.scan(&[r]);
    let kv: Vec<_> = findings.iter().filter(|f| f.cwe_id == "CWE-522").collect();
    assert_eq!(kv.len(), 1, "should flag only soft-delete");
}

#[test]
fn test_storage_public_blob_access() {
    let scanner = StaticScanner::new();
    let r = make_resource(
        "azurerm_storage_account",
        vec![
            ("allowBlobPublicAccess", serde_json::json!(true)),
            ("minimumTlsVersion", serde_json::json!("TLS1_2")),
            ("supportsHttpsTrafficOnly", serde_json::json!(true)),
        ],
    );
    let findings = scanner.scan(&[r]);
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-284"));
    assert!(!findings.iter().any(|f| f.cwe_id == "CWE-311"));
}

#[test]
fn test_role_assignment_owner_at_subscription() {
    let scanner = StaticScanner::new();
    let r = make_resource(
        "azurerm_role_assignment",
        vec![
            ("roleDefinitionName", serde_json::json!("Owner")),
            ("scope", serde_json::json!("/subscriptions/sub1")),
        ],
    );
    let findings = scanner.scan(&[r]);
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-269"));
}

#[test]
fn test_role_assignment_reader_no_finding() {
    let scanner = StaticScanner::new();
    let r = make_resource(
        "azurerm_role_assignment",
        vec![
            ("roleDefinitionName", serde_json::json!("Reader")),
            ("scope", serde_json::json!("/subscriptions/sub1")),
        ],
    );
    let findings = scanner.scan(&[r]);
    assert!(!findings.iter().any(|f| f.cwe_id == "CWE-269"));
}

#[test]
fn test_app_service_http_allowed() {
    let scanner = StaticScanner::new();
    let r = make_resource(
        "azurerm_app_service",
        vec![("httpsOnly", serde_json::json!(false))],
    );
    let findings = scanner.scan(&[r]);
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-200"));
}

#[test]
fn test_function_app_no_ip_restrictions() {
    let scanner = StaticScanner::new();
    let r = make_resource("azurerm_function_app", vec![]);
    let findings = scanner.scan(&[r]);
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-918"));
}

#[test]
fn test_hardcoded_credential_detected() {
    let scanner = StaticScanner::new();
    let r = make_resource(
        "azurerm_app_service",
        vec![
            ("httpsOnly", serde_json::json!(true)),
            ("api_key", serde_json::json!("super-secret-12345")),
        ],
    );
    let findings = scanner.scan(&[r]);
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-798"));
}

#[test]
fn test_finding_ids_are_unique() {
    let scanner = StaticScanner::new();
    let r1 = make_resource(
        "azurerm_storage_account",
        vec![
            ("allowBlobPublicAccess", serde_json::json!(true)),
            ("minimumTlsVersion", serde_json::json!("TLS1_0")),
        ],
    );
    let r2 = make_resource(
        "azurerm_storage_account",
        vec![
            ("allowBlobPublicAccess", serde_json::json!(true)),
            ("minimumTlsVersion", serde_json::json!("TLS1_0")),
        ],
    );
    let findings = scanner.scan(&[r1, r2]);
    let ids: Vec<_> = findings.iter().map(|f| &f.id).collect();
    let unique: std::collections::HashSet<_> = ids.iter().collect();
    assert_eq!(ids.len(), unique.len(), "finding IDs must be unique");
}

#[test]
fn test_empty_resources_no_findings() {
    let scanner = StaticScanner::new();
    let findings = scanner.scan(&[]);
    assert!(findings.is_empty());
}

#[test]
fn test_storage_tls_too_low() {
    let scanner = StaticScanner::new();
    let r = make_resource(
        "azurerm_storage_account",
        vec![
            ("allowBlobPublicAccess", serde_json::json!(false)),
            ("minimumTlsVersion", serde_json::json!("TLS1_0")),
        ],
    );
    let findings = scanner.scan(&[r]);
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-311"));
}

#[test]
fn test_storage_tls_1_2_ok() {
    let scanner = StaticScanner::new();
    let r = make_resource(
        "azurerm_storage_account",
        vec![
            ("allowBlobPublicAccess", serde_json::json!(false)),
            ("minimumTlsVersion", serde_json::json!("TLS1_2")),
            ("supportsHttpsTrafficOnly", serde_json::json!(true)),
        ],
    );
    let findings = scanner.scan(&[r]);
    assert!(!findings.iter().any(|f| f.cwe_id == "CWE-311"));
}
