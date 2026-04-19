use super::*;
use chrono::Utc;

fn make_activity(op: &str, caller: &str, props: serde_json::Value) -> LogEntry {
    LogEntry::Activity(ActivityLogEntry {
        timestamp: Utc::now(),
        operation_name: op.into(),
        resource_id: "/sub/rg/res".into(),
        caller: caller.into(),
        status: "Succeeded".into(),
        subscription_id: "sub-1".into(),
        correlation_id: None,
        properties: props,
    })
}

#[test]
fn test_kv_enumeration() {
    let logs: Vec<LogEntry> = (0..12)
        .map(|i| {
            LogEntry::Activity(ActivityLogEntry {
                timestamp: Utc::now() - Duration::minutes(i % 3),
                operation_name: "Microsoft.KeyVault/vaults/secrets/read".into(),
                resource_id: format!("/sub/rg/kv/secrets/s{i}"),
                caller: "attacker@co.com".into(),
                status: "Succeeded".into(),
                subscription_id: "sub-1".into(),
                correlation_id: None,
                properties: serde_json::Value::Null,
            })
        })
        .collect();
    assert_eq!(KvSecretEnumeration::default().evaluate(&logs).len(), 1);
}

#[test]
fn test_kv_access_policy() {
    let log = make_activity(
        "Microsoft.KeyVault/vaults/accessPolicies/write",
        "admin@co.com",
        serde_json::Value::Null,
    );
    assert_eq!(KvAccessPolicyChange.evaluate(&[log]).len(), 1);
}

#[test]
fn test_kv_purge_protection() {
    let log = make_activity(
        "Microsoft.KeyVault/vaults/write",
        "admin@co.com",
        serde_json::json!({"enablePurgeProtection": false}),
    );
    assert_eq!(KvPurgeProtectionDisable.evaluate(&[log]).len(), 1);
}

#[test]
fn test_storage_public_access() {
    let log = make_activity(
        "Microsoft.Storage/storageAccounts/write",
        "dev@co.com",
        serde_json::json!({"allowBlobPublicAccess": true}),
    );
    assert_eq!(StoragePublicAccess.evaluate(&[log]).len(), 1);
}

#[test]
fn test_sas_burst() {
    let logs: Vec<LogEntry> = (0..12)
        .map(|i| {
            LogEntry::Activity(ActivityLogEntry {
                timestamp: Utc::now() - Duration::minutes(i % 3),
                operation_name: "Microsoft.Storage/storageAccounts/listServiceSas/action".into(),
                resource_id: "/sub/rg/sa".into(),
                caller: "dev@co.com".into(),
                status: "Succeeded".into(),
                subscription_id: "sub-1".into(),
                correlation_id: None,
                properties: serde_json::Value::Null,
            })
        })
        .collect();
    assert_eq!(SasTokenBurst::default().evaluate(&logs).len(), 1);
}

#[test]
fn test_storage_firewall_disabled() {
    let log = make_activity(
        "Microsoft.Storage/storageAccounts/write",
        "dev@co.com",
        serde_json::json!({"networkRuleSet": {"defaultAction": "Allow"}}),
    );
    assert_eq!(StorageFirewallDisabled.evaluate(&[log]).len(), 1);
}
