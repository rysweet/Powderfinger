//! Scanner rules for Cosmos DB security configurations.
//!
//! Covers CWEs related to network exposure, key management, RBAC,
//! diagnostics, cross-region writes, consistency, and backup policy.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Cosmos DB security rules.
pub fn cosmosdb_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-668",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let public = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Enabled");
                let has_ip_rules = r
                    .properties
                    .get("ipRules")
                    .and_then(|v| v.as_array())
                    .map(|arr| !arr.is_empty())
                    .unwrap_or(false);
                if public == "Disabled" || has_ip_rules {
                    None
                } else {
                    Some("Public network access enabled without IP restrictions".into())
                }
            })),
            severity: Severity::High,
            title: "Cosmos DB publicly accessible without IP restrictions",
            description: "Public network access without IP rules exposes \
                          the account to any internet source.",
            remediation: Some("Set publicNetworkAccess to Disabled or configure ipRules."),
        },
        ScanRule {
            cwe_id: "CWE-321",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let kv_uri = r
                    .properties
                    .get("keyVaultKeyUri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if kv_uri.is_empty() {
                    Some("No Key Vault key reference — account keys not rotated via KV".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "Cosmos DB keys not managed by Key Vault",
            description: "Without a Key Vault reference, account keys must be \
                          rotated manually, increasing exposure risk.",
            remediation: Some("Configure a customer-managed key with keyVaultKeyUri."),
        },
        ScanRule {
            cwe_id: "CWE-732",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let disabled = r
                    .properties
                    .get("disableLocalAuth")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if disabled {
                    None
                } else {
                    Some("RBAC not enforced — master key authentication still enabled".into())
                }
            })),
            severity: Severity::High,
            title: "Cosmos DB using master key authentication",
            description: "Master keys grant full access and cannot be scoped \
                          or audited per-principal like RBAC roles.",
            remediation: Some("Set disableLocalAuth to true and use RBAC data plane roles."),
        },
        ScanRule {
            cwe_id: "CWE-215",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let diag = r.properties.get("diagnosticSettings");
                match diag {
                    Some(v) if v.is_array() && !v.as_array().unwrap().is_empty() => None,
                    Some(_) => None,
                    None => Some("Diagnostic settings not configured".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Cosmos DB diagnostics not configured",
            description: "Without diagnostic settings, query metrics and \
                          control-plane operations are not captured.",
            remediation: Some(
                "Configure diagnostic settings to send logs to Log Analytics or Storage.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-669",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let multi_write = r
                    .properties
                    .get("enableMultipleWriteLocations")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let public = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Enabled");
                let has_vnet = r
                    .properties
                    .get("virtualNetworkRules")
                    .and_then(|v| v.as_array())
                    .map(|arr| !arr.is_empty())
                    .unwrap_or(false);
                if multi_write && public != "Disabled" && !has_vnet {
                    Some("Multi-region writes enabled without network restrictions".into())
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "Cosmos DB cross-region writes without network controls",
            description: "Multi-region writes with public access allow data \
                          modification from any region without network isolation.",
            remediation: Some(
                "Add virtualNetworkRules or disable public access when using multi-region writes.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-330",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let level = r
                    .properties
                    .get("defaultConsistencyLevel")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if level == "Eventual" {
                    Some("Consistency level is Eventual — weakest guarantee".into())
                } else {
                    None
                }
            })),
            severity: Severity::Low,
            title: "Cosmos DB uses Eventual consistency",
            description: "Eventual consistency may return stale reads, which \
                          is unsuitable for security-sensitive data.",
            remediation: Some(
                "Use Session or stronger consistency for security-sensitive workloads.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-754",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let backup_type = r
                    .properties
                    .get("backupPolicy")
                    .and_then(|v| v.get("type"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if backup_type == "Continuous" {
                    None
                } else {
                    Some(format!("Backup policy is '{backup_type}' — not Continuous"))
                }
            })),
            severity: Severity::Medium,
            title: "Cosmos DB continuous backup not configured",
            description: "Without continuous backup, point-in-time restore is \
                          limited to periodic snapshots with potential data loss.",
            remediation: Some("Set backupPolicy.type to Continuous for point-in-time restore."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cosmosdb_rule_count() {
        let rules = cosmosdb_rules();
        assert!(
            rules.len() >= 7,
            "expected 7+ Cosmos DB rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_cosmosdb_rules_have_remediation() {
        for rule in &cosmosdb_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_cosmosdb_unique_cwes() {
        let rules = cosmosdb_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 7,
            "expected 7+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
