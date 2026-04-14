//! Scanner rules for Azure Cosmos DB security misconfigurations.
//!
//! Covers CWEs related to access control, encryption, network exposure,
//! and data protection for Cosmos DB accounts and databases.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Cosmos DB security rules.
pub fn cosmos_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-321",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let key_based = r
                    .properties
                    .get("disableKeyBasedMetadataWriteAccess")
                    .and_then(|v| v.as_bool());
                match key_based {
                    Some(true) => None,
                    _ => {
                        Some("Key-based metadata write access enabled — hardcoded key risk".into())
                    }
                }
            })),
            severity: Severity::High,
            title: "Cosmos DB key-based metadata write access enabled",
            description: "When key-based metadata write is allowed, anyone with \
                          the account key can modify database schema.",
            remediation: Some("Set disableKeyBasedMetadataWriteAccess to true."),
        },
        ScanRule {
            cwe_id: "CWE-311",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let tls = r
                    .properties
                    .get("minimalTlsVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if tls == "Tls12" || tls == "1.2" {
                    None
                } else {
                    Some(format!("Cosmos DB TLS version is '{tls}', expected Tls12"))
                }
            })),
            severity: Severity::High,
            title: "Cosmos DB allows weak TLS versions",
            description: "TLS versions below 1.2 expose data in transit to \
                          known cryptographic weaknesses.",
            remediation: Some("Set minimalTlsVersion to Tls12."),
        },
        ScanRule {
            cwe_id: "CWE-732",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let cors = r.properties.get("cors").and_then(|v| v.as_array());
                if let Some(rules) = cors {
                    for rule in rules {
                        let origin = rule
                            .get("allowedOrigins")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if origin == "*" {
                            return Some("Cosmos DB CORS allows all origins".into());
                        }
                    }
                }
                None
            })),
            severity: Severity::Medium,
            title: "Cosmos DB CORS allows all origins",
            description: "Wildcard CORS on Cosmos DB allows any domain to \
                          directly query the database from browsers.",
            remediation: Some("Restrict CORS allowedOrigins to specific trusted domains."),
        },
        ScanRule {
            cwe_id: "CWE-259",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let local_auth = r
                    .properties
                    .get("disableLocalAuth")
                    .and_then(|v| v.as_bool());
                match local_auth {
                    Some(true) => None,
                    _ => Some("Local auth (primary/secondary keys) not disabled".into()),
                }
            })),
            severity: Severity::High,
            title: "Cosmos DB local authentication enabled",
            description: "Local key-based authentication uses hardcoded passwords; \
                          Azure AD RBAC is the preferred mechanism.",
            remediation: Some("Set disableLocalAuth to true; use Azure AD RBAC."),
        },
        ScanRule {
            cwe_id: "CWE-778",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let diag = r
                    .properties
                    .get("diagnosticLogsEnabled")
                    .and_then(|v| v.as_bool());
                match diag {
                    Some(true) => None,
                    _ => Some("Cosmos DB diagnostic logging not enabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Cosmos DB diagnostic logging disabled",
            description: "Without diagnostic logs, suspicious queries and access \
                          patterns cannot be detected or investigated.",
            remediation: Some("Enable diagnostic settings for the Cosmos DB account."),
        },
        ScanRule {
            cwe_id: "CWE-1220",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let consistency = r
                    .properties
                    .get("defaultConsistencyLevel")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if consistency == "Eventual" {
                    Some("Eventual consistency may expose stale data in reads".into())
                } else {
                    None
                }
            })),
            severity: Severity::Low,
            title: "Cosmos DB uses eventual consistency",
            description: "Eventual consistency may return stale data, which \
                          can be exploited when access control depends on read consistency.",
            remediation: Some("Use Session or stronger consistency for security-sensitive data."),
        },
        ScanRule {
            cwe_id: "CWE-310",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let cmk = r.properties.get("keyVaultKeyUri").and_then(|v| v.as_str());
                match cmk {
                    Some(uri) if !uri.is_empty() => None,
                    _ => Some("Cosmos DB not using customer-managed encryption keys".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Cosmos DB without customer-managed keys",
            description: "Without customer-managed keys, Microsoft controls the \
                          encryption keys for data at rest.",
            remediation: Some("Configure encryption with customer-managed Key Vault keys."),
        },
        ScanRule {
            cwe_id: "CWE-770",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let total_limit = r
                    .properties
                    .get("totalThroughputLimit")
                    .and_then(|v| v.as_f64());
                match total_limit {
                    Some(v) if v > 0.0 => None,
                    _ => Some("No total throughput limit — resource exhaustion risk".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Cosmos DB has no throughput limit",
            description: "Without throughput limits, runaway queries can exhaust \
                          provisioned capacity and cause cost overruns.",
            remediation: Some("Set totalThroughputLimit on the Cosmos DB account."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cosmos_rule_count() {
        let rules = cosmos_rules();
        assert!(
            rules.len() >= 8,
            "expected 8+ Cosmos rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_cosmos_rules_have_remediation() {
        for rule in &cosmos_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_cosmos_unique_cwes() {
        let rules = cosmos_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 7,
            "expected 7+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
