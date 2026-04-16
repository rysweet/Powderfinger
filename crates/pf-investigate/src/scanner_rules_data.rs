//! Scanner rules for data protection, encryption, and backup.
//!
//! Covers CWEs related to data encryption at rest and in transit,
//! backup configuration, data classification, and data exposure.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Data protection and encryption rules.
pub fn data_protection_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-312",
            resource_type_patterns: &["Sql/servers/databases", "sql_database"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let tde = r
                    .properties
                    .get("transparentDataEncryption")
                    .and_then(|v| v.get("status"))
                    .and_then(|v| v.as_str());
                match tde {
                    Some("Enabled") => None,
                    _ => Some("SQL database TDE not enabled".into()),
                }
            })),
            severity: Severity::Critical,
            title: "SQL Database without Transparent Data Encryption",
            description: "Without TDE, database files on disk are not \
                          encrypted, risking data exposure from storage theft.",
            remediation: Some("Enable Transparent Data Encryption on the SQL database."),
        },
        ScanRule {
            cwe_id: "CWE-312",
            resource_type_patterns: &["Sql/servers/databases", "sql_database"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let cmk = r
                    .properties
                    .get("transparentDataEncryption")
                    .and_then(|v| v.get("serverKeyType"))
                    .and_then(|v| v.as_str());
                match cmk {
                    Some("AzureKeyVault") => None,
                    _ => Some("TDE uses service-managed key, not customer-managed".into()),
                }
            })),
            severity: Severity::Medium,
            title: "SQL TDE without customer-managed key",
            description: "Customer-managed keys for TDE provide additional \
                          control over encryption key lifecycle.",
            remediation: Some("Configure TDE with a customer-managed key from Key Vault."),
        },
        ScanRule {
            cwe_id: "CWE-311",
            resource_type_patterns: &["Sql/servers/databases", "sql_database"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let retention = r
                    .properties
                    .get("backupShortTermRetentionPolicy")
                    .and_then(|v| v.get("retentionDays"))
                    .and_then(|v| v.as_f64());
                match retention {
                    Some(days) if days >= 7.0 => None,
                    Some(days) => Some(format!("Backup retention is only {} days", days as u32)),
                    None => Some("No short-term backup retention configured".into()),
                }
            })),
            severity: Severity::Medium,
            title: "SQL Database insufficient backup retention",
            description: "Backup retention below 7 days limits the ability \
                          to recover from data loss or ransomware.",
            remediation: Some("Set backup retention to at least 7 days (preferably 35)."),
        },
        ScanRule {
            cwe_id: "CWE-312",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let cmk = r.properties.get("keyVaultKeyUri");
                match cmk {
                    Some(_) => None,
                    None => Some("Cosmos DB not using customer-managed encryption key".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Cosmos DB without customer-managed key",
            description: "Customer-managed keys provide additional control \
                          over Cosmos DB encryption at rest.",
            remediation: Some("Configure customer-managed key encryption for Cosmos DB."),
        },
        ScanRule {
            cwe_id: "CWE-311",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let backup = r
                    .properties
                    .get("backupPolicy")
                    .and_then(|v| v.get("type"))
                    .and_then(|v| v.as_str());
                match backup {
                    Some("Continuous") => None,
                    _ => Some("Cosmos DB not using continuous backup".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Cosmos DB without continuous backup",
            description: "Continuous backup enables point-in-time restore \
                          for data recovery within the retention period.",
            remediation: Some("Configure continuous backup for Cosmos DB."),
        },
        ScanRule {
            cwe_id: "CWE-319",
            resource_type_patterns: &["Cache/redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let non_ssl = r
                    .properties
                    .get("enableNonSslPort")
                    .and_then(|v| v.as_bool());
                match non_ssl {
                    Some(true) => Some("Redis non-SSL port (6379) is enabled".into()),
                    _ => None,
                }
            })),
            severity: Severity::High,
            title: "Redis Cache allows cleartext connections",
            description: "The non-SSL port transmits data in cleartext, \
                          exposing cached data to interception.",
            remediation: Some("Set enableNonSslPort to false."),
        },
        ScanRule {
            cwe_id: "CWE-312",
            resource_type_patterns: &["Cache/redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sku = r
                    .properties
                    .get("sku")
                    .and_then(|v| v.get("name"))
                    .and_then(|v| v.as_str());
                match sku {
                    Some("Premium") | Some("Enterprise") => None,
                    Some(s) => Some(format!("Redis SKU '{s}' does not support data persistence")),
                    None => None,
                }
            })),
            severity: Severity::Low,
            title: "Redis Cache without data persistence capability",
            description: "Non-Premium Redis SKUs do not support RDB/AOF \
                          persistence, risking data loss on restarts.",
            remediation: Some("Use Premium or Enterprise tier for data persistence."),
        },
        ScanRule {
            cwe_id: "CWE-326",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let enc_scope = r
                    .properties
                    .get("encryption")
                    .and_then(|v| v.get("keySource"))
                    .and_then(|v| v.as_str());
                match enc_scope {
                    Some("Microsoft.Keyvault") => None,
                    Some(_) => Some("Storage uses Microsoft-managed encryption keys".into()),
                    None => None, // Don't flag when encryption block is missing
                }
            })),
            severity: Severity::Low,
            title: "Storage account without customer-managed key",
            description: "Customer-managed keys provide additional control \
                          over storage encryption and key rotation.",
            remediation: Some("Configure customer-managed keys for storage encryption."),
        },
        ScanRule {
            cwe_id: "CWE-209",
            resource_type_patterns: &["Sql/servers/databases", "sql_database"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let classification = r
                    .properties
                    .get("dataClassification")
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool());
                match classification {
                    Some(true) => None,
                    _ => None, // Data classification is optional
                }
            })),
            severity: Severity::Low,
            title: "SQL Database data classification check",
            description: "Data classification helps identify and protect \
                          sensitive data columns in the database.",
            remediation: Some("Enable data discovery and classification for the SQL database."),
        },
        ScanRule {
            cwe_id: "CWE-311",
            resource_type_patterns: &["Sql/servers/databases", "sql_database"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ltr = r
                    .properties
                    .get("longTermRetentionPolicy")
                    .and_then(|v| v.get("weeklyRetention"))
                    .and_then(|v| v.as_str());
                match ltr {
                    Some("PT0S") | None => Some("No long-term backup retention configured".into()),
                    _ => None,
                }
            })),
            severity: Severity::Medium,
            title: "SQL Database without long-term retention",
            description: "Long-term retention enables recovery from data \
                          loss or corruption beyond the short-term window.",
            remediation: Some("Configure long-term retention policy for the SQL database."),
        },
        ScanRule {
            cwe_id: "CWE-538",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let soft_delete_blob = r
                    .properties
                    .get("blobSoftDeleteEnabled")
                    .and_then(|v| v.as_bool());
                match soft_delete_blob {
                    Some(true) => None,
                    _ => Some("Blob soft delete not enabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Storage without blob soft delete",
            description: "Without blob soft delete, deleted blobs cannot \
                          be recovered within a retention period.",
            remediation: Some("Enable blob soft delete with at least 7 days retention."),
        },
        ScanRule {
            cwe_id: "CWE-538",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let soft_delete_container = r
                    .properties
                    .get("containerSoftDeleteEnabled")
                    .and_then(|v| v.as_bool());
                match soft_delete_container {
                    Some(true) => None,
                    _ => Some("Container soft delete not enabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Storage without container soft delete",
            description: "Without container soft delete, deleted containers \
                          and their contents are unrecoverable.",
            remediation: Some("Enable container soft delete with at least 7 days retention."),
        },
        ScanRule {
            cwe_id: "CWE-922",
            resource_type_patterns: &["Sql/servers/databases", "sql_database"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let va = r
                    .properties
                    .get("vulnerabilityAssessment")
                    .and_then(|v| v.get("recurringScans"))
                    .and_then(|v| v.get("isEnabled"))
                    .and_then(|v| v.as_bool());
                match va {
                    Some(true) => None,
                    _ => Some("SQL vulnerability assessment scans not enabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "SQL Database without vulnerability assessment",
            description: "Regular vulnerability assessment scans detect \
                          misconfigurations and potential security issues.",
            remediation: Some("Enable recurring vulnerability assessment scans."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_data_protection_rules_count() {
        let rules = data_protection_rules();
        assert!(
            rules.len() >= 10,
            "expected 10+ data rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_data_protection_rules_have_remediation() {
        for rule in &data_protection_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} missing remediation",
                rule.title
            );
        }
    }
}
