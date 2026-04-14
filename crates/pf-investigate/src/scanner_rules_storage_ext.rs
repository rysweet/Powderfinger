//! Scanner rules for additional Azure Storage security.
//!
//! Covers CWEs related to blob lifecycle, immutability, access tier
//! security, versioning, and data protection for storage accounts.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Additional storage security rules.
pub fn storage_ext_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-669",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let versioning = r
                    .properties
                    .get("isBlobVersioningEnabled")
                    .and_then(|v| v.as_bool());
                match versioning {
                    Some(true) => None,
                    _ => Some("Blob versioning not enabled — no recovery from overwrites".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Storage blob versioning disabled",
            description: "Without versioning, overwritten or deleted blobs \
                          cannot be recovered, risking incorrect resource transfer.",
            remediation: Some("Enable blob versioning on the storage account."),
        },
        ScanRule {
            cwe_id: "CWE-345",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let infra_enc = r
                    .properties
                    .get("encryption")
                    .and_then(|v| v.get("requireInfrastructureEncryption"))
                    .and_then(|v| v.as_bool());
                match infra_enc {
                    Some(true) => None,
                    _ => Some("Infrastructure encryption (double encryption) not enabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Storage without infrastructure encryption",
            description: "Infrastructure encryption adds a second layer of \
                          encryption for defense-in-depth data protection.",
            remediation: Some("Enable requireInfrastructureEncryption on the storage account."),
        },
        ScanRule {
            cwe_id: "CWE-538",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let delete_retention = r
                    .properties
                    .get("deleteRetentionPolicy")
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool());
                match delete_retention {
                    Some(true) => None,
                    _ => Some("Soft delete not enabled — deleted data unrecoverable".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Storage blob soft delete disabled",
            description: "Without soft delete, deleted blobs are immediately \
                          and permanently removed, exposing file information loss.",
            remediation: Some("Enable blob soft delete with an appropriate retention period."),
        },
        ScanRule {
            cwe_id: "CWE-1188",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let default_action = r
                    .properties
                    .get("networkAcls")
                    .and_then(|v| v.get("defaultAction"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("Allow");
                let bypass = r
                    .properties
                    .get("networkAcls")
                    .and_then(|v| v.get("bypass"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if default_action == "Allow" && bypass.contains("AzureServices") {
                    Some("Default allow with Azure services bypass — insecure defaults".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "Storage uses insecure default network rules",
            description: "Default-allow with Azure Services bypass permits any \
                          Azure service to access the storage account.",
            remediation: Some("Set defaultAction to Deny; restrict bypass to necessary services."),
        },
        ScanRule {
            cwe_id: "CWE-915",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let immutable = r
                    .properties
                    .get("immutableStorageWithVersioning")
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool());
                let policy = r
                    .properties
                    .get("immutabilityPolicy")
                    .and_then(|v| v.get("immutabilityPeriodSinceCreationInDays"))
                    .and_then(|v| v.as_f64());
                if immutable == Some(true) || policy.is_some() {
                    None
                } else {
                    Some("No immutability policy — data can be modified or deleted".into())
                }
            })),
            severity: Severity::Low,
            title: "Storage without immutability policy",
            description: "Immutability policies protect against unauthorized \
                          modification of compliance-critical data.",
            remediation: Some(
                "Configure immutability policies for compliance-sensitive containers.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-359",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let logging = r
                    .properties
                    .get("logging")
                    .and_then(|v| v.get("read"))
                    .and_then(|v| v.as_bool());
                let write_log = r
                    .properties
                    .get("logging")
                    .and_then(|v| v.get("write"))
                    .and_then(|v| v.as_bool());
                if logging != Some(true) && write_log != Some(true) {
                    Some("Storage analytics logging not enabled".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "Storage analytics logging disabled",
            description: "Without read/write logging, access to private data \
                          in storage cannot be tracked or audited.",
            remediation: Some("Enable Storage Analytics logging for read and write operations."),
        },
        ScanRule {
            cwe_id: "CWE-434",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let static_website = r
                    .properties
                    .get("staticWebsite")
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool());
                let public_access = r
                    .properties
                    .get("allowBlobPublicAccess")
                    .and_then(|v| v.as_bool());
                if static_website == Some(true) && public_access == Some(true) {
                    Some("Static website with public blob access — unrestricted upload risk".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "Static website with public blob access",
            description: "Static websites with public blob access may allow \
                          unrestricted file upload to the web container.",
            remediation: Some("Disable public blob access for static website storage accounts."),
        },
        ScanRule {
            cwe_id: "CWE-116",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let access_tier = r
                    .properties
                    .get("accessTier")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let kind = r
                    .properties
                    .get("kind")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if kind == "BlobStorage" && access_tier == "Hot" {
                    let enc_scope = r
                        .properties
                        .get("encryption")
                        .and_then(|v| v.get("encryptionScopes"));
                    if enc_scope.is_none() {
                        return Some("Hot BlobStorage without encryption scopes".into());
                    }
                }
                None
            })),
            severity: Severity::Low,
            title: "BlobStorage without encryption scopes",
            description: "Encryption scopes allow per-container key management \
                          for proper output encoding of stored data.",
            remediation: Some("Configure encryption scopes for sensitive blob containers."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_storage_ext_rule_count() {
        let rules = storage_ext_rules();
        assert!(
            rules.len() >= 8,
            "expected 8+ storage ext rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_storage_ext_rules_have_remediation() {
        for rule in &storage_ext_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_storage_ext_unique_cwes() {
        let rules = storage_ext_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 6,
            "expected 6+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
