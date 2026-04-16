//! Scanner rules for extended storage, Data Lake, backup, and disk security.
//!
//! Covers CWEs related to data lifecycle, backup integrity, immutability
//! policies, and cross-service data protection.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Extended storage, backup, and data lifecycle rules.
pub fn storage_ext_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-219",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let static_web = r
                    .properties
                    .get("staticWebsite")
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let containers = r.properties.get("containers").and_then(|v| v.as_array());
                if static_web && let Some(arr) = containers {
                    for container in arr {
                        let access = container
                            .get("publicAccess")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if access == "Blob" || access == "Container" {
                            return Some(
                                "Static website with public containers — data under web root"
                                    .into(),
                            );
                        }
                    }
                }
                None
            })),
            severity: Severity::High,
            title: "Storage static website with public containers",
            description: "Public containers in a static website storage account \
                          may expose sensitive files under the web root.",
            remediation: Some("Set container public access to None for static website accounts."),
        },
        ScanRule {
            cwe_id: "CWE-530",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let lifecycle = r
                    .properties
                    .get("managementPolicies")
                    .or_else(|| r.properties.get("lifecyclePolicy"));
                if lifecycle.is_some() {
                    None
                } else {
                    Some("Storage account has no lifecycle policy — old data persists".into())
                }
            })),
            severity: Severity::Medium,
            title: "Storage account without lifecycle policy",
            description: "Without lifecycle management, backup and temporary \
                          files persist indefinitely, risking data exposure.",
            remediation: Some("Configure a lifecycle management policy."),
        },
        ScanRule {
            cwe_id: "CWE-529",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let shared_key = r
                    .properties
                    .get("allowSharedKeyAccess")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                if shared_key {
                    Some("Storage allows shared key access — ACL files exposed".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "Storage account allows shared key access",
            description: "Shared key access bypasses Azure AD authentication, \
                          exposing access control list configurations.",
            remediation: Some("Set allowSharedKeyAccess to false and use Azure AD auth."),
        },
        ScanRule {
            cwe_id: "CWE-528",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let logging = r
                    .properties
                    .get("logging")
                    .and_then(|v| v.get("delete"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if logging {
                    None
                } else {
                    Some("Storage delete operations not logged".into())
                }
            })),
            severity: Severity::Medium,
            title: "Storage account delete logging disabled",
            description: "Without delete logging, data destruction events \
                          leave no trace for forensic analysis.",
            remediation: Some("Enable delete logging on the storage account."),
        },
        ScanRule {
            cwe_id: "CWE-400",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let immutable = r
                    .properties
                    .get("immutableStorageWithVersioning")
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let blob_versioning = r
                    .properties
                    .get("isBlobVersioningEnabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if immutable || blob_versioning {
                    None
                } else {
                    Some("No immutability or versioning — data loss on overwrite".into())
                }
            })),
            severity: Severity::Medium,
            title: "Storage without immutability or versioning",
            description: "Without immutability or versioning, data can be \
                          silently overwritten, causing uncontrolled resource consumption.",
            remediation: Some("Enable blob versioning or immutable storage."),
        },
        ScanRule {
            cwe_id: "CWE-314",
            resource_type_patterns: &["data_lake_store", "DataLakeStore/accounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let encryption = r
                    .properties
                    .get("encryptionState")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if encryption == "Enabled" {
                    None
                } else {
                    Some("Data Lake Store encryption not enabled".into())
                }
            })),
            severity: Severity::High,
            title: "Data Lake Store not encrypted",
            description: "Data Lake without encryption stores sensitive \
                          information in cleartext, readable on the storage medium.",
            remediation: Some("Enable encryption on the Data Lake Store."),
        },
        ScanRule {
            cwe_id: "CWE-275",
            resource_type_patterns: &["data_lake_store", "DataLakeStore/accounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let firewall = r
                    .properties
                    .get("firewallState")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if firewall == "Enabled" {
                    None
                } else {
                    Some("Data Lake Store firewall not enabled".into())
                }
            })),
            severity: Severity::High,
            title: "Data Lake Store firewall disabled",
            description: "Without firewall, Data Lake permissions are not \
                          properly enforced at the network boundary.",
            remediation: Some("Enable the Data Lake Store firewall."),
        },
        ScanRule {
            cwe_id: "CWE-281",
            resource_type_patterns: &["recovery_services_vault", "RecoveryServices/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let soft_delete = r
                    .properties
                    .get("enhancedSecurityState")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if soft_delete == "Enabled" {
                    None
                } else {
                    Some("Recovery Services Vault enhanced security not enabled".into())
                }
            })),
            severity: Severity::High,
            title: "Recovery Services Vault without enhanced security",
            description: "Without enhanced security, backup permissions are \
                          not preserved against malicious deletion.",
            remediation: Some("Enable enhanced security on the Recovery Services Vault."),
        },
        ScanRule {
            cwe_id: "CWE-282",
            resource_type_patterns: &["recovery_services_vault", "RecoveryServices/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let immutable = r
                    .properties
                    .get("immutabilitySettings")
                    .and_then(|v| v.get("state"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if immutable == "Locked" || immutable == "Unlocked" {
                    None
                } else {
                    Some("Backup vault has no immutability policy".into())
                }
            })),
            severity: Severity::High,
            title: "Backup vault without immutability",
            description: "Without immutability, backup ownership can be \
                          improperly managed through unauthorized deletion.",
            remediation: Some("Enable immutability on the Recovery Services Vault."),
        },
        ScanRule {
            cwe_id: "CWE-665",
            resource_type_patterns: &["recovery_services_vault", "RecoveryServices/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let cross_region = r
                    .properties
                    .get("crossRegionRestore")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if cross_region == "Enabled" {
                    None
                } else {
                    Some("Cross-region restore not enabled".into())
                }
            })),
            severity: Severity::Medium,
            title: "Backup vault without cross-region restore",
            description: "Without cross-region restore, disaster recovery \
                          initialization is incomplete for regional failures.",
            remediation: Some("Enable cross-region restore on the Recovery Services Vault."),
        },
        ScanRule {
            cwe_id: "CWE-257",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let key_vault_enc = r
                    .properties
                    .get("encryption")
                    .and_then(|v| v.get("keySource"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if key_vault_enc == "Microsoft.Keyvault" {
                    None
                } else {
                    Some("Storage not using customer-managed keys".into())
                }
            })),
            severity: Severity::Medium,
            title: "Storage account without customer-managed encryption keys",
            description: "Without CMK, encryption keys are stored in a \
                          platform-recoverable format outside customer control.",
            remediation: Some("Use customer-managed keys from Key Vault for storage encryption."),
        },
        ScanRule {
            cwe_id: "CWE-277",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let access_tier = r
                    .properties
                    .get("accessTier")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let containers = r.properties.get("containers").and_then(|v| v.as_array());
                if access_tier == "Hot"
                    && let Some(arr) = containers
                {
                    for c in arr {
                        let access = c
                            .get("publicAccess")
                            .and_then(|v| v.as_str())
                            .unwrap_or("None");
                        if access != "None" {
                            return Some(
                                "Hot tier container inherits insecure public access".into(),
                            );
                        }
                    }
                }
                None
            })),
            severity: Severity::Medium,
            title: "Storage hot tier with inherited public access",
            description: "Containers in hot tier with public access inherit \
                          insecure permissions from parent storage account.",
            remediation: Some("Set public access to None on all containers."),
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
            rules.len() >= 12,
            "expected 12+ storage_ext rules, got {}",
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
            cwe_ids.len() >= 10,
            "expected 10+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
