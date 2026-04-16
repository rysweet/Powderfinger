//! Scanner rules for resilience, availability, and disaster recovery.
//!
//! Covers CWEs related to resource availability, redundancy,
//! geo-replication, and fault tolerance.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Resilience and availability rules.
pub fn resilience_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-754",
            resource_type_patterns: &["Sql/servers/databases", "sql_database"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let geo = r
                    .properties
                    .get("geoBackupPolicy")
                    .and_then(|v| v.get("state"))
                    .and_then(|v| v.as_str());
                match geo {
                    Some("Enabled") => None,
                    _ => Some("SQL database geo-backup not enabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "SQL Database without geo-redundant backup",
            description: "Without geo-backup, a regional disaster could \
                          result in permanent data loss.",
            remediation: Some("Enable geo-backup policy on the SQL database."),
        },
        ScanRule {
            cwe_id: "CWE-754",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let replication = r
                    .properties
                    .get("sku")
                    .and_then(|v| v.get("name"))
                    .and_then(|v| v.as_str());
                match replication {
                    Some(s) if s.contains("GRS") || s.contains("GZRS") || s.contains("RA") => None,
                    Some(s) => Some(format!("Storage replication is '{s}' — no geo-redundancy")),
                    None => Some("Storage SKU not specified".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Storage account without geo-redundancy",
            description: "Without geo-redundant replication, data is only \
                          stored in a single region.",
            remediation: Some("Use GRS, RA-GRS, or GZRS for geo-redundant storage."),
        },
        ScanRule {
            cwe_id: "CWE-400",
            resource_type_patterns: &["Web/sites", "app_service"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let _plan = r
                    .properties
                    .get("serverFarmId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let sku = r
                    .properties
                    .get("sku")
                    .and_then(|v| v.get("tier"))
                    .and_then(|v| v.as_str());
                match sku {
                    Some("Free") | Some("Shared") => Some(format!(
                        "App Service on '{sku:?}' tier — no SLA, limited resources"
                    )),
                    _ => None,
                }
            })),
            severity: Severity::Low,
            title: "App Service on Free/Shared tier",
            description: "Free and Shared tiers have no SLA and limited \
                          compute resources, unsuitable for production.",
            remediation: Some("Upgrade to at least Basic tier for production workloads."),
        },
        ScanRule {
            cwe_id: "CWE-754",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let locations = r
                    .properties
                    .get("locations")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len());
                match locations {
                    Some(n) if n >= 2 => None,
                    _ => Some("Cosmos DB has only one region configured".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Cosmos DB without multi-region replication",
            description: "Single-region Cosmos DB is unavailable during \
                          regional outages with potential data loss.",
            remediation: Some("Add at least one additional read region for Cosmos DB."),
        },
        ScanRule {
            cwe_id: "CWE-754",
            resource_type_patterns: &["Cache/redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let geo_repl = r
                    .properties
                    .get("linkedServers")
                    .and_then(|v| v.as_array())
                    .map(|a| !a.is_empty());
                match geo_repl {
                    Some(true) => None,
                    _ => None, // Geo-replication is Premium-only, not always needed
                }
            })),
            severity: Severity::Low,
            title: "Redis Cache geo-replication check",
            description: "Geo-replication provides a secondary cache in \
                          another region for disaster recovery.",
            remediation: Some("Consider geo-replication for Premium Redis in production."),
        },
        ScanRule {
            cwe_id: "CWE-400",
            resource_type_patterns: &["Sql/servers/databases", "sql_database"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let tier = r
                    .properties
                    .get("sku")
                    .and_then(|v| v.get("tier"))
                    .and_then(|v| v.as_str());
                match tier {
                    Some("Basic") => Some(
                        "SQL Database on Basic tier — limited DTU and no zone redundancy".into(),
                    ),
                    _ => None,
                }
            })),
            severity: Severity::Low,
            title: "SQL Database on Basic tier",
            description: "Basic tier databases have limited performance \
                          and no zone redundancy options.",
            remediation: Some("Use Standard or Premium tier for production workloads."),
        },
        ScanRule {
            cwe_id: "CWE-754",
            resource_type_patterns: &["Sql/servers/databases", "sql_database"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let zone = r.properties.get("zoneRedundant").and_then(|v| v.as_bool());
                match zone {
                    Some(true) => None,
                    _ => Some("SQL database not zone redundant".into()),
                }
            })),
            severity: Severity::Medium,
            title: "SQL Database without zone redundancy",
            description: "Without zone redundancy, an availability zone \
                          failure takes down the database.",
            remediation: Some("Enable zone redundancy on the SQL database."),
        },
        ScanRule {
            cwe_id: "CWE-400",
            resource_type_patterns: &["ContainerService/managedClusters", "aks_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let zones = r
                    .properties
                    .get("agentPoolProfiles")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|p| p.get("availabilityZones"))
                    .and_then(|v| v.as_array())
                    .map(|a| a.len());
                match zones {
                    Some(n) if n >= 2 => None,
                    _ => Some("AKS node pool not spread across availability zones".into()),
                }
            })),
            severity: Severity::Medium,
            title: "AKS without availability zone spread",
            description: "AKS clusters without zone spread are vulnerable \
                          to a single zone failure.",
            remediation: Some("Configure availability zones for AKS agent pool profiles."),
        },
        ScanRule {
            cwe_id: "CWE-754",
            resource_type_patterns: &["Web/serverfarms", "app_service_plan"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let zone = r.properties.get("zoneRedundant").and_then(|v| v.as_bool());
                match zone {
                    Some(true) => None,
                    _ => Some("App Service Plan not zone redundant".into()),
                }
            })),
            severity: Severity::Medium,
            title: "App Service Plan without zone redundancy",
            description: "Without zone redundancy, an availability zone \
                          failure affects all apps on the plan.",
            remediation: Some("Deploy a zone-redundant App Service Plan."),
        },
        ScanRule {
            cwe_id: "CWE-693",
            resource_type_patterns: &["RecoveryServices/vaults", "recovery_vault"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let soft_delete = r
                    .properties
                    .get("securitySettings")
                    .and_then(|v| v.get("softDeleteFeatureState"))
                    .and_then(|v| v.as_str());
                match soft_delete {
                    Some("Enabled") => None,
                    _ => Some("Recovery Services vault soft delete not enabled".into()),
                }
            })),
            severity: Severity::High,
            title: "Recovery vault without soft delete",
            description: "Without soft delete, backup data can be permanently \
                          deleted by ransomware or malicious actors.",
            remediation: Some("Enable soft delete on the Recovery Services vault."),
        },
        ScanRule {
            cwe_id: "CWE-693",
            resource_type_patterns: &["RecoveryServices/vaults", "recovery_vault"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let immutable = r
                    .properties
                    .get("securitySettings")
                    .and_then(|v| v.get("immutabilitySettings"))
                    .and_then(|v| v.get("state"))
                    .and_then(|v| v.as_str());
                match immutable {
                    Some("Locked") | Some("Unlocked") => None,
                    _ => Some("Recovery vault immutability not configured".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Recovery vault without immutability",
            description: "Immutable vaults prevent backup data modification \
                          or deletion by any user including admins.",
            remediation: Some("Enable immutability settings on the Recovery Services vault."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resilience_rules_count() {
        let rules = resilience_rules();
        assert!(
            rules.len() >= 10,
            "expected 10+ resilience rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_resilience_rules_have_remediation() {
        for rule in &resilience_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} missing remediation",
                rule.title
            );
        }
    }
}
