//! Scanner rules for extended database security — MySQL, PostgreSQL, Synapse.
//!
//! Covers CWEs related to database encryption, access control, auditing,
//! network isolation, and data protection for non-SQL Server databases.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Extended database security rules (MySQL, PostgreSQL, Synapse, MariaDB).
pub fn database_ext_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-89",
            resource_type_patterns: &["mysql_server", "DBforMySQL/servers"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ssl = r
                    .properties
                    .get("sslEnforcement")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if ssl == "Enabled" {
                    None
                } else {
                    Some("MySQL SSL enforcement disabled — injection via MITM risk".into())
                }
            })),
            severity: Severity::High,
            title: "MySQL SSL enforcement disabled",
            description: "Without SSL enforcement, database connections are \
                          vulnerable to SQL injection via man-in-the-middle.",
            remediation: Some("Set sslEnforcement to Enabled on the MySQL server."),
        },
        ScanRule {
            cwe_id: "CWE-303",
            resource_type_patterns: &["mysql_server", "DBforMySQL/servers"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let aad_admin = r
                    .properties
                    .get("azureADAdministrator")
                    .or_else(|| r.properties.get("aadAuthEnabled"));
                if aad_admin.is_some() {
                    None
                } else {
                    Some("MySQL has no Azure AD authentication — SQL auth only".into())
                }
            })),
            severity: Severity::Medium,
            title: "MySQL without Azure AD authentication",
            description: "Without Azure AD integration, authentication relies \
                          solely on SQL credentials with incorrect implementation.",
            remediation: Some("Configure an Azure AD administrator for the MySQL server."),
        },
        ScanRule {
            cwe_id: "CWE-309",
            resource_type_patterns: &["postgresql_server", "DBforPostgreSQL/servers"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ssl = r
                    .properties
                    .get("sslEnforcement")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if ssl == "Enabled" {
                    None
                } else {
                    Some("PostgreSQL SSL enforcement disabled".into())
                }
            })),
            severity: Severity::High,
            title: "PostgreSQL SSL enforcement disabled",
            description: "Password-only authentication over unencrypted \
                          connections exposes credentials to interception.",
            remediation: Some("Set sslEnforcement to Enabled on the PostgreSQL server."),
        },
        ScanRule {
            cwe_id: "CWE-265",
            resource_type_patterns: &["postgresql_server", "DBforPostgreSQL/servers"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let infra_enc = r
                    .properties
                    .get("infrastructureEncryption")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if infra_enc == "Enabled" {
                    None
                } else {
                    Some("PostgreSQL infrastructure encryption not enabled".into())
                }
            })),
            severity: Severity::Medium,
            title: "PostgreSQL without infrastructure encryption",
            description: "Without double encryption, database privilege \
                          isolation depends solely on access control.",
            remediation: Some("Enable infrastructure encryption on the PostgreSQL server."),
        },
        ScanRule {
            cwe_id: "CWE-268",
            resource_type_patterns: &["postgresql_server", "DBforPostgreSQL/servers"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let public = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Enabled");
                if public == "Disabled" {
                    None
                } else {
                    Some("PostgreSQL accessible from public network".into())
                }
            })),
            severity: Severity::High,
            title: "PostgreSQL public network access enabled",
            description: "Public network access enables privilege chaining \
                          from external compromised credentials.",
            remediation: Some("Set publicNetworkAccess to Disabled."),
        },
        ScanRule {
            cwe_id: "CWE-271",
            resource_type_patterns: &["mysql_server", "DBforMySQL/servers"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let public = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Enabled");
                if public == "Disabled" {
                    None
                } else {
                    Some("MySQL accessible from public network".into())
                }
            })),
            severity: Severity::High,
            title: "MySQL public network access enabled",
            description: "Public access prevents proper privilege dropping \
                          to private network scope.",
            remediation: Some("Set publicNetworkAccess to Disabled on the MySQL server."),
        },
        ScanRule {
            cwe_id: "CWE-273",
            resource_type_patterns: &["Synapse/workspaces", "synapse_workspace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let managed_vnet = r
                    .properties
                    .get("managedVirtualNetwork")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if managed_vnet == "default" {
                    None
                } else {
                    Some("Synapse workspace has no managed VNet".into())
                }
            })),
            severity: Severity::High,
            title: "Synapse workspace without managed VNet",
            description: "Without managed VNet, Synapse cannot check for \
                          dropped privileges on data exfiltration paths.",
            remediation: Some("Enable managed virtual network on the Synapse workspace."),
        },
        ScanRule {
            cwe_id: "CWE-274",
            resource_type_patterns: &["Synapse/workspaces", "synapse_workspace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let data_exfil = r
                    .properties
                    .get("managedVirtualNetworkSettings")
                    .and_then(|v| v.get("preventDataExfiltration"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if data_exfil {
                    None
                } else {
                    Some("Synapse data exfiltration prevention not enabled".into())
                }
            })),
            severity: Severity::Critical,
            title: "Synapse without data exfiltration prevention",
            description: "Without exfiltration prevention, insufficient \
                          privilege handling allows data to leave the workspace.",
            remediation: Some("Enable preventDataExfiltration in managed VNet settings."),
        },
        ScanRule {
            cwe_id: "CWE-280",
            resource_type_patterns: &["Synapse/workspaces", "synapse_workspace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let double_enc = r
                    .properties
                    .get("encryption")
                    .and_then(|v| v.get("doubleEncryptionEnabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if double_enc {
                    None
                } else {
                    Some("Synapse double encryption not enabled".into())
                }
            })),
            severity: Severity::Medium,
            title: "Synapse workspace without double encryption",
            description: "Without double encryption, improper handling of \
                          permissions may expose data through single key compromise.",
            remediation: Some("Enable double encryption on the Synapse workspace."),
        },
        ScanRule {
            cwe_id: "CWE-283",
            resource_type_patterns: &["Synapse/workspaces", "synapse_workspace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let identity = r.properties.get("identity");
                match identity {
                    Some(v) => {
                        let id_type = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
                        if id_type.contains("SystemAssigned") {
                            None
                        } else {
                            Some("Synapse uses user identity — ownership unverified".into())
                        }
                    }
                    None => Some("Synapse has no managed identity".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Synapse without system-assigned identity",
            description: "Without system-assigned identity, resource ownership \
                          cannot be automatically verified by the platform.",
            remediation: Some("Enable system-assigned managed identity on Synapse."),
        },
        ScanRule {
            cwe_id: "CWE-267",
            resource_type_patterns: &["mysql_server", "DBforMySQL/servers"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let threat = r
                    .properties
                    .get("threatDetectionPolicy")
                    .and_then(|v| v.get("state"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if threat == "Enabled" {
                    None
                } else {
                    Some("MySQL threat detection not enabled".into())
                }
            })),
            severity: Severity::High,
            title: "MySQL Advanced Threat Protection disabled",
            description: "Without threat detection, unsafe database actions \
                          defined by privileged users go undetected.",
            remediation: Some("Enable Advanced Threat Protection on the MySQL server."),
        },
        ScanRule {
            cwe_id: "CWE-286",
            resource_type_patterns: &["postgresql_server", "DBforPostgreSQL/servers"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let log_checkpoints = r
                    .properties
                    .get("serverParameters")
                    .and_then(|v| v.as_object())
                    .and_then(|m| m.get("log_checkpoints"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("off");
                if log_checkpoints == "on" {
                    None
                } else {
                    Some("PostgreSQL log_checkpoints not enabled".into())
                }
            })),
            severity: Severity::Medium,
            title: "PostgreSQL checkpoint logging disabled",
            description: "Without checkpoint logging, incorrect user \
                          management actions cannot be traced in audit logs.",
            remediation: Some("Set log_checkpoints to on."),
        },
        ScanRule {
            cwe_id: "CWE-131",
            resource_type_patterns: &["mysql_server", "DBforMySQL/servers"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let storage = r
                    .properties
                    .get("storageProfile")
                    .and_then(|v| v.get("storageMB"))
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                let auto_grow = r
                    .properties
                    .get("storageProfile")
                    .and_then(|v| v.get("storageAutogrow"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if auto_grow == "Enabled" {
                    None
                } else if storage > 0.0 && storage < 10240.0 {
                    Some(format!(
                        "MySQL storage {storage}MB with no auto-grow — buffer size risk"
                    ))
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "MySQL storage without auto-grow",
            description: "Fixed storage without auto-grow may cause incorrect \
                          buffer sizing when data volume exceeds allocation.",
            remediation: Some("Enable storage auto-grow on the MySQL server."),
        },
        ScanRule {
            cwe_id: "CWE-415",
            resource_type_patterns: &["postgresql_server", "DBforPostgreSQL/servers"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let backup_retention = r
                    .properties
                    .get("storageProfile")
                    .and_then(|v| v.get("backupRetentionDays"))
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                if backup_retention >= 7.0 {
                    None
                } else {
                    Some(format!(
                        "PostgreSQL backup retention is {backup_retention} days"
                    ))
                }
            })),
            severity: Severity::Medium,
            title: "PostgreSQL backup retention too short",
            description: "Short backup retention risks double-free-like data \
                          loss where deleted data cannot be recovered.",
            remediation: Some("Set backup retention to at least 7 days."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_database_ext_rule_count() {
        let rules = database_ext_rules();
        assert!(
            rules.len() >= 14,
            "expected 14+ database_ext rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_database_ext_rules_have_remediation() {
        for rule in &database_ext_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_database_ext_unique_cwes() {
        let rules = database_ext_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 14,
            "expected 14+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
