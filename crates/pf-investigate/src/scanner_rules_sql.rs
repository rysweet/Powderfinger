//! Scanner rules for Azure SQL Database and SQL Managed Instance.
//!
//! Covers CWEs related to SQL injection, data exposure, encryption,
//! auditing, and access control for SQL resources.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// SQL Database and SQL Managed Instance security rules.
pub fn sql_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-89",
            resource_type_patterns: &["Sql/servers/databases", "sql_database"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let threat = r
                    .properties
                    .get("threatDetectionPolicy")
                    .and_then(|v| v.as_str());
                match threat {
                    Some("Enabled") => None,
                    _ => Some("SQL threat detection not enabled — SQL injection risk".into()),
                }
            })),
            severity: Severity::High,
            title: "SQL Database threat detection disabled",
            description: "Without Advanced Threat Protection, SQL injection \
                          attacks may go undetected.",
            remediation: Some("Enable Advanced Threat Protection on the SQL Database."),
        },
        ScanRule {
            cwe_id: "CWE-778",
            resource_type_patterns: &["Sql/servers", "sql_server"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let audit = r.properties.get("auditingState").and_then(|v| v.as_str());
                match audit {
                    Some("Enabled") => None,
                    _ => Some("SQL Server auditing not enabled".into()),
                }
            })),
            severity: Severity::High,
            title: "SQL Server auditing disabled",
            description: "Without auditing, database operations are not logged, \
                          hindering forensic analysis and compliance.",
            remediation: Some("Enable auditing on the SQL Server."),
        },
        ScanRule {
            cwe_id: "CWE-256",
            resource_type_patterns: &["Sql/servers", "sql_server"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let admin_type = r
                    .properties
                    .get("administratorType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let aad_admin = r
                    .properties
                    .get("azureADOnlyAuthentication")
                    .and_then(|v| v.as_bool());
                if admin_type == "ActiveDirectory" || aad_admin == Some(true) {
                    None
                } else {
                    Some("SQL Server uses password-based auth without Azure AD".into())
                }
            })),
            severity: Severity::High,
            title: "SQL Server not using Azure AD authentication",
            description: "Password-based SQL authentication stores credentials \
                          in plaintext configuration, unlike Azure AD tokens.",
            remediation: Some("Configure Azure AD admin and enable AAD-only auth."),
        },
        ScanRule {
            cwe_id: "CWE-668",
            resource_type_patterns: &["Sql/servers/firewallRules", "sql_firewall_rule"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let start = r
                    .properties
                    .get("startIpAddress")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let end = r
                    .properties
                    .get("endIpAddress")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if start == "0.0.0.0" && end == "255.255.255.255" {
                    Some("SQL firewall allows all IP addresses".into())
                } else if start == "0.0.0.0" && end == "0.0.0.0" {
                    Some("SQL firewall allows all Azure services".into())
                } else {
                    None
                }
            })),
            severity: Severity::Critical,
            title: "SQL Server firewall allows unrestricted access",
            description: "Firewall rules allowing 0.0.0.0-255.255.255.255 \
                          expose the database to the entire internet.",
            remediation: Some("Restrict firewall rules to specific IP ranges."),
        },
        ScanRule {
            cwe_id: "CWE-313",
            resource_type_patterns: &["Sql/servers/databases", "sql_database"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let tde = r
                    .properties
                    .get("transparentDataEncryption")
                    .and_then(|v| v.as_str());
                let state = r.properties.get("status").and_then(|v| v.as_str());
                if tde == Some("Enabled") || state == Some("Enabled") {
                    None
                } else {
                    Some("Database data may be stored in cleartext on disk".into())
                }
            })),
            severity: Severity::High,
            title: "SQL Database cleartext storage on disk",
            description: "Without TDE, database files are stored unencrypted, \
                          exposing data if physical media is compromised.",
            remediation: Some("Enable Transparent Data Encryption on the database."),
        },
        ScanRule {
            cwe_id: "CWE-521",
            resource_type_patterns: &["Sql/servers", "sql_server"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let min_len = r
                    .properties
                    .get("minimalPasswordLength")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                if min_len >= 12.0 {
                    None
                } else {
                    Some("SQL password policy may allow weak passwords".into())
                }
            })),
            severity: Severity::Medium,
            title: "SQL Server weak password requirements",
            description: "Without strong password policies, SQL logins may use \
                          easily guessable passwords.",
            remediation: Some("Enforce minimum 12-char passwords; prefer Azure AD auth."),
        },
        ScanRule {
            cwe_id: "CWE-359",
            resource_type_patterns: &["Sql/servers/databases", "sql_database"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let classification = r
                    .properties
                    .get("dataClassificationEnabled")
                    .and_then(|v| v.as_bool());
                match classification {
                    Some(true) => None,
                    _ => Some(
                        "Data classification not enabled — sensitive data exposure risk".into(),
                    ),
                }
            })),
            severity: Severity::Medium,
            title: "SQL Database data classification not enabled",
            description: "Without data classification, sensitive columns may \
                          be exposed without proper access controls.",
            remediation: Some("Enable SQL Data Discovery and Classification."),
        },
        ScanRule {
            cwe_id: "CWE-613",
            resource_type_patterns: &["Sql/servers", "sql_server"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let retention = r
                    .properties
                    .get("auditRetentionDays")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                if retention >= 90.0 {
                    None
                } else {
                    Some(format!(
                        "Audit retention is {retention} days, minimum 90 recommended"
                    ))
                }
            })),
            severity: Severity::Medium,
            title: "SQL audit log retention insufficient",
            description: "Short audit retention periods may violate compliance \
                          requirements and limit incident investigation.",
            remediation: Some("Set audit log retention to at least 90 days."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sql_rule_count() {
        let rules = sql_rules();
        assert!(
            rules.len() >= 8,
            "expected 8+ SQL rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_sql_rules_have_remediation() {
        for rule in &sql_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_sql_unique_cwes() {
        let rules = sql_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 6,
            "expected 6+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
