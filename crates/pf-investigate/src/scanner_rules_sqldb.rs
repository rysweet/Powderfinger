//! Scanner rules for SQL Database security configurations.
//!
//! Covers CWEs related to SQL Server auditing, authentication, firewall,
//! password policy, connection management, vulnerability assessment,
//! disaster recovery, and network isolation.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// SQL Database security rules.
pub fn sqldb_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-778",
            resource_type_patterns: &[
                "Sql/servers",
                "sql_server",
                "sql_database",
                "Sql/servers/databases",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let state = r
                    .properties
                    .get("state")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let auditing = r
                    .properties
                    .get("auditingState")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if state == "Enabled" || auditing == "Enabled" {
                    None
                } else {
                    Some("SQL auditing is not enabled".into())
                }
            })),
            severity: Severity::High,
            title: "SQL Server auditing not enabled",
            description: "Without auditing, security-relevant database events \
                          are not logged, hindering incident investigation.",
            remediation: Some("Enable auditing on the SQL Server or database."),
        },
        ScanRule {
            cwe_id: "CWE-259",
            resource_type_patterns: &[
                "Sql/servers",
                "sql_server",
                "sql_database",
                "Sql/servers/databases",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let aad_only = r
                    .properties
                    .get("azureADOnlyAuthentication")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let admin_type = r
                    .properties
                    .get("administratorType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if aad_only || admin_type == "ActiveDirectory" {
                    None
                } else {
                    Some("SQL Server uses password auth without AAD-only mode".into())
                }
            })),
            severity: Severity::High,
            title: "SQL Server not using AAD-only authentication",
            description: "Password-based SQL authentication is vulnerable to \
                          credential stuffing and lacks MFA enforcement.",
            remediation: Some("Enable Azure AD-only authentication on the SQL Server."),
        },
        ScanRule {
            cwe_id: "CWE-264",
            resource_type_patterns: &[
                "Sql/servers",
                "sql_server",
                "sql_database",
                "Sql/servers/databases",
            ],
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
                if start == "0.0.0.0" && (end == "255.255.255.255" || end == "0.0.0.0") {
                    Some(format!("Firewall rule allows all IPs ({start} - {end})"))
                } else {
                    None
                }
            })),
            severity: Severity::Critical,
            title: "SQL firewall allows all Azure IPs",
            description: "A firewall rule spanning 0.0.0.0 permits any Azure \
                          service (or all IPs) to reach the SQL Server.",
            remediation: Some("Remove the permissive firewall rule and add specific IP ranges."),
        },
        ScanRule {
            cwe_id: "CWE-521",
            resource_type_patterns: &[
                "Sql/servers",
                "sql_server",
                "sql_database",
                "Sql/servers/databases",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let min_len = r
                    .properties
                    .get("minimalPasswordLength")
                    .and_then(|v| v.as_f64());
                match min_len {
                    Some(v) if v >= 12.0 => None,
                    Some(v) => Some(format!("minimalPasswordLength is {v}, should be >= 12")),
                    None => Some("Password policy length not configured".into()),
                }
            })),
            severity: Severity::Medium,
            title: "SQL password policy not enforced",
            description: "Without a minimum password length policy, weak \
                          passwords may be used for SQL authentication.",
            remediation: Some("Configure minimalPasswordLength to at least 12 characters."),
        },
        ScanRule {
            cwe_id: "CWE-613",
            resource_type_patterns: &[
                "Sql/servers",
                "sql_server",
                "sql_database",
                "Sql/servers/databases",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let policy = r.properties.get("connectionPolicy");
                let timeout = policy
                    .and_then(|p| p.get("connectionTimeout"))
                    .and_then(|v| v.as_f64());
                match timeout {
                    Some(_) => None,
                    None => Some("Connection timeout not configured".into()),
                }
            })),
            severity: Severity::Low,
            title: "SQL connection timeout not configured",
            description: "Without connection timeout settings, idle sessions \
                          may persist indefinitely, wasting resources.",
            remediation: Some("Configure connectionPolicy timeout to close idle connections."),
        },
        ScanRule {
            cwe_id: "CWE-16",
            resource_type_patterns: &[
                "Sql/servers",
                "sql_server",
                "sql_database",
                "Sql/servers/databases",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let va = r.properties.get("vulnerabilityAssessments");
                let scans = r
                    .properties
                    .get("recurringScans")
                    .and_then(|v| v.get("isEnabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if va.is_some() || scans {
                    None
                } else {
                    Some("Vulnerability assessment not configured".into())
                }
            })),
            severity: Severity::Medium,
            title: "SQL vulnerability assessment not configured",
            description: "Without recurring vulnerability scans, SQL \
                          misconfigurations may go undetected.",
            remediation: Some(
                "Enable vulnerability assessment with recurring scans on the SQL Server.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-755",
            resource_type_patterns: &[
                "Sql/servers",
                "sql_server",
                "sql_database",
                "Sql/servers/databases",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let fg = r.properties.get("failoverGroups");
                match fg {
                    Some(v) if v.is_array() && !v.as_array().unwrap().is_empty() => None,
                    Some(_) => None,
                    None => Some("No failover group configured for disaster recovery".into()),
                }
            })),
            severity: Severity::Medium,
            title: "SQL Server has no failover group",
            description: "Without a failover group, database availability \
                          depends on a single region with no automatic recovery.",
            remediation: Some("Configure a failover group for automatic geo-replication."),
        },
        ScanRule {
            cwe_id: "CWE-656",
            resource_type_patterns: &[
                "Sql/servers",
                "sql_server",
                "sql_database",
                "Sql/servers/databases",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let pe = r.properties.get("privateEndpointConnections");
                let has_pe = pe
                    .and_then(|v| v.as_array())
                    .map(|arr| !arr.is_empty())
                    .unwrap_or(false);
                if has_pe {
                    None
                } else {
                    Some("No private endpoint — relying on public firewall rules only".into())
                }
            })),
            severity: Severity::Medium,
            title: "SQL Server has no private endpoint",
            description: "Without a private endpoint, the SQL Server is \
                          accessible only via public IP and firewall rules.",
            remediation: Some(
                "Configure a private endpoint to restrict access to the virtual network.",
            ),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sqldb_rule_count() {
        let rules = sqldb_rules();
        assert!(
            rules.len() >= 8,
            "expected 8+ SQL DB rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_sqldb_rules_have_remediation() {
        for rule in &sqldb_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_sqldb_unique_cwes() {
        let rules = sqldb_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 8,
            "expected 8+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
