//! Scanner rules for audit logging, diagnostics, and monitoring.
//!
//! Covers CWEs related to insufficient logging, missing diagnostic
//! settings, alert configuration, and audit trail requirements.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Audit and logging security rules.
pub fn logging_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-223",
            resource_type_patterns: &["diagnostic_setting", "insights/diagnosticSettings"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let logs = r.properties.get("logs").and_then(|v| v.as_array());
                match logs {
                    Some(arr) if !arr.is_empty() => {
                        let any_enabled = arr
                            .iter()
                            .any(|l| l.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false));
                        if any_enabled {
                            None
                        } else {
                            Some("All log categories are disabled".into())
                        }
                    }
                    _ => Some("No log categories configured in diagnostic setting".into()),
                }
            })),
            severity: Severity::High,
            title: "Diagnostic setting with no enabled logs",
            description: "Diagnostic settings with all logs disabled provide \
                          no audit trail for security investigations.",
            remediation: Some("Enable at least audit and security log categories."),
        },
        ScanRule {
            cwe_id: "CWE-778",
            resource_type_patterns: &["Sql/servers", "sql_server"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let auditing = r
                    .properties
                    .get("auditingSettings")
                    .and_then(|v| v.get("state"))
                    .and_then(|v| v.as_str());
                match auditing {
                    Some("Enabled") => None,
                    _ => Some("SQL Server auditing not enabled".into()),
                }
            })),
            severity: Severity::High,
            title: "SQL Server audit logging not enabled",
            description: "Without auditing, SQL operations cannot be traced \
                          for forensics or compliance requirements.",
            remediation: Some("Enable auditing on the SQL Server."),
        },
        ScanRule {
            cwe_id: "CWE-223",
            resource_type_patterns: &["Sql/servers", "sql_server"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let atp = r
                    .properties
                    .get("advancedThreatProtectionSettings")
                    .and_then(|v| v.get("state"))
                    .and_then(|v| v.as_str());
                match atp {
                    Some("Enabled") => None,
                    _ => Some("SQL Advanced Threat Protection not enabled".into()),
                }
            })),
            severity: Severity::High,
            title: "SQL Advanced Threat Protection disabled",
            description: "Advanced Threat Protection detects anomalous SQL \
                          activities indicating potential attacks.",
            remediation: Some("Enable Advanced Threat Protection on the SQL Server."),
        },
        ScanRule {
            cwe_id: "CWE-779",
            resource_type_patterns: &["log_analytics_workspace", "OperationalInsights/workspaces"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let cap = r
                    .properties
                    .get("workspaceCapping")
                    .and_then(|v| v.get("dailyQuotaGb"))
                    .and_then(|v| v.as_f64());
                match cap {
                    Some(gb) if gb < 1.0 => Some(format!(
                        "Daily ingestion cap is {gb} GB — may miss critical logs"
                    )),
                    _ => None,
                }
            })),
            severity: Severity::Medium,
            title: "Log Analytics workspace with low ingestion cap",
            description: "A very low daily quota may cause log data loss \
                          when the cap is reached, hiding security events.",
            remediation: Some("Increase the daily ingestion cap or remove it."),
        },
        ScanRule {
            cwe_id: "CWE-778",
            resource_type_patterns: &["Web/sites", "app_service", "function_app"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let http_logging = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("httpLoggingEnabled"))
                    .and_then(|v| v.as_bool());
                match http_logging {
                    Some(true) => None,
                    _ => Some("HTTP logging not enabled on App Service".into()),
                }
            })),
            severity: Severity::Medium,
            title: "App Service HTTP logging disabled",
            description: "Without HTTP logging, web request patterns and \
                          potential attacks cannot be analyzed.",
            remediation: Some("Enable httpLoggingEnabled in the site config."),
        },
        ScanRule {
            cwe_id: "CWE-778",
            resource_type_patterns: &["Web/sites", "app_service", "function_app"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let detailed = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("detailedErrorLoggingEnabled"))
                    .and_then(|v| v.as_bool());
                match detailed {
                    Some(true) => None,
                    _ => Some("Detailed error logging not enabled".into()),
                }
            })),
            severity: Severity::Low,
            title: "App Service detailed error logging disabled",
            description: "Detailed error logs help diagnose application \
                          failures and potential security issues.",
            remediation: Some("Enable detailedErrorLoggingEnabled in the site config."),
        },
        ScanRule {
            cwe_id: "CWE-223",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let logging = r
                    .properties
                    .get("diagnosticSettings")
                    .and_then(|v| v.as_array())
                    .map(|a| !a.is_empty());
                match logging {
                    Some(true) => None,
                    _ => Some("Storage account has no diagnostic settings".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Storage account without diagnostic logging",
            description: "Without diagnostic logs, storage access patterns \
                          and potential data exfiltration cannot be detected.",
            remediation: Some("Enable diagnostic settings for the storage account."),
        },
        ScanRule {
            cwe_id: "CWE-778",
            resource_type_patterns: &["ContainerService/managedClusters", "aks_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let diag = r
                    .properties
                    .get("addonProfiles")
                    .and_then(|v| v.get("omsagent"))
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool());
                match diag {
                    Some(true) => None,
                    _ => Some("AKS cluster monitoring agent not enabled".into()),
                }
            })),
            severity: Severity::High,
            title: "AKS cluster without monitoring agent",
            description: "Without the OMS agent, container logs and metrics \
                          are not collected for monitoring and alerting.",
            remediation: Some("Enable the omsagent addon profile on the AKS cluster."),
        },
        ScanRule {
            cwe_id: "CWE-223",
            resource_type_patterns: &["Network/applicationGateways", "application_gateway"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let diag = r
                    .properties
                    .get("diagnosticSettings")
                    .and_then(|v| v.as_array())
                    .map(|a| !a.is_empty());
                match diag {
                    Some(true) => None,
                    _ => Some("Application Gateway has no diagnostic settings".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Application Gateway without diagnostic logging",
            description: "Application Gateway access and firewall logs are \
                          essential for detecting web application attacks.",
            remediation: Some("Enable diagnostic settings on the Application Gateway."),
        },
        ScanRule {
            cwe_id: "CWE-117",
            resource_type_patterns: &["Web/sites", "app_service", "function_app"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let app_insights = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("appSettings"))
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter().any(|s| {
                            s.get("name").and_then(|n| n.as_str())
                                == Some("APPINSIGHTS_INSTRUMENTATIONKEY")
                                || s.get("name").and_then(|n| n.as_str())
                                    == Some("APPLICATIONINSIGHTS_CONNECTION_STRING")
                        })
                    });
                match app_insights {
                    Some(true) => None,
                    _ => Some("Application Insights not configured".into()),
                }
            })),
            severity: Severity::Medium,
            title: "App Service without Application Insights",
            description: "Application Insights provides application-level \
                          telemetry essential for detecting anomalies.",
            remediation: Some("Configure Application Insights for the App Service."),
        },
        ScanRule {
            cwe_id: "CWE-778",
            resource_type_patterns: &["Network/networkSecurityGroups", "networkSecurityGroup"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let flow_logs = r
                    .properties
                    .get("flowLogs")
                    .and_then(|v| v.as_array())
                    .map(|a| !a.is_empty());
                match flow_logs {
                    Some(true) => None,
                    _ => Some("NSG flow logs not enabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "NSG without flow logs",
            description: "NSG flow logs are essential for network traffic \
                          analysis and detecting lateral movement.",
            remediation: Some("Enable NSG flow logs and send to Log Analytics."),
        },
        ScanRule {
            cwe_id: "CWE-532",
            resource_type_patterns: &["insights/activityLogAlerts", "activity_log_alert"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let enabled = r.properties.get("enabled").and_then(|v| v.as_bool());
                match enabled {
                    Some(true) => None,
                    _ => Some("Activity log alert is disabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Activity log alert rule disabled",
            description: "Disabled activity log alerts may miss critical \
                          administrative actions requiring immediate attention.",
            remediation: Some("Enable the activity log alert."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_logging_rules_count() {
        let rules = logging_rules();
        assert!(
            rules.len() >= 10,
            "expected 10+ logging rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_logging_rules_have_remediation() {
        for rule in &logging_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} missing remediation",
                rule.title
            );
        }
    }
}
