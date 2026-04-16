//! Scanner rules for Azure Monitor, diagnostics, and alerting.
//! Covers CWEs related to logging completeness, alert configuration,
//! diagnostic settings, and security event monitoring.
use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Monitoring, diagnostics, and alerting rules.
pub fn monitor_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-223",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let diag = r
                    .properties
                    .get("diagnosticSettings")
                    .and_then(|v| v.as_array());
                match diag {
                    Some(arr) if !arr.is_empty() => None,
                    _ => Some("Key Vault has no diagnostic settings — audit events omitted".into()),
                }
            })),
            severity: Severity::High,
            title: "Key Vault missing diagnostic settings",
            description: "Without diagnostic settings, Key Vault access and \
                          management events are not captured for audit.",
            remediation: Some("Enable diagnostic settings with AuditEvent category on Key Vault."),
        },
        ScanRule {
            cwe_id: "CWE-117",
            resource_type_patterns: &["diagnostic_setting", "Insights/diagnosticSettings"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let workspace = r.properties.get("workspaceId");
                let storage = r.properties.get("storageAccountId");
                let eventhub = r.properties.get("eventHubAuthorizationRuleId");
                if workspace.is_some() || storage.is_some() || eventhub.is_some() {
                    None
                } else {
                    Some("Diagnostic setting has no destination — logs lost".into())
                }
            })),
            severity: Severity::High,
            title: "Diagnostic setting without destination",
            description: "A diagnostic setting without a log destination \
                          silently drops security-relevant log entries.",
            remediation: Some(
                "Configure a Log Analytics workspace, storage account, or Event Hub destination.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-221",
            resource_type_patterns: &["log_analytics_workspace", "OperationalInsights/workspaces"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let retention = r
                    .properties
                    .get("retentionInDays")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                if retention >= 365.0 {
                    None
                } else {
                    Some(format!(
                        "Log retention is {retention} days — insufficient for annual audit"
                    ))
                }
            })),
            severity: Severity::Medium,
            title: "Log Analytics retention below 365 days",
            description: "Retention below one year may cause information loss \
                          for compliance investigations and annual audits.",
            remediation: Some("Set retentionInDays to 365 or higher."),
        },
        ScanRule {
            cwe_id: "CWE-222",
            resource_type_patterns: &["diagnostic_setting", "Insights/diagnosticSettings"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let categories = r
                    .properties
                    .get("logs")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter(|log| {
                                log.get("enabled")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(false)
                            })
                            .count()
                    })
                    .unwrap_or(0);
                if categories >= 3 {
                    None
                } else {
                    Some(format!(
                        "Only {categories} log categories enabled — security info truncated"
                    ))
                }
            })),
            severity: Severity::Medium,
            title: "Diagnostic settings with incomplete categories",
            description: "Too few log categories means security-relevant \
                          information is truncated from the audit trail.",
            remediation: Some("Enable all security-relevant log categories."),
        },
        ScanRule {
            cwe_id: "CWE-248",
            resource_type_patterns: &["activity_log_alert", "Insights/activityLogAlerts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let enabled = r
                    .properties
                    .get("enabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if enabled {
                    None
                } else {
                    Some("Activity log alert is disabled".into())
                }
            })),
            severity: Severity::Medium,
            title: "Activity log alert disabled",
            description: "Disabled alerts mean service health events and \
                          security exceptions go unhandled.",
            remediation: Some("Enable the activity log alert."),
        },
        ScanRule {
            cwe_id: "CWE-390",
            resource_type_patterns: &["metric_alert", "Insights/metricAlerts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let actions = r.properties.get("actions").and_then(|v| v.as_array());
                match actions {
                    Some(arr) if !arr.is_empty() => None,
                    _ => Some("Alert rule has no action group — detects but cannot act".into()),
                }
            })),
            severity: Severity::High,
            title: "Alert rule without action group",
            description: "An alert rule without action groups detects error \
                          conditions but takes no remediation action.",
            remediation: Some("Attach an action group to the alert rule."),
        },
        ScanRule {
            cwe_id: "CWE-391",
            resource_type_patterns: &["log_analytics_workspace", "OperationalInsights/workspaces"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let saved_searches = r
                    .properties
                    .get("savedSearches")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter().any(|s| {
                            let query = s.get("query").and_then(|v| v.as_str()).unwrap_or("");
                            query.contains("SigninLogs")
                                && (query.contains("failure") || query.contains("ResultType != 0"))
                        })
                    })
                    .unwrap_or(false);
                if saved_searches {
                    None
                } else {
                    Some("No saved search for authentication failures".into())
                }
            })),
            severity: Severity::Medium,
            title: "No log alert for authentication failures",
            description: "Without monitoring for authentication failures, \
                          brute-force and credential-stuffing attacks go unchecked.",
            remediation: Some("Create a log alert query for failed sign-in events."),
        },
        ScanRule {
            cwe_id: "CWE-252",
            resource_type_patterns: &["activity_log_alert", "Insights/activityLogAlerts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let conditions = r
                    .properties
                    .get("condition")
                    .and_then(|v| v.get("allOf"))
                    .and_then(|v| v.as_array());
                let has_deployment = conditions
                    .map(|arr| {
                        arr.iter().any(|c| {
                            let field = c.get("field").and_then(|v| v.as_str()).unwrap_or("");
                            let eq = c.get("equals").and_then(|v| v.as_str()).unwrap_or("");
                            field == "operationName" && eq.contains("deployments")
                        })
                    })
                    .unwrap_or(false);
                if has_deployment {
                    None
                } else {
                    Some("No alert for deployment operations".into())
                }
            })),
            severity: Severity::Low,
            title: "No alert for failed deployments",
            description: "Deployment failures without alerts leave return \
                          values unchecked, hiding infrastructure issues.",
            remediation: Some("Create an activity log alert for deployment operations."),
        },
        ScanRule {
            cwe_id: "CWE-537",
            resource_type_patterns: &["diagnostic_setting", "Insights/diagnosticSettings"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let storage = r
                    .properties
                    .get("storageAccountId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if storage.is_empty() {
                    None
                } else {
                    let has_encryption = r
                        .properties
                        .get("storageAccountEncrypted")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    if has_encryption {
                        None
                    } else {
                        Some("Diagnostic logs sent to unencrypted storage".into())
                    }
                }
            })),
            severity: Severity::High,
            title: "Diagnostic logs sent to insecure storage",
            description: "Diagnostic logs containing sensitive runtime error \
                          information stored without encryption at rest.",
            remediation: Some("Ensure the destination storage account has encryption enabled."),
        },
        ScanRule {
            cwe_id: "CWE-544",
            resource_type_patterns: &["Sql/servers", "sql_server"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let audit = r
                    .properties
                    .get("auditingSettings")
                    .and_then(|v| v.get("state"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if audit == "Enabled" {
                    None
                } else {
                    Some("SQL Server auditing not enabled".into())
                }
            })),
            severity: Severity::High,
            title: "SQL Server auditing disabled",
            description: "Without auditing, SQL Server errors and security \
                          events lack standardized handling and retention.",
            remediation: Some("Enable auditing on the SQL Server."),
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
                    Some(gb) if gb > 0.0 => None,
                    _ => {
                        Some("No daily ingestion cap — risk of excessive log data and cost".into())
                    }
                }
            })),
            severity: Severity::Low,
            title: "Log Analytics has no daily cap",
            description: "Without a daily ingestion cap, excessive logging \
                          can cause cost overruns and storage exhaustion.",
            remediation: Some("Set a dailyQuotaGb on the Log Analytics workspace."),
        },
        ScanRule {
            cwe_id: "CWE-388",
            resource_type_patterns: &["action_group", "Insights/actionGroups"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let enabled = r
                    .properties
                    .get("enabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let receivers = r
                    .properties
                    .get("emailReceivers")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0);
                if enabled && receivers > 0 {
                    None
                } else if !enabled {
                    Some("Action group is disabled".into())
                } else {
                    Some("Action group has no email receivers".into())
                }
            })),
            severity: Severity::Medium,
            title: "Action group not properly configured",
            description: "Action groups without receivers mean detected errors \
                          are handled but notifications are never delivered.",
            remediation: Some("Enable the action group and add at least one email receiver."),
        },
        ScanRule {
            cwe_id: "CWE-550",
            resource_type_patterns: &["application_insights", "Insights/components"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sampling = r
                    .properties
                    .get("samplingPercentage")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(100.0);
                if sampling >= 50.0 {
                    None
                } else {
                    Some(format!(
                        "Application Insights sampling at {sampling}% — too much data lost"
                    ))
                }
            })),
            severity: Severity::Low,
            title: "Application Insights sampling too aggressive",
            description: "Aggressive sampling drops security-relevant error \
                          messages that may contain sensitive information indicators.",
            remediation: Some("Set samplingPercentage to at least 50."),
        },
        ScanRule {
            cwe_id: "CWE-396",
            resource_type_patterns: &["metric_alert", "Insights/metricAlerts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let scopes = r.properties.get("scopes").and_then(|v| v.as_array());
                let is_subscription_wide = scopes
                    .map(|arr| {
                        arr.iter().any(|s| {
                            let scope = s.as_str().unwrap_or("");
                            scope.matches('/').count() <= 2
                        })
                    })
                    .unwrap_or(false);
                if is_subscription_wide {
                    Some("Alert rule scoped to entire subscription — too broad".into())
                } else {
                    None
                }
            })),
            severity: Severity::Low,
            title: "Alert rule with overly broad scope",
            description: "Subscription-wide alert rules generate excessive \
                          noise, equivalent to catching generic exceptions.",
            remediation: Some("Scope alert rules to specific resource groups or resources."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_monitor_rule_count() {
        assert!(monitor_rules().len() >= 14, "expected 14+ monitor rules");
    }
    #[test]
    fn test_monitor_rules_have_remediation() {
        for r in &monitor_rules() {
            assert!(r.remediation.is_some(), "{} missing remediation", r.title);
        }
    }
    #[test]
    fn test_monitor_unique_cwes() {
        let ids: std::collections::HashSet<_> = monitor_rules().iter().map(|r| r.cwe_id).collect();
        assert!(
            ids.len() >= 14,
            "expected 14+ unique CWEs, got {}",
            ids.len()
        );
    }
}
