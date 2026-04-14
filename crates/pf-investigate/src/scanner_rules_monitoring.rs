//! Scanner rules for Azure monitoring, logging, and diagnostics.
//!
//! Covers CWEs related to insufficient logging, log exposure,
//! alert configuration, and audit trail completeness.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Monitoring and logging security rules.
pub fn monitoring_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-778",
            resource_type_patterns: &["Insights/activityLogAlerts", "activity_log_alert"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let enabled = r.properties.get("enabled").and_then(|v| v.as_bool());
                match enabled {
                    Some(true) => None,
                    _ => Some("Activity log alert is disabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Activity log alert disabled",
            description: "Disabled activity log alerts mean critical management \
                          operations go unmonitored.",
            remediation: Some("Enable activity log alerts for security-critical operations."),
        },
        ScanRule {
            cwe_id: "CWE-223",
            resource_type_patterns: &["OperationalInsights/workspaces", "log_analytics_workspace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let cap = r
                    .properties
                    .get("workspaceCapping")
                    .and_then(|v| v.get("dailyQuotaGb"))
                    .and_then(|v| v.as_f64());
                match cap {
                    Some(gb) if gb > 0.0 && gb < 1.0 => {
                        Some(format!("Daily cap is {gb}GB — may omit security events"))
                    }
                    _ => None,
                }
            })),
            severity: Severity::Medium,
            title: "Log Analytics workspace has low daily cap",
            description: "A very low daily ingestion cap may cause important \
                          security events to be omitted when the cap is reached.",
            remediation: Some("Review daily cap to ensure security logs are not truncated."),
        },
        ScanRule {
            cwe_id: "CWE-668",
            resource_type_patterns: &["OperationalInsights/workspaces", "log_analytics_workspace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let access = r
                    .properties
                    .get("publicNetworkAccessForIngestion")
                    .and_then(|v| v.as_str());
                let query_access = r
                    .properties
                    .get("publicNetworkAccessForQuery")
                    .and_then(|v| v.as_str());
                // Only flag when properties are explicitly set to Enabled
                if access == Some("Enabled") && query_access == Some("Enabled") {
                    Some(
                        "Log Analytics workspace publicly accessible for ingestion and query"
                            .into(),
                    )
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "Log Analytics publicly accessible",
            description: "Public access to logs may expose sensitive security \
                          event data stored in the workspace.",
            remediation: Some("Use Private Link for Log Analytics ingestion and queries."),
        },
        ScanRule {
            cwe_id: "CWE-779",
            resource_type_patterns: &["Insights/diagnosticSettings", "diagnostic_setting"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let logs = r.properties.get("logs").and_then(|v| v.as_array());
                if let Some(arr) = logs {
                    let enabled_count = arr
                        .iter()
                        .filter(|l| l.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false))
                        .count();
                    if enabled_count > 20 {
                        return Some(format!(
                            "{enabled_count} log categories enabled — may log excessive data"
                        ));
                    }
                }
                None
            })),
            severity: Severity::Low,
            title: "Diagnostic settings log excessive categories",
            description: "Logging too many categories increases costs and may \
                          expose sensitive operational data unnecessarily.",
            remediation: Some("Enable only security-relevant log categories."),
        },
        ScanRule {
            cwe_id: "CWE-497",
            resource_type_patterns: &["Insights/components", "application_insights"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sampling = r
                    .properties
                    .get("samplingPercentage")
                    .and_then(|v| v.as_f64());
                let public = r
                    .properties
                    .get("publicNetworkAccessForIngestion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Enabled");
                if public == "Enabled" {
                    Some(
                        "Application Insights publicly accessible — telemetry data exposure".into(),
                    )
                } else if let Some(pct) = sampling {
                    if pct < 10.0 {
                        Some(format!("Sampling at {pct}% — security events may be lost"))
                    } else {
                        None
                    }
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "Application Insights publicly accessible",
            description: "Public ingestion access to Application Insights may \
                          expose system data including request paths and errors.",
            remediation: Some("Use Private Link for Application Insights ingestion."),
        },
        ScanRule {
            cwe_id: "CWE-117",
            resource_type_patterns: &["Insights/components", "application_insights"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let disable_ip = r
                    .properties
                    .get("disableIpMasking")
                    .and_then(|v| v.as_bool());
                match disable_ip {
                    Some(true) => {
                        Some("IP masking disabled — client IPs stored in telemetry".into())
                    }
                    _ => None,
                }
            })),
            severity: Severity::Medium,
            title: "Application Insights IP masking disabled",
            description: "Without IP masking, client IP addresses are logged \
                          in telemetry, risking improper output neutralization.",
            remediation: Some("Enable IP masking (set disableIpMasking to false)."),
        },
        ScanRule {
            cwe_id: "CWE-778",
            resource_type_patterns: &["Security/autoProvisioningSettings", "security_center"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let auto = r.properties.get("autoProvision").and_then(|v| v.as_str());
                match auto {
                    Some("On") => None,
                    _ => Some("Security Center auto-provisioning not enabled".into()),
                }
            })),
            severity: Severity::High,
            title: "Security Center auto-provisioning disabled",
            description: "Without auto-provisioning, new resources are not \
                          automatically covered by security monitoring.",
            remediation: Some("Enable auto-provisioning in Microsoft Defender for Cloud."),
        },
        ScanRule {
            cwe_id: "CWE-754",
            resource_type_patterns: &["Insights/metricAlerts", "metric_alert"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let enabled = r.properties.get("enabled").and_then(|v| v.as_bool());
                let actions = r.properties.get("actions").and_then(|v| v.as_array());
                match (enabled, actions) {
                    (Some(true), Some(arr)) if !arr.is_empty() => None,
                    (Some(true), _) => Some("Metric alert has no action groups".into()),
                    _ => Some("Metric alert is disabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Metric alert without action groups",
            description: "Alerts without action groups fail to notify operators \
                          of unusual conditions requiring attention.",
            remediation: Some("Add action groups to metric alerts for notification."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_monitoring_rule_count() {
        let rules = monitoring_rules();
        assert!(
            rules.len() >= 8,
            "expected 8+ monitoring rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_monitoring_rules_have_remediation() {
        for rule in &monitoring_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_monitoring_unique_cwes() {
        let rules = monitoring_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 6,
            "expected 6+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
