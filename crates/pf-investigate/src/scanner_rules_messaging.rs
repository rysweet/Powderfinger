//! Scanner rules for Azure messaging services (Event Hub, Service Bus).
//!
//! Covers CWEs related to transport security, access control, network
//! exposure, and data protection for messaging infrastructure.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Event Hub and Service Bus security rules.
pub fn messaging_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-311",
            resource_type_patterns: &["EventHub/namespaces", "eventhub_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let tls = r
                    .properties
                    .get("minimumTlsVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if tls == "1.2" || tls == "1.3" {
                    None
                } else {
                    Some(format!("Event Hub TLS version is '{tls}', expected 1.2+"))
                }
            })),
            severity: Severity::High,
            title: "Event Hub weak TLS version",
            description: "TLS versions below 1.2 expose event data in transit \
                          to known cryptographic attacks.",
            remediation: Some("Set minimumTlsVersion to 1.2 on the namespace."),
        },
        ScanRule {
            cwe_id: "CWE-668",
            resource_type_patterns: &["EventHub/namespaces", "eventhub_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let public = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Enabled");
                if public == "Disabled" || public == "SecuredByPerimeter" {
                    None
                } else {
                    Some("Event Hub namespace allows public network access".into())
                }
            })),
            severity: Severity::High,
            title: "Event Hub public network access enabled",
            description: "Public access exposes the Event Hub to unauthorized \
                          message publishing and consumption.",
            remediation: Some("Disable public network access; use Private Endpoints."),
        },
        ScanRule {
            cwe_id: "CWE-260",
            resource_type_patterns: &["EventHub/namespaces", "eventhub_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let local_auth = r
                    .properties
                    .get("disableLocalAuth")
                    .and_then(|v| v.as_bool());
                match local_auth {
                    Some(true) => None,
                    _ => Some("Event Hub SAS key auth not disabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Event Hub local SAS authentication enabled",
            description: "SAS keys are stored in configuration files and cannot \
                          leverage Azure AD Conditional Access.",
            remediation: Some("Disable local auth; use Azure AD RBAC for access."),
        },
        ScanRule {
            cwe_id: "CWE-311",
            resource_type_patterns: &["ServiceBus/namespaces", "servicebus_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let tls = r
                    .properties
                    .get("minimumTlsVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if tls == "1.2" || tls == "1.3" {
                    None
                } else {
                    Some(format!("Service Bus TLS version is '{tls}', expected 1.2+"))
                }
            })),
            severity: Severity::High,
            title: "Service Bus weak TLS version",
            description: "TLS versions below 1.2 expose message data in transit \
                          to known cryptographic weaknesses.",
            remediation: Some("Set minimumTlsVersion to 1.2 on the namespace."),
        },
        ScanRule {
            cwe_id: "CWE-668",
            resource_type_patterns: &["ServiceBus/namespaces", "servicebus_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let public = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Enabled");
                if public == "Disabled" || public == "SecuredByPerimeter" {
                    None
                } else {
                    Some("Service Bus namespace allows public network access".into())
                }
            })),
            severity: Severity::High,
            title: "Service Bus public network access enabled",
            description: "Public access exposes the Service Bus to unauthorized \
                          message sending and receiving.",
            remediation: Some("Disable public network access; use Private Endpoints."),
        },
        ScanRule {
            cwe_id: "CWE-260",
            resource_type_patterns: &["ServiceBus/namespaces", "servicebus_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let local_auth = r
                    .properties
                    .get("disableLocalAuth")
                    .and_then(|v| v.as_bool());
                match local_auth {
                    Some(true) => None,
                    _ => Some("Service Bus SAS key auth not disabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Service Bus local SAS authentication enabled",
            description: "SAS keys stored in config are equivalent to passwords; \
                          Azure AD RBAC provides better governance.",
            remediation: Some("Disable local auth; use Azure AD RBAC for access."),
        },
        ScanRule {
            cwe_id: "CWE-770",
            resource_type_patterns: &["EventHub/namespaces", "eventhub_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let capture = r
                    .properties
                    .get("captureDescription")
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool());
                let auto_inflate = r
                    .properties
                    .get("isAutoInflateEnabled")
                    .and_then(|v| v.as_bool());
                if auto_inflate == Some(true) && capture != Some(true) {
                    Some("Auto-inflate enabled without capture — unbounded growth risk".into())
                } else {
                    None
                }
            })),
            severity: Severity::Low,
            title: "Event Hub auto-inflate without capture",
            description: "Auto-inflate allows unbounded throughput scaling \
                          without capture for audit, risking cost exhaustion.",
            remediation: Some("Enable capture when using auto-inflate for audit and cost control."),
        },
        ScanRule {
            cwe_id: "CWE-778",
            resource_type_patterns: &["ServiceBus/namespaces", "servicebus_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let diag = r
                    .properties
                    .get("diagnosticLogsEnabled")
                    .and_then(|v| v.as_bool());
                match diag {
                    Some(true) => None,
                    _ => Some("Service Bus diagnostic logging not enabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Service Bus diagnostic logging disabled",
            description: "Without diagnostic logs, message flow anomalies and \
                          unauthorized access cannot be detected.",
            remediation: Some("Enable diagnostic settings on the Service Bus namespace."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_messaging_rule_count() {
        let rules = messaging_rules();
        assert!(
            rules.len() >= 8,
            "expected 8+ messaging rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_messaging_rules_have_remediation() {
        for rule in &messaging_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_messaging_unique_cwes() {
        let rules = messaging_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 4,
            "expected 4+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
