//! Scanner rules for Azure Service Bus security configuration.
//!
//! Covers CWEs related to encryption, authentication, duplicate detection,
//! naming, network access, diagnostics, and SKU tier hardening.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Service Bus namespace security rules.
pub fn servicebus_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-325",
            resource_type_patterns: &["ServiceBus/namespaces", "servicebus_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let enc = r.properties.get("encryption");
                match enc {
                    Some(v) => {
                        let src = v.get("keySource").and_then(|s| s.as_str()).unwrap_or("");
                        if src == "Microsoft.KeyVault" {
                            None
                        } else {
                            Some(format!(
                                "Encryption keySource is '{src}', not customer-managed"
                            ))
                        }
                    }
                    None => Some("No encryption configuration on Service Bus namespace".into()),
                }
            })),
            severity: Severity::High,
            title: "Service Bus not using customer-managed encryption key",
            description: "Missing CMK means encryption uses platform-managed keys \
                          without customer control over the cryptographic step.",
            remediation: Some("Configure encryption with keySource set to Microsoft.KeyVault."),
        },
        ScanRule {
            cwe_id: "CWE-302",
            resource_type_patterns: &["ServiceBus/namespaces", "servicebus_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let rules = r
                    .properties
                    .get("authorizationRules")
                    .and_then(|v| v.as_array());
                match rules {
                    Some(arr) => {
                        let has_manage = arr.iter().any(|rule| {
                            rule.get("rights")
                                .and_then(|v| v.as_array())
                                .map(|rights| {
                                    rights.iter().any(|r| r.as_str().unwrap_or("") == "Manage")
                                })
                                .unwrap_or(false)
                        });
                        if has_manage {
                            Some("Authorization rule with Manage rights found".into())
                        } else {
                            None
                        }
                    }
                    None => None,
                }
            })),
            severity: Severity::High,
            title: "Service Bus shared access policy is overly broad",
            description: "Policies with Manage rights bypass assumed-immutable \
                          permission boundaries and can alter the namespace.",
            remediation: Some("Create scoped policies with only Send or Listen rights."),
        },
        ScanRule {
            cwe_id: "CWE-353",
            resource_type_patterns: &["ServiceBus/namespaces", "servicebus_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let dup = r
                    .properties
                    .get("requiresDuplicateDetection")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if dup {
                    None
                } else {
                    Some("Duplicate detection not enabled on namespace".into())
                }
            })),
            severity: Severity::Medium,
            title: "Service Bus missing duplicate detection",
            description: "Without duplicate detection, message integrity cannot \
                          be verified and replay attacks are possible.",
            remediation: Some("Enable requiresDuplicateDetection on queues and topics."),
        },
        ScanRule {
            cwe_id: "CWE-641",
            resource_type_patterns: &["ServiceBus/namespaces", "servicebus_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sku = r
                    .properties
                    .get("sku")
                    .and_then(|v| v.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if sku == "Basic" {
                    Some("Service Bus uses Basic SKU which lacks security features".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "Service Bus namespace uses Basic SKU",
            description: "Basic tier lacks security features like VNet rules, \
                          IP filtering, and private endpoints.",
            remediation: Some("Upgrade sku.name to Standard or Premium for security controls."),
        },
        ScanRule {
            cwe_id: "CWE-650",
            resource_type_patterns: &["ServiceBus/namespaces", "servicebus_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let access = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Enabled");
                if access == "Disabled" {
                    None
                } else {
                    Some(format!("publicNetworkAccess is '{access}'"))
                }
            })),
            severity: Severity::High,
            title: "Service Bus allows public network access",
            description: "Public access trusts HTTP-level permission methods \
                          that can be exploited from untrusted networks.",
            remediation: Some("Set publicNetworkAccess to Disabled."),
        },
        ScanRule {
            cwe_id: "CWE-201",
            resource_type_patterns: &["ServiceBus/namespaces", "servicebus_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let diag = r.properties.get("diagnosticSettings");
                let empty = diag
                    .and_then(|v| v.as_array())
                    .map(|a| a.is_empty())
                    .unwrap_or(true);
                if empty {
                    Some("No diagnostic settings configured".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "Service Bus has no diagnostic settings",
            description: "Without diagnostics, sensitive operational data may be \
                          sent to default channels without proper controls.",
            remediation: Some("Configure diagnosticSettings to send logs to a secure workspace."),
        },
        ScanRule {
            cwe_id: "CWE-937",
            resource_type_patterns: &["ServiceBus/namespaces", "servicebus_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let tier = r
                    .properties
                    .get("sku")
                    .and_then(|v| v.get("tier"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if tier == "Premium" {
                    None
                } else {
                    Some(format!(
                        "SKU tier is '{tier}', not Premium — missing VNet/CMK support"
                    ))
                }
            })),
            severity: Severity::Medium,
            title: "Service Bus not using Premium tier",
            description: "Non-Premium tiers lack VNet integration and CMK \
                          support, using components with known limitations.",
            remediation: Some("Upgrade sku.tier to Premium for VNet integration and CMK."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_servicebus_rule_count() {
        let rules = servicebus_rules();
        assert!(
            rules.len() >= 7,
            "expected 7+ servicebus rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_servicebus_rules_have_remediation() {
        for rule in &servicebus_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_servicebus_unique_cwes() {
        let rules = servicebus_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 7,
            "expected 7+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
