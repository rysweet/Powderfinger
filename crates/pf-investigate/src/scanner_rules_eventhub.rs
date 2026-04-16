//! Scanner rules for Azure Event Hub security configuration.
//!
//! Covers CWEs related to encryption, network isolation, capture policies,
//! throttling, firewall rules, and shared access management.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Event Hub namespace security rules.
pub fn eventhub_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-310",
            resource_type_patterns: &["EventHub/namespaces", "eventhub_namespace"],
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
                    None => Some("No encryption configuration on Event Hub namespace".into()),
                }
            })),
            severity: Severity::High,
            title: "Event Hub not using customer-managed encryption key",
            description: "Encryption at rest should use a customer-managed key \
                          (CMK) in Key Vault for key lifecycle control.",
            remediation: Some("Configure encryption with keySource set to Microsoft.KeyVault."),
        },
        ScanRule {
            cwe_id: "CWE-297",
            resource_type_patterns: &["EventHub/namespaces", "eventhub_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let pe = r.properties.get("privateEndpointConnections");
                let empty = pe
                    .and_then(|v| v.as_array())
                    .map(|a| a.is_empty())
                    .unwrap_or(true);
                if empty {
                    Some("No private endpoint connections configured".into())
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "Event Hub namespace has no private endpoint",
            description: "Without private endpoints, traffic traverses the public \
                          internet where certificate host mismatch attacks are possible.",
            remediation: Some("Create a private endpoint connection for the Event Hub namespace."),
        },
        ScanRule {
            cwe_id: "CWE-402",
            resource_type_patterns: &["EventHub/namespaces", "eventhub_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let enabled = r
                    .properties
                    .get("captureDescription")
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if enabled {
                    None
                } else {
                    Some("Event capture is not enabled for archival".into())
                }
            })),
            severity: Severity::Medium,
            title: "Event Hub capture feature not enabled",
            description: "Without capture, events are not archived to secure \
                          storage, risking data loss and audit gaps.",
            remediation: Some("Enable captureDescription with a secure storage destination."),
        },
        ScanRule {
            cwe_id: "CWE-799",
            resource_type_patterns: &["EventHub/namespaces", "eventhub_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let auto_inflate = r
                    .properties
                    .get("isAutoInflateEnabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let max_tu = r
                    .properties
                    .get("maximumThroughputUnits")
                    .and_then(|v| v.as_f64());
                if auto_inflate && max_tu.is_some() {
                    None
                } else {
                    Some("No throttling configured (auto-inflate or max TU missing)".into())
                }
            })),
            severity: Severity::Medium,
            title: "Event Hub namespace has no throughput throttling",
            description: "Without auto-inflate limits, the namespace is vulnerable \
                          to uncontrolled interaction frequency and cost spikes.",
            remediation: Some("Enable isAutoInflateEnabled and set maximumThroughputUnits."),
        },
        ScanRule {
            cwe_id: "CWE-940",
            resource_type_patterns: &["EventHub/namespaces", "eventhub_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let action = r
                    .properties
                    .get("networkRuleSets")
                    .and_then(|v| v.get("defaultAction"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if action == "Deny" {
                    None
                } else {
                    Some(format!(
                        "Network rule default action is '{action}', not Deny"
                    ))
                }
            })),
            severity: Severity::High,
            title: "Event Hub namespace firewall not configured",
            description: "Without a deny-by-default firewall, any network source \
                          can reach the namespace without verification.",
            remediation: Some(
                "Set networkRuleSets.defaultAction to Deny and whitelist required IPs.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-942",
            resource_type_patterns: &["EventHub/namespaces", "eventhub_namespace"],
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
            title: "Event Hub namespace allows public network access",
            description: "Public network access exposes the namespace to \
                          cross-domain attacks from untrusted networks.",
            remediation: Some("Set publicNetworkAccess to Disabled."),
        },
        ScanRule {
            cwe_id: "CWE-547",
            resource_type_patterns: &["EventHub/namespaces", "eventhub_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let rules = r
                    .properties
                    .get("authorizationRules")
                    .and_then(|v| v.as_array());
                match rules {
                    Some(arr) => {
                        let has_root = arr.iter().any(|rule| {
                            rule.get("name").and_then(|n| n.as_str()).unwrap_or("")
                                == "RootManageSharedAccessKey"
                        });
                        if has_root {
                            Some("Default RootManageSharedAccessKey still present".into())
                        } else {
                            None
                        }
                    }
                    None => None,
                }
            })),
            severity: Severity::Medium,
            title: "Event Hub uses default RootManageSharedAccessKey",
            description: "The built-in root key grants full control and is a \
                          hard-coded security constant that should be replaced.",
            remediation: Some("Remove RootManageSharedAccessKey and create scoped SAS policies."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_eventhub_rule_count() {
        let rules = eventhub_rules();
        assert!(
            rules.len() >= 7,
            "expected 7+ eventhub rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_eventhub_rules_have_remediation() {
        for rule in &eventhub_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_eventhub_unique_cwes() {
        let rules = eventhub_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 7,
            "expected 7+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
