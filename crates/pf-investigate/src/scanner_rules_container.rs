//! Scanner rules for container registry security.
//!
//! Covers CWEs related to image integrity, access control, network
//! exposure, and policy enforcement for Azure Container Registry.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Container registry security rules.
pub fn container_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-494",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let status = r
                    .properties
                    .get("trustPolicy")
                    .and_then(|v| v.get("status"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if status == "enabled" {
                    None
                } else {
                    Some(format!(
                        "Content trust not enabled (trustPolicy.status='{status}')"
                    ))
                }
            })),
            severity: Severity::High,
            title: "Container registry content trust not enabled",
            description: "Without content trust, pulled images lack integrity \
                          verification and may be tampered with in transit.",
            remediation: Some("Enable content trust by setting trustPolicy.status to enabled."),
        },
        ScanRule {
            cwe_id: "CWE-434",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let status = r
                    .properties
                    .get("quarantinePolicy")
                    .and_then(|v| v.get("status"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if status == "enabled" {
                    None
                } else {
                    Some("Image quarantine policy not enabled".into())
                }
            })),
            severity: Severity::Medium,
            title: "Container registry quarantine not enabled",
            description: "Without quarantine, uploaded images are immediately \
                          available without scanning for malicious content.",
            remediation: Some(
                "Enable quarantinePolicy.status to quarantine images until verified.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-272",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let admin = r
                    .properties
                    .get("adminUserEnabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if admin {
                    Some("Admin user is enabled — violates least privilege".into())
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "Container registry admin user enabled",
            description: "The admin account grants full push/pull access and \
                          cannot be scoped, violating least privilege.",
            remediation: Some("Disable adminUserEnabled and use AAD service principals."),
        },
        ScanRule {
            cwe_id: "CWE-285",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let default_action = r
                    .properties
                    .get("networkRuleSet")
                    .and_then(|v| v.get("defaultAction"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if default_action == "Deny" {
                    None
                } else {
                    Some(format!(
                        "Network rule default action is '{default_action}' — should be Deny"
                    ))
                }
            })),
            severity: Severity::High,
            title: "Container registry missing network rules",
            description: "Without network rules set to deny by default, the \
                          registry accepts connections from any network.",
            remediation: Some("Configure networkRuleSet with defaultAction set to Deny."),
        },
        ScanRule {
            cwe_id: "CWE-552",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let access = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if access == "Disabled" {
                    None
                } else {
                    Some(format!(
                        "Public network access is '{access}' — should be Disabled"
                    ))
                }
            })),
            severity: Severity::High,
            title: "Container registry publicly accessible",
            description: "Public network access exposes the registry to the \
                          internet, increasing the attack surface.",
            remediation: Some("Set publicNetworkAccess to Disabled and use private endpoints."),
        },
        ScanRule {
            cwe_id: "CWE-345",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let retention = r
                    .properties
                    .get("policies")
                    .and_then(|v| v.get("retentionPolicy"))
                    .and_then(|v| v.get("status"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if retention == "enabled" {
                    None
                } else {
                    Some("No retention or scanning policy configured".into())
                }
            })),
            severity: Severity::Medium,
            title: "Container registry image verification not configured",
            description: "Without retention policies and image scanning, \
                          stale or vulnerable images may persist in the registry.",
            remediation: Some("Enable retention policy and configure image scanning via Defender."),
        },
        ScanRule {
            cwe_id: "CWE-213",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let endpoints = r
                    .properties
                    .get("privateEndpointConnections")
                    .and_then(|v| v.as_array());
                match endpoints {
                    Some(arr) if !arr.is_empty() => None,
                    _ => Some("No private endpoint connections configured".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Container registry has no private endpoints",
            description: "Without private endpoints, traffic to the registry \
                          traverses the public internet, risking data exposure.",
            remediation: Some(
                "Create private endpoint connections to restrict access to your VNet.",
            ),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_container_rule_count() {
        let rules = container_rules();
        assert!(
            rules.len() >= 7,
            "expected 7+ container rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_container_rules_have_remediation() {
        for rule in &container_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_container_unique_cwes() {
        let rules = container_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 6,
            "expected 6+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
