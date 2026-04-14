//! Scanner rules for Azure Container Registry (ACR) and AKS extensions.
//!
//! Covers CWEs related to container image security, registry access,
//! cluster hardening, and workload isolation.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Container Registry and AKS extension rules.
pub fn container_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-829",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let quarantine = r
                    .properties
                    .get("quarantinePolicy")
                    .and_then(|v| v.get("status"))
                    .and_then(|v| v.as_str());
                match quarantine {
                    Some("enabled") => None,
                    _ => Some("Container quarantine policy not enabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "ACR quarantine policy disabled",
            description: "Without quarantine, pushed images are immediately \
                          available, risking inclusion of untrusted content.",
            remediation: Some("Enable quarantine policy on the container registry."),
        },
        ScanRule {
            cwe_id: "CWE-345",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let trust = r
                    .properties
                    .get("trustPolicy")
                    .and_then(|v| v.get("status"))
                    .and_then(|v| v.as_str());
                match trust {
                    Some("enabled") => None,
                    _ => Some("Content trust not enabled — image authenticity not verified".into()),
                }
            })),
            severity: Severity::High,
            title: "ACR content trust not enabled",
            description: "Without content trust, pulled images are not verified \
                          for authenticity, enabling supply chain attacks.",
            remediation: Some("Enable content trust (Docker Content Trust) on ACR."),
        },
        ScanRule {
            cwe_id: "CWE-552",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let admin = r
                    .properties
                    .get("adminUserEnabled")
                    .and_then(|v| v.as_bool());
                match admin {
                    Some(true) => Some("ACR admin user enabled — shared credential risk".into()),
                    _ => None,
                }
            })),
            severity: Severity::High,
            title: "ACR admin user enabled",
            description: "The admin user provides a shared credential that \
                          cannot be scoped or individually revoked.",
            remediation: Some("Disable admin user; use Azure AD service principals."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let access = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Enabled");
                if access == "Disabled" {
                    None
                } else {
                    Some("ACR allows public network access".into())
                }
            })),
            severity: Severity::High,
            title: "ACR public network access enabled",
            description: "Public ACR access allows anyone on the internet to \
                          attempt image pulls with stolen credentials.",
            remediation: Some("Disable public network access; use Private Endpoints."),
        },
        ScanRule {
            cwe_id: "CWE-272",
            resource_type_patterns: &["ContainerService/managedClusters", "kubernetes_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let local_accounts = r
                    .properties
                    .get("disableLocalAccounts")
                    .and_then(|v| v.as_bool());
                match local_accounts {
                    Some(true) => None,
                    _ => Some("AKS local accounts not disabled — privilege violation".into()),
                }
            })),
            severity: Severity::High,
            title: "AKS local accounts not disabled",
            description: "Local Kubernetes accounts bypass Azure AD and cannot \
                          be governed by Conditional Access policies.",
            remediation: Some("Set disableLocalAccounts to true on the AKS cluster."),
        },
        ScanRule {
            cwe_id: "CWE-937",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let scan = r
                    .properties
                    .get("vulnerabilityScanningEnabled")
                    .and_then(|v| v.as_bool());
                match scan {
                    Some(true) => None,
                    _ => Some("ACR vulnerability scanning not enabled".into()),
                }
            })),
            severity: Severity::High,
            title: "ACR image vulnerability scanning disabled",
            description: "Without vulnerability scanning, images with known \
                          CVEs can be deployed to production.",
            remediation: Some("Enable Microsoft Defender for Container Registries."),
        },
        ScanRule {
            cwe_id: "CWE-250",
            resource_type_patterns: &["ContainerService/managedClusters", "kubernetes_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let defender = r
                    .properties
                    .get("securityProfile")
                    .and_then(|v| v.get("defender"))
                    .and_then(|v| v.get("securityMonitoring"))
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool());
                match defender {
                    Some(true) => None,
                    _ => Some("AKS Defender security monitoring not enabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "AKS Defender not enabled",
            description: "Without Defender, runtime threats like privilege \
                          escalation in containers go undetected.",
            remediation: Some("Enable Microsoft Defender for Containers on the cluster."),
        },
        ScanRule {
            cwe_id: "CWE-668",
            resource_type_patterns: &["ContainerService/managedClusters", "kubernetes_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let api_access = r
                    .properties
                    .get("apiServerAccessProfile")
                    .and_then(|v| v.get("enablePrivateCluster"))
                    .and_then(|v| v.as_bool());
                match api_access {
                    Some(true) => None,
                    _ => Some("AKS API server is publicly accessible".into()),
                }
            })),
            severity: Severity::High,
            title: "AKS API server publicly exposed",
            description: "A public API server endpoint exposes the Kubernetes \
                          control plane to internet-based attacks.",
            remediation: Some("Enable private cluster to restrict API server access."),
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
            rules.len() >= 8,
            "expected 8+ container rules, got {}",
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
