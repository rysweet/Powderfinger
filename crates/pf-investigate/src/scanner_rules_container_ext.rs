//! Scanner rules for container security (AKS, ACR, container instances).
//!
//! Covers CWEs related to container image security, runtime configuration,
//! container isolation, and registry security.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Container security extension rules.
pub fn container_ext_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-250",
            resource_type_patterns: &["ContainerInstance/containerGroups", "container_group"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let containers = r.properties.get("containers").and_then(|v| v.as_array());
                if let Some(arr) = containers {
                    for c in arr {
                        let priv_mode = c
                            .get("properties")
                            .and_then(|p| p.get("securityContext"))
                            .and_then(|s| s.get("privileged"))
                            .and_then(|v| v.as_bool());
                        if priv_mode == Some(true) {
                            let name = c.get("name").and_then(|n| n.as_str()).unwrap_or("unknown");
                            return Some(format!("Container '{name}' runs in privileged mode"));
                        }
                    }
                }
                None
            })),
            severity: Severity::Critical,
            title: "Container instance running in privileged mode",
            description: "Privileged containers have full host access, \
                          enabling container escape attacks.",
            remediation: Some("Remove privileged: true from the container security context."),
        },
        ScanRule {
            cwe_id: "CWE-250",
            resource_type_patterns: &["ContainerInstance/containerGroups", "container_group"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let containers = r.properties.get("containers").and_then(|v| v.as_array());
                if let Some(arr) = containers {
                    for c in arr {
                        let run_as = c
                            .get("properties")
                            .and_then(|p| p.get("securityContext"))
                            .and_then(|s| s.get("runAsUser"))
                            .and_then(|v| v.as_f64());
                        if run_as == Some(0.0) {
                            let name = c.get("name").and_then(|n| n.as_str()).unwrap_or("unknown");
                            return Some(format!("Container '{name}' runs as root (UID 0)"));
                        }
                    }
                }
                None
            })),
            severity: Severity::High,
            title: "Container running as root user",
            description: "Running containers as root increases the blast \
                          radius of a container compromise.",
            remediation: Some("Set runAsUser to a non-root UID in the security context."),
        },
        ScanRule {
            cwe_id: "CWE-668",
            resource_type_patterns: &["ContainerInstance/containerGroups", "container_group"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ip_type = r
                    .properties
                    .get("ipAddress")
                    .and_then(|v| v.get("type"))
                    .and_then(|v| v.as_str());
                match ip_type {
                    Some("Public") => Some("Container group has public IP address".into()),
                    _ => None,
                }
            })),
            severity: Severity::Medium,
            title: "Container group with public IP",
            description: "Container groups with public IPs are directly \
                          accessible from the internet.",
            remediation: Some("Deploy container groups in a VNet without public IP."),
        },
        ScanRule {
            cwe_id: "CWE-732",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sku = r
                    .properties
                    .get("sku")
                    .and_then(|v| v.get("name"))
                    .and_then(|v| v.as_str());
                match sku {
                    Some("Premium") => None,
                    Some(s) => Some(format!(
                        "Registry SKU '{s}' lacks content trust and firewall"
                    )),
                    None => None,
                }
            })),
            severity: Severity::Medium,
            title: "Container Registry not on Premium SKU",
            description: "Only Premium registries support content trust, \
                          firewall rules, and private endpoints.",
            remediation: Some("Upgrade the registry to Premium SKU."),
        },
        ScanRule {
            cwe_id: "CWE-345",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let trust = r
                    .properties
                    .get("policies")
                    .and_then(|v| v.get("trustPolicy"))
                    .and_then(|v| v.get("status"))
                    .and_then(|v| v.as_str());
                match trust {
                    Some("enabled") => None,
                    _ => Some("Content trust not enabled on registry".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Container Registry without content trust",
            description: "Without content trust, image integrity cannot be \
                          verified, risking deployment of tampered images.",
            remediation: Some("Enable content trust policy on the container registry."),
        },
        ScanRule {
            cwe_id: "CWE-669",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let quarantine = r
                    .properties
                    .get("policies")
                    .and_then(|v| v.get("quarantinePolicy"))
                    .and_then(|v| v.get("status"))
                    .and_then(|v| v.as_str());
                match quarantine {
                    Some("enabled") => None,
                    _ => Some("Image quarantine not enabled on registry".into()),
                }
            })),
            severity: Severity::Low,
            title: "Container Registry without quarantine policy",
            description: "Quarantine holds newly pushed images until they \
                          pass vulnerability scanning before becoming available.",
            remediation: Some("Enable the quarantine policy on the container registry."),
        },
        ScanRule {
            cwe_id: "CWE-250",
            resource_type_patterns: &["ContainerService/managedClusters", "aks_cluster"],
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
                    _ => Some("Microsoft Defender for Containers not enabled".into()),
                }
            })),
            severity: Severity::High,
            title: "AKS without Defender for Containers",
            description: "Defender for Containers provides runtime threat \
                          detection and vulnerability scanning for AKS.",
            remediation: Some("Enable Defender for Containers in the AKS security profile."),
        },
        ScanRule {
            cwe_id: "CWE-693",
            resource_type_patterns: &["ContainerService/managedClusters", "aks_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let workload_id = r
                    .properties
                    .get("securityProfile")
                    .and_then(|v| v.get("workloadIdentity"))
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool());
                match workload_id {
                    Some(true) => None,
                    _ => Some("AKS workload identity not enabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "AKS without workload identity",
            description: "Without workload identity, pods use shared \
                          credentials instead of per-pod Azure AD identities.",
            remediation: Some("Enable workload identity in the AKS security profile."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["ContainerService/managedClusters", "aks_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let image_cleaner = r
                    .properties
                    .get("securityProfile")
                    .and_then(|v| v.get("imageCleaner"))
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool());
                match image_cleaner {
                    Some(true) => None,
                    _ => Some("AKS image cleaner not enabled".into()),
                }
            })),
            severity: Severity::Low,
            title: "AKS without image cleaner",
            description: "Image cleaner removes stale and vulnerable images \
                          from cluster nodes, reducing attack surface.",
            remediation: Some("Enable image cleaner in the AKS security profile."),
        },
        ScanRule {
            cwe_id: "CWE-693",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let retention = r
                    .properties
                    .get("policies")
                    .and_then(|v| v.get("retentionPolicy"))
                    .and_then(|v| v.get("status"))
                    .and_then(|v| v.as_str());
                match retention {
                    Some("enabled") => None,
                    _ => Some("Registry retention policy not enabled".into()),
                }
            })),
            severity: Severity::Low,
            title: "Container Registry without retention policy",
            description: "Without a retention policy, untagged manifests \
                          accumulate, increasing storage and attack surface.",
            remediation: Some("Enable the retention policy on the container registry."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_container_ext_rules_count() {
        let rules = container_ext_rules();
        assert!(
            rules.len() >= 8,
            "expected 8+ container ext rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_container_ext_rules_have_remediation() {
        for rule in &container_ext_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} missing remediation",
                rule.title
            );
        }
    }
}
