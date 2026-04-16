//! Scanner rules for Azure Kubernetes Service (AKS) security.
//!
//! Covers CWEs related to authentication, authorization, resource limits,
//! network segmentation, and secrets management for managed Kubernetes clusters.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// AKS cluster security rules.
pub fn aks_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-288",
            resource_type_patterns: &["ContainerService/managedClusters", "kubernetes_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let disabled = r
                    .properties
                    .get("disableLocalAccounts")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if disabled {
                    None
                } else {
                    Some("Local accounts not disabled — allows auth bypass via kubeconfig".into())
                }
            })),
            severity: Severity::High,
            title: "AKS local accounts not disabled",
            description: "Local accounts provide a backdoor that bypasses AAD \
                          authentication, allowing unauthorized cluster access.",
            remediation: Some("Set disableLocalAccounts to true and use AAD integration."),
        },
        ScanRule {
            cwe_id: "CWE-290",
            resource_type_patterns: &["ContainerService/managedClusters", "kubernetes_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ranges = r
                    .properties
                    .get("apiServerAccessProfile")
                    .and_then(|v| v.get("authorizedIPRanges"))
                    .and_then(|v| v.as_array());
                match ranges {
                    Some(arr) if !arr.is_empty() => None,
                    _ => Some("API server has no authorized IP ranges configured".into()),
                }
            })),
            severity: Severity::High,
            title: "AKS API server unrestricted",
            description: "Without authorized IP ranges the Kubernetes API server \
                          is reachable from any network, enabling spoofed requests.",
            remediation: Some(
                "Configure apiServerAccessProfile.authorizedIPRanges to trusted CIDRs.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-308",
            resource_type_patterns: &["ContainerService/managedClusters", "kubernetes_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let rbac = r
                    .properties
                    .get("aadProfile")
                    .and_then(|v| v.get("enableAzureRBAC"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if rbac {
                    None
                } else {
                    Some("AAD RBAC integration not enabled — no MFA enforcement".into())
                }
            })),
            severity: Severity::High,
            title: "AKS lacks AAD RBAC integration",
            description: "Without Azure RBAC via AAD, the cluster cannot enforce \
                          conditional access policies including MFA.",
            remediation: Some("Enable aadProfile.enableAzureRBAC for AAD conditional access."),
        },
        ScanRule {
            cwe_id: "CWE-770",
            resource_type_patterns: &["ContainerService/managedClusters", "kubernetes_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let pool = r
                    .properties
                    .get("agentPoolProfiles")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first());
                let has_max = pool
                    .and_then(|p| p.get("maxCount"))
                    .and_then(|v| v.as_f64())
                    .is_some();
                if has_max {
                    None
                } else {
                    Some("Default node pool missing maxCount — no resource limits".into())
                }
            })),
            severity: Severity::Medium,
            title: "AKS default pool has no resource limits",
            description: "Without maxCount on the default node pool, autoscaling \
                          can allocate unbounded resources, risking cost overrun or DoS.",
            remediation: Some("Set maxCount on agentPoolProfiles to enforce resource quotas."),
        },
        ScanRule {
            cwe_id: "CWE-913",
            resource_type_patterns: &["ContainerService/managedClusters", "kubernetes_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let has_policy = r.properties.contains_key("podSecurityPolicy");
                let workload_id = r
                    .properties
                    .get("securityProfile")
                    .and_then(|v| v.get("workloadIdentity"))
                    .is_some();
                if has_policy || workload_id {
                    None
                } else {
                    Some("No pod security policy or workload identity configured".into())
                }
            })),
            severity: Severity::High,
            title: "AKS missing pod security controls",
            description: "Without pod security policies or workload identity, \
                          pods may run with excessive privileges or inject code.",
            remediation: Some("Enable pod security admission or securityProfile.workloadIdentity."),
        },
        ScanRule {
            cwe_id: "CWE-441",
            resource_type_patterns: &["ContainerService/managedClusters", "kubernetes_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let outbound = r
                    .properties
                    .get("networkProfile")
                    .and_then(|v| v.get("outboundType"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let plugin = r
                    .properties
                    .get("networkProfile")
                    .and_then(|v| v.get("networkPlugin"))
                    .and_then(|v| v.as_str());
                if plugin.is_some() && outbound == "userDefinedRouting" {
                    None
                } else {
                    Some(format!("Egress not restricted (outboundType='{outbound}')"))
                }
            })),
            severity: Severity::Medium,
            title: "AKS egress traffic not filtered",
            description: "Without user-defined routing for egress, pods can \
                          reach arbitrary external endpoints, acting as proxies.",
            remediation: Some(
                "Set networkProfile.outboundType to userDefinedRouting with a firewall.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-671",
            resource_type_patterns: &["ContainerService/managedClusters", "kubernetes_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let defender = r
                    .properties
                    .get("securityProfile")
                    .and_then(|v| v.get("defender"));
                if defender.is_some() {
                    None
                } else {
                    Some("Defender for Containers not enabled".into())
                }
            })),
            severity: Severity::Medium,
            title: "AKS Defender not enabled",
            description: "Without Defender for Containers, runtime threats and \
                          anomalous behavior go undetected by the platform.",
            remediation: Some("Enable securityProfile.defender on the AKS cluster."),
        },
        ScanRule {
            cwe_id: "CWE-642",
            resource_type_patterns: &["ContainerService/managedClusters", "kubernetes_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let kms = r
                    .properties
                    .get("securityProfile")
                    .and_then(|v| v.get("azureKeyVaultKms"));
                if kms.is_some() {
                    None
                } else {
                    Some("Secrets encryption via Key Vault KMS not enabled".into())
                }
            })),
            severity: Severity::High,
            title: "AKS secrets encryption not enabled",
            description: "Without Key Vault KMS encryption, etcd secrets are \
                          stored in plaintext, exposable via etcd compromise.",
            remediation: Some("Enable securityProfile.azureKeyVaultKms for envelope encryption."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aks_rule_count() {
        let rules = aks_rules();
        assert!(
            rules.len() >= 8,
            "expected 8+ AKS rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_aks_rules_have_remediation() {
        for rule in &aks_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_aks_unique_cwes() {
        let rules = aks_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 8,
            "expected 8+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
