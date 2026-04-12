//! Extended scanner rules — data protection and compute security.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Data protection rules (SQL, Cosmos, disk encryption).
pub fn data_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-311",
            resource_type_patterns: &["Sql/servers", "sql_server"],
            check: PropertyCheck::Custom(Box::new(|r| {
                match r
                    .properties
                    .get("minimalTlsVersion")
                    .and_then(|v| v.as_str())
                {
                    Some("1.2") | Some("Tls12") => None,
                    Some(v) => Some(format!("SQL Server TLS version is {v}, expected 1.2")),
                    None => Some("minimalTlsVersion not set (expected 1.2)".into()),
                }
            })),
            severity: Severity::High,
            title: "SQL Server TLS version below 1.2",
            description: "SQL Servers accepting TLS below 1.2 are vulnerable \
                          to known protocol weaknesses.",
            remediation: Some("Set minimalTlsVersion to 1.2."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["Sql/servers", "sql_server"],
            check: PropertyCheck::Custom(Box::new(|r| {
                match r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str())
                {
                    Some("Disabled") => None,
                    Some(v) => Some(format!("publicNetworkAccess is {v}")),
                    None => Some("publicNetworkAccess not set (default: Enabled)".into()),
                }
            })),
            severity: Severity::High,
            title: "SQL Server public network access enabled",
            description: "SQL Servers with public network access are reachable \
                          from the internet unless protected by firewall rules.",
            remediation: Some("Set publicNetworkAccess to Disabled; use Private Endpoints."),
        },
        ScanRule {
            cwe_id: "CWE-311",
            resource_type_patterns: &["Compute/disks", "managed_disk"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let enc = r.properties.get("encryption");
                match enc {
                    Some(v) => {
                        let t = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
                        if t.contains("CustomerKey") {
                            None
                        } else {
                            Some(format!(
                                "disk encryption type is '{t}' (not customer-managed)"
                            ))
                        }
                    }
                    None => Some("no encryption configuration found".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Managed disk without customer-managed encryption",
            description: "Managed disks should use customer-managed keys (CMK) \
                          for compliance-sensitive workloads.",
            remediation: Some("Enable encryption with customer-managed keys."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                match r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str())
                {
                    Some("Disabled") | Some("SecuredByPerimeter") => None,
                    _ => Some("Cosmos DB allows public network access".into()),
                }
            })),
            severity: Severity::High,
            title: "Cosmos DB public network access enabled",
            description: "Cosmos DB accounts with public access are reachable \
                          from any network unless firewall rules are configured.",
            remediation: Some("Disable public network access on the Cosmos DB account."),
        },
    ]
}

/// Compute rules (AKS, App Service, VMs).
pub fn compute_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-200",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Equals {
                key: "httpsOnly".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::High,
            title: "App Service allows HTTP traffic",
            description: "Without HTTPS enforcement, traffic may be \
                          intercepted in transit.",
            remediation: Some("Set httpsOnly to true on the App Service."),
        },
        ScanRule {
            cwe_id: "CWE-200",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                match r
                    .properties
                    .get("clientCertEnabled")
                    .and_then(|v| v.as_bool())
                {
                    Some(true) => None,
                    _ => Some("Client certificate not enabled".into()),
                }
            })),
            severity: Severity::Low,
            title: "App Service client certificates not required",
            description: "Requiring client certificates adds mutual TLS \
                          authentication for defense-in-depth.",
            remediation: Some("Enable clientCertEnabled on the App Service."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["ContainerService/managedClusters", "kubernetes_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                match r.properties.get("enableRBAC").and_then(|v| v.as_bool()) {
                    Some(true) => None,
                    Some(false) => Some("AKS RBAC is disabled".into()),
                    None => Some("enableRBAC not set (should be true)".into()),
                }
            })),
            severity: Severity::Critical,
            title: "AKS cluster RBAC disabled",
            description: "Without RBAC, any authenticated user can perform \
                          any operation in the Kubernetes cluster.",
            remediation: Some("Enable RBAC on the AKS cluster."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["ContainerService/managedClusters", "kubernetes_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let np = r.properties.get("networkProfile");
                match np
                    .and_then(|p| p.get("networkPolicy"))
                    .and_then(|v| v.as_str())
                {
                    Some("azure") | Some("calico") | Some("cilium") => None,
                    _ => Some("No Kubernetes network policy configured".into()),
                }
            })),
            severity: Severity::High,
            title: "AKS cluster has no network policy",
            description: "Without network policies, all pods can communicate \
                          freely, enabling lateral movement after compromise.",
            remediation: Some("Configure networkPolicy (azure, calico, or cilium)."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                match r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str())
                {
                    Some("Disabled") => None,
                    _ => Some("App Service allows public network access".into()),
                }
            })),
            severity: Severity::Medium,
            title: "App Service public network access enabled",
            description: "Public network access exposes the application to \
                          internet-originating attacks.",
            remediation: Some("Disable public network access; use Private Endpoints."),
        },
    ]
}
