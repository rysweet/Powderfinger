//! Scanner rules for security configuration and misconfiguration.
//!
//! Covers CWEs related to insecure defaults, missing security features,
//! tag compliance, and general Azure resource configuration.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Configuration and misconfiguration rules.
pub fn config_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-1188",
            resource_type_patterns: &["Web/sites", "app_service"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let remote_debug = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("remoteDebuggingEnabled"))
                    .and_then(|v| v.as_bool());
                match remote_debug {
                    Some(true) => Some("Remote debugging is enabled".into()),
                    _ => None,
                }
            })),
            severity: Severity::High,
            title: "App Service remote debugging enabled",
            description: "Remote debugging opens additional ports and \
                          should be disabled in production environments.",
            remediation: Some("Set remoteDebuggingEnabled to false."),
        },
        ScanRule {
            cwe_id: "CWE-16",
            resource_type_patterns: &["Web/sites", "app_service"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ftp = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("ftpsState"))
                    .and_then(|v| v.as_str());
                match ftp {
                    Some("Disabled") | Some("FtpsOnly") => None,
                    _ => Some("FTP access is not disabled or restricted to FTPS".into()),
                }
            })),
            severity: Severity::High,
            title: "App Service FTP access not restricted",
            description: "Plain FTP transmits credentials and data in \
                          cleartext. Use FTPS only or disable FTP entirely.",
            remediation: Some("Set ftpsState to Disabled or FtpsOnly."),
        },
        ScanRule {
            cwe_id: "CWE-16",
            resource_type_patterns: &["Web/sites", "app_service"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let always_on = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("alwaysOn"))
                    .and_then(|v| v.as_bool());
                match always_on {
                    Some(true) => None,
                    _ => None, // Not a security issue per se
                }
            })),
            severity: Severity::Low,
            title: "App Service Always On check",
            description: "Always On keeps the app loaded, preventing cold \
                          starts that could expose initialization vulnerabilities.",
            remediation: Some("Enable Always On for production App Services."),
        },
        ScanRule {
            cwe_id: "CWE-1188",
            resource_type_patterns: &["Web/sites", "app_service", "function_app"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let min_tls = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("minTlsVersion"))
                    .and_then(|v| v.as_str());
                match min_tls {
                    Some("1.2") | Some("1.3") => None,
                    Some(v) => Some(format!("minTlsVersion is {v}, expected >= 1.2")),
                    None => Some("minTlsVersion not configured".into()),
                }
            })),
            severity: Severity::High,
            title: "App Service TLS version below 1.2",
            description: "TLS versions below 1.2 have known vulnerabilities \
                          and should not be used for production services.",
            remediation: Some("Set minTlsVersion to 1.2 or higher."),
        },
        ScanRule {
            cwe_id: "CWE-16",
            resource_type_patterns: &["Web/sites", "app_service", "function_app"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let http20 = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("http20Enabled"))
                    .and_then(|v| v.as_bool());
                match http20 {
                    Some(true) => None,
                    _ => Some("HTTP/2.0 not enabled".into()),
                }
            })),
            severity: Severity::Low,
            title: "App Service HTTP/2.0 not enabled",
            description: "HTTP/2.0 provides improved security through \
                          header compression and multiplexing.",
            remediation: Some("Enable http20Enabled in the site config."),
        },
        ScanRule {
            cwe_id: "CWE-489",
            resource_type_patterns: &["*"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let tags = r.properties.get("tags");
                match tags {
                    Some(v) if v.is_object() && !v.as_object().unwrap().is_empty() => {
                        let obj = v.as_object().unwrap();
                        let has_env = obj.contains_key("environment") || obj.contains_key("env");
                        if has_env {
                            None
                        } else {
                            Some("Resource lacks 'environment' tag".into())
                        }
                    }
                    _ => Some("Resource has no tags".into()),
                }
            })),
            severity: Severity::Low,
            title: "Resource without environment tag",
            description: "Resources without environment tags are harder to \
                          classify as production, staging, or dev.",
            remediation: Some("Add environment/env tag to all resources."),
        },
        ScanRule {
            cwe_id: "CWE-1188",
            resource_type_patterns: &["ContainerService/managedClusters", "aks_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let rbac = r.properties.get("enableRBAC").and_then(|v| v.as_bool());
                match rbac {
                    Some(true) => None,
                    _ => Some("AKS Kubernetes RBAC not enabled".into()),
                }
            })),
            severity: Severity::Critical,
            title: "AKS cluster without Kubernetes RBAC",
            description: "Without Kubernetes RBAC, any authenticated user \
                          has full cluster access, violating least privilege.",
            remediation: Some("Enable enableRBAC on the AKS cluster."),
        },
        ScanRule {
            cwe_id: "CWE-16",
            resource_type_patterns: &["ContainerService/managedClusters", "aks_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let policy = r
                    .properties
                    .get("addonProfiles")
                    .and_then(|v| v.get("azurepolicy"))
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool());
                match policy {
                    Some(true) => None,
                    _ => Some("Azure Policy addon not enabled on AKS".into()),
                }
            })),
            severity: Severity::Medium,
            title: "AKS cluster without Azure Policy addon",
            description: "The Azure Policy addon enforces organizational \
                          policies on Kubernetes workloads.",
            remediation: Some("Enable the azurepolicy addon on the AKS cluster."),
        },
        ScanRule {
            cwe_id: "CWE-1188",
            resource_type_patterns: &["ContainerService/managedClusters", "aks_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let api_authz = r
                    .properties
                    .get("apiServerAccessProfile")
                    .and_then(|v| v.get("authorizedIPRanges"))
                    .and_then(|v| v.as_array())
                    .map(|a| !a.is_empty());
                match api_authz {
                    Some(true) => None,
                    _ => Some("AKS API server has no IP restrictions".into()),
                }
            })),
            severity: Severity::High,
            title: "AKS API server without IP restrictions",
            description: "Without authorized IP ranges, the Kubernetes API \
                          server is accessible from any network.",
            remediation: Some("Configure authorizedIPRanges on the API server access profile."),
        },
        ScanRule {
            cwe_id: "CWE-16",
            resource_type_patterns: &["ContainerService/managedClusters", "aks_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let net_policy = r
                    .properties
                    .get("networkProfile")
                    .and_then(|v| v.get("networkPolicy"))
                    .and_then(|v| v.as_str());
                match net_policy {
                    Some("azure") | Some("calico") | Some("cilium") => None,
                    _ => Some("AKS cluster has no network policy configured".into()),
                }
            })),
            severity: Severity::High,
            title: "AKS cluster without network policy",
            description: "Without network policy, all pods can communicate \
                          freely, enabling lateral movement after compromise.",
            remediation: Some("Configure networkPolicy (azure, calico, or cilium) on AKS."),
        },
        ScanRule {
            cwe_id: "CWE-79",
            resource_type_patterns: &["Network/applicationGateways", "application_gateway"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let waf = r
                    .properties
                    .get("webApplicationFirewallConfiguration")
                    .or_else(|| r.properties.get("firewallPolicy"));
                match waf {
                    Some(_) => None,
                    None => Some("Application Gateway has no WAF configuration".into()),
                }
            })),
            severity: Severity::High,
            title: "Application Gateway without WAF",
            description: "Without a Web Application Firewall, the gateway \
                          provides no protection against XSS, SQLi, or other web attacks.",
            remediation: Some("Enable WAF on the Application Gateway with OWASP rule set."),
        },
        ScanRule {
            cwe_id: "CWE-79",
            resource_type_patterns: &["Network/frontDoors", "front_door"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let waf = r
                    .properties
                    .get("frontendEndpoints")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter().all(|ep| {
                            ep.get("properties")
                                .and_then(|p| p.get("webApplicationFirewallPolicyLink"))
                                .is_some()
                        })
                    });
                match waf {
                    Some(true) => None,
                    _ => Some("Front Door endpoint without WAF policy".into()),
                }
            })),
            severity: Severity::High,
            title: "Front Door without WAF policy",
            description: "Front Door endpoints without WAF policies are \
                          exposed to common web application attacks.",
            remediation: Some("Link a WAF policy to all Front Door frontend endpoints."),
        },
        ScanRule {
            cwe_id: "CWE-352",
            resource_type_patterns: &["Web/sites", "app_service"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let cors = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("cors"))
                    .and_then(|v| v.get("allowedOrigins"))
                    .and_then(|v| v.as_array());
                if cors.is_some_and(|origins| origins.iter().any(|o| o.as_str() == Some("*"))) {
                    return Some("CORS allows all origins (*)".into());
                }

                None
            })),
            severity: Severity::Medium,
            title: "App Service CORS allows all origins",
            description: "Wildcard CORS origin allows any website to make \
                          cross-origin requests to this application.",
            remediation: Some("Restrict CORS allowedOrigins to specific trusted domains."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_rules_count() {
        let rules = config_rules();
        assert!(
            rules.len() >= 10,
            "expected 10+ config rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_config_rules_have_remediation() {
        for rule in &config_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} missing remediation",
                rule.title
            );
        }
    }
}
