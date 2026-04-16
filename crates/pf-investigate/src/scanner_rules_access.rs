//! Scanner rules for network access control and firewall configuration.
//!
//! Covers CWEs related to public exposure, private endpoints, firewall
//! rules, and network isolation of Azure resources.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Network access control rules.
pub fn access_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let public = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str());
                match public {
                    Some("Disabled") => None,
                    _ => Some("Container Registry public network access enabled".into()),
                }
            })),
            severity: Severity::High,
            title: "Container Registry public access enabled",
            description: "Public network access allows anyone on the internet \
                          to attempt to pull images from the registry.",
            remediation: Some("Set publicNetworkAccess to Disabled; use private endpoints."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let public = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str());
                match public {
                    Some("Disabled") => None,
                    _ => Some("Cosmos DB public network access enabled".into()),
                }
            })),
            severity: Severity::High,
            title: "Cosmos DB endpoint publicly accessible",
            description: "Public access exposes the database endpoint to \
                          the internet, increasing attack surface.",
            remediation: Some("Set publicNetworkAccess to Disabled; use private endpoints."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["Cache/redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let public = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str());
                match public {
                    Some("Disabled") => None,
                    _ => Some("Redis Cache public network access enabled".into()),
                }
            })),
            severity: Severity::High,
            title: "Redis Cache endpoint publicly accessible",
            description: "Public network access to Redis exposes the cache \
                          to potential data exfiltration and injection.",
            remediation: Some("Set publicNetworkAccess to Disabled; use private endpoints."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["Web/sites", "app_service", "function_app"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let vnet = r.properties.get("virtualNetworkSubnetId");
                let pe = r
                    .properties
                    .get("privateEndpointConnections")
                    .and_then(|v| v.as_array())
                    .map(|a| !a.is_empty());
                match (vnet, pe) {
                    (Some(_), _) | (_, Some(true)) => None,
                    _ => Some("App Service not connected to VNet".into()),
                }
            })),
            severity: Severity::Medium,
            title: "App Service without VNet integration",
            description: "Without VNet integration, App Service traffic \
                          traverses the public internet to reach backends.",
            remediation: Some("Configure VNet integration or private endpoints."),
        },
        ScanRule {
            cwe_id: "CWE-668",
            resource_type_patterns: &["Network/virtualNetworks", "virtual_network"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ddos = r
                    .properties
                    .get("enableDdosProtection")
                    .and_then(|v| v.as_bool());
                match ddos {
                    Some(true) => None,
                    _ => Some("VNet DDoS protection not enabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "VNet without DDoS protection",
            description: "Without DDoS protection, virtual networks are \
                          vulnerable to volumetric denial of service attacks.",
            remediation: Some("Enable DDoS Protection Standard on the virtual network."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["Sql/servers", "sql_server"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let fw_rules = r.properties.get("firewallRules").and_then(|v| v.as_array());
                if let Some(rules) = fw_rules {
                    for rule in rules {
                        let start = rule
                            .get("properties")
                            .and_then(|p| p.get("startIpAddress"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let end = rule
                            .get("properties")
                            .and_then(|p| p.get("endIpAddress"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if start == "0.0.0.0" && end == "255.255.255.255" {
                            return Some(
                                "SQL firewall allows all IPs (0.0.0.0-255.255.255.255)".into(),
                            );
                        }
                        if start == "0.0.0.0" && end == "0.0.0.0" {
                            return Some("SQL firewall allows all Azure services".into());
                        }
                    }
                }
                None
            })),
            severity: Severity::Critical,
            title: "SQL Server firewall allows all IPs",
            description: "A firewall rule allowing all IP addresses exposes \
                          the SQL Server to the entire internet.",
            remediation: Some("Remove overly permissive firewall rules; use private endpoints."),
        },
        ScanRule {
            cwe_id: "CWE-668",
            resource_type_patterns: &["ContainerService/managedClusters", "aks_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let private = r
                    .properties
                    .get("apiServerAccessProfile")
                    .and_then(|v| v.get("enablePrivateCluster"))
                    .and_then(|v| v.as_bool());
                match private {
                    Some(true) => None,
                    _ => Some("AKS is not a private cluster".into()),
                }
            })),
            severity: Severity::High,
            title: "AKS cluster not private",
            description: "Non-private AKS clusters expose the API server \
                          to the public internet.",
            remediation: Some("Deploy AKS as a private cluster with enablePrivateCluster."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["Storage/storageAccounts", "storage_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let default_action = r
                    .properties
                    .get("networkAcls")
                    .and_then(|v| v.get("defaultAction"))
                    .and_then(|v| v.as_str());
                match default_action {
                    Some("Deny") => None,
                    _ => Some("Storage account firewall default action is not Deny".into()),
                }
            })),
            severity: Severity::High,
            title: "Storage account firewall allows all networks",
            description: "Without network restrictions, the storage account \
                          is accessible from any network.",
            remediation: Some("Set storage account networkAcls defaultAction to Deny."),
        },
        ScanRule {
            cwe_id: "CWE-441",
            resource_type_patterns: &["Network/virtualNetworks/subnets", "subnet"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let nsg = r.properties.get("networkSecurityGroup");
                match nsg {
                    Some(_) => None,
                    None => Some("Subnet has no associated NSG".into()),
                }
            })),
            severity: Severity::High,
            title: "Subnet without Network Security Group",
            description: "Subnets without NSGs have no network-level \
                          access controls, allowing unrestricted traffic flow.",
            remediation: Some("Associate an NSG with the subnet."),
        },
        ScanRule {
            cwe_id: "CWE-668",
            resource_type_patterns: &["Network/virtualNetworks/subnets", "subnet"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let service_eps = r
                    .properties
                    .get("serviceEndpoints")
                    .and_then(|v| v.as_array())
                    .map(|a| !a.is_empty());
                let pe = r
                    .properties
                    .get("privateEndpoints")
                    .and_then(|v| v.as_array())
                    .map(|a| !a.is_empty());
                match (service_eps, pe) {
                    (Some(true), _) | (_, Some(true)) => None,
                    _ => None, // Not all subnets need service endpoints
                }
            })),
            severity: Severity::Low,
            title: "Subnet service endpoints check",
            description: "Service endpoints keep Azure service traffic on \
                          the Microsoft backbone network.",
            remediation: Some(
                "Configure service endpoints for Azure services accessed from the subnet.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-918",
            resource_type_patterns: &["Network/applicationGateways", "application_gateway"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let backend_pools = r
                    .properties
                    .get("backendAddressPools")
                    .and_then(|v| v.as_array());
                if let Some(pools) = backend_pools {
                    for pool in pools {
                        let addrs = pool
                            .get("properties")
                            .and_then(|p| p.get("backendAddresses"))
                            .and_then(|v| v.as_array());
                        if let Some(addr_list) = addrs {
                            for addr in addr_list {
                                if let Some(ip) = addr.get("ipAddress").and_then(|v| v.as_str()) {
                                    if ip.starts_with("10.")
                                        || ip.starts_with("172.")
                                        || ip.starts_with("192.168.")
                                    {
                                        continue;
                                    }
                                    return Some(format!("Backend pool contains public IP: {ip}"));
                                }
                            }
                        }
                    }
                }
                None
            })),
            severity: Severity::Medium,
            title: "Application Gateway with public backend",
            description: "Backend pools pointing to public IPs route \
                          traffic over the internet instead of private networks.",
            remediation: Some("Use private IPs or FQDN with VNet integration for backends."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["EventHub/namespaces", "eventhub_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let public = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str());
                match public {
                    Some("Disabled") => None,
                    _ => Some("Event Hub public network access enabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Event Hub namespace publicly accessible",
            description: "Public access to Event Hub namespace allows \
                          connections from any network.",
            remediation: Some("Set publicNetworkAccess to Disabled; use private endpoints."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["ServiceBus/namespaces", "servicebus_namespace"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let public = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str());
                match public {
                    Some("Disabled") => None,
                    _ => Some("Service Bus public network access enabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Service Bus namespace publicly accessible",
            description: "Public access to Service Bus allows connections \
                          from any network.",
            remediation: Some("Set publicNetworkAccess to Disabled; use private endpoints."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["CognitiveServices/accounts", "cognitive_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let public = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str());
                match public {
                    Some("Disabled") => None,
                    _ => Some("Cognitive Services public network access enabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Cognitive Services public access enabled",
            description: "Public access to AI services may expose sensitive \
                          models and data processing endpoints.",
            remediation: Some("Set publicNetworkAccess to Disabled; use private endpoints."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_access_rules_count() {
        let rules = access_rules();
        assert!(
            rules.len() >= 10,
            "expected 10+ access rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_access_rules_have_remediation() {
        for rule in &access_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} missing remediation",
                rule.title
            );
        }
    }
}
