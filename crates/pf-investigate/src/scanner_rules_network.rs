//! Scanner rules for additional Azure network security.
//!
//! Covers CWEs related to DDoS protection, VPN configuration,
//! private endpoints, DNS security, and firewall settings.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Additional network security rules.
pub fn network_ext_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-400",
            resource_type_patterns: &["Network/virtualNetworks", "virtual_network"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ddos = r
                    .properties
                    .get("enableDdosProtection")
                    .and_then(|v| v.as_bool());
                match ddos {
                    Some(true) => None,
                    _ => Some("DDoS Protection not enabled on VNet".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Virtual network without DDoS Protection",
            description: "Without DDoS Protection, the virtual network is \
                          vulnerable to volumetric denial-of-service attacks.",
            remediation: Some("Enable Azure DDoS Protection Standard on the VNet."),
        },
        ScanRule {
            cwe_id: "CWE-300",
            resource_type_patterns: &["Network/virtualNetworkGateways", "virtual_network_gateway"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let vpn_type = r
                    .properties
                    .get("vpnType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let sku = r
                    .properties
                    .get("sku")
                    .and_then(|v| v.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if vpn_type == "PolicyBased" || sku == "Basic" {
                    Some(format!(
                        "VPN gateway uses {vpn_type}/{sku} — weak configuration"
                    ))
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "VPN gateway with weak configuration",
            description: "Policy-based VPN or Basic SKU lacks modern IKEv2 \
                          support, making the channel accessible to non-endpoints.",
            remediation: Some("Use RouteBased VPN with VpnGw1 or higher SKU."),
        },
        ScanRule {
            cwe_id: "CWE-441",
            resource_type_patterns: &["Network/azureFirewalls", "firewall"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let threat = r
                    .properties
                    .get("threatIntelMode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if threat == "Deny" || threat == "Alert" {
                    None
                } else {
                    Some(format!("Firewall threat intel mode is '{threat}'"))
                }
            })),
            severity: Severity::High,
            title: "Azure Firewall threat intel not enabled",
            description: "Without threat intelligence filtering, the firewall \
                          does not block known-malicious traffic.",
            remediation: Some("Set threatIntelMode to Alert or Deny on Azure Firewall."),
        },
        ScanRule {
            cwe_id: "CWE-16",
            resource_type_patterns: &["Network/privateDnsZones", "private_dns_zone"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let links = r
                    .properties
                    .get("virtualNetworkLinks")
                    .and_then(|v| v.as_array());
                match links {
                    Some(arr) if !arr.is_empty() => None,
                    _ => Some("Private DNS zone has no VNet links".into()),
                }
            })),
            severity: Severity::Low,
            title: "Private DNS zone not linked to VNet",
            description: "Unlinked private DNS zones cannot resolve private \
                          endpoints, breaking secure connectivity.",
            remediation: Some("Link the private DNS zone to the appropriate VNet."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["Network/networkWatchers", "network_watcher"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let flow_logs = r
                    .properties
                    .get("flowLogsEnabled")
                    .and_then(|v| v.as_bool());
                match flow_logs {
                    Some(true) => None,
                    _ => Some("Network Watcher flow logs not enabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Network Watcher flow logs disabled",
            description: "Without NSG flow logs, network traffic patterns \
                          cannot be analyzed for security incidents.",
            remediation: Some("Enable NSG flow logs on the Network Watcher."),
        },
        ScanRule {
            cwe_id: "CWE-290",
            resource_type_patterns: &[
                "Network/networkSecurityGroups",
                "Network/networkSecurityGroups",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let rules = r.properties.get("securityRules").and_then(|v| v.as_array());
                if let Some(arr) = rules {
                    let deny_all = arr.iter().any(|rule| {
                        let props = rule.get("properties");
                        let access = props
                            .and_then(|p| p.get("access"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let dir = props
                            .and_then(|p| p.get("direction"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let priority = props
                            .and_then(|p| p.get("priority"))
                            .and_then(|v| v.as_f64())
                            .unwrap_or(0.0);
                        access == "Deny" && dir == "Inbound" && priority >= 4000.0
                    });
                    if deny_all {
                        return None;
                    }
                }
                Some("NSG has no explicit deny-all inbound rule".into())
            })),
            severity: Severity::Low,
            title: "NSG missing explicit deny-all rule",
            description: "An explicit deny-all rule ensures no accidental \
                          traffic is allowed through Azure default rules.",
            remediation: Some("Add a low-priority deny-all inbound rule to the NSG."),
        },
        ScanRule {
            cwe_id: "CWE-419",
            resource_type_patterns: &["Network/applicationGateways", "application_gateway"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let listeners = r.properties.get("httpListeners").and_then(|v| v.as_array());
                if let Some(arr) = listeners {
                    for listener in arr {
                        let protocol = listener
                            .get("properties")
                            .and_then(|p| p.get("protocol"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if protocol == "Http" {
                            return Some("Application Gateway has HTTP listener".into());
                        }
                    }
                }
                None
            })),
            severity: Severity::High,
            title: "Application Gateway uses HTTP listener",
            description: "HTTP listeners accept unencrypted traffic, \
                          exposing data on the primary channel.",
            remediation: Some("Use HTTPS listeners; redirect HTTP to HTTPS."),
        },
        ScanRule {
            cwe_id: "CWE-693",
            resource_type_patterns: &["Network/applicationGateways", "application_gateway"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let waf = r
                    .properties
                    .get("webApplicationFirewallConfiguration")
                    .or_else(|| r.properties.get("firewallPolicy"));
                match waf {
                    Some(config) => {
                        let enabled = config
                            .get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true);
                        if enabled {
                            None
                        } else {
                            Some("Application Gateway WAF is disabled".into())
                        }
                    }
                    None => Some("Application Gateway has no WAF configuration".into()),
                }
            })),
            severity: Severity::High,
            title: "Application Gateway WAF not configured",
            description: "Without WAF, the application gateway provides no \
                          protection mechanism against web attacks.",
            remediation: Some("Enable WAF on the Application Gateway (WAF_v2 SKU)."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_network_ext_rule_count() {
        let rules = network_ext_rules();
        assert!(
            rules.len() >= 8,
            "expected 8+ network rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_network_ext_rules_have_remediation() {
        for rule in &network_ext_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_network_ext_unique_cwes() {
        let rules = network_ext_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 6,
            "expected 6+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
