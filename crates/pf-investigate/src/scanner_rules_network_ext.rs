//! Scanner rules for extended network security — WAF, Firewall, VPN, VNet.
//!
//! Covers CWEs related to web application firewall configuration,
//! Azure Firewall rules, VPN gateway security, and VNet isolation.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Extended network security rules (WAF, Firewall, VPN, VNet).
pub fn network_ext_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-693",
            resource_type_patterns: &[
                "web_application_firewall_policy",
                "Network/ApplicationGatewayWebApplicationFirewallPolicies",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let mode = r
                    .properties
                    .get("policySettings")
                    .and_then(|v| v.get("mode"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if mode == "Prevention" {
                    None
                } else {
                    Some(format!("WAF mode is '{mode}' — not blocking attacks"))
                }
            })),
            severity: Severity::High,
            title: "WAF not in Prevention mode",
            description: "WAF in Detection mode logs attacks but does not \
                          block them — the protection mechanism fails to prevent harm.",
            remediation: Some("Set WAF mode to Prevention."),
        },
        ScanRule {
            cwe_id: "CWE-183",
            resource_type_patterns: &[
                "web_application_firewall_policy",
                "Network/ApplicationGatewayWebApplicationFirewallPolicies",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let exclusions = r
                    .properties
                    .get("managedRules")
                    .and_then(|v| v.get("exclusions"))
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0);
                if exclusions > 10 {
                    Some(format!(
                        "{exclusions} WAF exclusions — permissive allowlist"
                    ))
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "WAF has excessive rule exclusions",
            description: "Too many WAF exclusions create a permissive allowlist \
                          that weakens protection against known attack patterns.",
            remediation: Some("Review and minimize WAF rule exclusions."),
        },
        ScanRule {
            cwe_id: "CWE-185",
            resource_type_patterns: &[
                "web_application_firewall_policy",
                "Network/ApplicationGatewayWebApplicationFirewallPolicies",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let rule_sets = r
                    .properties
                    .get("managedRules")
                    .and_then(|v| v.get("managedRuleSets"))
                    .and_then(|v| v.as_array());
                let has_owasp = rule_sets
                    .map(|arr| {
                        arr.iter().any(|rs| {
                            let t = rs.get("ruleSetType").and_then(|v| v.as_str()).unwrap_or("");
                            t.contains("OWASP")
                        })
                    })
                    .unwrap_or(false);
                if has_owasp {
                    None
                } else {
                    Some("WAF has no OWASP rule set — incorrect regex-based filtering".into())
                }
            })),
            severity: Severity::High,
            title: "WAF missing OWASP rule set",
            description: "Without OWASP Core Rule Set, the WAF uses incorrect \
                          or incomplete regex patterns for attack detection.",
            remediation: Some("Add OWASP Core Rule Set to the WAF policy."),
        },
        ScanRule {
            cwe_id: "CWE-1021",
            resource_type_patterns: &["application_gateway", "Network/applicationGateways"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let waf = r.properties.get("webApplicationFirewallConfiguration");
                let waf_policy = r.properties.get("firewallPolicy");
                if waf.is_some() || waf_policy.is_some() {
                    None
                } else {
                    Some("Application Gateway has no WAF — no rendering restriction".into())
                }
            })),
            severity: Severity::High,
            title: "Application Gateway without WAF",
            description: "Without WAF, the Application Gateway cannot restrict \
                          improper rendering of UI layers in web applications.",
            remediation: Some("Enable WAF on the Application Gateway."),
        },
        ScanRule {
            cwe_id: "CWE-1188",
            resource_type_patterns: &["firewall", "Network/azureFirewalls"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let threat_intel = r
                    .properties
                    .get("threatIntelMode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if threat_intel == "Deny" || threat_intel == "Alert" {
                    None
                } else {
                    Some(format!(
                        "Firewall threat intelligence mode is '{threat_intel}'"
                    ))
                }
            })),
            severity: Severity::High,
            title: "Azure Firewall threat intelligence disabled",
            description: "Without threat intelligence, the firewall uses \
                          insecure default initialization for traffic filtering.",
            remediation: Some("Set threatIntelMode to Alert or Deny."),
        },
        ScanRule {
            cwe_id: "CWE-942",
            resource_type_patterns: &["firewall", "Network/azureFirewalls"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let rules = r
                    .properties
                    .get("networkRuleCollections")
                    .and_then(|v| v.as_array());
                if let Some(collections) = rules {
                    for coll in collections {
                        let action = coll
                            .get("action")
                            .and_then(|a| a.get("type"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if action == "Allow" {
                            let rule_list = coll.get("rules").and_then(|v| v.as_array());
                            if let Some(rule_arr) = rule_list {
                                for rule in rule_arr {
                                    let src =
                                        rule.get("sourceAddresses").and_then(|v| v.as_array());
                                    if let Some(addrs) = src
                                        && addrs.iter().any(|a| a.as_str() == Some("*"))
                                    {
                                        return Some(
                                            "Firewall allows traffic from any source".into(),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                None
            })),
            severity: Severity::Critical,
            title: "Azure Firewall allows unrestricted source traffic",
            description: "Firewall rules allowing any source address enable \
                          overly permissive cross-domain data sharing.",
            remediation: Some("Restrict source addresses in firewall rules."),
        },
        ScanRule {
            cwe_id: "CWE-757",
            resource_type_patterns: &["vpn_gateway", "Network/vpnGateways"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ipsec = r
                    .properties
                    .get("vpnClientConfiguration")
                    .and_then(|v| v.get("vpnClientProtocols"))
                    .and_then(|v| v.as_array());
                if let Some(protocols) = ipsec
                    && protocols.iter().any(|p| p.as_str() == Some("SSTP"))
                {
                    return Some("VPN uses SSTP protocol — weaker cipher negotiation".into());
                }
                None
            })),
            severity: Severity::Medium,
            title: "VPN Gateway uses SSTP protocol",
            description: "SSTP is less secure than IKEv2/OpenVPN and may \
                          allow insecure algorithm negotiation.",
            remediation: Some("Use IKEv2 or OpenVPN instead of SSTP."),
        },
        ScanRule {
            cwe_id: "CWE-923",
            resource_type_patterns: &["vpn_gateway", "Network/vpnGateways"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let active_active = r
                    .properties
                    .get("activeActive")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if active_active {
                    None
                } else {
                    Some("VPN Gateway not in active-active mode — single point of failure".into())
                }
            })),
            severity: Severity::Medium,
            title: "VPN Gateway not active-active",
            description: "Single VPN gateway creates a single point of failure \
                          for communication channel restriction enforcement.",
            remediation: Some("Enable active-active mode on the VPN Gateway."),
        },
        ScanRule {
            cwe_id: "CWE-1004",
            resource_type_patterns: &["virtual_network", "Network/virtualNetworks"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ddos = r
                    .properties
                    .get("enableDdosProtection")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if ddos {
                    None
                } else {
                    Some("VNet has no DDoS protection plan".into())
                }
            })),
            severity: Severity::Medium,
            title: "Virtual Network without DDoS protection",
            description: "Without DDoS protection, the VNet is vulnerable to \
                          volumetric attacks that can disrupt services.",
            remediation: Some("Enable DDoS protection plan on the VNet."),
        },
        ScanRule {
            cwe_id: "CWE-441",
            resource_type_patterns: &["virtual_network", "Network/virtualNetworks"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let peerings = r
                    .properties
                    .get("virtualNetworkPeerings")
                    .and_then(|v| v.as_array());
                if let Some(arr) = peerings {
                    for peer in arr {
                        let allow_forwarding = peer
                            .get("allowForwardedTraffic")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let allow_gateway = peer
                            .get("allowGatewayTransit")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        if allow_forwarding && allow_gateway {
                            return Some(
                                "VNet peering allows forwarding and gateway transit".into(),
                            );
                        }
                    }
                }
                None
            })),
            severity: Severity::Medium,
            title: "VNet peering with excessive transit permissions",
            description: "Peerings allowing both forwarding and gateway transit \
                          enable unintended proxy traffic between networks.",
            remediation: Some("Restrict peering to only required transit permissions."),
        },
        ScanRule {
            cwe_id: "CWE-668",
            resource_type_patterns: &["virtual_network", "Network/virtualNetworks"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let subnets = r.properties.get("subnets").and_then(|v| v.as_array());
                if let Some(arr) = subnets {
                    for subnet in arr {
                        let nsg = subnet.get("networkSecurityGroup");
                        let name = subnet.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        if nsg.is_none() && name != "GatewaySubnet" && name != "AzureFirewallSubnet"
                        {
                            return Some(format!("Subnet '{name}' has no NSG attached"));
                        }
                    }
                }
                None
            })),
            severity: Severity::High,
            title: "VNet subnet without NSG",
            description: "Subnets without NSG expose resources to wrong sphere \
                          allowing unrestricted lateral movement.",
            remediation: Some("Attach an NSG to every non-gateway subnet."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["network_watcher", "Network/networkWatchers"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let flow_logs = r.properties.get("flowLogs").and_then(|v| v.as_array());
                match flow_logs {
                    Some(arr) if !arr.is_empty() => None,
                    _ => Some("Network Watcher has no flow logs enabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Network Watcher flow logs not enabled",
            description: "Without NSG flow logs, network access patterns \
                          cannot be audited for improper access control.",
            remediation: Some("Enable NSG flow logs on the Network Watcher."),
        },
        ScanRule {
            cwe_id: "CWE-829",
            resource_type_patterns: &["firewall", "Network/azureFirewalls"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let dns_proxy = r
                    .properties
                    .get("dnsSettings")
                    .and_then(|v| v.get("enableProxy"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if dns_proxy {
                    None
                } else {
                    Some("Azure Firewall DNS proxy not enabled".into())
                }
            })),
            severity: Severity::Medium,
            title: "Azure Firewall DNS proxy disabled",
            description: "Without DNS proxy, FQDN-based rules cannot filter \
                          traffic, allowing inclusion of untrusted functionality.",
            remediation: Some("Enable DNS proxy on Azure Firewall."),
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
            rules.len() >= 13,
            "expected 13+ network_ext rules, got {}",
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
            cwe_ids.len() >= 10,
            "expected 10+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
