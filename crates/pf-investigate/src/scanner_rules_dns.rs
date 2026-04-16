//! Scanner rules for Azure DNS, Traffic Manager, and CDN.
//!
//! Covers CWEs related to DNS security, traffic routing integrity,
//! domain validation, and content delivery protection.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// DNS, Traffic Manager, and CDN security rules.
pub fn dns_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-350",
            resource_type_patterns: &["dns_zone", "Network/dnszones"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let dnssec = r
                    .properties
                    .get("dnssecConfig")
                    .or_else(|| r.properties.get("signingKeys"));
                if dnssec.is_some() {
                    None
                } else {
                    Some("DNS zone has no DNSSEC — vulnerable to DNS spoofing".into())
                }
            })),
            severity: Severity::High,
            title: "DNS zone without DNSSEC",
            description: "Without DNSSEC, DNS responses can be spoofed, \
                          redirecting users to malicious endpoints.",
            remediation: Some("Enable DNSSEC on the DNS zone."),
        },
        ScanRule {
            cwe_id: "CWE-291",
            resource_type_patterns: &["traffic_manager_profile", "Network/trafficmanagerprofiles"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let monitor = r.properties.get("monitorConfig");
                if monitor.is_some() {
                    None
                } else {
                    Some("Traffic Manager has no health monitoring configured".into())
                }
            })),
            severity: Severity::Medium,
            title: "Traffic Manager without health monitoring",
            description: "Without health monitoring, Traffic Manager may \
                          route to compromised endpoints based on IP alone.",
            remediation: Some("Configure health monitoring on the Traffic Manager profile."),
        },
        ScanRule {
            cwe_id: "CWE-300",
            resource_type_patterns: &["dns_zone", "Network/dnszones"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let zone_type = r
                    .properties
                    .get("zoneType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Public");
                if zone_type == "Private" {
                    None
                } else {
                    Some("DNS zone is public — accessible by non-endpoints".into())
                }
            })),
            severity: Severity::Low,
            title: "DNS zone is publicly accessible",
            description: "Public DNS zones expose internal naming to \
                          reconnaissance by external actors.",
            remediation: Some("Use private DNS zones for internal resources."),
        },
        ScanRule {
            cwe_id: "CWE-444",
            resource_type_patterns: &["cdn_endpoint", "Cdn/profiles/endpoints"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let waf = r
                    .properties
                    .get("webApplicationFirewallPolicyLink")
                    .or_else(|| r.properties.get("wafPolicy"));
                if waf.is_some() {
                    None
                } else {
                    Some("CDN endpoint has no WAF policy — HTTP smuggling risk".into())
                }
            })),
            severity: Severity::High,
            title: "CDN endpoint without WAF",
            description: "CDN endpoints without WAF are vulnerable to HTTP \
                          request smuggling and other L7 attacks.",
            remediation: Some("Attach a WAF policy to the CDN endpoint."),
        },
        ScanRule {
            cwe_id: "CWE-406",
            resource_type_patterns: &["traffic_manager_profile", "Network/trafficmanagerprofiles"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ttl = r
                    .properties
                    .get("dnsConfig")
                    .and_then(|v| v.get("ttl"))
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                if ttl >= 60.0 {
                    None
                } else {
                    Some(format!("DNS TTL is {ttl}s — amplification/flooding risk"))
                }
            })),
            severity: Severity::Medium,
            title: "Traffic Manager DNS TTL too low",
            description: "Very low DNS TTL causes excessive query volume, \
                          enabling DNS amplification attacks.",
            remediation: Some("Set DNS TTL to at least 60 seconds."),
        },
        ScanRule {
            cwe_id: "CWE-348",
            resource_type_patterns: &["dns_zone", "Network/dnszones"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let records = r.properties.get("caaRecords");
                if records.is_some() {
                    None
                } else {
                    Some("DNS zone has no CAA records — any CA can issue certs".into())
                }
            })),
            severity: Severity::Medium,
            title: "DNS zone missing CAA records",
            description: "Without CAA records, any certificate authority can \
                          issue certificates for the domain.",
            remediation: Some("Add CAA records to restrict certificate issuance."),
        },
        ScanRule {
            cwe_id: "CWE-451",
            resource_type_patterns: &["dns_zone", "Network/dnszones"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let has_spf = r
                    .properties
                    .get("txtRecords")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter().any(|rec| {
                            rec.get("value")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .contains("v=spf1")
                        })
                    })
                    .unwrap_or(false);
                if has_spf {
                    None
                } else {
                    Some("No SPF record found — email spoofing possible".into())
                }
            })),
            severity: Severity::Medium,
            title: "DNS zone missing SPF record",
            description: "Without SPF records, attackers can spoof emails \
                          from the domain, misleading users.",
            remediation: Some("Add a TXT record with SPF policy (v=spf1)."),
        },
        ScanRule {
            cwe_id: "CWE-923",
            resource_type_patterns: &["private_dns_zone", "Network/privateDnsZones"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let links = r
                    .properties
                    .get("virtualNetworkLinks")
                    .and_then(|v| v.as_array());
                match links {
                    Some(arr) if !arr.is_empty() => None,
                    _ => Some("Private DNS zone not linked to any VNet".into()),
                }
            })),
            severity: Severity::High,
            title: "Private DNS zone not linked to VNet",
            description: "A private DNS zone without VNet links is unreachable \
                          and may indicate misconfigured communication channels.",
            remediation: Some("Link the private DNS zone to the target VNet."),
        },
        ScanRule {
            cwe_id: "CWE-941",
            resource_type_patterns: &["traffic_manager_profile", "Network/trafficmanagerprofiles"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let protocol = r
                    .properties
                    .get("monitorConfig")
                    .and_then(|v| v.get("protocol"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if protocol == "HTTPS" {
                    None
                } else {
                    Some(format!(
                        "Health probe uses {protocol} — endpoint identity not verified"
                    ))
                }
            })),
            severity: Severity::Medium,
            title: "Traffic Manager probe not using HTTPS",
            description: "HTTP health probes cannot verify endpoint identity, \
                          allowing traffic routing to incorrect destinations.",
            remediation: Some("Set monitor protocol to HTTPS."),
        },
        ScanRule {
            cwe_id: "CWE-294",
            resource_type_patterns: &["cdn_endpoint", "Cdn/profiles/endpoints"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let token_auth = r
                    .properties
                    .get("deliveryPolicy")
                    .and_then(|v| v.get("rules"))
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter().any(|rule| {
                            let name = rule.get("name").and_then(|v| v.as_str()).unwrap_or("");
                            name.contains("token") || name.contains("auth")
                        })
                    })
                    .unwrap_or(false);
                if token_auth {
                    None
                } else {
                    Some("CDN has no token authentication — replay attacks possible".into())
                }
            })),
            severity: Severity::Medium,
            title: "CDN endpoint without token authentication",
            description: "Without token authentication, CDN requests can be \
                          captured and replayed by attackers.",
            remediation: Some("Configure token authentication in CDN delivery policy."),
        },
        ScanRule {
            cwe_id: "CWE-293",
            resource_type_patterns: &["cdn_endpoint", "Cdn/profiles/endpoints"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let origin_host = r
                    .properties
                    .get("originHostHeader")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if origin_host.is_empty() {
                    Some("CDN origin host header not set — origin unverified".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "CDN origin host header not configured",
            description: "Without an explicit origin host header, the CDN \
                          cannot verify the origin server identity.",
            remediation: Some("Set originHostHeader to the origin server hostname."),
        },
        ScanRule {
            cwe_id: "CWE-924",
            resource_type_patterns: &["cdn_endpoint", "Cdn/profiles/endpoints"],
            check: PropertyCheck::Equals {
                key: "isHttpsAllowed".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::High,
            title: "CDN HTTPS not enabled",
            description: "CDN endpoints without HTTPS cannot enforce message \
                          integrity, allowing content tampering in transit.",
            remediation: Some("Enable HTTPS on the CDN endpoint."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_rule_count() {
        let rules = dns_rules();
        assert!(
            rules.len() >= 12,
            "expected 12+ DNS rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_dns_rules_have_remediation() {
        for rule in &dns_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_dns_unique_cwes() {
        let rules = dns_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 12,
            "expected 12+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
