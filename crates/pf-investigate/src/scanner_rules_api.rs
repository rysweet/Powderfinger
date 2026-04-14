//! Scanner rules for Azure API Management and Front Door.
//!
//! Covers CWEs related to API security, WAF protection, transport
//! security, and access control for API gateway resources.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// API Management and Front Door security rules.
pub fn api_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-346",
            resource_type_patterns: &["ApiManagement/service", "api_management"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let cors = r.properties.get("customProperties");
                let api_cors = cors
                    .and_then(|c| c.get("Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Cors.AllowOrigins"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if api_cors == "*" {
                    Some("APIM allows all CORS origins".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "API Management CORS allows all origins",
            description: "Wildcard CORS allows any domain to call the API, \
                          enabling cross-origin data theft.",
            remediation: Some("Restrict CORS to specific trusted origins in APIM policies."),
        },
        ScanRule {
            cwe_id: "CWE-757",
            resource_type_patterns: &["ApiManagement/service", "api_management"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let props = r.properties.get("customProperties");
                let tls10 = props
                    .and_then(|c| {
                        c.get(
                            "Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls10",
                        )
                    })
                    .and_then(|v| v.as_str());
                let ssl30 = props
                    .and_then(|c| {
                        c.get(
                            "Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Ssl30",
                        )
                    })
                    .and_then(|v| v.as_str());
                if tls10 == Some("True") || ssl30 == Some("True") {
                    Some("APIM allows deprecated TLS/SSL protocols".into())
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "API Management allows deprecated protocols",
            description: "TLS 1.0 and SSL 3.0 have known vulnerabilities; \
                          selecting less-secure algorithms weakens transport.",
            remediation: Some("Disable TLS 1.0 and SSL 3.0 in APIM custom properties."),
        },
        ScanRule {
            cwe_id: "CWE-602",
            resource_type_patterns: &["ApiManagement/service", "api_management"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let vnet = r
                    .properties
                    .get("virtualNetworkType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("None");
                if vnet == "None" {
                    Some("APIM not deployed in a virtual network".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "API Management not in virtual network",
            description: "Without VNet integration, APIM relies on client-side \
                          enforcement rather than network-level controls.",
            remediation: Some("Deploy APIM in Internal or External VNet mode."),
        },
        ScanRule {
            cwe_id: "CWE-693",
            resource_type_patterns: &[
                "Cdn/profiles/endpoints",
                "cdn_endpoint",
                "Network/frontDoors",
                "frontdoor",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let waf = r
                    .properties
                    .get("webApplicationFirewallPolicyLink")
                    .or_else(|| r.properties.get("wafPolicy"));
                match waf {
                    Some(_) => None,
                    None => Some("No WAF policy associated".into()),
                }
            })),
            severity: Severity::High,
            title: "Front Door / CDN has no WAF policy",
            description: "Without WAF, the endpoint has no protection against \
                          OWASP Top 10 attacks.",
            remediation: Some("Associate an Azure WAF policy with the endpoint."),
        },
        ScanRule {
            cwe_id: "CWE-319",
            resource_type_patterns: &["Network/frontDoors", "frontdoor"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let enforce = r
                    .properties
                    .get("enforceCertificateNameCheck")
                    .and_then(|v| v.as_bool());
                match enforce {
                    Some(true) => None,
                    _ => Some("Front Door certificate name check not enforced".into()),
                }
            })),
            severity: Severity::High,
            title: "Front Door certificate name check disabled",
            description: "Without certificate name validation, backends may \
                          accept connections to impersonated endpoints.",
            remediation: Some("Enable enforceCertificateNameCheck on Front Door."),
        },
        ScanRule {
            cwe_id: "CWE-444",
            resource_type_patterns: &["Network/frontDoors", "frontdoor"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let min_protocol = r
                    .properties
                    .get("frontendEndpoints")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| {
                        arr.iter().find_map(|ep| {
                            ep.get("properties")
                                .and_then(|p| p.get("minimumTlsVersion"))
                                .and_then(|v| v.as_str())
                                .map(String::from)
                        })
                    });
                match min_protocol.as_deref() {
                    Some("1.2") | Some("1.3") => None,
                    Some(v) => Some(format!("Front Door TLS version is '{v}'")),
                    None => Some("Front Door TLS version not configured".into()),
                }
            })),
            severity: Severity::High,
            title: "Front Door weak TLS version",
            description: "Weak TLS on Front Door endpoints may enable \
                          HTTP request smuggling or protocol downgrade.",
            remediation: Some("Set minimumTlsVersion to 1.2 on all frontend endpoints."),
        },
        ScanRule {
            cwe_id: "CWE-799",
            resource_type_patterns: &["ApiManagement/service", "api_management"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let rate_limit = r
                    .properties
                    .get("rateLimitPolicy")
                    .or_else(|| r.properties.get("productSubscriptionRequired"));
                match rate_limit {
                    Some(_) => None,
                    None => {
                        let sub = r
                            .properties
                            .get("subscriptionRequired")
                            .and_then(|v| v.as_bool());
                        if sub == Some(true) {
                            None
                        } else {
                            Some("No rate limiting or subscription requirement".into())
                        }
                    }
                }
            })),
            severity: Severity::Medium,
            title: "API Management has no rate limiting",
            description: "Without rate limiting, APIs are vulnerable to \
                          abuse, scraping, and denial-of-service.",
            remediation: Some("Configure rate-limit or rate-limit-by-key policies in APIM."),
        },
        ScanRule {
            cwe_id: "CWE-942",
            resource_type_patterns: &[
                "Network/frontDoors",
                "frontdoor",
                "Cdn/profiles/endpoints",
                "cdn_endpoint",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let https_redirect = r
                    .properties
                    .get("routingRules")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter().any(|rule| {
                            rule.get("properties")
                                .and_then(|p| p.get("routeConfiguration"))
                                .and_then(|rc| rc.get("redirectType"))
                                .and_then(|v| v.as_str())
                                .is_some()
                        })
                    })
                    .unwrap_or(false);
                if https_redirect {
                    None
                } else {
                    Some("No HTTP-to-HTTPS redirect rule configured".into())
                }
            })),
            severity: Severity::Medium,
            title: "Front Door / CDN missing HTTPS redirect",
            description: "Without HTTPS redirect, users may access content \
                          over unencrypted HTTP connections.",
            remediation: Some("Add a routing rule to redirect HTTP to HTTPS."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_api_rule_count() {
        let rules = api_rules();
        assert!(
            rules.len() >= 8,
            "expected 8+ API rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_api_rules_have_remediation() {
        for rule in &api_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_api_unique_cwes() {
        let rules = api_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 6,
            "expected 6+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
