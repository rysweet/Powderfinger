//! Scanner rules for Azure Front Door and CDN security configuration.
//!
//! Covers CWEs related to WAF association, TLS, session affinity, caching,
//! health probes, HTTPS redirect, and backend protocol enforcement.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Front Door and CDN profile security rules.
pub fn frontdoor_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-116",
            resource_type_patterns: &[
                "Network/frontDoors",
                "frontdoor",
                "Cdn/profiles",
                "cdn_frontdoor",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let waf_link = r
                    .properties
                    .get("webApplicationFirewallPolicyLink")
                    .and_then(|v| v.as_str());
                let waf_policy = r.properties.get("wafPolicy").and_then(|v| v.as_str());
                if waf_link.is_some() || waf_policy.is_some() {
                    None
                } else {
                    Some("No WAF policy associated with Front Door".into())
                }
            })),
            severity: Severity::Critical,
            title: "Front Door has no WAF policy",
            description: "Without a WAF policy, malicious output encoding and \
                          injection attacks reach backend services unfiltered.",
            remediation: Some("Associate a WAF policy via webApplicationFirewallPolicyLink."),
        },
        ScanRule {
            cwe_id: "CWE-313",
            resource_type_patterns: &[
                "Network/frontDoors",
                "frontdoor",
                "Cdn/profiles",
                "cdn_frontdoor",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let https_cfg = r.properties.get("customHttpsConfiguration");
                match https_cfg {
                    Some(v) if !v.is_null() => None,
                    _ => Some("No custom HTTPS/TLS certificate configured".into()),
                }
            })),
            severity: Severity::High,
            title: "Front Door uses default TLS certificate",
            description: "Default certificates are stored in cleartext on the \
                          platform without customer key lifecycle control.",
            remediation: Some("Configure customHttpsConfiguration with a Key Vault certificate."),
        },
        ScanRule {
            cwe_id: "CWE-315",
            resource_type_patterns: &[
                "Network/frontDoors",
                "frontdoor",
                "Cdn/profiles",
                "cdn_frontdoor",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let affinity = r
                    .properties
                    .get("sessionAffinityEnabledState")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Disabled");
                if affinity == "Enabled" {
                    let tls_ok = r.properties.contains_key("customHttpsConfiguration");
                    if tls_ok {
                        None
                    } else {
                        Some("Session affinity enabled without custom TLS".into())
                    }
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "Front Door session affinity without secure cookies",
            description: "Session affinity cookies sent without TLS expose \
                          sensitive info in cleartext during transit.",
            remediation: Some(
                "Ensure custom HTTPS is configured when session affinity is enabled.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-328",
            resource_type_patterns: &[
                "Network/frontDoors",
                "frontdoor",
                "Cdn/profiles",
                "cdn_frontdoor",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let tls = r
                    .properties
                    .get("minimumTlsVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if tls == "1.2" || tls == "1.3" {
                    None
                } else {
                    Some(format!("minimumTlsVersion is '{tls}', not 1.2+"))
                }
            })),
            severity: Severity::High,
            title: "Front Door minimum TLS version not enforced",
            description: "TLS versions below 1.2 use weak hash algorithms \
                          vulnerable to known cryptographic attacks.",
            remediation: Some("Set minimumTlsVersion to 1.2 or higher."),
        },
        ScanRule {
            cwe_id: "CWE-359",
            resource_type_patterns: &[
                "Network/frontDoors",
                "frontdoor",
                "Cdn/profiles",
                "cdn_frontdoor",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let cache = r.properties.get("cacheConfiguration");
                match cache {
                    Some(v) => {
                        let exclusions = v
                            .get("cacheExclusions")
                            .or_else(|| v.get("queryStringCachingBehavior"));
                        if exclusions.is_some() {
                            None
                        } else {
                            Some("Cache config has no exclusions for sensitive paths".into())
                        }
                    }
                    None => None,
                }
            })),
            severity: Severity::Medium,
            title: "Front Door caching rules are too permissive",
            description: "Permissive caching may store private personal info \
                          in edge caches accessible to subsequent requests.",
            remediation: Some("Configure cacheExclusions for sensitive paths and PII endpoints."),
        },
        ScanRule {
            cwe_id: "CWE-526",
            resource_type_patterns: &[
                "Network/frontDoors",
                "frontdoor",
                "Cdn/profiles",
                "cdn_frontdoor",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let probes = r
                    .properties
                    .get("healthProbeSettings")
                    .and_then(|v| v.as_array());
                match probes {
                    Some(arr) => {
                        let http_probe = arr.iter().any(|p| {
                            p.get("protocol").and_then(|v| v.as_str()).unwrap_or("") == "Http"
                        });
                        if http_probe {
                            Some("Health probe uses HTTP, exposing backend info".into())
                        } else {
                            None
                        }
                    }
                    None => None,
                }
            })),
            severity: Severity::Medium,
            title: "Front Door health probes use HTTP",
            description: "HTTP health probes expose backend environment info \
                          including server headers and status endpoints.",
            remediation: Some("Configure healthProbeSettings to use HTTPS protocol."),
        },
        ScanRule {
            cwe_id: "CWE-548",
            resource_type_patterns: &[
                "Network/frontDoors",
                "frontdoor",
                "Cdn/profiles",
                "cdn_frontdoor",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let redirect = r.properties.get("redirectType").and_then(|v| v.as_str());
                let redirect_cfg = r
                    .properties
                    .get("redirectConfiguration")
                    .and_then(|v| v.get("redirectType"))
                    .and_then(|v| v.as_str());
                let rtype = redirect.or(redirect_cfg).unwrap_or("");
                if rtype == "Found" || rtype == "Moved" || rtype == "PermanentRedirect" {
                    None
                } else {
                    Some(format!(
                        "HTTPS redirect not enforced (redirectType: '{rtype}')"
                    ))
                }
            })),
            severity: Severity::High,
            title: "Front Door does not enforce HTTPS redirect",
            description: "Without HTTPS redirect, directory listings and content \
                          are served over plain HTTP exposing information.",
            remediation: Some("Configure redirectType to Found or PermanentRedirect for HTTPS."),
        },
        ScanRule {
            cwe_id: "CWE-651",
            resource_type_patterns: &[
                "Network/frontDoors",
                "frontdoor",
                "Cdn/profiles",
                "cdn_frontdoor",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let backends = r.properties.get("backends").and_then(|v| v.as_array());
                match backends {
                    Some(arr) => {
                        let http_backend = arr.iter().any(|b| {
                            let addr = b
                                .get("backendHostHeader")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let proto = b.get("httpPort").and_then(|v| v.as_f64());
                            addr.starts_with("http://") || proto.is_some()
                        });
                        if http_backend {
                            Some("Backend pool contains HTTP-only origins".into())
                        } else {
                            None
                        }
                    }
                    None => None,
                }
            })),
            severity: Severity::High,
            title: "Front Door backend pool uses HTTP origins",
            description: "HTTP backend origins expose WSDL and service metadata \
                          files containing sensitive endpoint information.",
            remediation: Some("Configure all backends to use HTTPS and remove httpPort."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_frontdoor_rule_count() {
        let rules = frontdoor_rules();
        assert!(
            rules.len() >= 8,
            "expected 8+ frontdoor rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_frontdoor_rules_have_remediation() {
        for rule in &frontdoor_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_frontdoor_unique_cwes() {
        let rules = frontdoor_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 8,
            "expected 8+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
