//! Scanner rules for Azure App Service security configurations.
//!
//! Covers CWEs related to CSRF, session fixation, cookie security,
//! caching, SCM exposure, managed identity, CORS, and HTTPS redirection.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// App Service security rules.
pub fn appservice_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-352",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let csrf = r
                    .properties
                    .get("siteConfig")
                    .and_then(|sc| sc.get("antiCsrfTokenEnabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if csrf {
                    None
                } else {
                    Some("No CSRF protection mechanism configured".into())
                }
            })),
            severity: Severity::High,
            title: "App Service missing CSRF protection",
            description: "Without anti-CSRF tokens, state-changing requests \
                          can be forged by malicious sites.",
            remediation: Some(
                "Enable antiCsrfTokenEnabled in siteConfig or implement CSRF tokens.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-384",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let affinity = r
                    .properties
                    .get("clientAffinityEnabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let https_only = r
                    .properties
                    .get("httpsOnly")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if affinity && !https_only {
                    Some("ARR affinity enabled without HTTPS — session fixation risk".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "App Service session fixation risk",
            description: "ARR affinity over HTTP allows session cookies to be \
                          intercepted and reused by attackers.",
            remediation: Some("Enable httpsOnly when using clientAffinityEnabled."),
        },
        ScanRule {
            cwe_id: "CWE-614",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let affinity = r
                    .properties
                    .get("clientAffinityEnabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let https_only = r
                    .properties
                    .get("httpsOnly")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if affinity && !https_only {
                    Some("Cookie-based affinity without secure flag (httpsOnly false)".into())
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "App Service cookie without Secure flag",
            description: "Affinity cookies sent over HTTP can be stolen via \
                          network sniffing, compromising sessions.",
            remediation: Some("Set httpsOnly to true to ensure cookies have the Secure flag."),
        },
        ScanRule {
            cwe_id: "CWE-525",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let tracing = r
                    .properties
                    .get("siteConfig")
                    .and_then(|sc| sc.get("requestTracingEnabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if tracing {
                    None
                } else {
                    Some(
                        "Request tracing not enabled — security headers likely unconfigured".into(),
                    )
                }
            })),
            severity: Severity::Low,
            title: "App Service missing cache-control headers",
            description: "Without request tracing and security header configuration, \
                          sensitive responses may be cached by browsers.",
            remediation: Some("Enable requestTracingEnabled and configure cache-control headers."),
        },
        ScanRule {
            cwe_id: "CWE-538",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let scm_type = r
                    .properties
                    .get("siteConfig")
                    .and_then(|sc| sc.get("scmType"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let scm_stopped = r
                    .properties
                    .get("scmSiteAlsoStopped")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if !scm_stopped && !scm_type.is_empty() && scm_type != "None" {
                    Some(format!(
                        "SCM site ({scm_type}) accessible without restrictions"
                    ))
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "App Service SCM site exposed",
            description: "The Kudu/SCM site provides deployment and diagnostic \
                          access that should be restricted.",
            remediation: Some(
                "Set scmSiteAlsoStopped to true or restrict SCM access via IP rules.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-602",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let identity_type = r
                    .properties
                    .get("identity")
                    .and_then(|id| id.get("type"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("None");
                if identity_type == "None" || identity_type.is_empty() {
                    Some("No managed identity — using client-side credentials".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "App Service not using managed identity",
            description: "Without managed identity, the app relies on \
                          client-side credentials that can be leaked.",
            remediation: Some("Configure a SystemAssigned or UserAssigned managed identity."),
        },
        ScanRule {
            cwe_id: "CWE-346",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let cors = r.properties.get("siteConfig").and_then(|sc| sc.get("cors"));
                let support_creds = cors
                    .and_then(|c| c.get("supportCredentials"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let origins = cors
                    .and_then(|c| c.get("allowedOrigins"))
                    .and_then(|v| v.as_array());
                let has_wildcard = origins
                    .map(|arr| arr.iter().any(|o| o.as_str() == Some("*")))
                    .unwrap_or(false);
                if support_creds && has_wildcard {
                    Some("CORS allows credentials with wildcard origin".into())
                } else {
                    None
                }
            })),
            severity: Severity::Critical,
            title: "App Service CORS misconfiguration",
            description: "Allowing credentials with wildcard origins lets any \
                          site make authenticated cross-origin requests.",
            remediation: Some(
                "Remove wildcard from allowedOrigins when supportCredentials is true.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-601",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let https_only = r
                    .properties
                    .get("httpsOnly")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if https_only {
                    None
                } else {
                    Some("httpsOnly is false — HTTP requests not redirected to HTTPS".into())
                }
            })),
            severity: Severity::Medium,
            title: "App Service allows HTTP without redirect",
            description: "Without httpsOnly, users can access the app over \
                          unencrypted HTTP, enabling redirect manipulation.",
            remediation: Some("Set httpsOnly to true to enforce HTTPS redirection."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_appservice_rule_count() {
        let rules = appservice_rules();
        assert!(
            rules.len() >= 8,
            "expected 8+ App Service rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_appservice_rules_have_remediation() {
        for rule in &appservice_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_appservice_unique_cwes() {
        let rules = appservice_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 8,
            "expected 8+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
