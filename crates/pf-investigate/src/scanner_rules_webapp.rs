//! Scanner rules for Web App / App Service security misconfigurations.
//!
//! Covers CWEs related to transport security, authentication, debugging,
//! WAF protection, and input handling for Azure Web/sites resources.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Web application and App Service security rules.
pub fn webapp_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-319",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                match r.properties.get("httpsOnly").and_then(|v| v.as_bool()) {
                    Some(true) => None,
                    _ => Some("httpsOnly is not true — cleartext HTTP allowed".into()),
                }
            })),
            severity: Severity::High,
            title: "Web App allows cleartext HTTP transmission",
            description: "Without HTTPS enforcement, data in transit is \
                          exposed to interception (cleartext transmission).",
            remediation: Some("Set httpsOnly to true on the Web App."),
        },
        ScanRule {
            cwe_id: "CWE-326",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sc = r.properties.get("siteConfig");
                let tls = sc
                    .and_then(|c| c.get("minTlsVersion"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if tls == "1.2" || tls == "1.3" {
                    None
                } else {
                    Some(format!("minTlsVersion is '{tls}', expected 1.2 or higher"))
                }
            })),
            severity: Severity::High,
            title: "Web App allows weak TLS versions",
            description: "TLS versions below 1.2 have known cryptographic \
                          weaknesses that expose data in transit.",
            remediation: Some("Set siteConfig.minTlsVersion to 1.2 or higher."),
        },
        ScanRule {
            cwe_id: "CWE-693",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sc = r.properties.get("siteConfig");
                let ftps = sc
                    .and_then(|c| c.get("ftpsState"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if ftps == "Disabled" || ftps == "FtpsOnly" {
                    None
                } else {
                    Some(format!(
                        "ftpsState is '{ftps}' — plain FTP exposes credentials"
                    ))
                }
            })),
            severity: Severity::High,
            title: "Web App FTP not disabled or secured",
            description: "Plain FTP transmits credentials and data in cleartext. \
                          Protection mechanism failure.",
            remediation: Some("Set siteConfig.ftpsState to Disabled or FtpsOnly."),
        },
        ScanRule {
            cwe_id: "CWE-489",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sc = r.properties.get("siteConfig");
                match sc
                    .and_then(|c| c.get("remoteDebuggingEnabled"))
                    .and_then(|v| v.as_bool())
                {
                    Some(true) => Some("Remote debugging is enabled".into()),
                    _ => None,
                }
            })),
            severity: Severity::High,
            title: "Remote debugging enabled on Web App",
            description: "Remote debugging in production exposes diagnostic \
                          interfaces that attackers can leverage.",
            remediation: Some("Disable remoteDebuggingEnabled in siteConfig."),
        },
        ScanRule {
            cwe_id: "CWE-693",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sc = r.properties.get("siteConfig");
                let has_wildcard = sc
                    .and_then(|c| c.get("cors"))
                    .and_then(|c| c.get("allowedOrigins"))
                    .and_then(|v| v.as_array())
                    .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("*")));
                if has_wildcard {
                    Some("CORS allows all origins (*)".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "Web App CORS allows all origins",
            description: "Wildcard CORS configuration allows any domain to \
                          make cross-origin requests, weakening protection.",
            remediation: Some("Restrict CORS allowedOrigins to specific trusted domains."),
        },
        ScanRule {
            cwe_id: "CWE-307",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sc = r.properties.get("siteConfig");
                let limits = sc.and_then(|c| c.get("ipSecurityRestrictionsDefaultAction"));
                let restrictions = sc
                    .and_then(|c| c.get("ipSecurityRestrictions"))
                    .and_then(|v| v.as_array());
                // No IP restrictions and default action is Allow → no rate limiting
                let no_restrictions =
                    restrictions.is_none() || restrictions.is_some_and(|a| a.is_empty());
                let allows_all = limits.and_then(|v| v.as_str()) != Some("Deny");
                if no_restrictions && allows_all {
                    return Some(
                        "No IP restrictions configured — no brute-force protection".into(),
                    );
                }
                None
            })),
            severity: Severity::Medium,
            title: "Web App has no IP-based access restrictions",
            description: "Without IP restrictions or WAF, the application is \
                          exposed to brute-force and credential-stuffing attacks.",
            remediation: Some(
                "Configure ipSecurityRestrictions or deploy Azure WAF \
                 in front of the Web App.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-1004",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sc = r.properties.get("siteConfig");
                match sc
                    .and_then(|c| c.get("http20Enabled"))
                    .and_then(|v| v.as_bool())
                {
                    Some(true) => None,
                    _ => Some("HTTP/2 not enabled — missing modern protocol protections".into()),
                }
            })),
            severity: Severity::Low,
            title: "Web App does not use HTTP/2",
            description: "HTTP/2 provides header compression and multiplexing \
                          that reduce exposure to certain protocol-level attacks.",
            remediation: Some("Enable http20Enabled in siteConfig."),
        },
        ScanRule {
            cwe_id: "CWE-209",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sc = r.properties.get("siteConfig");
                match sc
                    .and_then(|c| c.get("detailedErrorLoggingEnabled"))
                    .and_then(|v| v.as_bool())
                {
                    Some(true) => {
                        Some("Detailed error logging enabled — may leak stack traces".into())
                    }
                    _ => None,
                }
            })),
            severity: Severity::Medium,
            title: "Detailed error messages exposed",
            description: "Detailed error logging in production can expose \
                          stack traces, file paths, and internal state.",
            remediation: Some("Disable detailedErrorLoggingEnabled in production."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_webapp_rule_count() {
        let rules = webapp_rules();
        assert!(
            rules.len() >= 8,
            "expected 8+ webapp rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_webapp_rules_have_remediation() {
        for rule in &webapp_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_webapp_unique_cwes() {
        let rules = webapp_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(cwe_ids.len() >= 5, "expected 5+ unique CWEs");
    }
}
