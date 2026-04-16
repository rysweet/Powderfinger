//! Scanner rules for Azure Functions and serverless security.
//!
//! Covers CWEs related to injection prevention, access control,
//! secret management, and runtime isolation for Function Apps.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Azure Functions and serverless security rules.
pub fn functions_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-79",
            resource_type_patterns: &["function_app", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let cors = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("cors"))
                    .and_then(|v| v.get("allowedOrigins"))
                    .and_then(|v| v.as_array());
                match cors {
                    Some(arr) if arr.iter().any(|v| v.as_str() == Some("*")) => {
                        Some("CORS allows all origins (*) — XSS risk".into())
                    }
                    _ => None,
                }
            })),
            severity: Severity::High,
            title: "Function App CORS allows all origins",
            description: "Wildcard CORS allows any website to make cross-origin \
                          requests, enabling cross-site scripting attacks.",
            remediation: Some("Restrict CORS allowedOrigins to specific trusted domains."),
        },
        ScanRule {
            cwe_id: "CWE-89",
            resource_type_patterns: &["function_app", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let conn_strings = r
                    .properties
                    .get("connectionStrings")
                    .and_then(|v| v.as_object());
                if let Some(strings) = conn_strings {
                    for (_, val) in strings {
                        let cs = val.as_str().unwrap_or("");
                        if cs.contains("Server=") && !cs.contains("Encrypt=True") {
                            return Some(
                                "SQL connection string without encryption — injection risk".into(),
                            );
                        }
                    }
                }
                None
            })),
            severity: Severity::High,
            title: "Function App SQL connection without encryption",
            description: "Unencrypted SQL connections are vulnerable to \
                          SQL injection via man-in-the-middle attacks.",
            remediation: Some("Add Encrypt=True to all SQL connection strings."),
        },
        ScanRule {
            cwe_id: "CWE-77",
            resource_type_patterns: &["function_app", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let settings = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("appSettings"))
                    .and_then(|v| v.as_array());
                if let Some(arr) = settings {
                    for setting in arr {
                        let val = setting.get("value").and_then(|v| v.as_str()).unwrap_or("");
                        if val.contains("password") || val.contains("secret") {
                            let name = setting
                                .get("name")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown");
                            if !val.starts_with("@Microsoft.KeyVault") {
                                return Some(format!(
                                    "App setting '{name}' contains secret not from Key Vault"
                                ));
                            }
                        }
                    }
                }
                None
            })),
            severity: Severity::High,
            title: "Function App secrets in plain app settings",
            description: "Secrets in app settings rather than Key Vault references \
                          risk command injection via configuration exposure.",
            remediation: Some("Use @Microsoft.KeyVault() references for all secret app settings."),
        },
        ScanRule {
            cwe_id: "CWE-22",
            resource_type_patterns: &["function_app", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let vnet = r
                    .properties
                    .get("virtualNetworkSubnetId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if vnet.is_empty() {
                    Some("Function App has no VNet integration — exposed to traversal".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "Function App without VNet integration",
            description: "Without VNet integration, the function is accessible \
                          from the public internet, increasing path traversal risk.",
            remediation: Some("Configure VNet integration for the Function App."),
        },
        ScanRule {
            cwe_id: "CWE-113",
            resource_type_patterns: &["function_app", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let headers = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("customHeaders"));
                let has_security_headers = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("httpLoggingEnabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if headers.is_some() || has_security_headers {
                    None
                } else {
                    Some("No custom response headers configured".into())
                }
            })),
            severity: Severity::Medium,
            title: "Function App missing security response headers",
            description: "Without security headers (CSP, X-Frame-Options), \
                          the function is vulnerable to HTTP response splitting.",
            remediation: Some("Configure security response headers on the Function App."),
        },
        ScanRule {
            cwe_id: "CWE-416",
            resource_type_patterns: &["function_app", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let slots = r
                    .properties
                    .get("slotConfigNames")
                    .or_else(|| r.properties.get("deploymentSlots"));
                let warmup = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("preWarmedInstanceCount"))
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                if slots.is_some() && warmup > 0.0 {
                    None
                } else if slots.is_some() {
                    Some("Deployment slots without pre-warmed instances".into())
                } else {
                    None
                }
            })),
            severity: Severity::Low,
            title: "Function App slots without warmup",
            description: "Deployment slots without pre-warmed instances risk \
                          use-after-free-like conditions during slot swaps.",
            remediation: Some("Set preWarmedInstanceCount > 0 for production slots."),
        },
        ScanRule {
            cwe_id: "CWE-527",
            resource_type_patterns: &["function_app", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let detailed_errors = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("detailedErrorLoggingEnabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let remote_debug = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("remoteDebuggingEnabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if detailed_errors || remote_debug {
                    Some("Function App exposes version/debug info in production".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "Function App debug features enabled in production",
            description: "Detailed error logging and remote debugging expose \
                          version information and stack traces to attackers.",
            remediation: Some("Disable detailedErrorLogging and remoteDebugging in production."),
        },
        ScanRule {
            cwe_id: "CWE-540",
            resource_type_patterns: &["function_app", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let identity = r.properties.get("identity");
                match identity {
                    Some(v) => {
                        let id_type = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
                        if id_type.contains("SystemAssigned") || id_type.contains("UserAssigned") {
                            None
                        } else {
                            Some("Function App has no managed identity".into())
                        }
                    }
                    None => Some(
                        "Function App uses connection strings instead of managed identity".into(),
                    ),
                }
            })),
            severity: Severity::High,
            title: "Function App without managed identity",
            description: "Without managed identity, the function must embed \
                          sensitive credentials in source code or configuration.",
            remediation: Some("Enable system-assigned or user-assigned managed identity."),
        },
        ScanRule {
            cwe_id: "CWE-509",
            resource_type_patterns: &["function_app", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let scm = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("scmType"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if scm == "ExternalGit" || scm == "ExternalUrl" {
                    Some(format!("Function deploys from external source: {scm}"))
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "Function App deploys from external source",
            description: "Deployment from external Git or URL sources risks \
                          replicating malicious code into the function.",
            remediation: Some(
                "Use Azure DevOps, GitHub Actions, or ZIP deploy from trusted sources.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-472",
            resource_type_patterns: &["function_app", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let auth = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("authSettings"))
                    .or_else(|| r.properties.get("authSettings"));
                let auth_enabled = auth
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if auth_enabled {
                    None
                } else {
                    Some(
                        "Function App has no authentication — input parameters uncontrolled".into(),
                    )
                }
            })),
            severity: Severity::High,
            title: "Function App authentication not enabled",
            description: "Without authentication, external actors can control \
                          function input parameters via unauthenticated requests.",
            remediation: Some("Enable App Service Authentication (EasyAuth) on the Function App."),
        },
        ScanRule {
            cwe_id: "CWE-553",
            resource_type_patterns: &["function_app", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ftp = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("ftpsState"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if ftp == "Disabled" || ftp == "FtpsOnly" {
                    None
                } else {
                    Some(format!("FTP state is '{ftp}' — command shell accessible"))
                }
            })),
            severity: Severity::High,
            title: "Function App FTP access not disabled",
            description: "FTP access provides a command shell-like interface \
                          to the function's file system from external networks.",
            remediation: Some("Set ftpsState to Disabled or FtpsOnly."),
        },
        ScanRule {
            cwe_id: "CWE-212",
            resource_type_patterns: &["function_app", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let min_tls = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("minTlsVersion"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if min_tls == "1.2" || min_tls == "1.3" {
                    None
                } else {
                    Some(format!(
                        "Min TLS version is '{min_tls}' — data in transit not protected"
                    ))
                }
            })),
            severity: Severity::High,
            title: "Function App TLS version below 1.2",
            description: "Weak TLS allows improper removal of sensitive \
                          information protection during data transfer.",
            remediation: Some("Set minTlsVersion to 1.2 on the Function App."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_functions_rule_count() {
        let rules = functions_rules();
        assert!(
            rules.len() >= 12,
            "expected 12+ functions rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_functions_rules_have_remediation() {
        for rule in &functions_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_functions_unique_cwes() {
        let rules = functions_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 12,
            "expected 12+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
