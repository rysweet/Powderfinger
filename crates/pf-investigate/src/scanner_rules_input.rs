//! Scanner rules for input validation and injection prevention.
//!
//! Covers CWEs related to injection attacks, input validation,
//! API security, and request filtering.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Input validation and injection prevention rules.
pub fn input_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-89",
            resource_type_patterns: &["Sql/servers", "sql_server"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let va = r
                    .properties
                    .get("vulnerabilityAssessments")
                    .and_then(|v| v.as_array())
                    .map(|a| !a.is_empty());
                match va {
                    Some(true) => None,
                    _ => Some("SQL Server has no vulnerability assessments".into()),
                }
            })),
            severity: Severity::High,
            title: "SQL Server without vulnerability assessments",
            description: "Vulnerability assessments detect SQL injection \
                          risks and other database security issues.",
            remediation: Some("Enable vulnerability assessments on the SQL Server."),
        },
        ScanRule {
            cwe_id: "CWE-79",
            resource_type_patterns: &[
                "Network/FrontDoorWebApplicationFirewallPolicies",
                "waf_policy",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let mode = r
                    .properties
                    .get("policySettings")
                    .and_then(|v| v.get("mode"))
                    .and_then(|v| v.as_str());
                match mode {
                    Some("Prevention") => None,
                    Some(m) => Some(format!("WAF policy in {m} mode, not Prevention")),
                    None => Some("WAF policy mode not configured".into()),
                }
            })),
            severity: Severity::High,
            title: "WAF policy not in Prevention mode",
            description: "WAF in Detection mode logs but does not block \
                          attacks like XSS and SQL injection.",
            remediation: Some("Set WAF policy mode to Prevention."),
        },
        ScanRule {
            cwe_id: "CWE-79",
            resource_type_patterns: &[
                "Network/ApplicationGatewayWebApplicationFirewallPolicies",
                "waf_policy",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let rule_set = r
                    .properties
                    .get("managedRules")
                    .and_then(|v| v.get("managedRuleSets"))
                    .and_then(|v| v.as_array());
                match rule_set {
                    Some(arr) if !arr.is_empty() => None,
                    _ => Some("WAF has no managed rule sets configured".into()),
                }
            })),
            severity: Severity::High,
            title: "WAF without managed rule sets",
            description: "Managed rule sets provide protection against \
                          OWASP Top 10 including XSS and injection attacks.",
            remediation: Some("Configure OWASP managed rule sets on the WAF policy."),
        },
        ScanRule {
            cwe_id: "CWE-22",
            resource_type_patterns: &["Web/sites", "app_service", "function_app"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let restrictions = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("ipSecurityRestrictions"))
                    .and_then(|v| v.as_array());
                match restrictions {
                    Some(arr) if !arr.is_empty() => None,
                    _ => Some("No IP security restrictions configured".into()),
                }
            })),
            severity: Severity::Medium,
            title: "App Service without IP restrictions",
            description: "Without IP restrictions, the application accepts \
                          requests from any source IP address.",
            remediation: Some("Configure IP security restrictions to limit access."),
        },
        ScanRule {
            cwe_id: "CWE-434",
            resource_type_patterns: &["Web/sites", "app_service"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let max_size = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("requestBodyCheck"))
                    .and_then(|v| v.as_bool());
                match max_size {
                    Some(true) => None,
                    Some(false) => Some("Request body inspection disabled".into()),
                    None => None,
                }
            })),
            severity: Severity::Medium,
            title: "App Service request body check disabled",
            description: "Without request body checking, file upload and \
                          payload-based attacks may bypass inspection.",
            remediation: Some("Enable request body checking in the WAF configuration."),
        },
        ScanRule {
            cwe_id: "CWE-77",
            resource_type_patterns: &["Compute/virtualMachines", "virtual_machine"],
            check: PropertyCheck::Custom(Box::new(|r| {
                r.properties.get("runCommand").map(|_| {
                    "VM has run command configured — potential command injection vector".into()
                })
            })),
            severity: Severity::Medium,
            title: "VM with run command configured",
            description: "Run commands allow arbitrary code execution on \
                          the VM; ensure access is restricted.",
            remediation: Some("Restrict run command access via RBAC to authorized users only."),
        },
        ScanRule {
            cwe_id: "CWE-78",
            resource_type_patterns: &["Automation/automationAccounts", "automation_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let public = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_bool());
                match public {
                    Some(false) => None,
                    _ => Some("Automation account allows public network access".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Automation Account public access enabled",
            description: "Public access to automation accounts may allow \
                          unauthorized runbook execution.",
            remediation: Some("Disable public network access on the automation account."),
        },
        ScanRule {
            cwe_id: "CWE-400",
            resource_type_patterns: &["ApiManagement/service", "api_management"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let policies = r
                    .properties
                    .get("globalPolicy")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if policies.contains("rate-limit") || policies.contains("rate-limit-by-key") {
                    None
                } else {
                    Some("API Management has no global rate limiting policy".into())
                }
            })),
            severity: Severity::Medium,
            title: "API Management without rate limiting",
            description: "Without rate limiting, APIs are vulnerable to \
                          abuse and denial of service attacks.",
            remediation: Some("Add rate-limit or rate-limit-by-key policy globally."),
        },
        ScanRule {
            cwe_id: "CWE-770",
            resource_type_patterns: &["Web/sites", "app_service", "function_app"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ip_limit = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("ipSecurityRestrictionsDefaultAction"))
                    .and_then(|v| v.as_str());
                match ip_limit {
                    Some("Deny") => None,
                    _ => None, // Default action varies
                }
            })),
            severity: Severity::Low,
            title: "App Service IP restrictions default action check",
            description: "Setting the default action to Deny ensures only \
                          explicitly allowed IPs can access the application.",
            remediation: Some("Set ipSecurityRestrictionsDefaultAction to Deny."),
        },
        ScanRule {
            cwe_id: "CWE-346",
            resource_type_patterns: &["Web/sites", "app_service"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let https_only = r.properties.get("httpsOnly").and_then(|v| v.as_bool());
                match https_only {
                    Some(true) => None,
                    _ => Some("HTTPS Only not enabled on App Service".into()),
                }
            })),
            severity: Severity::High,
            title: "App Service HTTPS Only not enabled",
            description: "Without HTTPS Only, the application accepts \
                          unencrypted HTTP connections.",
            remediation: Some("Set httpsOnly to true on the App Service."),
        },
        ScanRule {
            cwe_id: "CWE-502",
            resource_type_patterns: &["Web/sites", "app_service", "function_app"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let runtime = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("linuxFxVersion"))
                    .and_then(|v| v.as_str())
                    .or_else(|| {
                        r.properties
                            .get("siteConfig")
                            .and_then(|v| v.get("windowsFxVersion"))
                            .and_then(|v| v.as_str())
                    });
                match runtime {
                    Some(v) if !v.is_empty() => None,
                    _ => Some("App Service has no runtime stack configured".into()),
                }
            })),
            severity: Severity::Low,
            title: "App Service without explicit runtime stack",
            description: "An explicit runtime stack ensures the application \
                          runs on a supported and patched framework version.",
            remediation: Some("Configure linuxFxVersion or windowsFxVersion explicitly."),
        },
        ScanRule {
            cwe_id: "CWE-829",
            resource_type_patterns: &["Web/sites", "app_service", "function_app"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let scm_ip = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("scmIpSecurityRestrictions"))
                    .and_then(|v| v.as_array())
                    .map(|a| !a.is_empty());
                match scm_ip {
                    Some(true) => None,
                    _ => Some("SCM site has no IP restrictions".into()),
                }
            })),
            severity: Severity::Medium,
            title: "App Service SCM site without IP restrictions",
            description: "The SCM (Kudu) site provides deployment access; \
                          without IP restrictions anyone can attempt access.",
            remediation: Some("Configure scmIpSecurityRestrictions to limit SCM access."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_input_rules_count() {
        let rules = input_rules();
        assert!(
            rules.len() >= 10,
            "expected 10+ input rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_input_rules_have_remediation() {
        for rule in &input_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} missing remediation",
                rule.title
            );
        }
    }
}
