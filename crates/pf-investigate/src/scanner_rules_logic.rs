//! Scanner rules for Azure Logic Apps and Automation Accounts.
//!
//! Covers CWEs related to workflow security, credential management,
//! trigger authentication, and automation runbook isolation.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Logic Apps and Automation Account security rules.
pub fn logic_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-420",
            resource_type_patterns: &["logic_app_workflow", "Logic/workflows"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let access_control = r.properties.get("accessControl");
                if access_control.is_some() {
                    None
                } else {
                    Some("Logic App has no access control — alternate triggers unprotected".into())
                }
            })),
            severity: Severity::High,
            title: "Logic App without access control",
            description: "Without access control, Logic App triggers and \
                          actions are accessible through unprotected channels.",
            remediation: Some("Configure access control policies on the Logic App."),
        },
        ScanRule {
            cwe_id: "CWE-367",
            resource_type_patterns: &["logic_app_workflow", "Logic/workflows"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let concurrency = r
                    .properties
                    .get("definition")
                    .and_then(|v| v.get("triggers"))
                    .and_then(|v| v.as_object())
                    .map(|triggers| {
                        triggers.values().any(|t| {
                            t.get("concurrency")
                                .and_then(|c| c.get("maximumWaitingRuns"))
                                .is_some()
                        })
                    })
                    .unwrap_or(false);
                if concurrency {
                    None
                } else {
                    Some("Logic App triggers have no concurrency control".into())
                }
            })),
            severity: Severity::Medium,
            title: "Logic App trigger without concurrency control",
            description: "Without concurrency limits, TOCTOU race conditions \
                          can occur when multiple trigger instances run simultaneously.",
            remediation: Some("Set concurrency control on Logic App triggers."),
        },
        ScanRule {
            cwe_id: "CWE-379",
            resource_type_patterns: &["automation_account", "Automation/automationAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let encryption = r
                    .properties
                    .get("encryption")
                    .and_then(|v| v.get("keySource"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if encryption == "Microsoft.Keyvault" {
                    None
                } else {
                    Some("Automation Account not using CMK encryption".into())
                }
            })),
            severity: Severity::Medium,
            title: "Automation Account without customer-managed keys",
            description: "Without CMK, automation runbook data is stored with \
                          platform-managed keys in shared temporary directories.",
            remediation: Some("Configure customer-managed key encryption."),
        },
        ScanRule {
            cwe_id: "CWE-410",
            resource_type_patterns: &["automation_account", "Automation/automationAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sku = r
                    .properties
                    .get("sku")
                    .and_then(|v| v.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if sku == "Basic" {
                    None
                } else if sku == "Free" {
                    Some("Automation Account on Free tier — limited job capacity".into())
                } else {
                    None
                }
            })),
            severity: Severity::Low,
            title: "Automation Account on Free tier",
            description: "Free tier has limited job minutes, creating an \
                          insufficient resource pool for security automation.",
            remediation: Some("Upgrade to Basic tier for adequate job capacity."),
        },
        ScanRule {
            cwe_id: "CWE-270",
            resource_type_patterns: &["automation_account", "Automation/automationAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let identity = r.properties.get("identity");
                let has_run_as = r.properties.contains_key("runAsAccountId");
                match (identity, has_run_as) {
                    (Some(_), false) => None,
                    (_, true) => {
                        Some("Uses legacy Run As account instead of managed identity".into())
                    }
                    (None, _) => Some("No managed identity — privilege context unclear".into()),
                }
            })),
            severity: Severity::High,
            title: "Automation Account privilege context issue",
            description: "Legacy Run As accounts or missing identity make \
                          privilege context switching error-prone.",
            remediation: Some("Use managed identity instead of Run As accounts."),
        },
        ScanRule {
            cwe_id: "CWE-114",
            resource_type_patterns: &["automation_account", "Automation/automationAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let public = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                if public {
                    Some("Automation Account accessible from public network".into())
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "Automation Account publicly accessible",
            description: "Public network access to an Automation Account \
                          allows external process control of runbooks.",
            remediation: Some("Disable public network access on the Automation Account."),
        },
        ScanRule {
            cwe_id: "CWE-260",
            resource_type_patterns: &["automation_account", "Automation/automationAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let variables = r.properties.get("variables").and_then(|v| v.as_array());
                if let Some(vars) = variables {
                    for var in vars {
                        let encrypted = var
                            .get("isEncrypted")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let name = var.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        if !encrypted
                            && (name.to_lowercase().contains("password")
                                || name.to_lowercase().contains("secret"))
                        {
                            return Some(format!("Variable '{name}' not encrypted"));
                        }
                    }
                }
                None
            })),
            severity: Severity::Critical,
            title: "Automation variable stores unencrypted password",
            description: "Storing passwords in unencrypted automation variables \
                          exposes credentials in configuration.",
            remediation: Some("Enable encryption on all sensitive automation variables."),
        },
        ScanRule {
            cwe_id: "CWE-257",
            resource_type_patterns: &["automation_account", "Automation/automationAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let credentials = r.properties.get("credentials").and_then(|v| v.as_array());
                if let Some(creds) = credentials
                    && !creds.is_empty()
                {
                    return Some(
                        "Automation Account stores credentials in recoverable format".into(),
                    );
                }
                None
            })),
            severity: Severity::High,
            title: "Automation Account has stored credentials",
            description: "Stored credentials in Automation Accounts are in a \
                          recoverable format accessible to account administrators.",
            remediation: Some("Use managed identity or Key Vault instead of stored credentials."),
        },
        ScanRule {
            cwe_id: "CWE-304",
            resource_type_patterns: &["logic_app_workflow", "Logic/workflows"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let trigger = r
                    .properties
                    .get("definition")
                    .and_then(|v| v.get("triggers"))
                    .and_then(|v| v.as_object());
                if let Some(triggers) = trigger {
                    for (_, t) in triggers {
                        let kind = t.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                        let auth = t.get("authentication");
                        if kind == "Http" && auth.is_none() {
                            return Some("HTTP trigger without authentication step".into());
                        }
                    }
                }
                None
            })),
            severity: Severity::High,
            title: "Logic App HTTP trigger without authentication",
            description: "HTTP triggers without authentication skip a critical \
                          step, allowing unauthenticated workflow execution.",
            remediation: Some(
                "Add authentication to HTTP triggers (SAS key, OAuth, or managed identity).",
            ),
        },
        ScanRule {
            cwe_id: "CWE-347",
            resource_type_patterns: &["logic_app_workflow", "Logic/workflows"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let content_hash = r
                    .properties
                    .get("definition")
                    .and_then(|v| v.get("contentHash"));
                if content_hash.is_some() {
                    None
                } else {
                    Some("Logic App definition has no content hash — integrity unverified".into())
                }
            })),
            severity: Severity::Medium,
            title: "Logic App definition integrity not verified",
            description: "Without content hash verification, Logic App \
                          definitions may be tampered with undetected.",
            remediation: Some("Enable content hash verification on the Logic App."),
        },
        ScanRule {
            cwe_id: "CWE-354",
            resource_type_patterns: &["logic_app_workflow", "Logic/workflows"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let version = r
                    .properties
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if version.is_empty() {
                    Some("Logic App has no version — integrity check values missing".into())
                } else {
                    None
                }
            })),
            severity: Severity::Low,
            title: "Logic App missing version tracking",
            description: "Without version tracking, integrity check values \
                          cannot be validated against a known good state.",
            remediation: Some("Enable version tracking on the Logic App."),
        },
        ScanRule {
            cwe_id: "CWE-385",
            resource_type_patterns: &["logic_app_workflow", "Logic/workflows"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let timeout = r
                    .properties
                    .get("definition")
                    .and_then(|v| v.get("triggers"))
                    .and_then(|v| v.as_object())
                    .map(|triggers| {
                        triggers.values().any(|t| {
                            t.get("runtimeConfiguration")
                                .and_then(|rc| rc.get("staticResult"))
                                .is_some()
                        })
                    })
                    .unwrap_or(false);
                if timeout {
                    Some("Logic App uses static results — timing channel risk".into())
                } else {
                    None
                }
            })),
            severity: Severity::Low,
            title: "Logic App uses static result testing",
            description: "Static results in production create covert timing \
                          channels that bypass actual service execution.",
            remediation: Some("Remove static result configurations from production workflows."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_logic_rule_count() {
        let rules = logic_rules();
        assert!(
            rules.len() >= 12,
            "expected 12+ logic rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_logic_rules_have_remediation() {
        for rule in &logic_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_logic_unique_cwes() {
        let rules = logic_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 12,
            "expected 12+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
