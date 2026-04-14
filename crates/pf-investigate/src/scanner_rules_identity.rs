//! Scanner rules for additional Azure identity and authentication.
//!
//! Covers CWEs related to managed identities, conditional access,
//! service principal security, and authentication configuration.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Additional identity and authentication rules.
pub fn identity_ext_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-288",
            resource_type_patterns: &["app_service", "Web/sites", "function_app"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let identity = r.properties.get("identity");
                match identity {
                    Some(id) => {
                        let id_type = id.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        if id_type.contains("SystemAssigned") || id_type.contains("UserAssigned") {
                            None
                        } else {
                            Some(format!(
                                "Identity type is '{id_type}' — no managed identity"
                            ))
                        }
                    }
                    None => {
                        Some("No managed identity configured — using alternate auth path".into())
                    }
                }
            })),
            severity: Severity::Medium,
            title: "App without managed identity",
            description: "Without managed identity, the app must store credentials \
                          to access other Azure services, enabling bypass via alternate paths.",
            remediation: Some("Enable system-assigned or user-assigned managed identity."),
        },
        ScanRule {
            cwe_id: "CWE-384",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sc = r.properties.get("siteConfig");
                let session_affinity = r
                    .properties
                    .get("clientAffinityEnabled")
                    .and_then(|v| v.as_bool());
                let cookie = sc
                    .and_then(|c| c.get("sessionAffinityEnabled"))
                    .and_then(|v| v.as_bool());
                if session_affinity == Some(true) || cookie == Some(true) {
                    Some("Session affinity (ARR cookie) enabled — session fixation risk".into())
                } else {
                    None
                }
            })),
            severity: Severity::Low,
            title: "App Service session affinity enabled",
            description: "ARR affinity cookies may be vulnerable to session \
                          fixation attacks if not properly validated.",
            remediation: Some("Disable clientAffinityEnabled unless required."),
        },
        ScanRule {
            cwe_id: "CWE-639",
            resource_type_patterns: &["role_assignment", "Authorization/roleAssignments"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let condition = r.properties.get("condition").and_then(|v| v.as_str());
                let role = r
                    .properties
                    .get("roleDefinitionName")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if (role == "Storage Blob Data Contributor" || role == "Storage Blob Data Reader")
                    && condition.is_none()
                {
                    Some(format!("'{role}' without ABAC condition"))
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "Storage role assignment without ABAC condition",
            description: "Without attribute-based access control conditions, \
                          the role grants access to all blobs in scope.",
            remediation: Some("Add ABAC conditions to limit blob access by path or tag."),
        },
        ScanRule {
            cwe_id: "CWE-285",
            resource_type_patterns: &["role_assignment", "Authorization/roleAssignments"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let principal_type = r
                    .properties
                    .get("principalType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let scope = r
                    .properties
                    .get("scope")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if principal_type == "Group" && scope.matches('/').count() <= 2 {
                    let role = r
                        .properties
                        .get("roleDefinitionName")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if role == "Owner" || role == "Contributor" {
                        return Some(format!("Group has '{role}' at subscription scope"));
                    }
                }
                None
            })),
            severity: Severity::High,
            title: "Group with broad subscription role",
            description: "Groups with Owner/Contributor at subscription scope \
                          grant excessive access to all group members.",
            remediation: Some("Narrow group role assignments to resource group scope."),
        },
        ScanRule {
            cwe_id: "CWE-613",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sc = r.properties.get("siteConfig");
                let token_hours = sc
                    .and_then(|c| c.get("tokenStoreTokenRefreshExtensionHours"))
                    .and_then(|v| v.as_f64());
                match token_hours {
                    Some(h) if h <= 72.0 => None,
                    Some(h) => Some(format!(
                        "Token refresh window is {h}h (max 72h recommended)"
                    )),
                    None => None,
                }
            })),
            severity: Severity::Medium,
            title: "Excessive token refresh window",
            description: "Long token refresh windows increase the risk of \
                          session hijacking via stolen refresh tokens.",
            remediation: Some("Set tokenStoreTokenRefreshExtensionHours to 72 or less."),
        },
        ScanRule {
            cwe_id: "CWE-304",
            resource_type_patterns: &["app_service", "Web/sites", "function_app"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let auth_v2 = r
                    .properties
                    .get("siteAuthV2Enabled")
                    .and_then(|v| v.as_bool());
                let auth_v1 = r
                    .properties
                    .get("siteConfig")
                    .and_then(|c| c.get("siteAuthEnabled"))
                    .and_then(|v| v.as_bool());
                if auth_v1 == Some(true) && auth_v2 != Some(true) {
                    Some("Using legacy auth v1 instead of v2".into())
                } else {
                    None
                }
            })),
            severity: Severity::Low,
            title: "App using legacy authentication (v1)",
            description: "Auth v1 lacks features like multiple identity providers \
                          and may miss critical authentication steps.",
            remediation: Some("Migrate to App Service Authentication v2."),
        },
        ScanRule {
            cwe_id: "CWE-255",
            resource_type_patterns: &["app_service", "Web/sites", "function_app"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sc = r.properties.get("siteConfig");
                let settings = sc
                    .and_then(|c| c.get("appSettings"))
                    .and_then(|v| v.as_array());
                if let Some(arr) = settings {
                    for setting in arr {
                        let name = setting
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_lowercase();
                        let vault_ref = setting.get("value").and_then(|v| v.as_str()).unwrap_or("");
                        if (name.contains("password")
                            || name.contains("secret")
                            || name.contains("key")
                            || name.contains("connection"))
                            && !vault_ref.contains("@Microsoft.KeyVault")
                            && !vault_ref.starts_with("${")
                            && !vault_ref.is_empty()
                        {
                            return Some(format!(
                                "App setting '{name}' may contain credentials not from Key Vault"
                            ));
                        }
                    }
                }
                None
            })),
            severity: Severity::High,
            title: "App settings may contain plaintext credentials",
            description: "Credentials in app settings without Key Vault references \
                          are stored in plaintext in the deployment configuration.",
            remediation: Some("Use Key Vault references for sensitive app settings."),
        },
        ScanRule {
            cwe_id: "CWE-671",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sc = r.properties.get("siteConfig");
                let action = sc
                    .and_then(|c| c.get("siteAuthSettings"))
                    .and_then(|v| v.get("unauthenticatedClientAction"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if action == "AllowAnonymous" {
                    let auth = r
                        .properties
                        .get("siteAuthV2Enabled")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if auth {
                        return Some("Auth enabled but anonymous access allowed".into());
                    }
                }
                None
            })),
            severity: Severity::Medium,
            title: "Auth enabled but allows anonymous access",
            description: "When authentication is enabled but anonymous access is \
                          allowed, the administrator loses control over access.",
            remediation: Some("Set unauthenticatedClientAction to RedirectToLoginPage."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identity_ext_rule_count() {
        let rules = identity_ext_rules();
        assert!(
            rules.len() >= 8,
            "expected 8+ identity rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_identity_ext_rules_have_remediation() {
        for rule in &identity_ext_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_identity_ext_unique_cwes() {
        let rules = identity_ext_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 7,
            "expected 7+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
