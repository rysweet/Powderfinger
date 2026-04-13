//! Scanner rules for identity, access control, and privilege management.
//!
//! Covers CWEs related to excessive permissions, missing access controls,
//! privilege escalation, and authentication bypass across Azure IAM resources.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Identity and access management rules.
pub fn iam_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-250",
            resource_type_patterns: &["role_assignment", "Authorization/roleAssignments"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let role = r.properties.get("roleDefinitionName")?.as_str()?;
                let scope = r.properties.get("scope")?.as_str().unwrap_or("");
                let principal_type = r
                    .properties
                    .get("principalType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                // ServicePrincipal with Owner/Contributor at broad scope
                if principal_type == "ServicePrincipal"
                    && (role == "Owner" || role == "Contributor")
                    && scope.matches('/').count() <= 4
                {
                    Some(format!(
                        "ServicePrincipal has '{role}' at scope '{scope}' — unnecessary privilege"
                    ))
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "Service principal with excessive privileges",
            description: "Service principals should follow least privilege. \
                          Broad roles like Owner/Contributor on wide scopes \
                          grant unnecessary access.",
            remediation: Some("Assign the minimum required role at the narrowest scope."),
        },
        ScanRule {
            cwe_id: "CWE-266",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let policies = r
                    .properties
                    .get("accessPolicies")
                    .and_then(|v| v.as_array());
                if let Some(arr) = policies {
                    for policy in arr {
                        let perms = policy.get("permissions");
                        for perm_type in &["secrets", "keys", "certificates"] {
                            let has_all = perms
                                .and_then(|v| v.get(*perm_type))
                                .and_then(|v| v.as_array())
                                .is_some_and(|p| p.iter().any(|v| v.as_str() == Some("all")));
                            if has_all {
                                return Some(format!(
                                    "Access policy grants 'all' {perm_type} permissions"
                                ));
                            }
                        }
                    }
                }
                None
            })),
            severity: Severity::High,
            title: "Key Vault access policy grants full permissions",
            description: "Access policies with 'all' permissions grant \
                          excessive privilege to secrets, keys, or certificates.",
            remediation: Some(
                "Grant only the minimum required permissions in Key Vault access policies.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-862",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                // Check if Cosmos DB has no firewall rules and allows all networks
                let rules = r.properties.get("ipRules").and_then(|v| v.as_array());
                let vnet = r
                    .properties
                    .get("virtualNetworkRules")
                    .and_then(|v| v.as_array());
                let public = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Enabled");
                if public != "Disabled"
                    && rules.is_none_or(|r| r.is_empty())
                    && vnet.is_none_or(|v| v.is_empty())
                {
                    Some(
                        "Cosmos DB has no IP or VNet rules — missing authorization controls".into(),
                    )
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "Cosmos DB missing network authorization controls",
            description: "Without IP rules or VNet restrictions, Cosmos DB \
                          accepts connections from any network.",
            remediation: Some(
                "Configure ipRules or virtualNetworkRules, or disable publicNetworkAccess.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-306",
            resource_type_patterns: &["function_app", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sc = r.properties.get("siteConfig");
                let auth = sc.and_then(|c| c.get("siteAuthEnabled"));
                let auth_v2 = r.properties.get("siteAuthV2Enabled");
                let any_auth = auth.and_then(|v| v.as_bool()).unwrap_or(false)
                    || auth_v2.and_then(|v| v.as_bool()).unwrap_or(false);
                if any_auth {
                    None
                } else {
                    Some("No authentication configured on Function App".into())
                }
            })),
            severity: Severity::High,
            title: "Function App has no authentication enabled",
            description: "Function Apps without authentication allow anonymous \
                          invocation, missing authentication for critical function.",
            remediation: Some(
                "Enable App Service Authentication (EasyAuth) or configure \
                 function-level authorization keys.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-276",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let shared_key = r
                    .properties
                    .get("allowSharedKeyAccess")
                    .and_then(|v| v.as_bool());
                match shared_key {
                    Some(false) => None,
                    _ => Some("Shared key access allowed — weaker than Azure AD auth".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Storage account allows shared key access",
            description: "Shared key access bypasses Azure AD RBAC controls. \
                          Incorrect default permissions weaken authorization.",
            remediation: Some(
                "Disable shared key access (allowSharedKeyAccess=false) \
                 and use Azure AD authentication.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-863",
            resource_type_patterns: &["ContainerService/managedClusters", "kubernetes_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let aad = r.properties.get("aadProfile");
                match aad {
                    Some(profile) => {
                        let managed = profile
                            .get("managed")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        if managed {
                            None
                        } else {
                            Some("AKS uses unmanaged AAD integration".into())
                        }
                    }
                    None => Some("AKS has no Azure AD integration — local accounts only".into()),
                }
            })),
            severity: Severity::High,
            title: "AKS cluster not integrated with Azure AD",
            description: "Without Azure AD, AKS relies on local Kubernetes \
                          accounts which lack centralized access control.",
            remediation: Some("Enable managed Azure AD integration on the AKS cluster."),
        },
        ScanRule {
            cwe_id: "CWE-400",
            resource_type_patterns: &["ApiManagement/service", "api_management"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sub = r
                    .properties
                    .get("subscriptionRequired")
                    .and_then(|v| v.as_bool());
                match sub {
                    Some(true) => None,
                    _ => Some(
                        "API Management does not require subscriptions — no rate limiting".into(),
                    ),
                }
            })),
            severity: Severity::Medium,
            title: "API Management allows unthrottled access",
            description: "Without subscription requirements, APIs have no \
                          built-in rate limiting or consumption tracking.",
            remediation: Some("Require subscriptions on API Management products/APIs."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_iam_rule_count() {
        let rules = iam_rules();
        assert!(
            rules.len() >= 7,
            "expected 7+ IAM rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_iam_rules_have_remediation() {
        for rule in &iam_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_iam_unique_cwes() {
        let rules = iam_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(cwe_ids.len() >= 6, "expected 6+ unique CWEs");
    }
}
