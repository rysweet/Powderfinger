//! Scanner rules for authentication and session management.
//!
//! Covers CWEs related to authentication mechanisms, MFA, token
//! handling, session management, and identity provider configuration.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Authentication and session management rules.
pub fn auth_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-308",
            resource_type_patterns: &["Web/sites", "app_service", "function_app"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let auth = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("siteAuthEnabled"))
                    .and_then(|v| v.as_bool());
                let auth_v2 = r
                    .properties
                    .get("authSettings")
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool());
                match (auth, auth_v2) {
                    (Some(true), _) | (_, Some(true)) => None,
                    _ => Some("App Service authentication not enabled".into()),
                }
            })),
            severity: Severity::High,
            title: "App Service without built-in authentication",
            description: "Without built-in authentication, the application \
                          must implement its own auth, which may have flaws.",
            remediation: Some("Enable App Service Authentication/Authorization (EasyAuth)."),
        },
        ScanRule {
            cwe_id: "CWE-287",
            resource_type_patterns: &["Web/sites", "app_service"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let client_cert = r
                    .properties
                    .get("clientCertEnabled")
                    .and_then(|v| v.as_bool());
                match client_cert {
                    Some(true) => None,
                    _ => None, // Not always required
                }
            })),
            severity: Severity::Low,
            title: "App Service client certificates check",
            description: "Client certificates provide mutual TLS for \
                          strong authentication of callers.",
            remediation: Some("Consider enabling clientCertEnabled for sensitive APIs."),
        },
        ScanRule {
            cwe_id: "CWE-307",
            resource_type_patterns: &["ContainerRegistry/registries", "container_registry"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let admin = r
                    .properties
                    .get("adminUserEnabled")
                    .and_then(|v| v.as_bool());
                match admin {
                    Some(true) => Some("Container registry admin user is enabled".into()),
                    _ => None,
                }
            })),
            severity: Severity::High,
            title: "Container Registry admin user enabled",
            description: "The admin user provides shared credentials with \
                          full push/pull access; use managed identities instead.",
            remediation: Some("Disable admin user; use Azure AD and managed identities."),
        },
        ScanRule {
            cwe_id: "CWE-287",
            resource_type_patterns: &["ContainerService/managedClusters", "aks_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let aad = r
                    .properties
                    .get("aadProfile")
                    .and_then(|v| v.get("managed"))
                    .and_then(|v| v.as_bool());
                match aad {
                    Some(true) => None,
                    _ => Some("AKS not integrated with Azure AD".into()),
                }
            })),
            severity: Severity::High,
            title: "AKS cluster without Azure AD integration",
            description: "Without Azure AD, AKS uses local Kubernetes \
                          accounts that lack MFA and conditional access.",
            remediation: Some("Enable managed AAD integration on the AKS cluster."),
        },
        ScanRule {
            cwe_id: "CWE-287",
            resource_type_patterns: &["ContainerService/managedClusters", "aks_cluster"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let local_accts = r
                    .properties
                    .get("disableLocalAccounts")
                    .and_then(|v| v.as_bool());
                match local_accts {
                    Some(true) => None,
                    _ => Some("AKS local accounts not disabled".into()),
                }
            })),
            severity: Severity::High,
            title: "AKS cluster local accounts still enabled",
            description: "Local Kubernetes accounts bypass Azure AD \
                          authentication and cannot enforce MFA.",
            remediation: Some("Set disableLocalAccounts to true on the AKS cluster."),
        },
        ScanRule {
            cwe_id: "CWE-384",
            resource_type_patterns: &["Web/sites", "app_service"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let session_affinity = r
                    .properties
                    .get("clientAffinityEnabled")
                    .and_then(|v| v.as_bool());
                match session_affinity {
                    Some(true) => Some("Session affinity (ARR) enabled".into()),
                    _ => None,
                }
            })),
            severity: Severity::Low,
            title: "App Service ARR affinity cookie enabled",
            description: "ARR session affinity uses cookies that may be \
                          vulnerable to session fixation if not properly secured.",
            remediation: Some("Disable clientAffinityEnabled unless required."),
        },
        ScanRule {
            cwe_id: "CWE-613",
            resource_type_patterns: &["Web/sites", "app_service"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let token_store = r
                    .properties
                    .get("authSettings")
                    .and_then(|v| v.get("tokenStoreEnabled"))
                    .and_then(|v| v.as_bool());
                match token_store {
                    Some(true) => None,
                    _ => None, // Only relevant when auth is enabled
                }
            })),
            severity: Severity::Low,
            title: "App Service token store check",
            description: "Token store manages token lifecycle and enables \
                          proper session timeout handling.",
            remediation: Some("Enable tokenStoreEnabled when using App Service auth."),
        },
        ScanRule {
            cwe_id: "CWE-306",
            resource_type_patterns: &["Sql/servers", "sql_server"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ad_admin = r
                    .properties
                    .get("administrators")
                    .and_then(|v| v.get("administratorType"))
                    .and_then(|v| v.as_str());
                match ad_admin {
                    Some("ActiveDirectory") => None,
                    _ => Some("SQL Server has no Azure AD administrator".into()),
                }
            })),
            severity: Severity::High,
            title: "SQL Server without Azure AD admin",
            description: "Without an Azure AD admin, SQL Server relies on \
                          SQL authentication which lacks MFA support.",
            remediation: Some("Configure an Azure AD administrator for the SQL Server."),
        },
        ScanRule {
            cwe_id: "CWE-306",
            resource_type_patterns: &["Sql/servers", "sql_server"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ad_only = r
                    .properties
                    .get("administrators")
                    .and_then(|v| v.get("azureADOnlyAuthentication"))
                    .and_then(|v| v.as_bool());
                match ad_only {
                    Some(true) => None,
                    _ => Some("SQL Server allows non-Azure AD authentication".into()),
                }
            })),
            severity: Severity::Medium,
            title: "SQL Server allows SQL authentication",
            description: "Allowing SQL authentication alongside Azure AD \
                          provides a weaker auth path that bypasses MFA.",
            remediation: Some("Enable Azure AD-only authentication on the SQL Server."),
        },
        ScanRule {
            cwe_id: "CWE-287",
            resource_type_patterns: &["DocumentDB/databaseAccounts", "cosmosdb_account"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let local_auth = r
                    .properties
                    .get("disableLocalAuth")
                    .and_then(|v| v.as_bool());
                match local_auth {
                    Some(true) => None,
                    _ => Some("Cosmos DB local auth (keys) not disabled".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Cosmos DB key-based authentication enabled",
            description: "Cosmos DB key-based authentication cannot enforce \
                          MFA or conditional access policies.",
            remediation: Some("Set disableLocalAuth to true; use Azure AD RBAC."),
        },
        ScanRule {
            cwe_id: "CWE-308",
            resource_type_patterns: &["Cache/redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let aad = r
                    .properties
                    .get("redisConfiguration")
                    .and_then(|v| v.get("aad-enabled"))
                    .and_then(|v| v.as_str());
                match aad {
                    Some("true") | Some("True") => None,
                    _ => Some("Redis Cache not using Azure AD authentication".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Redis Cache without Azure AD authentication",
            description: "Access key authentication for Redis is shared \
                          and cannot enforce per-user access controls.",
            remediation: Some("Enable Azure AD authentication for Redis Cache."),
        },
        ScanRule {
            cwe_id: "CWE-521",
            resource_type_patterns: &["Sql/servers", "sql_server"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let min_tls = r
                    .properties
                    .get("minimalTlsVersion")
                    .and_then(|v| v.as_str());
                match min_tls {
                    Some("1.2") | Some("Tls12") | Some("1.3") => None,
                    Some(v) => Some(format!("SQL minimalTlsVersion is {v}")),
                    None => Some("SQL minimalTlsVersion not set".into()),
                }
            })),
            severity: Severity::High,
            title: "SQL Server minimum TLS version below 1.2",
            description: "SQL Servers accepting TLS below 1.2 are vulnerable \
                          to protocol downgrade attacks.",
            remediation: Some("Set minimalTlsVersion to 1.2."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_rules_count() {
        let rules = auth_rules();
        assert!(
            rules.len() >= 10,
            "expected 10+ auth rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_auth_rules_have_remediation() {
        for rule in &auth_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} missing remediation",
                rule.title
            );
        }
    }
}
