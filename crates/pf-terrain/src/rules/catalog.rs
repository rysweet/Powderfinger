//! CWE-to-terrain-rule catalog.

use super::*;
use pf_types::resource::AzureResourceType;

pub fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    let rule = match cwe_id {
        "CWE-79" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Cross-site Scripting (XSS)".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::WebApp, "app-xss", &["rg"], vec![], vec![
                    mc("no_https", "HTTPS not enforced", "https_only",
                       serde_json::json!(false), serde_json::json!(true), cwe_id),
                ]),
            ],
            misconfig_descriptions: vec!["Web app without HTTPS enforcement".into()],
        },
        "CWE-89" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "SQL Injection".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::SqlDatabase, "sql-inj", &["rg"], vec![], vec![
                    mc("weak_password", "Weak SQL admin password", "admin_password",
                       serde_json::json!("P@ss"), serde_json::json!("var.pw"), cwe_id),
                ]),
                res(AzureResourceType::WebApp, "app-sql", &["rg", "sql-inj"], vec![], vec![]),
            ],
            misconfig_descriptions: vec!["SQL server with weak admin password".into()],
        },
        "CWE-94" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Code Injection".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::FunctionApp, "func-inj", &["rg"], vec![], vec![
                    mc("no_https", "HTTPS not enforced", "https_only",
                       serde_json::json!(false), serde_json::json!(true), cwe_id),
                ]),
            ],
            misconfig_descriptions: vec!["Function app without HTTPS".into()],
        },
        "CWE-200" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Exposure of Sensitive Information".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::StorageAccount, "st-exposed", &["rg"], vec![], vec![
                    mc("public_access", "Public blob access", "public_access",
                       serde_json::json!(true), serde_json::json!(false), cwe_id),
                ]),
            ],
            misconfig_descriptions: vec!["Storage account with public access".into()],
        },
        "CWE-269" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Improper Privilege Management".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::ManagedIdentity, "id-priv", &["rg"], vec![], vec![]),
                res(AzureResourceType::RoleAssignment, "ra-priv", &["rg", "id-priv"], vec![], vec![
                    mc("over_priv", "Owner role instead of Reader", "role_definition",
                       serde_json::json!("Owner"), serde_json::json!("Reader"), cwe_id),
                ]),
            ],
            misconfig_descriptions: vec!["Over-privileged role assignment".into()],
        },
        "CWE-284" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Improper Access Control".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::KeyVault, "kv-access", &["rg"], vec![], vec![
                    mc("overly_permissive", "Overly permissive access policy", "access_policy",
                       serde_json::json!("all"), serde_json::json!("minimal"), cwe_id),
                ]),
            ],
            misconfig_descriptions: vec!["Key vault with overly permissive access".into()],
        },
        "CWE-287" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Improper Authentication".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::WebApp, "app-noauth", &["rg"], vec![], vec![
                    mc("no_https", "No HTTPS", "https_only",
                       serde_json::json!(false), serde_json::json!(true), cwe_id),
                ]),
            ],
            misconfig_descriptions: vec!["Web app without proper auth".into()],
        },
        "CWE-306" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Missing Authentication for Critical Function".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::FunctionApp, "func-noauth", &["rg"], vec![], vec![
                    mc("no_https", "No HTTPS", "https_only",
                       serde_json::json!(false), serde_json::json!(true), cwe_id),
                ]),
            ],
            misconfig_descriptions: vec!["Function app missing auth".into()],
        },
        "CWE-311" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Missing Encryption of Sensitive Data".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::StorageAccount, "st-noenc", &["rg"], vec![], vec![
                    mc("no_https_traffic", "HTTP traffic allowed", "https_traffic",
                       serde_json::json!(false), serde_json::json!(true), cwe_id),
                ]),
            ],
            misconfig_descriptions: vec!["Storage without HTTPS enforcement".into()],
        },
        "CWE-327" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Use of Broken Crypto Algorithm".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::WebApp, "app-weaktls", &["rg"], vec![], vec![
                    mc("weak_tls", "TLS 1.0 allowed", "minimum_tls",
                       serde_json::json!("1.0"), serde_json::json!("1.2"), cwe_id),
                ]),
            ],
            misconfig_descriptions: vec!["Web app with weak TLS".into()],
        },
        "CWE-352" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Cross-Site Request Forgery (CSRF)".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::WebApp, "app-csrf", &["rg"], vec![], vec![
                    mc("no_https", "No HTTPS", "https_only",
                       serde_json::json!(false), serde_json::json!(true), cwe_id),
                ]),
            ],
            misconfig_descriptions: vec!["Web app vulnerable to CSRF".into()],
        },
        "CWE-400" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Uncontrolled Resource Consumption".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::FunctionApp, "func-dos", &["rg"], vec![], vec![]),
            ],
            misconfig_descriptions: vec!["Function app without rate limiting".into()],
        },
        "CWE-434" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Unrestricted Upload of File".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::StorageAccount, "st-upload", &["rg"], vec![], vec![
                    mc("public_access", "Public upload access", "public_access",
                       serde_json::json!(true), serde_json::json!(false), cwe_id),
                ]),
                res(AzureResourceType::WebApp, "app-upload", &["rg"], vec![], vec![]),
            ],
            misconfig_descriptions: vec!["Storage with unrestricted upload".into()],
        },
        "CWE-502" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Deserialization of Untrusted Data".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::FunctionApp, "func-deser", &["rg"], vec![], vec![]),
            ],
            misconfig_descriptions: vec!["Function app processing untrusted data".into()],
        },
        "CWE-522" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Insufficiently Protected Credentials".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::KeyVault, "kv-creds", &["rg"], vec![], vec![
                    mc("no_purge", "Purge protection disabled", "purge_protection",
                       serde_json::json!(false), serde_json::json!(true), cwe_id),
                ]),
            ],
            misconfig_descriptions: vec!["Key vault without purge protection".into()],
        },
        "CWE-532" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Insertion of Sensitive Info into Log File".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::LogAnalytics, "law-logs", &["rg"], vec![], vec![
                    mc("low_retention", "Low log retention", "retention_days",
                       serde_json::json!(30), serde_json::json!(90), cwe_id),
                ]),
                res(AzureResourceType::KeyVault, "kv-secrets", &["rg"], vec![], vec![
                    mc("overly_permissive", "Overly permissive access", "access_policy",
                       serde_json::json!("all"), serde_json::json!("minimal"), cwe_id),
                ]),
                res(AzureResourceType::WebApp, "app-logging", &["rg"], vec![], vec![]),
            ],
            misconfig_descriptions: vec![
                "Log workspace with low retention".into(),
                "Key vault with overly permissive access".into(),
            ],
        },
        "CWE-611" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Improper Restriction of XML External Entity Reference".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::FunctionApp, "func-xxe", &["rg"], vec![], vec![]),
            ],
            misconfig_descriptions: vec!["Function app processing XML".into()],
        },
        "CWE-639" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Authorization Bypass Through User-Controlled Key".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::WebApp, "app-idor", &["rg"], vec![], vec![]),
            ],
            misconfig_descriptions: vec!["Web app with IDOR vulnerability".into()],
        },
        "CWE-732" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Incorrect Permission Assignment".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::StorageAccount, "st-perms", &["rg"], vec![], vec![
                    mc("public_access", "Public access enabled", "public_access",
                       serde_json::json!(true), serde_json::json!(false), cwe_id),
                    mc("open_network", "Open network rules", "network_rules",
                       serde_json::json!("Allow"), serde_json::json!("Deny"), cwe_id),
                ]),
            ],
            misconfig_descriptions: vec!["Storage with incorrect permissions".into()],
        },
        "CWE-798" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Use of Hard-coded Credentials".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::SqlDatabase, "sql-hardcoded", &["rg"], vec![], vec![
                    mc("hardcoded_password", "Hard-coded SQL password", "admin_password",
                       serde_json::json!("P@ssw0rd"), serde_json::json!("var.pw"), cwe_id),
                ]),
            ],
            misconfig_descriptions: vec!["SQL server with hard-coded password".into()],
        },
        "CWE-862" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Missing Authorization".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::FunctionApp, "func-noauthz", &["rg"], vec![], vec![
                    mc("no_https", "No HTTPS", "https_only",
                       serde_json::json!(false), serde_json::json!(true), cwe_id),
                ]),
            ],
            misconfig_descriptions: vec!["Function app without authorization".into()],
        },
        "CWE-918" => TerrainRule {
            cwe_id: cwe_id.into(),
            description: "Server-Side Request Forgery (SSRF)".into(),
            resources: vec![
                rg(cwe_id),
                res(AzureResourceType::VirtualNetwork, "vnet-ssrf", &["rg"], vec![
                    ("address_space", serde_json::json!("10.0.0.0/16")),
                ], vec![]),
                res(AzureResourceType::Subnet, "snet-ssrf", &["rg", "vnet-ssrf"], vec![
                    ("address_prefix", serde_json::json!("10.0.1.0/24")),
                ], vec![]),
                res(AzureResourceType::WebApp, "app-ssrf", &["rg"], vec![], vec![]),
            ],
            misconfig_descriptions: vec!["Web app with SSRF via internal network".into()],
        },
        _ => return None,
    };
    Some(rule)
}
