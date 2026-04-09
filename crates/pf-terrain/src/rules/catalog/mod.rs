use pf_types::resource::AzureResourceType;

use super::{TerrainRule, mc, res, rg};

mod ext;
mod ext10;
mod ext10b;
mod ext11;
mod ext11b;
mod ext11c;
mod ext2;
mod ext3;
mod ext4;
mod ext5;
mod ext6;
mod ext7;
mod ext8;
mod ext9;
mod identity;

pub fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    match cwe_id {
        "CWE-532" => Some(cwe_532()),
        "CWE-522" => Some(cwe_522()),
        "CWE-269" => Some(cwe_269()),
        "CWE-94" => Some(cwe_94()),
        "CWE-79" => Some(cwe_79()),
        "CWE-89" => Some(cwe_89()),
        "CWE-200" => Some(cwe_200()),
        "CWE-284" => Some(cwe_284()),
        _ => ext::rule_for_cwe(cwe_id)
            .or_else(|| ext2::rule_for_cwe(cwe_id))
            .or_else(|| ext3::rule_for_cwe(cwe_id))
            .or_else(|| ext4::rule_for_cwe(cwe_id))
            .or_else(|| ext5::rule_for_cwe(cwe_id))
            .or_else(|| ext6::rule_for_cwe(cwe_id))
            .or_else(|| ext7::rule_for_cwe(cwe_id))
            .or_else(|| ext8::rule_for_cwe(cwe_id))
            .or_else(|| ext9::rule_for_cwe(cwe_id))
            .or_else(|| ext10::rule_for_cwe(cwe_id))
            .or_else(|| ext10b::rule_for_cwe(cwe_id))
            .or_else(|| ext11::rule_for_cwe(cwe_id))
            .or_else(|| ext11b::rule_for_cwe(cwe_id))
            .or_else(|| ext11c::rule_for_cwe(cwe_id))
            .or_else(|| identity::rule_for_cwe(cwe_id)),
    }
}

fn cwe_532() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-532".into(),
        description: "Secrets exposed in application logs".into(),
        resources: vec![
            rg("cwe532"),
            res(
                AzureResourceType::LogAnalytics,
                "log-cwe532",
                &["rg-532"],
                vec![],
                vec![mc(
                    "verbose_logging",
                    "Short log retention exposes secrets window",
                    "retention_in_days",
                    serde_json::json!(30),
                    serde_json::json!(90),
                    "CWE-532",
                )],
            ),
            res(
                AzureResourceType::KeyVault,
                "kv-cwe532",
                &["rg-532"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::WebApp,
                "app-cwe532",
                &["rg-532"],
                vec![],
                vec![mc(
                    "app_logs_secrets",
                    "Detailed error messages leak secrets in logs",
                    "detailed_errors",
                    serde_json::json!(true),
                    serde_json::json!(false),
                    "CWE-532",
                )],
            ),
        ],
        misconfig_descriptions: vec!["App logs write KeyVault secrets in plaintext".into()],
    }
}

fn cwe_522() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-522".into(),
        description: "Weak access policy on key vault credentials".into(),
        resources: vec![
            rg("cwe522"),
            res(
                AzureResourceType::KeyVault,
                "kv-cwe522",
                &["rg-522"],
                vec![],
                vec![
                    mc(
                        "weak_access",
                        "Key vault access policy too broad",
                        "access_policy",
                        serde_json::json!("all"),
                        serde_json::json!("get_only"),
                        "CWE-522",
                    ),
                    mc(
                        "no_purge_protect",
                        "Purge protection disabled",
                        "purge_protection",
                        serde_json::json!(false),
                        serde_json::json!(true),
                        "CWE-522",
                    ),
                ],
            ),
            res(
                AzureResourceType::ManagedIdentity,
                "mi-cwe522",
                &["rg-522"],
                vec![],
                vec![],
            ),
        ],
        misconfig_descriptions: vec!["KeyVault with overly permissive access policy".into()],
    }
}

fn cwe_269() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-269".into(),
        description: "Over-privileged service principal with Owner role".into(),
        resources: vec![
            rg("cwe269"),
            res(
                AzureResourceType::ManagedIdentity,
                "mi-cwe269",
                &[],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::RoleAssignment,
                "ra-cwe269",
                &["mi-cwe269"],
                vec![("role", serde_json::json!("Owner"))],
                vec![mc(
                    "over_priv",
                    "Managed identity granted Owner",
                    "role_definition",
                    serde_json::json!("Owner"),
                    serde_json::json!("Reader"),
                    "CWE-269",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "Service principal assigned Owner at subscription scope".into(),
        ],
    }
}

fn cwe_94() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-94".into(),
        description: "Code injection via unvalidated input in web endpoint".into(),
        resources: vec![
            rg("cwe94"),
            res(
                AzureResourceType::AppServicePlan,
                "plan-cwe94",
                &["rg-94"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::WebApp,
                "app-cwe94",
                &["plan-cwe94"],
                vec![],
                vec![mc(
                    "eval_input",
                    "Remote debugging enabled — allows code execution (CWE-94 code injection)",
                    "remote_debugging",
                    serde_json::json!(true),
                    serde_json::json!(false),
                    "CWE-94",
                )],
            ),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe94",
                &["plan-cwe94"],
                vec![],
                vec![mc(
                    "dynamic_import",
                    "HTTPS disabled — weak transport for code-injection endpoint (CWE-94)",
                    "https_only",
                    serde_json::json!(false),
                    serde_json::json!(true),
                    "CWE-94",
                )],
            ),
        ],
        misconfig_descriptions: vec!["Endpoint evaluates user-supplied code".into()],
    }
}

fn cwe_79() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-79".into(),
        description: "Reflected XSS in web application form".into(),
        resources: vec![
            rg("cwe79"),
            res(
                AzureResourceType::AppServicePlan,
                "plan-cwe79",
                &["rg-79"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::WebApp,
                "app-cwe79",
                &["plan-cwe79"],
                vec![],
                vec![
                    mc(
                        "no_output_encoding",
                        "TLS 1.0 allowed — no WAF for XSS protection (CWE-79)",
                        "minimum_tls",
                        serde_json::json!("1.0"),
                        serde_json::json!("1.2"),
                        "CWE-79",
                    ),
                    mc(
                        "xss_https_off",
                        "HTTPS disabled — XSS payloads injectable over HTTP (CWE-79)",
                        "https_only",
                        serde_json::json!(false),
                        serde_json::json!(true),
                        "CWE-79",
                    ),
                ],
            ),
        ],
        misconfig_descriptions: vec!["Web form reflects input without HTML encoding".into()],
    }
}

fn cwe_89() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-89".into(),
        description: "SQL injection via unsanitized query parameter".into(),
        resources: vec![
            rg("cwe89"),
            res(
                AzureResourceType::AppServicePlan,
                "plan-cwe89",
                &["rg-89"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::WebApp,
                "app-cwe89",
                &["plan-cwe89"],
                vec![],
                vec![mc(
                    "string_concat_sql",
                    "HTTPS disabled — SQL injection payloads sent in clear text (CWE-89)",
                    "https_only",
                    serde_json::json!(false),
                    serde_json::json!(true),
                    "CWE-89",
                )],
            ),
            res(
                AzureResourceType::SqlDatabase,
                "db-cwe89",
                &["rg-89"],
                vec![],
                vec![mc(
                    "no_threat_detection",
                    "SQL threat detection disabled — injection attacks undetected",
                    "threat_detection",
                    serde_json::json!("Disabled"),
                    serde_json::json!("Enabled"),
                    "CWE-89",
                )],
            ),
        ],
        misconfig_descriptions: vec!["Web endpoint concatenates user input into SQL query".into()],
    }
}

fn cwe_200() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-200".into(),
        description: "Sensitive data exposed via public storage and verbose errors".into(),
        resources: vec![
            rg("cwe200"),
            res(
                AzureResourceType::StorageAccount,
                "sacwe200",
                &["rg-200"],
                vec![],
                vec![mc(
                    "public_blob",
                    "Storage allows anonymous blob access",
                    "public_access",
                    serde_json::json!(true),
                    serde_json::json!(false),
                    "CWE-200",
                )],
            ),
            res(
                AzureResourceType::WebApp,
                "app-cwe200",
                &["rg-200"],
                vec![],
                vec![mc(
                    "verbose_errors",
                    "Detailed error pages leak stack traces",
                    "detailed_errors",
                    serde_json::json!(true),
                    serde_json::json!(false),
                    "CWE-200",
                )],
            ),
        ],
        misconfig_descriptions: vec!["Publicly accessible storage and verbose error pages".into()],
    }
}

fn cwe_284() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-284".into(),
        description: "Improper access control across multiple resources".into(),
        resources: vec![
            rg("cwe284"),
            res(
                AzureResourceType::StorageAccount,
                "sacwe284",
                &["rg-284"],
                vec![],
                vec![mc(
                    "no_network_acl",
                    "No network restrictions on storage",
                    "network_rules",
                    serde_json::json!("Allow"),
                    serde_json::json!("Deny"),
                    "CWE-284",
                )],
            ),
            res(
                AzureResourceType::KeyVault,
                "kv-cwe284",
                &["rg-284"],
                vec![],
                vec![mc(
                    "kv_no_acl",
                    "KeyVault allows all networks",
                    "network_acls",
                    serde_json::json!("Allow"),
                    serde_json::json!("Deny"),
                    "CWE-284",
                )],
            ),
            res(
                AzureResourceType::CosmosDb,
                "cosmos-cwe284",
                &["rg-284"],
                vec![],
                vec![mc(
                    "cosmos_public",
                    "CosmosDB firewall disabled",
                    "public_network_access_enabled",
                    serde_json::json!(true),
                    serde_json::json!(false),
                    "CWE-284",
                )],
            ),
        ],
        misconfig_descriptions: vec!["Multiple resources with open network ACLs".into()],
    }
}
