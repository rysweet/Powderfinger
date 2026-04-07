use pf_types::resource::AzureResourceType;

use super::{TerrainRule, mc, res, rg};

mod ext;
mod ext2;
mod ext3;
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
        "CWE-287" => Some(cwe_287()),
        _ => ext::rule_for_cwe(cwe_id)
            .or_else(|| ext2::rule_for_cwe(cwe_id))
            .or_else(|| ext3::rule_for_cwe(cwe_id))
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
                vec![("retention_days", serde_json::json!(30))],
                vec![mc(
                    "verbose_logging",
                    "Diagnostic logs capture secrets",
                    "log_level",
                    serde_json::json!("verbose"),
                    serde_json::json!("warning"),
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
                vec![("log_secret_values", serde_json::json!(true))],
                vec![mc(
                    "app_logs_secrets",
                    "App logs contain secret values",
                    "app_settings.LOG_SECRETS",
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
                vec![("soft_delete", serde_json::json!(false))],
                vec![mc(
                    "weak_access",
                    "Key vault access policy too broad",
                    "access_policies",
                    serde_json::json!("all"),
                    serde_json::json!("get_only"),
                    "CWE-522",
                )],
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
                vec![("runtime", serde_json::json!("node18"))],
                vec![mc(
                    "eval_input",
                    "Endpoint passes user input to eval()",
                    "app_code.eval_enabled",
                    serde_json::json!(true),
                    serde_json::json!(false),
                    "CWE-94",
                )],
            ),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe94",
                &["plan-cwe94"],
                vec![("runtime", serde_json::json!("node18"))],
                vec![mc(
                    "dynamic_import",
                    "Function loads module from user param",
                    "function_code.dynamic_import",
                    serde_json::json!(true),
                    serde_json::json!(false),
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
                vec![("runtime", serde_json::json!("node18"))],
                vec![mc(
                    "no_output_encoding",
                    "User input reflected without encoding",
                    "response.content_encoding",
                    serde_json::json!("none"),
                    serde_json::json!("html_encode"),
                    "CWE-79",
                )],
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
                vec![("runtime", serde_json::json!("dotnet8"))],
                vec![mc(
                    "string_concat_sql",
                    "Query built via string concatenation",
                    "query_construction",
                    serde_json::json!("concat"),
                    serde_json::json!("parameterized"),
                    "CWE-89",
                )],
            ),
            res(
                AzureResourceType::SqlDatabase,
                "db-cwe89",
                &["rg-89"],
                vec![("sku", serde_json::json!("Basic"))],
                vec![],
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
                vec![("allow_public", serde_json::json!(true))],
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
                vec![("detailed_errors", serde_json::json!(true))],
                vec![mc(
                    "verbose_errors",
                    "Detailed error pages leak stack traces",
                    "detailed_errors_enabled",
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
                vec![("network_acl", serde_json::json!("allow_all"))],
                vec![mc(
                    "no_network_acl",
                    "No network restrictions on storage",
                    "network_rules.default_action",
                    serde_json::json!("Allow"),
                    serde_json::json!("Deny"),
                    "CWE-284",
                )],
            ),
            res(
                AzureResourceType::KeyVault,
                "kv-cwe284",
                &["rg-284"],
                vec![("network_acl", serde_json::json!("allow_all"))],
                vec![mc(
                    "kv_no_acl",
                    "KeyVault allows all networks",
                    "network_acls.default_action",
                    serde_json::json!("Allow"),
                    serde_json::json!("Deny"),
                    "CWE-284",
                )],
            ),
            res(
                AzureResourceType::CosmosDb,
                "cosmos-cwe284",
                &["rg-284"],
                vec![("public_access", serde_json::json!(true))],
                vec![mc(
                    "cosmos_public",
                    "CosmosDB firewall disabled",
                    "public_network_access",
                    serde_json::json!(true),
                    serde_json::json!(false),
                    "CWE-284",
                )],
            ),
        ],
        misconfig_descriptions: vec!["Multiple resources with open network ACLs".into()],
    }
}

fn cwe_287() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-287".into(),
        description: "API endpoint with no authentication".into(),
        resources: vec![
            rg("cwe287"),
            res(
                AzureResourceType::AppServicePlan,
                "plan-cwe287",
                &["rg-287"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::WebApp,
                "app-cwe287",
                &["plan-cwe287"],
                vec![("auth_enabled", serde_json::json!(false))],
                vec![mc(
                    "no_auth",
                    "Web app has no authentication configured",
                    "auth_settings.enabled",
                    serde_json::json!(false),
                    serde_json::json!(true),
                    "CWE-287",
                )],
            ),
            res(
                AzureResourceType::ApiManagement,
                "apim-cwe287",
                &["rg-287"],
                vec![("subscription_required", serde_json::json!(false))],
                vec![mc(
                    "no_sub_key",
                    "APIM does not require subscription key",
                    "subscription_required",
                    serde_json::json!(false),
                    serde_json::json!(true),
                    "CWE-287",
                )],
            ),
        ],
        misconfig_descriptions: vec!["API gateway and backend both lack authentication".into()],
    }
}
