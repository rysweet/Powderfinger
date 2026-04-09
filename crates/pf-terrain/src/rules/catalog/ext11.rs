use pf_types::resource::AzureResourceType;
use serde_json::json;

use super::super::{TerrainRule, mc, res, rg};

pub(crate) fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    match cwe_id {
        // A06: Insecure Design (first half)
        "CWE-73" => Some(cwe_73()),
        "CWE-183" => Some(cwe_183()),
        "CWE-213" => Some(cwe_213()),
        "CWE-235" => Some(cwe_235()),
        "CWE-257" => Some(cwe_257()),
        "CWE-280" => Some(cwe_280()),
        "CWE-313" => Some(cwe_313()),
        "CWE-316" => Some(cwe_316()),
        "CWE-419" => Some(cwe_419()),
        "CWE-430" => Some(cwe_430()),
        "CWE-444" => Some(cwe_444()),
        "CWE-451" => Some(cwe_451()),
        "CWE-472" => Some(cwe_472()),
        "CWE-525" => Some(cwe_525()),
        _ => None,
    }
}

// === A06: Insecure Design ===
fn cwe_73() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-73".into(),
        description: "FunctionApp with user-controlled file paths".into(),
        resources: vec![
            rg("CWE-73"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe73",
                &["rg-73"],
                vec![("file_path_source", json!("user_input"))],
                vec![mc(
                    "ext_file_path",
                    "User controls file name or path",
                    "file_path.validation",
                    json!("none"),
                    json!("strict"),
                    "CWE-73",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp allows external control of file paths".into()],
    }
}
fn cwe_183() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-183".into(),
        description: "WebApp with overly permissive input allowlist".into(),
        resources: vec![
            rg("CWE-183"),
            res(
                AzureResourceType::WebApp,
                "app-cwe183",
                &["rg-183"],
                vec![("input_allowlist", json!("*"))],
                vec![mc(
                    "permissive_allowlist",
                    "Input allowlist accepts all values",
                    "input.allowlist_mode",
                    json!("permissive"),
                    json!("strict"),
                    "CWE-183",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp uses overly permissive input allowlist".into()],
    }
}
fn cwe_213() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-213".into(),
        description: "StorageAccount with mixed access policies exposing data".into(),
        resources: vec![
            rg("CWE-213"),
            res(
                AzureResourceType::StorageAccount,
                "st-cwe213",
                &["rg-213"],
                vec![("access_tier", json!("mixed"))],
                vec![mc(
                    "incompatible_policies",
                    "Mixed public/private policies leak data",
                    "access_policy.consistency",
                    json!("mixed"),
                    json!("uniform_private"),
                    "CWE-213",
                )],
            ),
        ],
        misconfig_descriptions: vec!["StorageAccount has incompatible access policies".into()],
    }
}
fn cwe_235() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-235".into(),
        description: "WebApp accepting unexpected parameters".into(),
        resources: vec![
            rg("CWE-235"),
            res(
                AzureResourceType::WebApp,
                "app-cwe235",
                &["rg-235"],
                vec![("param_handling", json!("accept_all"))],
                vec![mc(
                    "extra_params",
                    "App processes unexpected parameters",
                    "request.param_filter",
                    json!("none"),
                    json!("whitelist"),
                    "CWE-235",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp processes extra unvalidated parameters".into()],
    }
}
fn cwe_257() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-257".into(),
        description: "KeyVault storing passwords in recoverable format".into(),
        resources: vec![
            rg("CWE-257"),
            res(
                AzureResourceType::KeyVault,
                "kv-cwe257",
                &["rg-257"],
                vec![("password_format", json!("reversible"))],
                vec![mc(
                    "recoverable_password",
                    "Passwords stored in recoverable format",
                    "secret.encryption_mode",
                    json!("reversible"),
                    json!("one_way_hash"),
                    "CWE-257",
                )],
            ),
        ],
        misconfig_descriptions: vec!["KeyVault stores passwords in recoverable format".into()],
    }
}
fn cwe_280() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-280".into(),
        description: "WebApp with no permission enforcement".into(),
        resources: vec![
            rg("CWE-280"),
            res(
                AzureResourceType::WebApp,
                "app-cwe280",
                &["rg-280"],
                vec![("authz_checks", json!(false))],
                vec![mc(
                    "no_permission_check",
                    "App lacks permission enforcement",
                    "authorization.enabled",
                    json!(false),
                    json!(true),
                    "CWE-280",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp does not enforce permission checks".into()],
    }
}
fn cwe_313() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-313".into(),
        description: "StorageAccount with unencrypted data at rest".into(),
        resources: vec![
            rg("CWE-313"),
            res(
                AzureResourceType::StorageAccount,
                "st-cwe313",
                &["rg-313"],
                vec![("encryption_at_rest", json!(false))],
                vec![mc(
                    "cleartext_disk",
                    "Data stored unencrypted on disk",
                    "encryption.enabled",
                    json!(false),
                    json!(true),
                    "CWE-313",
                )],
            ),
        ],
        misconfig_descriptions: vec!["StorageAccount stores data in cleartext".into()],
    }
}
fn cwe_316() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-316".into(),
        description: "FunctionApp with secrets in environment variables".into(),
        resources: vec![
            rg("CWE-316"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe316",
                &["rg-316"],
                vec![("secret_storage", json!("env_vars"))],
                vec![mc(
                    "cleartext_memory",
                    "Secrets stored in plaintext env vars",
                    "app_settings.secret_source",
                    json!("env_vars"),
                    json!("keyvault_ref"),
                    "CWE-316",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp exposes secrets in environment variables".into()],
    }
}
fn cwe_419() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-419".into(),
        description: "WebApp without HTTPS enforcement".into(),
        resources: vec![
            rg("CWE-419"),
            res(
                AzureResourceType::WebApp,
                "app-cwe419",
                &["rg-419"],
                vec![("https_only", json!(false))],
                vec![mc(
                    "no_https",
                    "Primary channel unprotected",
                    "https_only",
                    json!(false),
                    json!(true),
                    "CWE-419",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp allows unencrypted HTTP traffic".into()],
    }
}
fn cwe_430() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-430".into(),
        description: "FunctionApp with incorrect handler binding".into(),
        resources: vec![
            rg("CWE-430"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe430",
                &["rg-430"],
                vec![("handler_binding", json!("mismatched"))],
                vec![mc(
                    "wrong_handler",
                    "Handler binding does not match function type",
                    "function.handler_type",
                    json!("mismatched"),
                    json!("validated"),
                    "CWE-430",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp deploys incorrect handler binding".into()],
    }
}
fn cwe_444() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-444".into(),
        description: "APIManagement vulnerable to request smuggling".into(),
        resources: vec![
            rg("CWE-444"),
            res(
                AzureResourceType::ApiManagement,
                "apim-cwe444",
                &["rg-444"],
                vec![("http_version", json!("1.1"))],
                vec![mc(
                    "request_smuggling",
                    "Gateway allows ambiguous content-length/transfer-encoding",
                    "policy.header_normalization",
                    json!("disabled"),
                    json!("strict"),
                    "CWE-444",
                )],
            ),
        ],
        misconfig_descriptions: vec!["APIManagement allows HTTP request smuggling".into()],
    }
}
fn cwe_451() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-451".into(),
        description: "WebApp with misleading security UI elements".into(),
        resources: vec![
            rg("CWE-451"),
            res(
                AzureResourceType::WebApp,
                "app-cwe451",
                &["rg-451"],
                vec![("ui_security_indicators", json!(false))],
                vec![mc(
                    "misleading_ui",
                    "UI misrepresents security state to user",
                    "site_config.security_headers",
                    json!("none"),
                    json!("strict"),
                    "CWE-451",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp shows misleading security indicators".into()],
    }
}
fn cwe_472() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-472".into(),
        description: "WebApp with hidden field tampering".into(),
        resources: vec![
            rg("CWE-472"),
            res(
                AzureResourceType::WebApp,
                "app-cwe472",
                &["rg-472"],
                vec![("hidden_field_trust", json!(true))],
                vec![mc(
                    "hidden_field_tamper",
                    "App trusts client-side hidden fields",
                    "request.hidden_field_validation",
                    json!("none"),
                    json!("server_side"),
                    "CWE-472",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "WebApp trusts externally controlled hidden parameters".into(),
        ],
    }
}
fn cwe_525() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-525".into(),
        description: "WebApp caching sensitive information in browser".into(),
        resources: vec![
            rg("CWE-525"),
            res(
                AzureResourceType::WebApp,
                "app-cwe525",
                &["rg-525"],
                vec![("cache_control", json!("none"))],
                vec![mc(
                    "browser_cache",
                    "No cache-control headers for sensitive pages",
                    "site_config.cache_control",
                    json!("none"),
                    json!("no-store"),
                    "CWE-525",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp allows browser caching of sensitive data".into()],
    }
}
