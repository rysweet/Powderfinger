use pf_types::resource::AzureResourceType;
use serde_json::json;

use super::super::{TerrainRule, mc, res, rg};

/// Terrain rules for OWASP A01 (Broken Access Control) and A02 (Security Misconfiguration) gaps.
pub(crate) fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    match cwe_id {
        // A01: Broken Access Control
        "CWE-23" => Some(cwe_23()),
        "CWE-35" => Some(cwe_35()),
        "CWE-59" => Some(cwe_59()),
        "CWE-219" => Some(cwe_219()),
        "CWE-264" => Some(cwe_264()),
        "CWE-275" => Some(cwe_275()),
        "CWE-359" => Some(cwe_359()),
        "CWE-377" => Some(cwe_377()),
        "CWE-402" => Some(cwe_402()),
        "CWE-497" => Some(cwe_497()),
        "CWE-540" => Some(cwe_540()),
        "CWE-548" => Some(cwe_548()),
        "CWE-566" => Some(cwe_566()),
        "CWE-651" => Some(cwe_651()),
        "CWE-913" => Some(cwe_913()),
        "CWE-922" => Some(cwe_922()),
        // A02: Security Misconfiguration
        "CWE-2" => Some(cwe_2()),
        "CWE-11" => Some(cwe_11()),
        "CWE-13" => Some(cwe_13()),
        "CWE-15" => Some(cwe_15()),
        "CWE-260" => Some(cwe_260()),
        "CWE-315" => Some(cwe_315()),
        "CWE-520" => Some(cwe_520()),
        "CWE-526" => Some(cwe_526()),
        "CWE-537" => Some(cwe_537()),
        "CWE-541" => Some(cwe_541()),
        "CWE-547" => Some(cwe_547()),
        "CWE-776" => Some(cwe_776()),
        "CWE-1032" => Some(cwe_1032()),
        "CWE-1174" => Some(cwe_1174()),
        _ => None,
    }
}

/// Build a single-resource terrain rule with one misconfiguration.
#[allow(clippy::too_many_arguments)]
fn rule(
    cwe: &str,
    desc: &str,
    rt: AzureResourceType,
    rname: &str,
    mc_key: &str,
    setting: &str,
    vuln: serde_json::Value,
    secure: serde_json::Value,
) -> TerrainRule {
    let dep = format!("rg-{}", &cwe[4..]);
    TerrainRule {
        cwe_id: cwe.into(),
        description: desc.into(),
        resources: vec![
            rg(cwe),
            res(
                rt,
                rname,
                &[&dep],
                vec![],
                vec![mc(mc_key, desc, setting, vuln, secure, cwe)],
            ),
        ],
        misconfig_descriptions: vec![desc.into()],
    }
}

// --- A01: Broken Access Control ---

#[rustfmt::skip]
fn cwe_23() -> TerrainRule {
    rule("CWE-23", "WebApp allows relative path traversal",
        AzureResourceType::WebApp, "app-cwe23", "relative_path_traversal",
        "site_config.path_restriction", json!("none"), json!("strict"))
}
#[rustfmt::skip]
fn cwe_35() -> TerrainRule {
    rule("CWE-35", "StorageAccount allows ../ path traversal",
        AzureResourceType::StorageAccount, "st-cwe35", "path_traversal_dotdot",
        "blob.path_validation", json!("none"), json!("sanitized"))
}
#[rustfmt::skip]
fn cwe_59() -> TerrainRule {
    rule("CWE-59", "FunctionApp follows symlinks in file access",
        AzureResourceType::FunctionApp, "func-cwe59", "symlink_following",
        "site_config.vfs_symlink_policy", json!("follow"), json!("deny"))
}
#[rustfmt::skip]
fn cwe_219() -> TerrainRule {
    rule("CWE-219", "WebApp serves sensitive data from web root",
        AzureResourceType::WebApp, "app-cwe219", "sensitive_data_webroot",
        "site_config.virtual_applications", json!("/*"), json!("/app"))
}
#[rustfmt::skip]
fn cwe_264() -> TerrainRule {
    rule("CWE-264", "StorageAccount has overly broad RBAC",
        AzureResourceType::StorageAccount, "st-cwe264", "broad_rbac",
        "rbac.role_definition", json!("Owner"), json!("Storage Blob Data Reader"))
}
#[rustfmt::skip]
fn cwe_275() -> TerrainRule {
    rule("CWE-275", "KeyVault grants all permissions via access policy",
        AzureResourceType::KeyVault, "kv-cwe275", "permissive_access_policy",
        "access_policy.permissions", json!("all"), json!("get"))
}
#[rustfmt::skip]
fn cwe_359() -> TerrainRule {
    rule("CWE-359", "AppInsights logs PII without redaction",
        AzureResourceType::AppInsights, "ai-cwe359", "pii_logging",
        "application_insights.pii_filter", json!("disabled"), json!("enabled"))
}
#[rustfmt::skip]
fn cwe_377() -> TerrainRule {
    rule("CWE-377", "FunctionApp writes temp files to shared storage",
        AzureResourceType::FunctionApp, "func-cwe377", "insecure_temp_file",
        "site_config.temp_directory", json!("/shared/tmp"), json!("/local/tmp"))
}
#[rustfmt::skip]
fn cwe_402() -> TerrainRule {
    rule("CWE-402", "APIManagement transmits private data unmasked",
        AzureResourceType::ApiManagement, "apim-cwe402", "no_data_masking",
        "policy.data_masking", json!("disabled"), json!("enabled"))
}
#[rustfmt::skip]
fn cwe_497() -> TerrainRule {
    rule("CWE-497", "WebApp exposes server version in headers",
        AzureResourceType::WebApp, "app-cwe497", "server_header_exposure",
        "site_config.remove_server_header", json!(false), json!(true))
}
#[rustfmt::skip]
fn cwe_540() -> TerrainRule {
    rule("CWE-540", "WebApp exposes .git and SCM metadata",
        AzureResourceType::WebApp, "app-cwe540", "exposed_scm",
        "site_config.scm_restriction", json!("public"), json!("denied"))
}
#[rustfmt::skip]
fn cwe_548() -> TerrainRule {
    rule("CWE-548", "StorageAccount enables public container listing",
        AzureResourceType::StorageAccount, "st-cwe548", "directory_listing",
        "container.public_access", json!("container"), json!("none"))
}

fn cwe_566() -> TerrainRule {
    let cwe = "CWE-566";
    TerrainRule {
        cwe_id: cwe.into(),
        description: "SQLDatabase directly accessible bypassing app layer".into(),
        resources: vec![
            rg(cwe),
            res(
                AzureResourceType::SqlDatabase,
                "db-cwe566",
                &["rg-566"],
                vec![("firewall_allow_all", json!(true))],
                vec![mc(
                    "direct_sql_access",
                    "DB accessible without app mediation",
                    "firewall_rules.start_ip",
                    json!("0.0.0.0"),
                    json!("10.0.0.1"),
                    cwe,
                )],
            ),
            res(
                AzureResourceType::NetworkSecurityGroup,
                "nsg-cwe566",
                &["rg-566"],
                vec![],
                vec![mc(
                    "sql_port_open",
                    "SQL port 1433 open to all sources",
                    "security_rule.destination_port",
                    json!("1433"),
                    json!("denied"),
                    cwe,
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "SQLDatabase directly accessible bypassing application controls".into(),
        ],
    }
}

#[rustfmt::skip]
fn cwe_651() -> TerrainRule {
    rule("CWE-651", "APIManagement exposes WSDL descriptions",
        AzureResourceType::ApiManagement, "apim-cwe651", "wsdl_exposure",
        "policy.wsdl_access", json!("public"), json!("restricted"))
}
#[rustfmt::skip]
fn cwe_913() -> TerrainRule {
    rule("CWE-913", "FunctionApp resolves user-controlled resource IDs",
        AzureResourceType::FunctionApp, "func-cwe913", "dynamic_resource_id",
        "function.resource_binding", json!("dynamic"), json!("static"))
}
#[rustfmt::skip]
fn cwe_922() -> TerrainRule {
    rule("CWE-922", "StorageAccount stores data without encryption",
        AzureResourceType::StorageAccount, "st-cwe922", "unencrypted_storage",
        "encryption.enabled", json!(false), json!(true))
}

// --- A02: Security Misconfiguration ---

#[rustfmt::skip]
fn cwe_2() -> TerrainRule {
    rule("CWE-2", "WebApp runs with debug mode in production",
        AzureResourceType::WebApp, "app-cwe2", "debug_mode",
        "site_config.remote_debugging_enabled", json!(true), json!(false))
}
#[rustfmt::skip]
fn cwe_11() -> TerrainRule {
    rule("CWE-11", "WebApp deployed with debug build artifacts",
        AzureResourceType::WebApp, "app-cwe11", "debug_binary",
        "site_config.build_configuration", json!("Debug"), json!("Release"))
}
#[rustfmt::skip]
fn cwe_13() -> TerrainRule {
    rule("CWE-13", "WebApp stores password in plaintext config",
        AzureResourceType::WebApp, "app-cwe13", "password_in_config",
        "site_config.connection_strings", json!("Password=plaintext"),
        json!("@Microsoft.KeyVault(...)"))
}
#[rustfmt::skip]
fn cwe_15() -> TerrainRule {
    rule("CWE-15", "FunctionApp allows external config control",
        AzureResourceType::FunctionApp, "func-cwe15", "external_config_control",
        "function.config_source", json!("user_input"), json!("app_settings"))
}
#[rustfmt::skip]
fn cwe_260() -> TerrainRule {
    rule("CWE-260", "Passwords in config files instead of KeyVault",
        AzureResourceType::KeyVault, "kv-cwe260", "plaintext_password_file",
        "secret.reference_type", json!("plaintext"), json!("keyvault_reference"))
}
#[rustfmt::skip]
fn cwe_315() -> TerrainRule {
    rule("CWE-315", "WebApp stores data in unencrypted cookies",
        AzureResourceType::WebApp, "app-cwe315", "plaintext_cookie",
        "site_config.cookie_encryption", json!("none"), json!("aes256"))
}
#[rustfmt::skip]
fn cwe_520() -> TerrainRule {
    rule("CWE-520", "WebApp uses impersonation with elevated identity",
        AzureResourceType::WebApp, "app-cwe520", "impersonation_enabled",
        "site_config.identity_impersonation", json!("enabled"), json!("disabled"))
}
#[rustfmt::skip]
fn cwe_526() -> TerrainRule {
    rule("CWE-526", "FunctionApp exposes secrets via env variables",
        AzureResourceType::FunctionApp, "func-cwe526", "exposed_env_vars",
        "app_settings.secret_protection", json!("none"), json!("keyvault_reference"))
}
#[rustfmt::skip]
fn cwe_537() -> TerrainRule {
    rule("CWE-537", "WebApp displays verbose runtime error messages",
        AzureResourceType::WebApp, "app-cwe537", "verbose_errors",
        "site_config.detailed_error_messages", json!(true), json!(false))
}
#[rustfmt::skip]
fn cwe_541() -> TerrainRule {
    rule("CWE-541", "WebApp serves include files with sensitive data",
        AzureResourceType::WebApp, "app-cwe541", "exposed_includes",
        "site_config.include_protection", json!("none"), json!("restricted"))
}
#[rustfmt::skip]
fn cwe_547() -> TerrainRule {
    rule("CWE-547", "FunctionApp has hardcoded cryptographic secrets",
        AzureResourceType::FunctionApp, "func-cwe547", "hardcoded_secrets",
        "app_settings.secret_management", json!("hardcoded"), json!("keyvault_reference"))
}
#[rustfmt::skip]
fn cwe_776() -> TerrainRule {
    rule("CWE-776", "WebApp XML parser allows recursive entity expansion",
        AzureResourceType::WebApp, "app-cwe776", "xml_bomb",
        "site_config.xml_entity_expansion", json!("unlimited"), json!("restricted"))
}
#[rustfmt::skip]
fn cwe_1032() -> TerrainRule {
    rule("CWE-1032", "WebApp missing security headers and hardening",
        AzureResourceType::WebApp, "app-cwe1032", "security_misconfiguration",
        "site_config.security_headers", json!("none"), json!("strict"))
}
#[rustfmt::skip]
fn cwe_1174() -> TerrainRule {
    rule("CWE-1174", "WebApp accepts unvalidated model input",
        AzureResourceType::WebApp, "app-cwe1174", "no_model_validation",
        "site_config.request_validation", json!("disabled"), json!("enabled"))
}
