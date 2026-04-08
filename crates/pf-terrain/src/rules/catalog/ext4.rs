use pf_types::resource::AzureResourceType;
use serde_json::json;

use super::super::{TerrainRule, mc, res, rg};

pub(crate) fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    match cwe_id {
        "CWE-16" => Some(cwe_16()),
        "CWE-20" => Some(cwe_20()),
        "CWE-77" => Some(cwe_77()),
        "CWE-78" => Some(cwe_78()),
        "CWE-209" => Some(cwe_209()),
        "CWE-215" => Some(cwe_215()),
        "CWE-256" => Some(cwe_256()),
        "CWE-259" => Some(cwe_259()),
        "CWE-276" => Some(cwe_276()),
        "CWE-307" => Some(cwe_307()),
        "CWE-312" => Some(cwe_312()),
        "CWE-321" => Some(cwe_321()),
        "CWE-489" => Some(cwe_489()),
        "CWE-538" => Some(cwe_538()),
        _ => None,
    }
}

fn cwe_16() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-16".into(),
        description: "WebApp with insecure default configuration".into(),
        resources: vec![
            rg("CWE-16"),
            res(
                AzureResourceType::WebApp,
                "app-cwe16",
                &["rg-16"],
                vec![
                    ("https_only", json!(false)),
                    ("remote_debugging", json!(true)),
                ],
                vec![mc(
                    "insecure_defaults",
                    "Debug mode and HTTP enabled",
                    "site_config.remote_debugging_enabled",
                    json!(true),
                    json!(false),
                    "CWE-16",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "WebApp with debug mode enabled and HTTPS not enforced".into(),
        ],
    }
}

fn cwe_20() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-20".into(),
        description: "WebApp without input validation or WAF".into(),
        resources: vec![
            rg("CWE-20"),
            res(
                AzureResourceType::WebApp,
                "app-cwe20",
                &["rg-20"],
                vec![("waf_enabled", json!(false))],
                vec![mc(
                    "no_waf",
                    "No WAF or input validation",
                    "waf.enabled",
                    json!(false),
                    json!(true),
                    "CWE-20",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp lacks input validation layer".into()],
    }
}

fn cwe_77() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-77".into(),
        description: "FunctionApp executes commands without sanitization".into(),
        resources: vec![
            rg("CWE-77"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe77",
                &["rg-77"],
                vec![("command_execution", json!(true))],
                vec![mc(
                    "unsanitized_exec",
                    "Command execution without input sanitization",
                    "app_settings.COMMAND_EXEC",
                    json!(true),
                    json!(false),
                    "CWE-77",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "FunctionApp allows command injection via unsanitized input".into(),
        ],
    }
}

fn cwe_78() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-78".into(),
        description: "FunctionApp vulnerable to OS command injection".into(),
        resources: vec![
            rg("CWE-78"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe78",
                &["rg-78"],
                vec![("shell_exec", json!("enabled"))],
                vec![mc(
                    "os_cmd_injection",
                    "OS command injection via app settings",
                    "app_settings.SHELL_EXEC",
                    json!("enabled"),
                    json!("disabled"),
                    "CWE-78",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp passes user input directly to OS shell".into()],
    }
}

fn cwe_209() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-209".into(),
        description: "WebApp exposes info in detailed error messages".into(),
        resources: vec![
            rg("CWE-209"),
            res(
                AzureResourceType::WebApp,
                "app-cwe209",
                &["rg-209"],
                vec![("detailed_errors", json!(true))],
                vec![mc(
                    "detailed_errors",
                    "Detailed error pages expose stack traces",
                    "site_config.detailed_error_logging_enabled",
                    json!(true),
                    json!(false),
                    "CWE-209",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp shows detailed error pages with stack traces".into()],
    }
}

fn cwe_215() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-215".into(),
        description: "WebApp with remote debugging enabled".into(),
        resources: vec![
            rg("CWE-215"),
            res(
                AzureResourceType::WebApp,
                "app-cwe215",
                &["rg-215"],
                vec![("remote_debugging", json!(true))],
                vec![mc(
                    "remote_debug",
                    "Remote debugging enabled in production",
                    "site_config.remote_debugging_enabled",
                    json!(true),
                    json!(false),
                    "CWE-215",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp has remote debugging enabled in production".into()],
    }
}

fn cwe_256() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-256".into(),
        description: "KeyVault stores password in plaintext tag".into(),
        resources: vec![
            rg("CWE-256"),
            res(
                AzureResourceType::KeyVault,
                "kv-cwe256",
                &["rg-256"],
                vec![("tags", json!({"admin_password": "P@ssw0rd123"}))],
                vec![mc(
                    "plaintext_password",
                    "Password in plaintext metadata tag",
                    "tags.admin_password",
                    json!("P@ssw0rd123"),
                    json!(null),
                    "CWE-256",
                )],
            ),
        ],
        misconfig_descriptions: vec!["KeyVault has plaintext password in resource tags".into()],
    }
}

fn cwe_259() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-259".into(),
        description: "FunctionApp with hard-coded password in settings".into(),
        resources: vec![
            rg("CWE-259"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe259",
                &["rg-259"],
                vec![("app_settings", json!({"DB_PASSWORD": "hardcoded123"}))],
                vec![mc(
                    "hardcoded_password",
                    "Hard-coded password in app settings",
                    "app_settings.DB_PASSWORD",
                    json!("hardcoded123"),
                    json!(null),
                    "CWE-259",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp has hard-coded database password".into()],
    }
}

fn cwe_276() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-276".into(),
        description: "StorageAccount with overly permissive default ACL".into(),
        resources: vec![
            rg("CWE-276"),
            res(
                AzureResourceType::StorageAccount,
                "st-cwe276",
                &["rg-276"],
                vec![("public_access", json!("blob"))],
                vec![mc(
                    "public_blob",
                    "Public blob access enabled by default",
                    "allow_blob_public_access",
                    json!(true),
                    json!(false),
                    "CWE-276",
                )],
            ),
        ],
        misconfig_descriptions: vec!["StorageAccount allows public blob access by default".into()],
    }
}

fn cwe_307() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-307".into(),
        description: "WebApp without account lockout or rate limiting".into(),
        resources: vec![
            rg("CWE-307"),
            res(
                AzureResourceType::WebApp,
                "app-cwe307",
                &["rg-307"],
                vec![("rate_limiting", json!(false))],
                vec![mc(
                    "no_rate_limit",
                    "No account lockout or rate limiting",
                    "rate_limiting.enabled",
                    json!(false),
                    json!(true),
                    "CWE-307",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp has no protection against brute force attacks".into()],
    }
}

fn cwe_312() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-312".into(),
        description: "StorageAccount with encryption disabled at rest".into(),
        resources: vec![
            rg("CWE-312"),
            res(
                AzureResourceType::StorageAccount,
                "st-cwe312",
                &["rg-312"],
                vec![("encryption_enabled", json!(false))],
                vec![mc(
                    "no_encryption",
                    "Data stored without encryption at rest",
                    "encryption.services.blob.enabled",
                    json!(false),
                    json!(true),
                    "CWE-312",
                )],
            ),
        ],
        misconfig_descriptions: vec!["StorageAccount stores data without encryption".into()],
    }
}

fn cwe_321() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-321".into(),
        description: "FunctionApp with hardcoded cryptographic key".into(),
        resources: vec![
            rg("CWE-321"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe321",
                &["rg-321"],
                vec![("app_settings", json!({"CRYPTO_KEY": "static-key-12345"}))],
                vec![mc(
                    "hardcoded_key",
                    "Hardcoded cryptographic key in settings",
                    "app_settings.CRYPTO_KEY",
                    json!("static-key-12345"),
                    json!(null),
                    "CWE-321",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp uses a hard-coded cryptographic key".into()],
    }
}

fn cwe_489() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-489".into(),
        description: "WebApp with debug endpoint exposed in production".into(),
        resources: vec![
            rg("CWE-489"),
            res(
                AzureResourceType::WebApp,
                "app-cwe489",
                &["rg-489"],
                vec![
                    ("debug_endpoint", json!(true)),
                    ("remote_debugging", json!(true)),
                ],
                vec![mc(
                    "debug_exposed",
                    "Debug endpoint and profiler exposed",
                    "site_config.remote_debugging_enabled",
                    json!(true),
                    json!(false),
                    "CWE-489",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp exposes debug endpoints in production".into()],
    }
}

fn cwe_538() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-538".into(),
        description: "StorageAccount exposes sensitive data publicly".into(),
        resources: vec![
            rg("CWE-538"),
            res(
                AzureResourceType::StorageAccount,
                "st-cwe538",
                &["rg-538"],
                vec![("public_access", json!("container"))],
                vec![mc(
                    "public_sensitive_file",
                    "Sensitive file in publicly accessible storage",
                    "allow_blob_public_access",
                    json!(true),
                    json!(false),
                    "CWE-538",
                )],
            ),
        ],
        misconfig_descriptions: vec!["StorageAccount has sensitive data in public files".into()],
    }
}
