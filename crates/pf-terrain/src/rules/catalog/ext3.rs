use pf_types::resource::AzureResourceType;

use super::super::{TerrainRule, mc, res, rg};

pub fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    match cwe_id {
        "CWE-290" => Some(cwe_290()),
        "CWE-319" => Some(cwe_319()),
        "CWE-326" => Some(cwe_326()),
        "CWE-613" => Some(cwe_613()),
        "CWE-770" => Some(cwe_770()),
        "CWE-778" => Some(cwe_778()),
        "CWE-942" => Some(cwe_942()),
        "CWE-1021" => Some(cwe_1021()),
        "CWE-1236" => Some(cwe_1236()),
        _ => None,
    }
}

/// CWE-290: Authentication Bypass by Spoofing — App without IP/header validation
fn cwe_290() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-290".into(),
        description: "WebApp trusts spoofable headers for authentication decisions".into(),
        resources: vec![
            rg("CWE-290"),
            res(
                AzureResourceType::WebApp,
                "app-cwe290",
                &["rg-290"],
                vec![],
                vec![mc(
                    "trust_forwarded_headers",
                    "App trusts X-Forwarded-For / X-Real-IP without validation",
                    "ip_restriction",
                    serde_json::json!({"enabled": false}),
                    serde_json::json!({"enabled": true, "ip_filter_mode": "AllowList"}),
                    "CWE-290",
                )],
            ),
            res(
                AzureResourceType::AppRegistration,
                "app-reg-290",
                &["rg-290"],
                vec![("display_name", serde_json::json!("bypass-auth-app"))],
                vec![mc(
                    "no_token_validation",
                    "App registration does not validate token audience",
                    "token_validation",
                    serde_json::json!({"validate_audience": false}),
                    serde_json::json!({"validate_audience": true}),
                    "CWE-290",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "WebApp trusts spoofable client headers for auth bypass".into(),
        ],
    }
}

/// CWE-319: Cleartext Transmission — Storage/WebApp without HTTPS enforcement
fn cwe_319() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-319".into(),
        description: "Resources transmit sensitive data over unencrypted channels".into(),
        resources: vec![
            rg("CWE-319"),
            res(
                AzureResourceType::StorageAccount,
                "st-cwe319",
                &["rg-319"],
                vec![],
                vec![mc(
                    "allow_http",
                    "Storage account allows HTTP (non-HTTPS) traffic",
                    "https_only",
                    serde_json::json!(false),
                    serde_json::json!(true),
                    "CWE-319",
                )],
            ),
            res(
                AzureResourceType::WebApp,
                "app-cwe319",
                &["rg-319"],
                vec![],
                vec![mc(
                    "no_https_redirect",
                    "WebApp does not enforce HTTPS redirect",
                    "https_only",
                    serde_json::json!(false),
                    serde_json::json!(true),
                    "CWE-319",
                )],
            ),
        ],
        misconfig_descriptions: vec!["Storage and WebApp allow cleartext HTTP traffic".into()],
    }
}

/// CWE-326: Inadequate Encryption Strength — Weak TLS or key sizes
fn cwe_326() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-326".into(),
        description: "Resources configured with weak encryption or outdated TLS".into(),
        resources: vec![
            rg("CWE-326"),
            res(
                AzureResourceType::StorageAccount,
                "st-cwe326",
                &["rg-326"],
                vec![],
                vec![mc(
                    "weak_tls",
                    "Storage account allows TLS 1.0/1.1 connections",
                    "min_tls_version",
                    serde_json::json!("TLS1_0"),
                    serde_json::json!("TLS1_2"),
                    "CWE-326",
                )],
            ),
            res(
                AzureResourceType::KeyVault,
                "kv-cwe326",
                &["rg-326"],
                vec![("sku_name", serde_json::json!("standard"))],
                vec![mc(
                    "short_key_size",
                    "Key Vault generates RSA keys with insufficient key size",
                    "key_size",
                    serde_json::json!(1024),
                    serde_json::json!(4096),
                    "CWE-326",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "Weak TLS and insufficient key sizes across storage and Key Vault".into(),
        ],
    }
}

/// CWE-613: Insufficient Session Expiration — Long-lived tokens/sessions
fn cwe_613() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-613".into(),
        description: "WebApp sessions or tokens do not expire in a timely manner".into(),
        resources: vec![
            rg("CWE-613"),
            res(
                AzureResourceType::WebApp,
                "app-cwe613",
                &["rg-613"],
                vec![],
                vec![mc(
                    "long_session_timeout",
                    "WebApp auth session has no idle timeout",
                    "token_store_enabled",
                    serde_json::json!({"idle_timeout": "unlimited"}),
                    serde_json::json!({"idle_timeout": "00:30:00"}),
                    "CWE-613",
                )],
            ),
            res(
                AzureResourceType::AppRegistration,
                "app-reg-613",
                &["rg-613"],
                vec![("display_name", serde_json::json!("long-lived-token-app"))],
                vec![mc(
                    "long_token_lifetime",
                    "App registration issues tokens with 24h+ lifetime",
                    "access_token_lifetime",
                    serde_json::json!("24:00:00"),
                    serde_json::json!("01:00:00"),
                    "CWE-613",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "Session tokens and auth cookies have excessive or no expiration".into(),
        ],
    }
}

/// CWE-770: Resource Allocation Without Limits — No throttling/rate limiting
fn cwe_770() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-770".into(),
        description: "API/app has no rate limiting or resource allocation caps".into(),
        resources: vec![
            rg("CWE-770"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe770",
                &["rg-770"],
                vec![],
                vec![mc(
                    "no_concurrency_limit",
                    "Function App has no concurrency or execution limits",
                    "function_app_scale_limit",
                    serde_json::json!(0),
                    serde_json::json!(10),
                    "CWE-770",
                )],
            ),
            res(
                AzureResourceType::ApiManagement,
                "apim-cwe770",
                &["rg-770"],
                vec![],
                vec![mc(
                    "no_rate_limiting",
                    "API Management has no rate-limit or quota policy",
                    "rate_limit_policy",
                    serde_json::json!({"enabled": false}),
                    serde_json::json!({"calls_per_minute": 60}),
                    "CWE-770",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "No rate limiting or resource allocation caps on API and functions".into(),
        ],
    }
}

/// CWE-778: Insufficient Logging — Missing diagnostic/audit settings
fn cwe_778() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-778".into(),
        description: "Resources lack audit logging and diagnostic settings".into(),
        resources: vec![
            rg("CWE-778"),
            res(
                AzureResourceType::KeyVault,
                "kv-cwe778",
                &["rg-778"],
                vec![("sku_name", serde_json::json!("standard"))],
                vec![mc(
                    "no_audit_logging",
                    "Key Vault has no diagnostic setting for audit events",
                    "diagnostic_setting",
                    serde_json::json!({"enabled": false}),
                    serde_json::json!({"log_categories": ["AuditEvent"]}),
                    "CWE-778",
                )],
            ),
            res(
                AzureResourceType::StorageAccount,
                "st-cwe778",
                &["rg-778"],
                vec![],
                vec![mc(
                    "no_storage_logging",
                    "Storage account has no read/write/delete logging enabled",
                    "logging",
                    serde_json::json!({"read": false, "write": false, "delete": false}),
                    serde_json::json!({"read": true, "write": true, "delete": true}),
                    "CWE-778",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "Critical resources have no audit logging or diagnostic settings".into(),
        ],
    }
}

/// CWE-942: Permissive Cross-domain Policy — Overly broad CORS
fn cwe_942() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-942".into(),
        description: "WebApp has overly permissive CORS allowing untrusted origins".into(),
        resources: vec![
            rg("CWE-942"),
            res(
                AzureResourceType::WebApp,
                "app-cwe942",
                &["rg-942"],
                vec![],
                vec![mc(
                    "wildcard_cors",
                    "WebApp CORS allows all origins via wildcard *",
                    "cors.allowed_origins",
                    serde_json::json!(["*"]),
                    serde_json::json!(["https://trusted.example.com"]),
                    "CWE-942",
                )],
            ),
            res(
                AzureResourceType::StorageAccount,
                "st-cwe942",
                &["rg-942"],
                vec![],
                vec![mc(
                    "storage_cors_wildcard",
                    "Storage CORS allows all origins and methods",
                    "cors_rule",
                    serde_json::json!({"allowed_origins": ["*"], "allowed_methods": ["*"]}),
                    serde_json::json!({"allowed_origins": ["https://app.example.com"]}),
                    "CWE-942",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "CORS policies use wildcard origins allowing cross-domain attacks".into(),
        ],
    }
}

/// CWE-1021: Improper Restriction of Rendered UI Layers — Clickjacking
fn cwe_1021() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-1021".into(),
        description: "WebApp lacks frame protection headers enabling clickjacking".into(),
        resources: vec![
            rg("CWE-1021"),
            res(
                AzureResourceType::WebApp,
                "app-cwe1021",
                &["rg-1021"],
                vec![],
                vec![mc(
                    "no_frame_protection",
                    "WebApp missing X-Frame-Options and CSP frame-ancestors headers",
                    "security_headers",
                    serde_json::json!({"x_frame_options": "none", "csp_frame_ancestors": "none"}),
                    serde_json::json!({"x_frame_options": "DENY", "csp_frame_ancestors": "'self'"}),
                    "CWE-1021",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "WebApp exposes UI in frames without X-Frame-Options or CSP protection".into(),
        ],
    }
}

/// CWE-1236: Improper Neutralization of Formula Elements in CSV — CSV injection
fn cwe_1236() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-1236".into(),
        description: "Function App exports CSV data without sanitizing formula elements".into(),
        resources: vec![
            rg("CWE-1236"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe1236",
                &["rg-1236"],
                vec![],
                vec![mc(
                    "unsanitized_csv_export",
                    "Function generates CSV without escaping formula characters (=, +, -, @)",
                    "csv_sanitization",
                    serde_json::json!({"sanitize_formulas": false}),
                    serde_json::json!({"sanitize_formulas": true}),
                    "CWE-1236",
                )],
            ),
            res(
                AzureResourceType::StorageAccount,
                "st-cwe1236",
                &["rg-1236"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::BlobContainer,
                "csv-exports",
                &["st-cwe1236"],
                vec![],
                vec![mc(
                    "public_csv_container",
                    "Blob container with public access for exported CSV files",
                    "public_access",
                    serde_json::json!("blob"),
                    serde_json::json!("none"),
                    "CWE-1236",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "CSV exports contain unsanitized formula elements stored in public blob".into(),
        ],
    }
}
