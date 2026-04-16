//! Scanner rules (gap block 2) — auto-generated from terrain catalog.
//!
//! Closes the terrain ↔ scanner CWE coverage gap so every deployable
//! weakness also has a detection rule. Each rule mirrors the secure
//! value of the matching terrain misconfiguration.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

pub fn gap2_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-113",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "header_filter".into(),
                expected: serde_json::Value::String("crlf_stripped".into()),
            },
            severity: Severity::Medium,
            title: "CWE-113: WebApp with HTTP response splitting via CRLF",
            description: "WebApp with HTTP response splitting via CRLF",
            remediation: Some(
                "Set response.header_filter to the secure value matching terrain hardening for CWE-113.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-138",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "special_char_filter".into(),
                expected: serde_json::Value::String("sanitized".into()),
            },
            severity: Severity::Medium,
            title: "CWE-138: FunctionApp without special character handling",
            description: "FunctionApp without special character handling",
            remediation: Some(
                "Set input.special_char_filter to the secure value matching terrain hardening for CWE-138.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-183",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "allowlist_mode".into(),
                expected: serde_json::Value::String("strict".into()),
            },
            severity: Severity::Medium,
            title: "CWE-183: WebApp with overly permissive input allowlist",
            description: "WebApp with overly permissive input allowlist",
            remediation: Some(
                "Set input.allowlist_mode to the secure value matching terrain hardening for CWE-183.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-184",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "denylist_coverage".into(),
                expected: serde_json::Value::String("comprehensive".into()),
            },
            severity: Severity::Medium,
            title: "CWE-184: WebApp with incomplete input denylist",
            description: "WebApp with incomplete input denylist",
            remediation: Some(
                "Set input.denylist_coverage to the secure value matching terrain hardening for CWE-184.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-201",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "filter_sensitive".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::Medium,
            title: "CWE-201: WebApp inserting sensitive info into responses",
            description: "WebApp inserting sensitive info into responses",
            remediation: Some(
                "Set response.filter_sensitive to the secure value matching terrain hardening for CWE-201.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-213",
            resource_type_patterns: &["storage_account"],
            check: PropertyCheck::Equals {
                key: "consistency".into(),
                expected: serde_json::Value::String("uniform_private".into()),
            },
            severity: Severity::Medium,
            title: "CWE-213: StorageAccount with mixed access policies exposing data",
            description: "StorageAccount with mixed access policies exposing data",
            remediation: Some(
                "Set access_policy.consistency to the secure value matching terrain hardening for CWE-213.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-215",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "remote_debugging_enabled".into(),
                expected: serde_json::Value::Bool(false),
            },
            severity: Severity::Medium,
            title: "CWE-215: WebApp with remote debugging enabled",
            description: "WebApp with remote debugging enabled",
            remediation: Some(
                "Set site_config.remote_debugging_enabled to the secure value matching terrain hardening for CWE-215.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-219",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "virtual_applications".into(),
                expected: serde_json::Value::String("/app".into()),
            },
            severity: Severity::Medium,
            title: "CWE-219: WebApp serves sensitive data from web root",
            description: "WebApp serves sensitive data from web root",
            remediation: Some(
                "Set site_config.virtual_applications to the secure value matching terrain hardening for CWE-219.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-235",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "param_filter".into(),
                expected: serde_json::Value::String("whitelist".into()),
            },
            severity: Severity::Medium,
            title: "CWE-235: WebApp accepting unexpected parameters",
            description: "WebApp accepting unexpected parameters",
            remediation: Some(
                "Set request.param_filter to the secure value matching terrain hardening for CWE-235.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-248",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "exception_handling".into(),
                expected: serde_json::Value::String("global_handler".into()),
            },
            severity: Severity::Medium,
            title: "CWE-248: FunctionApp without exception handling",
            description: "FunctionApp without exception handling",
            remediation: Some(
                "Set runtime.exception_handling to the secure value matching terrain hardening for CWE-248.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-252",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "return_validation".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::Medium,
            title: "CWE-252: FunctionApp ignoring return values",
            description: "FunctionApp ignoring return values",
            remediation: Some(
                "Set runtime.return_validation to the secure value matching terrain hardening for CWE-252.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-257",
            resource_type_patterns: &["key_vault"],
            check: PropertyCheck::Equals {
                key: "encryption_mode".into(),
                expected: serde_json::Value::String("one_way_hash".into()),
            },
            severity: Severity::Medium,
            title: "CWE-257: KeyVault storing passwords in recoverable format",
            description: "KeyVault storing passwords in recoverable format",
            remediation: Some(
                "Set secret.encryption_mode to the secure value matching terrain hardening for CWE-257.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-264",
            resource_type_patterns: &["storage_account"],
            check: PropertyCheck::Equals {
                key: "role_definition".into(),
                expected: serde_json::Value::String("Storage Blob Data Reader".into()),
            },
            severity: Severity::Medium,
            title: "CWE-264: StorageAccount has overly broad RBAC",
            description: "StorageAccount has overly broad RBAC",
            remediation: Some(
                "Set rbac.role_definition to the secure value matching terrain hardening for CWE-264.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-271",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "privilege_drop".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::Critical,
            title: "CWE-271: WebApp drops privileges incorrectly",
            description: "WebApp drops privileges incorrectly",
            remediation: Some(
                "Set identity.privilege_drop to the secure value matching terrain hardening for CWE-271.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-275",
            resource_type_patterns: &["key_vault"],
            check: PropertyCheck::Equals {
                key: "permissions".into(),
                expected: serde_json::Value::String("get".into()),
            },
            severity: Severity::Medium,
            title: "CWE-275: KeyVault grants all permissions via access policy",
            description: "KeyVault grants all permissions via access policy",
            remediation: Some(
                "Set access_policy.permissions to the secure value matching terrain hardening for CWE-275.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-280",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "enabled".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::Critical,
            title: "CWE-280: WebApp with no permission enforcement",
            description: "WebApp with no permission enforcement",
            remediation: Some(
                "Set authorization.enabled to the secure value matching terrain hardening for CWE-280.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-294",
            resource_type_patterns: &["app_registration"],
            check: PropertyCheck::Equals {
                key: "hours".into(),
                expected: serde_json::json!(1),
            },
            severity: Severity::Medium,
            title: "CWE-294: AppRegistration with long token lifetime",
            description: "AppRegistration with long token lifetime",
            remediation: Some(
                "Set token_lifetime_policy.hours to the secure value matching terrain hardening for CWE-294.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-296",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "client_certificate_mode".into(),
                expected: serde_json::Value::String("Required".into()),
            },
            severity: Severity::Medium,
            title: "CWE-296: WebApp with self-signed certificate",
            description: "WebApp with self-signed certificate",
            remediation: Some(
                "Set client_certificate_mode to the secure value matching terrain hardening for CWE-296.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-297",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "custom_domain_verification".into(),
                expected: serde_json::Value::String("full".into()),
            },
            severity: Severity::High,
            title: "CWE-297: WebApp with TLS certificate hostname mismatch",
            description: "WebApp with TLS certificate hostname mismatch",
            remediation: Some(
                "Set custom_domain_verification to the secure value matching terrain hardening for CWE-297.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-302",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "header_validation".into(),
                expected: serde_json::Value::String("verified".into()),
            },
            severity: Severity::High,
            title: "CWE-302: WebApp with header-based auth bypass",
            description: "WebApp with header-based auth bypass",
            remediation: Some(
                "Set auth.header_validation to the secure value matching terrain hardening for CWE-302.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-315",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "cookie_encryption".into(),
                expected: serde_json::Value::String("aes256".into()),
            },
            severity: Severity::High,
            title: "CWE-315: WebApp stores data in unencrypted cookies",
            description: "WebApp stores data in unencrypted cookies",
            remediation: Some(
                "Set site_config.cookie_encryption to the secure value matching terrain hardening for CWE-315.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-316",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "secret_source".into(),
                expected: serde_json::Value::String("keyvault_ref".into()),
            },
            severity: Severity::Medium,
            title: "CWE-316: FunctionApp with secrets in environment variables",
            description: "FunctionApp with secrets in environment variables",
            remediation: Some(
                "Set app_settings.secret_source to the secure value matching terrain hardening for CWE-316.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-322",
            resource_type_patterns: &["api_management"],
            check: PropertyCheck::Equals {
                key: "client_certificate_enabled".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::High,
            title: "CWE-322: APIManagement without mutual TLS",
            description: "APIManagement without mutual TLS",
            remediation: Some(
                "Set client_certificate_enabled to the secure value matching terrain hardening for CWE-322.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-323",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "nonce_policy".into(),
                expected: serde_json::Value::String("unique_per_op".into()),
            },
            severity: Severity::Medium,
            title: "CWE-323: FunctionApp with encryption nonce reuse",
            description: "FunctionApp with encryption nonce reuse",
            remediation: Some(
                "Set crypto.nonce_policy to the secure value matching terrain hardening for CWE-323.",
            ),
        },
    ]
}
