//! Scanner rules (gap block 1) — auto-generated from terrain catalog.
//!
//! Closes the terrain ↔ scanner CWE coverage gap so every deployable
//! weakness also has a detection rule. Each rule mirrors the secure
//! value of the matching terrain misconfiguration.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

pub fn gap1_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-2",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "remote_debugging_enabled".into(),
                expected: serde_json::Value::Bool(false),
            },
            severity: Severity::Medium,
            title: "CWE-2: WebApp runs with debug mode in production",
            description: "WebApp runs with debug mode in production",
            remediation: Some(
                "Set site_config.remote_debugging_enabled to the secure value matching terrain hardening for CWE-2.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-11",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "build_configuration".into(),
                expected: serde_json::Value::String("Release".into()),
            },
            severity: Severity::Medium,
            title: "CWE-11: WebApp deployed with debug build artifacts",
            description: "WebApp deployed with debug build artifacts",
            remediation: Some(
                "Set site_config.build_configuration to the secure value matching terrain hardening for CWE-11.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-13",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "connection_strings".into(),
                expected: serde_json::Value::String("@Microsoft.KeyVault(...)".into()),
            },
            severity: Severity::High,
            title: "CWE-13: WebApp stores password in plaintext config",
            description: "WebApp stores password in plaintext config",
            remediation: Some(
                "Set site_config.connection_strings to the secure value matching terrain hardening for CWE-13.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-15",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "config_source".into(),
                expected: serde_json::Value::String("app_settings".into()),
            },
            severity: Severity::Medium,
            title: "CWE-15: FunctionApp allows external config control",
            description: "FunctionApp allows external config control",
            remediation: Some(
                "Set function.config_source to the secure value matching terrain hardening for CWE-15.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-23",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "path_restriction".into(),
                expected: serde_json::Value::String("strict".into()),
            },
            severity: Severity::Medium,
            title: "CWE-23: WebApp allows relative path traversal",
            description: "WebApp allows relative path traversal",
            remediation: Some(
                "Set site_config.path_restriction to the secure value matching terrain hardening for CWE-23.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-35",
            resource_type_patterns: &["storage_account"],
            check: PropertyCheck::Equals {
                key: "path_validation".into(),
                expected: serde_json::Value::String("sanitized".into()),
            },
            severity: Severity::Medium,
            title: "CWE-35: StorageAccount allows ../ path traversal",
            description: "StorageAccount allows ../ path traversal",
            remediation: Some(
                "Set blob.path_validation to the secure value matching terrain hardening for CWE-35.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-59",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "vfs_symlink_policy".into(),
                expected: serde_json::Value::String("deny".into()),
            },
            severity: Severity::Medium,
            title: "CWE-59: FunctionApp follows symlinks in file access",
            description: "FunctionApp follows symlinks in file access",
            remediation: Some(
                "Set site_config.vfs_symlink_policy to the secure value matching terrain hardening for CWE-59.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-73",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "validation".into(),
                expected: serde_json::Value::String("strict".into()),
            },
            severity: Severity::Medium,
            title: "CWE-73: FunctionApp with user-controlled file paths",
            description: "FunctionApp with user-controlled file paths",
            remediation: Some(
                "Set file_path.validation to the secure value matching terrain hardening for CWE-73.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-74",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "encoding".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::High,
            title: "CWE-74: WebApp vulnerable to injection via special elements",
            description: "WebApp vulnerable to injection via special elements",
            remediation: Some(
                "Set output.encoding to the secure value matching terrain hardening for CWE-74.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-75",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "sanitization".into(),
                expected: serde_json::Value::String("strict".into()),
            },
            severity: Severity::Medium,
            title: "CWE-75: WebApp without input sanitization",
            description: "WebApp without input sanitization",
            remediation: Some(
                "Set input.sanitization to the secure value matching terrain hardening for CWE-75.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-80",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "enabled".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::High,
            title: "CWE-80: WebApp with basic XSS via script injection",
            description: "WebApp with basic XSS via script injection",
            remediation: Some(
                "Set xss_protection.enabled to the secure value matching terrain hardening for CWE-80.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-83",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "attribute_encoding".into(),
                expected: serde_json::Value::String("html_encode".into()),
            },
            severity: Severity::High,
            title: "CWE-83: WebApp with script injection via HTML attributes",
            description: "WebApp with script injection via HTML attributes",
            remediation: Some(
                "Set output.attribute_encoding to the secure value matching terrain hardening for CWE-83.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-87",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "filter_mode".into(),
                expected: serde_json::Value::String("comprehensive".into()),
            },
            severity: Severity::Medium,
            title: "CWE-87: WebApp vulnerable to alternate XSS syntax",
            description: "WebApp vulnerable to alternate XSS syntax",
            remediation: Some(
                "Set xss.filter_mode to the secure value matching terrain hardening for CWE-87.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-88",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "arg_validation".into(),
                expected: serde_json::Value::String("strict".into()),
            },
            severity: Severity::High,
            title: "CWE-88: FunctionApp with argument delimiter injection",
            description: "FunctionApp with argument delimiter injection",
            remediation: Some(
                "Set command.arg_validation to the secure value matching terrain hardening for CWE-88.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-90",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "query_sanitization".into(),
                expected: serde_json::Value::String("parameterized".into()),
            },
            severity: Severity::High,
            title: "CWE-90: WebApp with LDAP integration vulnerable to injection",
            description: "WebApp with LDAP integration vulnerable to injection",
            remediation: Some(
                "Set ldap.query_sanitization to the secure value matching terrain hardening for CWE-90.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-91",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "input_validation".into(),
                expected: serde_json::Value::String("schema_validated".into()),
            },
            severity: Severity::Medium,
            title: "CWE-91: WebApp processing XML without validation",
            description: "WebApp processing XML without validation",
            remediation: Some(
                "Set xml.input_validation to the secure value matching terrain hardening for CWE-91.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-93",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "crlf_filter".into(),
                expected: serde_json::Value::String("enabled".into()),
            },
            severity: Severity::High,
            title: "CWE-93: WebApp with CRLF injection in headers",
            description: "WebApp with CRLF injection in headers",
            remediation: Some(
                "Set header.crlf_filter to the secure value matching terrain hardening for CWE-93.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-94",
            resource_type_patterns: &["app_service_plan"],
            check: PropertyCheck::Equals {
                key: "remote_debugging".into(),
                expected: serde_json::Value::Bool(false),
            },
            severity: Severity::High,
            title: "CWE-94: Code injection via unvalidated input in web endpoint",
            description: "Code injection via unvalidated input in web endpoint",
            remediation: Some(
                "Set remote_debugging to the secure value matching terrain hardening for CWE-94.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-95",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "eval_enabled".into(),
                expected: serde_json::Value::Bool(false),
            },
            severity: Severity::Medium,
            title: "CWE-95: FunctionApp with dynamic code execution",
            description: "FunctionApp with dynamic code execution",
            remediation: Some(
                "Set code.eval_enabled to the secure value matching terrain hardening for CWE-95.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-96",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "processing".into(),
                expected: serde_json::Value::String("disabled".into()),
            },
            severity: Severity::Medium,
            title: "CWE-96: WebApp with server-side includes enabled",
            description: "WebApp with server-side includes enabled",
            remediation: Some(
                "Set ssi.processing to the secure value matching terrain hardening for CWE-96.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-97",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "input_filter".into(),
                expected: serde_json::Value::String("strict".into()),
            },
            severity: Severity::High,
            title: "CWE-97: WebApp with SSI directive injection",
            description: "WebApp with SSI directive injection",
            remediation: Some(
                "Set ssi.input_filter to the secure value matching terrain hardening for CWE-97.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-98",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "path_validation".into(),
                expected: serde_json::Value::String("allowlist".into()),
            },
            severity: Severity::Medium,
            title: "CWE-98: FunctionApp with user-controlled file include",
            description: "FunctionApp with user-controlled file include",
            remediation: Some(
                "Set include.path_validation to the secure value matching terrain hardening for CWE-98.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-99",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "id_validation".into(),
                expected: serde_json::Value::String("strict".into()),
            },
            severity: Severity::Critical,
            title: "CWE-99: WebApp with resource identifier injection",
            description: "WebApp with resource identifier injection",
            remediation: Some(
                "Set resource.id_validation to the secure value matching terrain hardening for CWE-99.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-100",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "validation".into(),
                expected: serde_json::Value::String("comprehensive".into()),
            },
            severity: Severity::Medium,
            title: "CWE-100: WebApp with general input validation gap",
            description: "WebApp with general input validation gap",
            remediation: Some(
                "Set input.validation to the secure value matching terrain hardening for CWE-100.",
            ),
        },
    ]
}
