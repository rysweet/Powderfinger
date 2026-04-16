//! Scanner rules (gap block 4) — auto-generated from terrain catalog.
//!
//! Closes the terrain ↔ scanner CWE coverage gap so every deployable
//! weakness also has a detection rule. Each rule mirrors the secure
//! value of the matching terrain misconfiguration.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

pub fn gap4_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-494",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "integrity_check".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::Medium,
            title: "CWE-494: FunctionApp downloading code without integrity",
            description: "FunctionApp downloading code without integrity",
            remediation: Some(
                "Set deployment.integrity_check to the secure value matching terrain hardening for CWE-494.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-501",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "validation".into(),
                expected: serde_json::Value::String("strict".into()),
            },
            severity: Severity::Medium,
            title: "CWE-501: WebApp trusting boundary-crossing data",
            description: "WebApp trusting boundary-crossing data",
            remediation: Some(
                "Set trust_boundary.validation to the secure value matching terrain hardening for CWE-501.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-520",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "identity_impersonation".into(),
                expected: serde_json::Value::String("disabled".into()),
            },
            severity: Severity::Medium,
            title: "CWE-520: WebApp uses impersonation with elevated identity",
            description: "WebApp uses impersonation with elevated identity",
            remediation: Some(
                "Set site_config.identity_impersonation to the secure value matching terrain hardening for CWE-520.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-526",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "secret_protection".into(),
                expected: serde_json::Value::String("keyvault_reference".into()),
            },
            severity: Severity::Medium,
            title: "CWE-526: FunctionApp exposes secrets via env variables",
            description: "FunctionApp exposes secrets via env variables",
            remediation: Some(
                "Set app_settings.secret_protection to the secure value matching terrain hardening for CWE-526.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-537",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "detailed_error_messages".into(),
                expected: serde_json::Value::Bool(false),
            },
            severity: Severity::Medium,
            title: "CWE-537: WebApp displays verbose runtime error messages",
            description: "WebApp displays verbose runtime error messages",
            remediation: Some(
                "Set site_config.detailed_error_messages to the secure value matching terrain hardening for CWE-537.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-539",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "persistent".into(),
                expected: serde_json::Value::Bool(false),
            },
            severity: Severity::Medium,
            title: "CWE-539: WebApp with persistent cookies containing secrets",
            description: "WebApp with persistent cookies containing secrets",
            remediation: Some(
                "Set cookie.persistent to the secure value matching terrain hardening for CWE-539.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-540",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "scm_restriction".into(),
                expected: serde_json::Value::String("denied".into()),
            },
            severity: Severity::Medium,
            title: "CWE-540: WebApp exposes .git and SCM metadata",
            description: "WebApp exposes .git and SCM metadata",
            remediation: Some(
                "Set site_config.scm_restriction to the secure value matching terrain hardening for CWE-540.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-541",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "include_protection".into(),
                expected: serde_json::Value::String("restricted".into()),
            },
            severity: Severity::Medium,
            title: "CWE-541: WebApp serves include files with sensitive data",
            description: "WebApp serves include files with sensitive data",
            remediation: Some(
                "Set site_config.include_protection to the secure value matching terrain hardening for CWE-541.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-547",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "secret_management".into(),
                expected: serde_json::Value::String("keyvault_reference".into()),
            },
            severity: Severity::High,
            title: "CWE-547: FunctionApp has hardcoded cryptographic secrets",
            description: "FunctionApp has hardcoded cryptographic secrets",
            remediation: Some(
                "Set app_settings.secret_management to the secure value matching terrain hardening for CWE-547.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-548",
            resource_type_patterns: &["storage_account"],
            check: PropertyCheck::Equals {
                key: "public_access".into(),
                expected: serde_json::Value::String("none".into()),
            },
            severity: Severity::High,
            title: "CWE-548: StorageAccount enables public container listing",
            description: "StorageAccount enables public container listing",
            remediation: Some(
                "Set container.public_access to the secure value matching terrain hardening for CWE-548.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-564",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "query_mode".into(),
                expected: serde_json::Value::String("parameterized".into()),
            },
            severity: Severity::High,
            title: "CWE-564: WebApp with ORM injection vulnerability",
            description: "WebApp with ORM injection vulnerability",
            remediation: Some(
                "Set orm.query_mode to the secure value matching terrain hardening for CWE-564.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-565",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "signing".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::Medium,
            title: "CWE-565: WebApp relying on unsigned cookies for auth",
            description: "WebApp relying on unsigned cookies for auth",
            remediation: Some(
                "Set cookie.signing to the secure value matching terrain hardening for CWE-565.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-566",
            resource_type_patterns: &["sql_database"],
            check: PropertyCheck::Equals {
                key: "start_ip".into(),
                expected: serde_json::Value::String("10.0.0.1".into()),
            },
            severity: Severity::High,
            title: "CWE-566: SQLDatabase directly accessible bypassing app layer",
            description: "SQLDatabase directly accessible bypassing app layer",
            remediation: Some(
                "Set firewall_rules.start_ip to the secure value matching terrain hardening for CWE-566.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-579",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "serialization_mode".into(),
                expected: serde_json::Value::String("json_safe".into()),
            },
            severity: Severity::Medium,
            title: "CWE-579: FunctionApp with non-serializable session objects",
            description: "FunctionApp with non-serializable session objects",
            remediation: Some(
                "Set session.serialization_mode to the secure value matching terrain hardening for CWE-579.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-598",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "sensitive_param_method".into(),
                expected: serde_json::Value::String("POST".into()),
            },
            severity: Severity::Medium,
            title: "CWE-598: WebApp passing sensitive data via GET query strings",
            description: "WebApp passing sensitive data via GET query strings",
            remediation: Some(
                "Set request.sensitive_param_method to the secure value matching terrain hardening for CWE-598.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-601",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "enabled".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::Medium,
            title: "CWE-601: WebApp with open redirect vulnerability",
            description: "WebApp with open redirect vulnerability",
            remediation: Some(
                "Set redirect_validation.enabled to the secure value matching terrain hardening for CWE-601.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-610",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "EXTERNAL_URL".into(),
                expected: serde_json::Value::String("hardcoded".into()),
            },
            severity: Severity::Critical,
            title: "CWE-610: FunctionApp with externally controlled resource ref",
            description: "FunctionApp with externally controlled resource ref",
            remediation: Some(
                "Set app_settings.EXTERNAL_URL to the secure value matching terrain hardening for CWE-610.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-611",
            resource_type_patterns: &["app_service_plan"],
            check: PropertyCheck::Equals {
                key: "remote_debugging".into(),
                expected: serde_json::Value::Bool(false),
            },
            severity: Severity::Medium,
            title: "CWE-611: XXE via XML parser with external entities enabled",
            description: "XXE via XML parser with external entities enabled",
            remediation: Some(
                "Set remote_debugging to the secure value matching terrain hardening for CWE-611.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-614",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "secure".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::Medium,
            title: "CWE-614: WebApp cookies without Secure attribute",
            description: "WebApp cookies without Secure attribute",
            remediation: Some(
                "Set cookie.secure to the secure value matching terrain hardening for CWE-614.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-620",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "require_current".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::Medium,
            title: "CWE-620: WebApp password change without current password",
            description: "WebApp password change without current password",
            remediation: Some(
                "Set password_change.require_current to the secure value matching terrain hardening for CWE-620.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-640",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "type".into(),
                expected: serde_json::Value::String("cryptographic".into()),
            },
            severity: Severity::Medium,
            title: "CWE-640: WebApp with predictable password reset tokens",
            description: "WebApp with predictable password reset tokens",
            remediation: Some(
                "Set reset_token.type to the secure value matching terrain hardening for CWE-640.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-642",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "trust_boundary".into(),
                expected: serde_json::Value::String("server".into()),
            },
            severity: Severity::Medium,
            title: "CWE-642: FunctionApp with client-controlled critical state",
            description: "FunctionApp with client-controlled critical state",
            remediation: Some(
                "Set state.trust_boundary to the secure value matching terrain hardening for CWE-642.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-643",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "xpath_sanitization".into(),
                expected: serde_json::Value::String("parameterized".into()),
            },
            severity: Severity::High,
            title: "CWE-643: WebApp vulnerable to XPath injection via XML API",
            description: "WebApp vulnerable to XPath injection via XML API",
            remediation: Some(
                "Set xml.xpath_sanitization to the secure value matching terrain hardening for CWE-643.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-644",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "header_encoding".into(),
                expected: serde_json::Value::String("escaped".into()),
            },
            severity: Severity::Medium,
            title: "CWE-644: WebApp with scripting syntax in HTTP headers",
            description: "WebApp with scripting syntax in HTTP headers",
            remediation: Some(
                "Set response.header_encoding to the secure value matching terrain hardening for CWE-644.",
            ),
        },
    ]
}
