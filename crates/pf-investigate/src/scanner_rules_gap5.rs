//! Scanner rules (gap block 5) — auto-generated from terrain catalog.
//!
//! Closes the terrain ↔ scanner CWE coverage gap so every deployable
//! weakness also has a detection rule. Each rule mirrors the secure
//! value of the matching terrain misconfiguration.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

pub fn gap5_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-646",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "content_type_validation".into(),
                expected: serde_json::Value::String("magic_bytes".into()),
            },
            severity: Severity::Medium,
            title: "CWE-646: FunctionApp relying on file extension for content type",
            description: "FunctionApp relying on file extension for content type",
            remediation: Some(
                "Set file.content_type_validation to the secure value matching terrain hardening for CWE-646.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-650",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "method_restrictions".into(),
                expected: serde_json::Value::String("explicit_allow".into()),
            },
            severity: Severity::Medium,
            title: "CWE-650: WebApp trusting HTTP methods without validation",
            description: "WebApp trusting HTTP methods without validation",
            remediation: Some(
                "Set site_config.method_restrictions to the secure value matching terrain hardening for CWE-650.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-651",
            resource_type_patterns: &["api_management"],
            check: PropertyCheck::Equals {
                key: "wsdl_access".into(),
                expected: serde_json::Value::String("restricted".into()),
            },
            severity: Severity::Medium,
            title: "CWE-651: APIManagement exposes WSDL descriptions",
            description: "APIManagement exposes WSDL descriptions",
            remediation: Some(
                "Set policy.wsdl_access to the secure value matching terrain hardening for CWE-651.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-652",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "input_mode".into(),
                expected: serde_json::Value::String("parameterized".into()),
            },
            severity: Severity::High,
            title: "CWE-652: WebApp with XQuery injection vulnerability",
            description: "WebApp with XQuery injection vulnerability",
            remediation: Some(
                "Set xquery.input_mode to the secure value matching terrain hardening for CWE-652.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-653",
            resource_type_patterns: &["virtual_network"],
            check: PropertyCheck::Equals {
                key: "address_space".into(),
                expected: serde_json::Value::String("10.0.0.0/24".into()),
            },
            severity: Severity::Medium,
            title: "CWE-653: VirtualNetwork with poor tenant isolation",
            description: "VirtualNetwork with poor tenant isolation",
            remediation: Some(
                "Set address_space to the secure value matching terrain hardening for CWE-653.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-656",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "auth_mode".into(),
                expected: serde_json::Value::String("explicit_authz".into()),
            },
            severity: Severity::Medium,
            title: "CWE-656: WebApp relying on security through obscurity",
            description: "WebApp relying on security through obscurity",
            remediation: Some(
                "Set site_config.auth_mode to the secure value matching terrain hardening for CWE-656.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-657",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "secure_defaults".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::Medium,
            title: "CWE-657: WebApp violating multiple secure design principles",
            description: "WebApp violating multiple secure design principles",
            remediation: Some(
                "Set site_config.secure_defaults to the secure value matching terrain hardening for CWE-657.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-706",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "verification".into(),
                expected: serde_json::Value::String("strict".into()),
            },
            severity: Severity::Medium,
            title: "CWE-706: FunctionApp using incorrectly resolved DNS",
            description: "FunctionApp using incorrectly resolved DNS",
            remediation: Some(
                "Set dns.verification to the secure value matching terrain hardening for CWE-706.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-720",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "https_only".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::Medium,
            title: "CWE-720: WebApp with insecure communications channel",
            description: "WebApp with insecure communications channel",
            remediation: Some(
                "Set https_only to the secure value matching terrain hardening for CWE-720.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-755",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "error_strategy".into(),
                expected: serde_json::Value::String("log_and_handle".into()),
            },
            severity: Severity::Medium,
            title: "CWE-755: FunctionApp with poor exceptional condition handling",
            description: "FunctionApp with poor exceptional condition handling",
            remediation: Some(
                "Set runtime.error_strategy to the secure value matching terrain hardening for CWE-755.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-756",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "custom_errors".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::Medium,
            title: "CWE-756: WebApp without custom error pages",
            description: "WebApp without custom error pages",
            remediation: Some(
                "Set site_config.custom_errors to the secure value matching terrain hardening for CWE-756.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-759",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "hash_salt".into(),
                expected: serde_json::Value::String("per_user".into()),
            },
            severity: Severity::Medium,
            title: "CWE-759: FunctionApp with unsalted password hashing",
            description: "FunctionApp with unsalted password hashing",
            remediation: Some(
                "Set crypto.hash_salt to the secure value matching terrain hardening for CWE-759.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-760",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "salt_strategy".into(),
                expected: serde_json::Value::String("random".into()),
            },
            severity: Severity::Medium,
            title: "CWE-760: FunctionApp with static predictable hash salt",
            description: "FunctionApp with static predictable hash salt",
            remediation: Some(
                "Set crypto.salt_strategy to the secure value matching terrain hardening for CWE-760.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-776",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "xml_entity_expansion".into(),
                expected: serde_json::Value::String("restricted".into()),
            },
            severity: Severity::Medium,
            title: "CWE-776: WebApp XML parser allows recursive entity expansion",
            description: "WebApp XML parser allows recursive entity expansion",
            remediation: Some(
                "Set site_config.xml_entity_expansion to the secure value matching terrain hardening for CWE-776.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-780",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "rsa_padding".into(),
                expected: serde_json::Value::String("oaep".into()),
            },
            severity: Severity::Medium,
            title: "CWE-780: FunctionApp using RSA PKCS#1 v1.5 padding",
            description: "FunctionApp using RSA PKCS#1 v1.5 padding",
            remediation: Some(
                "Set crypto.rsa_padding to the secure value matching terrain hardening for CWE-780.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-784",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "signing_enabled".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::Medium,
            title: "CWE-784: WebApp with unsigned session cookies",
            description: "WebApp with unsigned session cookies",
            remediation: Some(
                "Set cookie.signing_enabled to the secure value matching terrain hardening for CWE-784.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-789",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "memory_limit_mb".into(),
                expected: serde_json::json!(256),
            },
            severity: Severity::Medium,
            title: "CWE-789: FunctionApp without memory allocation limits",
            description: "FunctionApp without memory allocation limits",
            remediation: Some(
                "Set runtime.memory_limit_mb to the secure value matching terrain hardening for CWE-789.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-807",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "trust_boundary".into(),
                expected: serde_json::Value::String("server_verified".into()),
            },
            severity: Severity::Medium,
            title: "CWE-807: FunctionApp using untrusted inputs for security decisions",
            description: "FunctionApp using untrusted inputs for security decisions",
            remediation: Some(
                "Set auth.trust_boundary to the secure value matching terrain hardening for CWE-807.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-818",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "min_tls_version".into(),
                expected: serde_json::Value::String("1.2".into()),
            },
            severity: Severity::High,
            title: "CWE-818: WebApp with weak TLS configuration",
            description: "WebApp with weak TLS configuration",
            remediation: Some(
                "Set min_tls_version to the secure value matching terrain hardening for CWE-818.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-830",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "content_security_policy".into(),
                expected: serde_json::Value::String("strict_self".into()),
            },
            severity: Severity::Medium,
            title: "CWE-830: WebApp loading scripts from untrusted CDN",
            description: "WebApp loading scripts from untrusted CDN",
            remediation: Some(
                "Set site_config.content_security_policy to the secure value matching terrain hardening for CWE-830.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-840",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "server_side_validation".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::High,
            title: "CWE-840: WebApp with business logic bypass flaws",
            description: "WebApp with business logic bypass flaws",
            remediation: Some(
                "Set app.server_side_validation to the secure value matching terrain hardening for CWE-840.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-841",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "step_enforcement".into(),
                expected: serde_json::Value::String("sequential".into()),
            },
            severity: Severity::Medium,
            title: "CWE-841: FunctionApp with skippable workflow steps",
            description: "FunctionApp with skippable workflow steps",
            remediation: Some(
                "Set workflow.step_enforcement to the secure value matching terrain hardening for CWE-841.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-913",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "resource_binding".into(),
                expected: serde_json::Value::String("static".into()),
            },
            severity: Severity::Critical,
            title: "CWE-913: FunctionApp resolves user-controlled resource IDs",
            description: "FunctionApp resolves user-controlled resource IDs",
            remediation: Some(
                "Set function.resource_binding to the secure value matching terrain hardening for CWE-913.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-916",
            resource_type_patterns: &["key_vault"],
            check: PropertyCheck::Equals {
                key: "hash_algorithm".into(),
                expected: serde_json::Value::String("sha256".into()),
            },
            severity: Severity::High,
            title: "CWE-916: KeyVault using weak hash for stored secrets",
            description: "KeyVault using weak hash for stored secrets",
            remediation: Some(
                "Set secret.hash_algorithm to the secure value matching terrain hardening for CWE-916.",
            ),
        },
    ]
}
