//! Scanner rules (gap block 6) — auto-generated from terrain catalog.
//!
//! Closes the terrain ↔ scanner CWE coverage gap so every deployable
//! weakness also has a detection rule. Each rule mirrors the secure
//! value of the matching terrain misconfiguration.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

pub fn gap6_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-917",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "input_mode".into(),
                expected: serde_json::Value::String("sandboxed".into()),
            },
            severity: Severity::High,
            title: "CWE-917: WebApp with server-side template injection",
            description: "WebApp with server-side template injection",
            remediation: Some(
                "Set template.input_mode to the secure value matching terrain hardening for CWE-917.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-927",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "auth_mode".into(),
                expected: serde_json::Value::String("mutual_tls".into()),
            },
            severity: Severity::Medium,
            title: "CWE-927: WebApp with implicit inter-component trust",
            description: "WebApp with implicit inter-component trust",
            remediation: Some(
                "Set service.auth_mode to the secure value matching terrain hardening for CWE-927.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-940",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "source_validation".into(),
                expected: serde_json::Value::String("ip_and_cert".into()),
            },
            severity: Severity::Critical,
            title: "CWE-940: FunctionApp without source verification",
            description: "FunctionApp without source verification",
            remediation: Some(
                "Set auth.source_validation to the secure value matching terrain hardening for CWE-940.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-943",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "sanitize_input".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::Critical,
            title: "CWE-943: WebApp with NoSQL injection vulnerability",
            description: "WebApp with NoSQL injection vulnerability",
            remediation: Some(
                "Set nosql.sanitize_input to the secure value matching terrain hardening for CWE-943.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-1021",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "security_headers".into(),
                expected: serde_json::json!({"x_frame_options": "DENY", "csp_frame_ancestors": "'self'"}),
            },
            severity: Severity::Medium,
            title: "CWE-1021: WebApp lacks frame protection headers enabling clickjacking",
            description: "WebApp lacks frame protection headers enabling clickjacking",
            remediation: Some(
                "Set security_headers to the secure value matching terrain hardening for CWE-1021.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-1032",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "security_headers".into(),
                expected: serde_json::Value::String("strict".into()),
            },
            severity: Severity::Medium,
            title: "CWE-1032: WebApp missing security headers and hardening",
            description: "WebApp missing security headers and hardening",
            remediation: Some(
                "Set site_config.security_headers to the secure value matching terrain hardening for CWE-1032.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-1035",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "linux_fx_version".into(),
                expected: serde_json::Value::String("NODE|20".into()),
            },
            severity: Severity::Medium,
            title: "CWE-1035: WebApp with known vulnerable components",
            description: "WebApp with known vulnerable components",
            remediation: Some(
                "Set linux_fx_version to the secure value matching terrain hardening for CWE-1035.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-1104",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "runtime_version".into(),
                expected: serde_json::Value::String("~4".into()),
            },
            severity: Severity::Medium,
            title: "CWE-1104: FunctionApp with outdated unmaintained runtime",
            description: "FunctionApp with outdated unmaintained runtime",
            remediation: Some(
                "Set runtime_version to the secure value matching terrain hardening for CWE-1104.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-1173",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "validation_mode".into(),
                expected: serde_json::Value::String("framework".into()),
            },
            severity: Severity::Medium,
            title: "CWE-1173: WebApp not using validation framework",
            description: "WebApp not using validation framework",
            remediation: Some(
                "Set app.validation_mode to the secure value matching terrain hardening for CWE-1173.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-1174",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "request_validation".into(),
                expected: serde_json::Value::String("enabled".into()),
            },
            severity: Severity::Medium,
            title: "CWE-1174: WebApp accepts unvalidated model input",
            description: "WebApp accepts unvalidated model input",
            remediation: Some(
                "Set site_config.request_validation to the secure value matching terrain hardening for CWE-1174.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-1216",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "lockout_threshold".into(),
                expected: serde_json::json!(5),
            },
            severity: Severity::Medium,
            title: "CWE-1216: WebApp without proper account lockout",
            description: "WebApp without proper account lockout",
            remediation: Some(
                "Set auth.lockout_threshold to the secure value matching terrain hardening for CWE-1216.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-1236",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "csv_sanitization".into(),
                expected: serde_json::json!({"sanitize_formulas": true}),
            },
            severity: Severity::Medium,
            title: "CWE-1236: Function App exports CSV data without sanitizing formula elements",
            description: "Function App exports CSV data without sanitizing formula elements",
            remediation: Some(
                "Set csv_sanitization to the secure value matching terrain hardening for CWE-1236.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-1270",
            resource_type_patterns: &["app_registration"],
            check: PropertyCheck::Equals {
                key: "signing_algorithm".into(),
                expected: serde_json::Value::String("RS256".into()),
            },
            severity: Severity::High,
            title: "CWE-1270: AppRegistration generating weak security tokens",
            description: "AppRegistration generating weak security tokens",
            remediation: Some(
                "Set token.signing_algorithm to the secure value matching terrain hardening for CWE-1270.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-1275",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "same_site".into(),
                expected: serde_json::Value::String("strict".into()),
            },
            severity: Severity::Medium,
            title: "CWE-1275: WebApp with sensitive cookie without SameSite",
            description: "WebApp with sensitive cookie without SameSite",
            remediation: Some(
                "Set cookie.same_site to the secure value matching terrain hardening for CWE-1275.",
            ),
        },
    ]
}
