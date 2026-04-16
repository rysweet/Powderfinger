//! Scanner rules (gap block 3) — auto-generated from terrain catalog.
//!
//! Closes the terrain ↔ scanner CWE coverage gap so every deployable
//! weakness also has a detection rule. Each rule mirrors the secure
//! value of the matching terrain misconfiguration.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

pub fn gap3_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-325",
            resource_type_patterns: &["storage_account"],
            check: PropertyCheck::Equals {
                key: "integrity_check".into(),
                expected: serde_json::Value::String("enabled".into()),
            },
            severity: Severity::Medium,
            title: "CWE-325: StorageAccount without data integrity verification",
            description: "StorageAccount without data integrity verification",
            remediation: Some(
                "Set blob.integrity_check to the secure value matching terrain hardening for CWE-325.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-328",
            resource_type_patterns: &["storage_account"],
            check: PropertyCheck::Equals {
                key: "min_tls_version".into(),
                expected: serde_json::Value::String("TLS1_2".into()),
            },
            severity: Severity::High,
            title: "CWE-328: StorageAccount using weak hash algorithm",
            description: "StorageAccount using weak hash algorithm",
            remediation: Some(
                "Set min_tls_version to the secure value matching terrain hardening for CWE-328.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-329",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "iv_generation".into(),
                expected: serde_json::Value::String("random".into()),
            },
            severity: Severity::Medium,
            title: "CWE-329: FunctionApp with predictable initialization vector",
            description: "FunctionApp with predictable initialization vector",
            remediation: Some(
                "Set crypto.iv_generation to the secure value matching terrain hardening for CWE-329.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-335",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "seed_source".into(),
                expected: serde_json::Value::String("csprng".into()),
            },
            severity: Severity::Medium,
            title: "CWE-335: FunctionApp with incorrectly seeded PRNG",
            description: "FunctionApp with incorrectly seeded PRNG",
            remediation: Some(
                "Set crypto.seed_source to the secure value matching terrain hardening for CWE-335.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-336",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "seed_isolation".into(),
                expected: serde_json::Value::String("per_instance".into()),
            },
            severity: Severity::Medium,
            title: "CWE-336: FunctionApp sharing PRNG seed across instances",
            description: "FunctionApp sharing PRNG seed across instances",
            remediation: Some(
                "Set crypto.seed_isolation to the secure value matching terrain hardening for CWE-336.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-337",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "seed_source".into(),
                expected: serde_json::Value::String("secure_random".into()),
            },
            severity: Severity::Medium,
            title: "CWE-337: WebApp with time-based predictable PRNG seed",
            description: "WebApp with time-based predictable PRNG seed",
            remediation: Some(
                "Set session.seed_source to the secure value matching terrain hardening for CWE-337.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-338",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "random_source".into(),
                expected: serde_json::Value::String("crypto_random".into()),
            },
            severity: Severity::Medium,
            title: "CWE-338: FunctionApp using Math.random() for security",
            description: "FunctionApp using Math.random() for security",
            remediation: Some(
                "Set crypto.random_source to the secure value matching terrain hardening for CWE-338.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-339",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "key_bits".into(),
                expected: serde_json::json!(256),
            },
            severity: Severity::Medium,
            title: "CWE-339: WebApp with small key space for token generation",
            description: "WebApp with small key space for token generation",
            remediation: Some(
                "Set token.key_bits to the secure value matching terrain hardening for CWE-339.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-340",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "generation".into(),
                expected: serde_json::Value::String("random".into()),
            },
            severity: Severity::Medium,
            title: "CWE-340: FunctionApp generating sequential predictable tokens",
            description: "FunctionApp generating sequential predictable tokens",
            remediation: Some(
                "Set token.generation to the secure value matching terrain hardening for CWE-340.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-347",
            resource_type_patterns: &["api_management"],
            check: PropertyCheck::Equals {
                key: "verify_signature".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::Medium,
            title: "CWE-347: ApiManagement without signature verification",
            description: "ApiManagement without signature verification",
            remediation: Some(
                "Set policy.verify_signature to the secure value matching terrain hardening for CWE-347.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-353",
            resource_type_patterns: &["storage_account"],
            check: PropertyCheck::Equals {
                key: "checksum_mode".into(),
                expected: serde_json::Value::String("md5_or_crc".into()),
            },
            severity: Severity::Medium,
            title: "CWE-353: StorageAccount without integrity checksums",
            description: "StorageAccount without integrity checksums",
            remediation: Some(
                "Set blob.checksum_mode to the secure value matching terrain hardening for CWE-353.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-377",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "temp_directory".into(),
                expected: serde_json::Value::String("/local/tmp".into()),
            },
            severity: Severity::Medium,
            title: "CWE-377: FunctionApp writes temp files to shared storage",
            description: "FunctionApp writes temp files to shared storage",
            remediation: Some(
                "Set site_config.temp_directory to the secure value matching terrain hardening for CWE-377.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-391",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "error_handling".into(),
                expected: serde_json::Value::String("structured".into()),
            },
            severity: Severity::Medium,
            title: "CWE-391: WebApp with unchecked error conditions",
            description: "WebApp with unchecked error conditions",
            remediation: Some(
                "Set site_config.error_handling to the secure value matching terrain hardening for CWE-391.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-395",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "null_handling".into(),
                expected: serde_json::Value::String("null_guard".into()),
            },
            severity: Severity::Medium,
            title: "CWE-395: FunctionApp catching NullPointerException improperly",
            description: "FunctionApp catching NullPointerException improperly",
            remediation: Some(
                "Set runtime.null_handling to the secure value matching terrain hardening for CWE-395.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-396",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "catch_granularity".into(),
                expected: serde_json::Value::String("specific".into()),
            },
            severity: Severity::Medium,
            title: "CWE-396: WebApp catching all generic exceptions",
            description: "WebApp catching all generic exceptions",
            remediation: Some(
                "Set error.catch_granularity to the secure value matching terrain hardening for CWE-396.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-397",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "throws_mode".into(),
                expected: serde_json::Value::String("specific".into()),
            },
            severity: Severity::Medium,
            title: "CWE-397: FunctionApp declaring generic throws",
            description: "FunctionApp declaring generic throws",
            remediation: Some(
                "Set runtime.throws_mode to the secure value matching terrain hardening for CWE-397.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-402",
            resource_type_patterns: &["api_management"],
            check: PropertyCheck::Equals {
                key: "data_masking".into(),
                expected: serde_json::Value::String("enabled".into()),
            },
            severity: Severity::Medium,
            title: "CWE-402: APIManagement transmits private data unmasked",
            description: "APIManagement transmits private data unmasked",
            remediation: Some(
                "Set policy.data_masking to the secure value matching terrain hardening for CWE-402.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-425",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "force_browse_check".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::Medium,
            title: "CWE-425: WebApp with direct request to restricted URL",
            description: "WebApp with direct request to restricted URL",
            remediation: Some(
                "Set authorization.force_browse_check to the secure value matching terrain hardening for CWE-425.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-426",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "module_path".into(),
                expected: serde_json::Value::String("system_only".into()),
            },
            severity: Severity::Medium,
            title: "CWE-426: FunctionApp with untrusted module search path",
            description: "FunctionApp with untrusted module search path",
            remediation: Some(
                "Set runtime.module_path to the secure value matching terrain hardening for CWE-426.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-430",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "handler_type".into(),
                expected: serde_json::Value::String("validated".into()),
            },
            severity: Severity::Medium,
            title: "CWE-430: FunctionApp with incorrect handler binding",
            description: "FunctionApp with incorrect handler binding",
            remediation: Some(
                "Set function.handler_type to the secure value matching terrain hardening for CWE-430.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-451",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "security_headers".into(),
                expected: serde_json::Value::String("strict".into()),
            },
            severity: Severity::Medium,
            title: "CWE-451: WebApp with misleading security UI elements",
            description: "WebApp with misleading security UI elements",
            remediation: Some(
                "Set site_config.security_headers to the secure value matching terrain hardening for CWE-451.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-470",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "DYNAMIC_LOADING".into(),
                expected: serde_json::Value::Bool(false),
            },
            severity: Severity::Medium,
            title: "CWE-470: FunctionApp using externally-controlled classes",
            description: "FunctionApp using externally-controlled classes",
            remediation: Some(
                "Set app_settings.DYNAMIC_LOADING to the secure value matching terrain hardening for CWE-470.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-471",
            resource_type_patterns: &["function_app"],
            check: PropertyCheck::Equals {
                key: "immutability".into(),
                expected: serde_json::Value::String("immutable".into()),
            },
            severity: Severity::Medium,
            title: "CWE-471: FunctionApp with mutable assumed-immutable config",
            description: "FunctionApp with mutable assumed-immutable config",
            remediation: Some(
                "Set config.immutability to the secure value matching terrain hardening for CWE-471.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-472",
            resource_type_patterns: &["web_app"],
            check: PropertyCheck::Equals {
                key: "hidden_field_validation".into(),
                expected: serde_json::Value::String("server_side".into()),
            },
            severity: Severity::Medium,
            title: "CWE-472: WebApp with hidden field tampering",
            description: "WebApp with hidden field tampering",
            remediation: Some(
                "Set request.hidden_field_validation to the secure value matching terrain hardening for CWE-472.",
            ),
        },
    ]
}
