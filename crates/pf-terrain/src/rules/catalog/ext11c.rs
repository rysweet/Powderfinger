use pf_types::resource::AzureResourceType::{
    self, ApiManagement, FunctionApp, KeyVault, LogAnalytics, StorageAccount, WebApp,
};
use serde_json::{Value, json};

use super::super::{TerrainRule, mc, res, rg};

/// Helper: build a single-resource terrain rule.
#[allow(clippy::too_many_arguments)]
fn rule(
    cwe: &str,
    desc: &str,
    rt: AzureResourceType,
    name: &str,
    mn: &str,
    md: &str,
    setting: &str,
    vuln: Value,
    secure: Value,
    misconfig: &str,
) -> TerrainRule {
    let dep = format!("rg-{}", &cwe[4..]);
    TerrainRule {
        cwe_id: cwe.into(),
        description: desc.into(),
        resources: vec![
            rg(cwe),
            res(
                rt,
                name,
                &[&dep],
                vec![],
                vec![mc(mn, md, setting, vuln, secure, cwe)],
            ),
        ],
        misconfig_descriptions: vec![misconfig.into()],
    }
}

pub(crate) fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    match cwe_id {
        // A07: Authentication Failures
        "CWE-255" => Some(cwe_255()),
        "CWE-288" => Some(cwe_288()),
        "CWE-300" => Some(cwe_300()),
        "CWE-302" => Some(cwe_302()),
        "CWE-304" => Some(cwe_304()),
        "CWE-940" => Some(cwe_940()),
        "CWE-1216" => Some(cwe_1216()),
        // A08: Integrity Failures
        "CWE-353" => Some(cwe_353()),
        "CWE-426" => Some(cwe_426()),
        "CWE-784" => Some(cwe_784()),
        "CWE-830" => Some(cwe_830()),
        // A09: Logging Failures
        "CWE-223" => Some(cwe_223()),
        // A10: Exceptional Conditions
        "CWE-248" => Some(cwe_248()),
        "CWE-252" => Some(cwe_252()),
        "CWE-391" => Some(cwe_391()),
        "CWE-395" => Some(cwe_395()),
        "CWE-396" => Some(cwe_396()),
        "CWE-397" => Some(cwe_397()),
        "CWE-754" => Some(cwe_754()),
        "CWE-755" => Some(cwe_755()),
        "CWE-756" => Some(cwe_756()),
        "CWE-789" => Some(cwe_789()),
        _ => None,
    }
}

// === A07: Authentication Failures ===
fn cwe_255() -> TerrainRule {
    rule(
        "CWE-255",
        "KeyVault with weak credential management",
        KeyVault,
        "kv-cwe255",
        "weak_cred_mgmt",
        "No credential rotation or lifecycle policy",
        "secret.rotation_policy",
        json!("none"),
        json!("90_days"),
        "KeyVault has no credential rotation policy",
    )
}
fn cwe_288() -> TerrainRule {
    rule(
        "CWE-288",
        "WebApp with alternate authentication bypass",
        WebApp,
        "app-cwe288",
        "alt_auth_bypass",
        "Alternate path bypasses primary authentication",
        "auth.alternate_paths",
        json!("enabled"),
        json!("disabled"),
        "WebApp has alternate auth bypass path",
    )
}
fn cwe_300() -> TerrainRule {
    rule(
        "CWE-300",
        "APIManagement with unprotected channel access",
        ApiManagement,
        "apim-cwe300",
        "channel_intercept",
        "Channel accessible by non-endpoint actors",
        "policy.mutual_tls",
        json!("disabled"),
        json!("required"),
        "APIManagement channel accessible to non-endpoints",
    )
}
fn cwe_302() -> TerrainRule {
    rule(
        "CWE-302",
        "WebApp with header-based auth bypass",
        WebApp,
        "app-cwe302",
        "immutable_data_bypass",
        "Auth relies on assumed-immutable client data",
        "auth.header_validation",
        json!("trusted"),
        json!("verified"),
        "WebApp trusts assumed-immutable headers for auth",
    )
}
fn cwe_304() -> TerrainRule {
    rule(
        "CWE-304",
        "WebApp with incomplete multi-factor authentication",
        WebApp,
        "app-cwe304",
        "incomplete_mfa",
        "MFA step can be skipped or bypassed",
        "auth.mfa_mode",
        json!("optional"),
        json!("required"),
        "WebApp has bypassable MFA step",
    )
}
fn cwe_940() -> TerrainRule {
    rule(
        "CWE-940",
        "FunctionApp without source verification",
        FunctionApp,
        "func-cwe940",
        "no_source_verify",
        "Function does not verify communication source",
        "auth.source_validation",
        json!("none"),
        json!("ip_and_cert"),
        "FunctionApp accepts requests without source verification",
    )
}
fn cwe_1216() -> TerrainRule {
    rule(
        "CWE-1216",
        "WebApp without proper account lockout",
        WebApp,
        "app-cwe1216",
        "no_lockout",
        "No account lockout after failed attempts",
        "auth.lockout_threshold",
        json!(0),
        json!(5),
        "WebApp has no account lockout mechanism",
    )
}

// === A08: Integrity Failures ===
fn cwe_353() -> TerrainRule {
    rule(
        "CWE-353",
        "StorageAccount without integrity checksums",
        StorageAccount,
        "st-cwe353",
        "no_checksum",
        "No integrity verification for stored data",
        "blob.checksum_mode",
        json!("none"),
        json!("md5_or_crc"),
        "StorageAccount lacks data integrity checks",
    )
}
fn cwe_426() -> TerrainRule {
    rule(
        "CWE-426",
        "FunctionApp with untrusted module search path",
        FunctionApp,
        "func-cwe426",
        "untrusted_path",
        "Module search path includes untrusted directories",
        "runtime.module_path",
        json!("user_writable"),
        json!("system_only"),
        "FunctionApp loads modules from untrusted path",
    )
}
fn cwe_784() -> TerrainRule {
    rule(
        "CWE-784",
        "WebApp with unsigned session cookies",
        WebApp,
        "app-cwe784",
        "unsigned_cookies",
        "Cookies lack HMAC signature for integrity",
        "cookie.signing_enabled",
        json!(false),
        json!(true),
        "WebApp uses unsigned cookies for session state",
    )
}
fn cwe_830() -> TerrainRule {
    rule(
        "CWE-830",
        "WebApp loading scripts from untrusted CDN",
        WebApp,
        "app-cwe830",
        "untrusted_cdn",
        "Web functionality loaded from untrusted sources",
        "site_config.content_security_policy",
        json!("none"),
        json!("strict_self"),
        "WebApp includes scripts from untrusted CDN",
    )
}

// === A09: Logging Failures ===
fn cwe_223() -> TerrainRule {
    rule(
        "CWE-223",
        "LogAnalytics with incomplete security logging",
        LogAnalytics,
        "log-cwe223",
        "incomplete_logging",
        "Security-relevant events omitted from logs",
        "log.security_events",
        json!("partial"),
        json!("comprehensive"),
        "LogAnalytics omits security-relevant information from logs",
    )
}

// === A10: Exceptional Conditions ===
fn cwe_248() -> TerrainRule {
    rule(
        "CWE-248",
        "FunctionApp without exception handling",
        FunctionApp,
        "func-cwe248",
        "uncaught_exception",
        "No top-level exception handler configured",
        "runtime.exception_handling",
        json!("none"),
        json!("global_handler"),
        "FunctionApp has no global exception handler",
    )
}
fn cwe_252() -> TerrainRule {
    rule(
        "CWE-252",
        "FunctionApp ignoring return values",
        FunctionApp,
        "func-cwe252",
        "unchecked_return",
        "Critical return values not checked",
        "runtime.return_validation",
        json!(false),
        json!(true),
        "FunctionApp ignores critical return values",
    )
}
fn cwe_391() -> TerrainRule {
    rule(
        "CWE-391",
        "WebApp with unchecked error conditions",
        WebApp,
        "app-cwe391",
        "unchecked_error",
        "Error conditions not checked or handled",
        "site_config.error_handling",
        json!("none"),
        json!("structured"),
        "WebApp does not check error conditions",
    )
}
fn cwe_395() -> TerrainRule {
    rule(
        "CWE-395",
        "FunctionApp catching NullPointerException improperly",
        FunctionApp,
        "func-cwe395",
        "npe_catch",
        "Catches NullPointerException instead of null-checking",
        "runtime.null_handling",
        json!("catch_npe"),
        json!("null_guard"),
        "FunctionApp uses improper null exception handling",
    )
}
fn cwe_396() -> TerrainRule {
    rule(
        "CWE-396",
        "WebApp catching all generic exceptions",
        WebApp,
        "app-cwe396",
        "generic_catch",
        "Catches generic Exception hiding specific errors",
        "error.catch_granularity",
        json!("catch_all"),
        json!("specific"),
        "WebApp catches generic Exception class",
    )
}
fn cwe_397() -> TerrainRule {
    rule(
        "CWE-397",
        "FunctionApp declaring generic throws",
        FunctionApp,
        "func-cwe397",
        "generic_throws",
        "Function declares throws Exception instead of specific types",
        "runtime.throws_mode",
        json!("generic"),
        json!("specific"),
        "FunctionApp uses generic throws declaration",
    )
}
fn cwe_754() -> TerrainRule {
    rule(
        "CWE-754",
        "WebApp without edge-case condition handling",
        WebApp,
        "app-cwe754",
        "no_unusual_check",
        "No handling for unusual or exceptional conditions",
        "site_config.boundary_checks",
        json!("none"),
        json!("comprehensive"),
        "WebApp does not handle unusual conditions",
    )
}
fn cwe_755() -> TerrainRule {
    rule(
        "CWE-755",
        "FunctionApp with poor exceptional condition handling",
        FunctionApp,
        "func-cwe755",
        "poor_error_handling",
        "Exceptional conditions silently ignored",
        "runtime.error_strategy",
        json!("ignore"),
        json!("log_and_handle"),
        "FunctionApp silently ignores exceptional conditions",
    )
}
fn cwe_756() -> TerrainRule {
    rule(
        "CWE-756",
        "WebApp without custom error pages",
        WebApp,
        "app-cwe756",
        "no_custom_error_page",
        "Default error pages expose server details",
        "site_config.custom_errors",
        json!(false),
        json!(true),
        "WebApp uses default error pages leaking info",
    )
}
fn cwe_789() -> TerrainRule {
    rule(
        "CWE-789",
        "FunctionApp without memory allocation limits",
        FunctionApp,
        "func-cwe789",
        "excessive_alloc",
        "No limit on memory allocation size",
        "runtime.memory_limit_mb",
        json!("unlimited"),
        json!(256),
        "FunctionApp has no memory allocation limits",
    )
}
