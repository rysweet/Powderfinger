use pf_types::resource::AzureResourceType::{
    self, ApiManagement, FunctionApp, KeyVault, StorageAccount, WebApp,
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
        // A03: Supply Chain Failures (CWE-426, CWE-830 in ext11)
        "CWE-1035" => Some(cwe_1035()),
        "CWE-1104" => Some(cwe_1104()),
        // A04: Cryptographic Failures
        "CWE-296" => Some(cwe_296()),
        "CWE-310" => Some(cwe_310()),
        "CWE-322" => Some(cwe_322()),
        "CWE-323" => Some(cwe_323()),
        "CWE-324" => Some(cwe_324()),
        "CWE-325" => Some(cwe_325()),
        "CWE-329" => Some(cwe_329()),
        "CWE-331" => Some(cwe_331()),
        "CWE-335" => Some(cwe_335()),
        "CWE-336" => Some(cwe_336()),
        "CWE-337" => Some(cwe_337()),
        "CWE-338" => Some(cwe_338()),
        "CWE-339" => Some(cwe_339()),
        "CWE-340" => Some(cwe_340()),
        "CWE-720" => Some(cwe_720()),
        "CWE-759" => Some(cwe_759()),
        "CWE-760" => Some(cwe_760()),
        "CWE-780" => Some(cwe_780()),
        "CWE-818" => Some(cwe_818()),
        _ => None,
    }
}

// --- A03: Supply Chain Failures (CWE-426, CWE-830 covered in ext11) ---

fn cwe_1035() -> TerrainRule {
    rule(
        "CWE-1035",
        "WebApp with known vulnerable components",
        WebApp,
        "app-cwe1035",
        "known_vuln_components",
        "Uses components with known vulnerabilities",
        "linux_fx_version",
        json!("NODE|12"),
        json!("NODE|20"),
        "WebApp deploys known vulnerable component versions",
    )
}
fn cwe_1104() -> TerrainRule {
    rule(
        "CWE-1104",
        "FunctionApp with outdated unmaintained runtime",
        FunctionApp,
        "func-cwe1104",
        "outdated_runtime",
        "Uses unmaintained runtime version",
        "runtime_version",
        json!("~1"),
        json!("~4"),
        "FunctionApp runs on unmaintained third-party runtime",
    )
}

// --- A04: Cryptographic Failures ---

fn cwe_296() -> TerrainRule {
    rule(
        "CWE-296",
        "WebApp with self-signed certificate",
        WebApp,
        "app-cwe296",
        "self_signed_cert",
        "Uses self-signed certificate bypassing chain of trust",
        "client_certificate_mode",
        json!("Optional"),
        json!("Required"),
        "WebApp uses self-signed cert without chain of trust",
    )
}
fn cwe_310() -> TerrainRule {
    rule(
        "CWE-310",
        "StorageAccount with weak cryptographic config",
        StorageAccount,
        "st-cwe310",
        "weak_crypto",
        "Weak cryptographic configuration",
        "min_tls_version",
        json!("TLS1_0"),
        json!("TLS1_2"),
        "StorageAccount uses weak crypto configuration",
    )
}
fn cwe_322() -> TerrainRule {
    rule(
        "CWE-322",
        "APIManagement without mutual TLS",
        ApiManagement,
        "apim-cwe322",
        "no_mutual_tls",
        "API gateway lacks mutual TLS authentication",
        "client_certificate_enabled",
        json!(false),
        json!(true),
        "APIManagement allows key exchange without entity authentication",
    )
}
fn cwe_323() -> TerrainRule {
    rule(
        "CWE-323",
        "FunctionApp with encryption nonce reuse",
        FunctionApp,
        "func-cwe323",
        "nonce_reuse",
        "Encryption nonce reused across operations",
        "crypto.nonce_policy",
        json!("static"),
        json!("unique_per_op"),
        "FunctionApp reuses nonce in encryption operations",
    )
}
fn cwe_324() -> TerrainRule {
    rule(
        "CWE-324",
        "KeyVault with expired keys still in use",
        KeyVault,
        "kv-cwe324",
        "expired_key",
        "Key used past expiration date",
        "key.expiration_check",
        json!(false),
        json!(true),
        "KeyVault serves keys past their expiration date",
    )
}
fn cwe_325() -> TerrainRule {
    rule(
        "CWE-325",
        "StorageAccount without data integrity verification",
        StorageAccount,
        "st-cwe325",
        "no_integrity_check",
        "Missing data integrity verification",
        "blob.integrity_check",
        json!("disabled"),
        json!("enabled"),
        "StorageAccount skips required cryptographic integrity check",
    )
}
fn cwe_329() -> TerrainRule {
    rule(
        "CWE-329",
        "FunctionApp with predictable initialization vector",
        FunctionApp,
        "func-cwe329",
        "predictable_iv",
        "Uses predictable initialization vector",
        "crypto.iv_generation",
        json!("sequential"),
        json!("random"),
        "FunctionApp uses predictable IV for encryption",
    )
}
fn cwe_331() -> TerrainRule {
    rule(
        "CWE-331",
        "WebApp with weak session token entropy",
        WebApp,
        "app-cwe331",
        "weak_session_tokens",
        "Session tokens with insufficient entropy",
        "session.token_entropy_bits",
        json!(32),
        json!(128),
        "WebApp generates session tokens with insufficient entropy",
    )
}
fn cwe_335() -> TerrainRule {
    rule(
        "CWE-335",
        "FunctionApp with incorrectly seeded PRNG",
        FunctionApp,
        "func-cwe335",
        "bad_prng_seed",
        "PRNG seeded from insecure source",
        "crypto.seed_source",
        json!("timestamp"),
        json!("csprng"),
        "FunctionApp uses incorrect seed source for PRNG",
    )
}
fn cwe_336() -> TerrainRule {
    rule(
        "CWE-336",
        "FunctionApp sharing PRNG seed across instances",
        FunctionApp,
        "func-cwe336",
        "shared_seed",
        "Multiple instances share same PRNG seed",
        "crypto.seed_isolation",
        json!("shared"),
        json!("per_instance"),
        "FunctionApp instances share same PRNG seed",
    )
}
fn cwe_337() -> TerrainRule {
    rule(
        "CWE-337",
        "WebApp with time-based predictable PRNG seed",
        WebApp,
        "app-cwe337",
        "time_based_seed",
        "PRNG seeded with predictable time value",
        "session.seed_source",
        json!("time"),
        json!("secure_random"),
        "WebApp seeds PRNG with predictable time-based value",
    )
}
fn cwe_338() -> TerrainRule {
    rule(
        "CWE-338",
        "FunctionApp using Math.random() for security",
        FunctionApp,
        "func-cwe338",
        "weak_prng",
        "Uses weak PRNG for security operations",
        "crypto.random_source",
        json!("math_random"),
        json!("crypto_random"),
        "FunctionApp uses Math.random() for security-sensitive operations",
    )
}
fn cwe_339() -> TerrainRule {
    rule(
        "CWE-339",
        "WebApp with small key space for token generation",
        WebApp,
        "app-cwe339",
        "small_key_space",
        "Token generation uses small key space",
        "token.key_bits",
        json!(16),
        json!(256),
        "WebApp token generation uses insufficient key space",
    )
}
fn cwe_340() -> TerrainRule {
    rule(
        "CWE-340",
        "FunctionApp generating sequential predictable tokens",
        FunctionApp,
        "func-cwe340",
        "sequential_tokens",
        "Generates sequential predictable tokens",
        "token.generation",
        json!("sequential"),
        json!("random"),
        "FunctionApp generates predictable sequential tokens",
    )
}
fn cwe_720() -> TerrainRule {
    rule(
        "CWE-720",
        "WebApp with insecure communications channel",
        WebApp,
        "app-cwe720",
        "insecure_comms",
        "Communications over insecure channel",
        "https_only",
        json!(false),
        json!(true),
        "WebApp allows communication over insecure channel",
    )
}
fn cwe_759() -> TerrainRule {
    rule(
        "CWE-759",
        "FunctionApp with unsalted password hashing",
        FunctionApp,
        "func-cwe759",
        "unsalted_hash",
        "Password hashing without salt",
        "crypto.hash_salt",
        json!("none"),
        json!("per_user"),
        "FunctionApp hashes passwords without salt",
    )
}
fn cwe_760() -> TerrainRule {
    rule(
        "CWE-760",
        "FunctionApp with static predictable hash salt",
        FunctionApp,
        "func-cwe760",
        "static_salt",
        "Password hashing with static predictable salt",
        "crypto.salt_strategy",
        json!("static"),
        json!("random"),
        "FunctionApp uses static predictable salt for hashing",
    )
}
fn cwe_780() -> TerrainRule {
    rule(
        "CWE-780",
        "FunctionApp using RSA PKCS#1 v1.5 padding",
        FunctionApp,
        "func-cwe780",
        "pkcs1_padding",
        "Uses RSA PKCS#1 v1.5 instead of OAEP",
        "crypto.rsa_padding",
        json!("pkcs1v15"),
        json!("oaep"),
        "FunctionApp uses RSA without OAEP padding",
    )
}
fn cwe_818() -> TerrainRule {
    rule(
        "CWE-818",
        "WebApp with weak TLS configuration",
        WebApp,
        "app-cwe818",
        "weak_tls",
        "Allows outdated TLS versions",
        "min_tls_version",
        json!("1.0"),
        json!("1.2"),
        "WebApp allows insufficient transport layer security",
    )
}
