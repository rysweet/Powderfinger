use pf_types::resource::AzureResourceType;
use serde_json::json;

use super::super::{TerrainRule, mc, res, rg};

pub(crate) fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    match cwe_id {
        "CWE-294" => Some(cwe_294()),
        "CWE-330" => Some(cwe_330()),
        "CWE-345" => Some(cwe_345()),
        "CWE-521" => Some(cwe_521()),
        "CWE-539" => Some(cwe_539()),
        "CWE-565" => Some(cwe_565()),
        "CWE-602" => Some(cwe_602()),
        "CWE-620" => Some(cwe_620()),
        "CWE-640" => Some(cwe_640()),
        "CWE-671" => Some(cwe_671()),
        "CWE-706" => Some(cwe_706()),
        "CWE-916" => Some(cwe_916()),
        "CWE-943" => Some(cwe_943()),
        "CWE-1188" => Some(cwe_1188()),
        _ => None,
    }
}

fn cwe_294() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-294".into(),
        description: "AppRegistration with long token lifetime".into(),
        resources: vec![
            rg("CWE-294"),
            res(
                AzureResourceType::AppRegistration,
                "app-reg-cwe294",
                &["rg-294"],
                vec![("token_lifetime_hours", json!(720))],
                vec![mc(
                    "long_token",
                    "Token lifetime too long for replay",
                    "token_lifetime_policy.hours",
                    json!(720),
                    json!(1),
                    "CWE-294",
                )],
            ),
        ],
        misconfig_descriptions: vec!["AppRegistration issues 30-day tokens enabling replay".into()],
    }
}

fn cwe_330() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-330".into(),
        description: "FunctionApp using weak random for tokens".into(),
        resources: vec![
            rg("CWE-330"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe330",
                &["rg-330"],
                vec![("weak_random", json!(true))],
                vec![mc(
                    "weak_prng",
                    "Weak random for security tokens",
                    "app_settings.USE_WEAK_RANDOM",
                    json!(true),
                    json!(false),
                    "CWE-330",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp uses predictable random generation".into()],
    }
}

fn cwe_345() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-345".into(),
        description: "ApiManagement without request signature check".into(),
        resources: vec![
            rg("CWE-345"),
            res(
                AzureResourceType::ApiManagement,
                "apim-cwe345",
                &["rg-345"],
                vec![("signature_validation", json!(false))],
                vec![mc(
                    "no_signature",
                    "No request signature verification",
                    "policy.validate_signature",
                    json!(false),
                    json!(true),
                    "CWE-345",
                )],
            ),
        ],
        misconfig_descriptions: vec!["API Management accepts unsigned requests".into()],
    }
}

fn cwe_521() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-521".into(),
        description: "WebApp with weak password policy".into(),
        resources: vec![
            rg("CWE-521"),
            res(
                AzureResourceType::WebApp,
                "app-cwe521",
                &["rg-521"],
                vec![("min_password_length", json!(4))],
                vec![mc(
                    "weak_password",
                    "Password policy allows weak passwords",
                    "password_policy.min_length",
                    json!(4),
                    json!(12),
                    "CWE-521",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp accepts passwords as short as 4 chars".into()],
    }
}

fn cwe_539() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-539".into(),
        description: "WebApp with persistent cookies containing secrets".into(),
        resources: vec![
            rg("CWE-539"),
            res(
                AzureResourceType::WebApp,
                "app-cwe539",
                &["rg-539"],
                vec![("persistent_cookies", json!(true))],
                vec![mc(
                    "persistent_cookie",
                    "Sensitive data in persistent cookies",
                    "cookie.persistent",
                    json!(true),
                    json!(false),
                    "CWE-539",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp stores sensitive data in persistent cookies".into()],
    }
}

fn cwe_565() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-565".into(),
        description: "WebApp relying on unsigned cookies for auth".into(),
        resources: vec![
            rg("CWE-565"),
            res(
                AzureResourceType::WebApp,
                "app-cwe565",
                &["rg-565"],
                vec![("cookie_signing", json!(false))],
                vec![mc(
                    "unsigned_cookies",
                    "Cookies not cryptographically signed",
                    "cookie.signing",
                    json!(false),
                    json!(true),
                    "CWE-565",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp uses unsigned cookies allowing tampering".into()],
    }
}

fn cwe_602() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-602".into(),
        description: "WebApp enforcing security only client-side".into(),
        resources: vec![
            rg("CWE-602"),
            res(
                AzureResourceType::WebApp,
                "app-cwe602",
                &["rg-602"],
                vec![("server_validation", json!(false))],
                vec![mc(
                    "client_side_only",
                    "Security checks only on client side",
                    "server_validation.enabled",
                    json!(false),
                    json!(true),
                    "CWE-602",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp relies on client-side validation only".into()],
    }
}

fn cwe_620() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-620".into(),
        description: "WebApp password change without current password".into(),
        resources: vec![
            rg("CWE-620"),
            res(
                AzureResourceType::WebApp,
                "app-cwe620",
                &["rg-620"],
                vec![("require_current_password", json!(false))],
                vec![mc(
                    "no_current_pw",
                    "No current password verification",
                    "password_change.require_current",
                    json!(false),
                    json!(true),
                    "CWE-620",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "WebApp allows password changes without current password".into(),
        ],
    }
}

fn cwe_640() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-640".into(),
        description: "WebApp with predictable password reset tokens".into(),
        resources: vec![
            rg("CWE-640"),
            res(
                AzureResourceType::WebApp,
                "app-cwe640",
                &["rg-640"],
                vec![("reset_token_type", json!("sequential"))],
                vec![mc(
                    "predictable_reset",
                    "Password reset tokens predictable",
                    "reset_token.type",
                    json!("sequential"),
                    json!("cryptographic"),
                    "CWE-640",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp generates predictable password reset tokens".into()],
    }
}

fn cwe_671() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-671".into(),
        description: "WebApp lacks admin security configuration".into(),
        resources: vec![
            rg("CWE-671"),
            res(
                AzureResourceType::WebApp,
                "app-cwe671",
                &["rg-671"],
                vec![("admin_config_locked", json!(true))],
                vec![mc(
                    "locked_config",
                    "Security settings cannot be modified",
                    "admin.security_config_locked",
                    json!(true),
                    json!(false),
                    "CWE-671",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp security settings locked from admin".into()],
    }
}

fn cwe_706() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-706".into(),
        description: "FunctionApp using incorrectly resolved DNS".into(),
        resources: vec![
            rg("CWE-706"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe706",
                &["rg-706"],
                vec![("custom_dns", json!("unverified"))],
                vec![mc(
                    "bad_dns",
                    "DNS resolution not verified",
                    "dns.verification",
                    json!("none"),
                    json!("strict"),
                    "CWE-706",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp resolves names without DNS verification".into()],
    }
}

fn cwe_916() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-916".into(),
        description: "KeyVault using weak hash for stored secrets".into(),
        resources: vec![
            rg("CWE-916"),
            res(
                AzureResourceType::KeyVault,
                "kv-cwe916",
                &["rg-916"],
                vec![("hash_algorithm", json!("md5"))],
                vec![mc(
                    "weak_hash",
                    "Weak hash for password storage",
                    "secret.hash_algorithm",
                    json!("md5"),
                    json!("sha256"),
                    "CWE-916",
                )],
            ),
        ],
        misconfig_descriptions: vec!["KeyVault uses weak MD5 hash for passwords".into()],
    }
}

fn cwe_943() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-943".into(),
        description: "WebApp with NoSQL injection vulnerability".into(),
        resources: vec![
            rg("CWE-943"),
            res(
                AzureResourceType::WebApp,
                "app-cwe943",
                &["rg-943"],
                vec![("nosql_sanitization", json!(false))],
                vec![mc(
                    "nosql_injection",
                    "NoSQL queries accept unsanitized input",
                    "nosql.sanitize_input",
                    json!(false),
                    json!(true),
                    "CWE-943",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp passes user input to NoSQL queries".into()],
    }
}

fn cwe_1188() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-1188".into(),
        description: "WebApp with insecure default initialization".into(),
        resources: vec![
            rg("CWE-1188"),
            res(
                AzureResourceType::WebApp,
                "app-cwe1188",
                &["rg-1188"],
                vec![("secure_defaults", json!(false))],
                vec![mc(
                    "insecure_init",
                    "Insecure default initialization",
                    "initialization.secure_defaults",
                    json!(false),
                    json!(true),
                    "CWE-1188",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp initializes with insecure defaults".into()],
    }
}
