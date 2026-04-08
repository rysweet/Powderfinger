use pf_types::resource::AzureResourceType;
use serde_json::json;

use super::super::{TerrainRule, mc, res, rg};

pub(crate) fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    match cwe_id {
        "CWE-74" => Some(cwe_74()),
        "CWE-80" => Some(cwe_80()),
        "CWE-117" => Some(cwe_117()),
        "CWE-201" => Some(cwe_201()),
        "CWE-261" => Some(cwe_261()),
        "CWE-271" => Some(cwe_271()),
        "CWE-272" => Some(cwe_272()),
        "CWE-347" => Some(cwe_347()),
        "CWE-425" => Some(cwe_425()),
        "CWE-470" => Some(cwe_470()),
        "CWE-494" => Some(cwe_494()),
        "CWE-501" => Some(cwe_501()),
        "CWE-829" => Some(cwe_829()),
        "CWE-915" => Some(cwe_915()),
        "CWE-799" => Some(cwe_799()),
        _ => None,
    }
}

fn cwe_74() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-74".into(),
        description: "WebApp vulnerable to injection via special elements".into(),
        resources: vec![
            rg("CWE-74"),
            res(
                AzureResourceType::WebApp,
                "app-cwe74",
                &["rg-74"],
                vec![("output_encoding", json!(false))],
                vec![mc(
                    "injection",
                    "No output encoding for special elements",
                    "output.encoding",
                    json!(false),
                    json!(true),
                    "CWE-74",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp does not encode special elements in output".into()],
    }
}

fn cwe_80() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-80".into(),
        description: "WebApp with basic XSS via script injection".into(),
        resources: vec![
            rg("CWE-80"),
            res(
                AzureResourceType::WebApp,
                "app-cwe80",
                &["rg-80"],
                vec![("xss_filter", json!(false))],
                vec![mc(
                    "basic_xss",
                    "Basic script injection filter disabled",
                    "xss_protection.enabled",
                    json!(false),
                    json!(true),
                    "CWE-80",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp allows basic script injection".into()],
    }
}

fn cwe_117() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-117".into(),
        description: "WebApp with log injection vulnerability".into(),
        resources: vec![
            rg("CWE-117"),
            res(
                AzureResourceType::WebApp,
                "app-cwe117",
                &["rg-117"],
                vec![("log_sanitization", json!(false))],
                vec![mc(
                    "log_injection",
                    "Log output not sanitized",
                    "logging.sanitize",
                    json!(false),
                    json!(true),
                    "CWE-117",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp allows injection into log files".into()],
    }
}

fn cwe_201() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-201".into(),
        description: "WebApp inserting sensitive info into responses".into(),
        resources: vec![
            rg("CWE-201"),
            res(
                AzureResourceType::WebApp,
                "app-cwe201",
                &["rg-201"],
                vec![("response_filtering", json!(false))],
                vec![mc(
                    "sensitive_response",
                    "Sensitive data included in responses",
                    "response.filter_sensitive",
                    json!(false),
                    json!(true),
                    "CWE-201",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp includes sensitive info in HTTP responses".into()],
    }
}

fn cwe_261() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-261".into(),
        description: "KeyVault with weak cryptography for passwords".into(),
        resources: vec![
            rg("CWE-261"),
            res(
                AzureResourceType::KeyVault,
                "kv-cwe261",
                &["rg-261"],
                vec![("encryption_algorithm", json!("DES"))],
                vec![mc(
                    "weak_crypto",
                    "Weak encryption for secrets",
                    "secret.encryption",
                    json!("DES"),
                    json!("AES-256"),
                    "CWE-261",
                )],
            ),
        ],
        misconfig_descriptions: vec!["KeyVault uses weak DES encryption for passwords".into()],
    }
}

fn cwe_271() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-271".into(),
        description: "WebApp drops privileges incorrectly".into(),
        resources: vec![
            rg("CWE-271"),
            res(
                AzureResourceType::WebApp,
                "app-cwe271",
                &["rg-271"],
                vec![("privilege_drop", json!(false))],
                vec![mc(
                    "privilege_drop",
                    "Privilege level not properly reduced",
                    "identity.privilege_drop",
                    json!(false),
                    json!(true),
                    "CWE-271",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp fails to properly drop elevated privileges".into()],
    }
}

fn cwe_272() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-272".into(),
        description: "WebApp does not verify dropped privileges".into(),
        resources: vec![
            rg("CWE-272"),
            res(
                AzureResourceType::WebApp,
                "app-cwe272",
                &["rg-272"],
                vec![("privilege_verify", json!(false))],
                vec![mc(
                    "no_priv_verify",
                    "Dropped privileges not verified",
                    "identity.verify_privilege_drop",
                    json!(false),
                    json!(true),
                    "CWE-272",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp does not verify privilege drop".into()],
    }
}

fn cwe_347() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-347".into(),
        description: "ApiManagement without signature verification".into(),
        resources: vec![
            rg("CWE-347"),
            res(
                AzureResourceType::ApiManagement,
                "apim-cwe347",
                &["rg-347"],
                vec![("verify_signatures", json!(false))],
                vec![mc(
                    "no_sig_verify",
                    "Signatures not verified",
                    "policy.verify_signature",
                    json!(false),
                    json!(true),
                    "CWE-347",
                )],
            ),
        ],
        misconfig_descriptions: vec!["API Management does not verify signatures".into()],
    }
}

fn cwe_425() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-425".into(),
        description: "WebApp with direct request to restricted URL".into(),
        resources: vec![
            rg("CWE-425"),
            res(
                AzureResourceType::WebApp,
                "app-cwe425",
                &["rg-425"],
                vec![("force_browse_protection", json!(false))],
                vec![mc(
                    "forced_browse",
                    "No forced browsing protection",
                    "authorization.force_browse_check",
                    json!(false),
                    json!(true),
                    "CWE-425",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp allows direct access to restricted pages".into()],
    }
}

fn cwe_470() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-470".into(),
        description: "FunctionApp using externally-controlled classes".into(),
        resources: vec![
            rg("CWE-470"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe470",
                &["rg-470"],
                vec![("dynamic_class_loading", json!(true))],
                vec![mc(
                    "unsafe_reflection",
                    "Class names from user input",
                    "app_settings.DYNAMIC_LOADING",
                    json!(true),
                    json!(false),
                    "CWE-470",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp loads code from external input".into()],
    }
}

fn cwe_494() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-494".into(),
        description: "FunctionApp downloading code without integrity".into(),
        resources: vec![
            rg("CWE-494"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe494",
                &["rg-494"],
                vec![("integrity_check", json!(false))],
                vec![mc(
                    "no_integrity",
                    "Downloaded code not integrity-checked",
                    "deployment.integrity_check",
                    json!(false),
                    json!(true),
                    "CWE-494",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp executes code without integrity check".into()],
    }
}

fn cwe_501() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-501".into(),
        description: "WebApp trusting boundary-crossing data".into(),
        resources: vec![
            rg("CWE-501"),
            res(
                AzureResourceType::WebApp,
                "app-cwe501",
                &["rg-501"],
                vec![("trust_boundary", json!("none"))],
                vec![mc(
                    "trust_boundary",
                    "Data crossing trust boundary not validated",
                    "trust_boundary.validation",
                    json!("none"),
                    json!("strict"),
                    "CWE-501",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp trusts unvalidated cross-boundary data".into()],
    }
}

fn cwe_829() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-829".into(),
        description: "FunctionApp including untrusted functionality".into(),
        resources: vec![
            rg("CWE-829"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe829",
                &["rg-829"],
                vec![("untrusted_source", json!(true))],
                vec![mc(
                    "untrusted_include",
                    "Functionality from untrusted source",
                    "app_settings.EXTERNAL_MODULES",
                    json!(true),
                    json!(false),
                    "CWE-829",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp loads modules from untrusted sources".into()],
    }
}

fn cwe_915() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-915".into(),
        description: "WebApp with mass assignment vulnerability".into(),
        resources: vec![
            rg("CWE-915"),
            res(
                AzureResourceType::WebApp,
                "app-cwe915",
                &["rg-915"],
                vec![("mass_assignment", json!(true))],
                vec![mc(
                    "mass_assignment",
                    "Mass assignment allows overriding fields",
                    "request.mass_assignment",
                    json!(true),
                    json!(false),
                    "CWE-915",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp allows mass assignment of protected fields".into()],
    }
}

fn cwe_799() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-799".into(),
        description: "WebApp without rate limiting controls".into(),
        resources: vec![
            rg("CWE-799"),
            res(
                AzureResourceType::WebApp,
                "app-cwe799",
                &["rg-799"],
                vec![("rate_limit", json!(false))],
                vec![mc(
                    "no_rate_limit",
                    "No rate limiting on authentication",
                    "rate_limiting.enabled",
                    json!(false),
                    json!(true),
                    "CWE-799",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp has no rate limiting on requests".into()],
    }
}
