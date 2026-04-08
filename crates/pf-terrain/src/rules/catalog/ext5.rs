use pf_types::resource::AzureResourceType;
use serde_json::json;

use super::super::{TerrainRule, mc, res, rg};

pub(crate) fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    match cwe_id {
        "CWE-295" => Some(cwe_295()),
        "CWE-297" => Some(cwe_297()),
        "CWE-308" => Some(cwe_308()),
        "CWE-328" => Some(cwe_328()),
        "CWE-346" => Some(cwe_346()),
        "CWE-384" => Some(cwe_384()),
        "CWE-441" => Some(cwe_441()),
        "CWE-523" => Some(cwe_523()),
        "CWE-601" => Some(cwe_601()),
        "CWE-610" => Some(cwe_610()),
        "CWE-614" => Some(cwe_614()),
        "CWE-653" => Some(cwe_653()),
        "CWE-693" => Some(cwe_693()),
        "CWE-757" => Some(cwe_757()),
        _ => None,
    }
}

fn cwe_295() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-295".into(),
        description: "ApiManagement with invalid backend certificate".into(),
        resources: vec![
            rg("CWE-295"),
            res(
                AzureResourceType::ApiManagement,
                "apim-cwe295",
                &["rg-295"],
                vec![("backend_cert_validation", json!(false))],
                vec![mc(
                    "invalid_cert",
                    "Backend certificate validation disabled",
                    "backend.tls.validate_certificate",
                    json!(false),
                    json!(true),
                    "CWE-295",
                )],
            ),
        ],
        misconfig_descriptions: vec!["API Management accepts invalid backend certificates".into()],
    }
}

fn cwe_297() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-297".into(),
        description: "WebApp with TLS certificate hostname mismatch".into(),
        resources: vec![
            rg("CWE-297"),
            res(
                AzureResourceType::WebApp,
                "app-cwe297",
                &["rg-297"],
                vec![("custom_domain_ssl", json!("none"))],
                vec![mc(
                    "cert_mismatch",
                    "TLS certificate hostname does not match",
                    "custom_domain_verification",
                    json!("none"),
                    json!("full"),
                    "CWE-297",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp TLS cert hostname does not match domain".into()],
    }
}

fn cwe_308() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-308".into(),
        description: "WebApp without MFA requirement".into(),
        resources: vec![
            rg("CWE-308"),
            res(
                AzureResourceType::WebApp,
                "app-cwe308",
                &["rg-308"],
                vec![("auth_enabled", json!(false))],
                vec![mc(
                    "no_mfa",
                    "No multi-factor authentication required",
                    "auth_settings.enabled",
                    json!(false),
                    json!(true),
                    "CWE-308",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "WebApp accepts single-factor authentication without MFA".into(),
        ],
    }
}

fn cwe_328() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-328".into(),
        description: "StorageAccount using weak hash algorithm".into(),
        resources: vec![
            rg("CWE-328"),
            res(
                AzureResourceType::StorageAccount,
                "st-cwe328",
                &["rg-328"],
                vec![("min_tls_version", json!("TLS1_0"))],
                vec![mc(
                    "weak_hash",
                    "Storage uses weak cryptographic hash",
                    "min_tls_version",
                    json!("TLS1_0"),
                    json!("TLS1_2"),
                    "CWE-328",
                )],
            ),
        ],
        misconfig_descriptions: vec!["StorageAccount configured with weak TLS".into()],
    }
}

fn cwe_346() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-346".into(),
        description: "WebApp with wildcard CORS origin".into(),
        resources: vec![
            rg("CWE-346"),
            res(
                AzureResourceType::WebApp,
                "app-cwe346",
                &["rg-346"],
                vec![("cors_allowed_origins", json!(["*"]))],
                vec![mc(
                    "wildcard_cors",
                    "CORS allows all origins",
                    "site_config.cors.allowed_origins",
                    json!(["*"]),
                    json!(["https://trusted.example.com"]),
                    "CWE-346",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp allows cross-origin requests from any domain".into()],
    }
}

fn cwe_384() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-384".into(),
        description: "WebApp without session fixation protection".into(),
        resources: vec![
            rg("CWE-384"),
            res(
                AzureResourceType::WebApp,
                "app-cwe384",
                &["rg-384"],
                vec![("session_affinity", json!(true))],
                vec![mc(
                    "session_fixation",
                    "No session regeneration on auth change",
                    "site_config.session_affinity",
                    json!(true),
                    json!(false),
                    "CWE-384",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp does not regenerate session tokens on auth".into()],
    }
}

fn cwe_441() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-441".into(),
        description: "FunctionApp acting as open proxy".into(),
        resources: vec![
            rg("CWE-441"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe441",
                &["rg-441"],
                vec![("proxy_enabled", json!(true))],
                vec![mc(
                    "open_proxy",
                    "Function acts as unvalidated proxy",
                    "proxies.enabled",
                    json!(true),
                    json!(false),
                    "CWE-441",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp proxies requests without validation".into()],
    }
}

fn cwe_523() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-523".into(),
        description: "WebApp transmitting credentials over HTTP".into(),
        resources: vec![
            rg("CWE-523"),
            res(
                AzureResourceType::WebApp,
                "app-cwe523",
                &["rg-523"],
                vec![("https_only", json!(false))],
                vec![mc(
                    "http_credentials",
                    "Login page served over HTTP",
                    "https_only",
                    json!(false),
                    json!(true),
                    "CWE-523",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp serves login page over HTTP".into()],
    }
}

fn cwe_601() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-601".into(),
        description: "WebApp with open redirect vulnerability".into(),
        resources: vec![
            rg("CWE-601"),
            res(
                AzureResourceType::WebApp,
                "app-cwe601",
                &["rg-601"],
                vec![("redirect_validation", json!(false))],
                vec![mc(
                    "open_redirect",
                    "Redirect URL not validated",
                    "redirect_validation.enabled",
                    json!(false),
                    json!(true),
                    "CWE-601",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp redirects to unvalidated external URLs".into()],
    }
}

fn cwe_610() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-610".into(),
        description: "FunctionApp with externally controlled resource ref".into(),
        resources: vec![
            rg("CWE-610"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe610",
                &["rg-610"],
                vec![("external_resource_ref", json!(true))],
                vec![mc(
                    "ext_resource",
                    "Externally controlled resource reference",
                    "app_settings.EXTERNAL_URL",
                    json!("user-controlled"),
                    json!("hardcoded"),
                    "CWE-610",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp loads resources from external URLs".into()],
    }
}

fn cwe_614() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-614".into(),
        description: "WebApp cookies without Secure attribute".into(),
        resources: vec![
            rg("CWE-614"),
            res(
                AzureResourceType::WebApp,
                "app-cwe614",
                &["rg-614"],
                vec![
                    ("https_only", json!(false)),
                    ("cookie_secure", json!(false)),
                ],
                vec![mc(
                    "insecure_cookies",
                    "Cookies sent without Secure flag",
                    "cookie.secure",
                    json!(false),
                    json!(true),
                    "CWE-614",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp sets cookies without Secure attribute".into()],
    }
}

fn cwe_653() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-653".into(),
        description: "VirtualNetwork with poor tenant isolation".into(),
        resources: vec![
            rg("CWE-653"),
            res(
                AzureResourceType::VirtualNetwork,
                "vnet-cwe653",
                &["rg-653"],
                vec![("address_space", json!(["10.0.0.0/8"]))],
                vec![mc(
                    "poor_isolation",
                    "Overly broad network without segmentation",
                    "address_space",
                    json!("10.0.0.0/8"),
                    json!("10.0.0.0/24"),
                    "CWE-653",
                )],
            ),
        ],
        misconfig_descriptions: vec!["VirtualNetwork has overly broad address space".into()],
    }
}

fn cwe_693() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-693".into(),
        description: "WebApp with disabled WAF protection".into(),
        resources: vec![
            rg("CWE-693"),
            res(
                AzureResourceType::WebApp,
                "app-cwe693",
                &["rg-693"],
                vec![("waf_mode", json!("disabled"))],
                vec![mc(
                    "waf_disabled",
                    "Web Application Firewall disabled",
                    "waf.mode",
                    json!("disabled"),
                    json!("prevention"),
                    "CWE-693",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp deployed without WAF protection".into()],
    }
}

fn cwe_757() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-757".into(),
        description: "ApiManagement accepting weak TLS versions".into(),
        resources: vec![
            rg("CWE-757"),
            res(
                AzureResourceType::ApiManagement,
                "apim-cwe757",
                &["rg-757"],
                vec![("min_tls_version", json!("1.0"))],
                vec![mc(
                    "weak_tls",
                    "Accepts TLS 1.0 connections",
                    "protocols.tls10",
                    json!(true),
                    json!(false),
                    "CWE-757",
                )],
            ),
        ],
        misconfig_descriptions: vec!["API Management accepts deprecated TLS 1.0".into()],
    }
}
