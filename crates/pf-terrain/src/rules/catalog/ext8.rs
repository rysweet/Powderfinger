use pf_types::resource::AzureResourceType;
use serde_json::json;

use super::super::{TerrainRule, mc, res, rg};

pub(crate) fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    match cwe_id {
        "CWE-937" => Some(cwe_937()),
        "CWE-1004" => Some(cwe_1004()),
        "CWE-1220" => Some(cwe_1220()),
        "CWE-1270" => Some(cwe_1270()),
        "CWE-1275" => Some(cwe_1275()),
        "CWE-779" => Some(cwe_779()),
        "CWE-668" => Some(cwe_668()),
        "CWE-552" => Some(cwe_552()),
        _ => None,
    }
}

fn cwe_937() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-937".into(),
        description: "WebApp using component with known vulnerabilities".into(),
        resources: vec![
            rg("CWE-937"),
            res(
                AzureResourceType::WebApp,
                "app-cwe937",
                &["rg-937"],
                vec![("outdated_runtime", json!("node14"))],
                vec![mc(
                    "known_vuln_component",
                    "Runtime with known vulnerabilities",
                    "linux_fx_version",
                    json!("NODE|14"),
                    json!("NODE|20"),
                    "CWE-937",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp uses outdated runtime with known vulns".into()],
    }
}

fn cwe_1004() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-1004".into(),
        description: "WebApp cookies without HttpOnly flag".into(),
        resources: vec![
            rg("CWE-1004"),
            res(
                AzureResourceType::WebApp,
                "app-cwe1004",
                &["rg-1004"],
                vec![("cookie_httponly", json!(false))],
                vec![mc(
                    "no_httponly",
                    "Session cookies lack HttpOnly flag",
                    "cookie.httponly",
                    json!(false),
                    json!(true),
                    "CWE-1004",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp cookies accessible to JavaScript".into()],
    }
}

fn cwe_1220() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-1220".into(),
        description: "WebApp with insufficient access control granularity".into(),
        resources: vec![
            rg("CWE-1220"),
            res(
                AzureResourceType::WebApp,
                "app-cwe1220",
                &["rg-1220"],
                vec![("access_granularity", json!("coarse"))],
                vec![mc(
                    "coarse_access",
                    "Access control too coarse-grained",
                    "authorization.granularity",
                    json!("coarse"),
                    json!("fine"),
                    "CWE-1220",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp uses coarse-grained access control".into()],
    }
}

fn cwe_1270() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-1270".into(),
        description: "AppRegistration generating weak security tokens".into(),
        resources: vec![
            rg("CWE-1270"),
            res(
                AzureResourceType::AppRegistration,
                "app-reg-cwe1270",
                &["rg-1270"],
                vec![("token_signing", json!("HS256"))],
                vec![mc(
                    "weak_token",
                    "Tokens signed with weak algorithm",
                    "token.signing_algorithm",
                    json!("HS256"),
                    json!("RS256"),
                    "CWE-1270",
                )],
            ),
        ],
        misconfig_descriptions: vec!["AppRegistration uses weak HS256 for token signing".into()],
    }
}

fn cwe_1275() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-1275".into(),
        description: "WebApp with sensitive cookie without SameSite".into(),
        resources: vec![
            rg("CWE-1275"),
            res(
                AzureResourceType::WebApp,
                "app-cwe1275",
                &["rg-1275"],
                vec![("cookie_samesite", json!("none"))],
                vec![mc(
                    "no_samesite",
                    "Cookie lacks SameSite attribute",
                    "cookie.same_site",
                    json!("none"),
                    json!("strict"),
                    "CWE-1275",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp sets cookies without SameSite protection".into()],
    }
}

fn cwe_779() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-779".into(),
        description: "LogAnalytics with excessive logging and retention".into(),
        resources: vec![
            rg("CWE-779"),
            res(
                AzureResourceType::LogAnalytics,
                "la-cwe779",
                &["rg-779"],
                vec![
                    ("retention_days", json!(730)),
                    ("log_level", json!("verbose")),
                ],
                vec![mc(
                    "excessive_logging",
                    "Excessive data logging and retention",
                    "retention_in_days",
                    json!(730),
                    json!(90),
                    "CWE-779",
                )],
            ),
        ],
        misconfig_descriptions: vec!["LogAnalytics retains excessive sensitive data".into()],
    }
}

fn cwe_668() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-668".into(),
        description: "StorageAccount exposed to public network".into(),
        resources: vec![
            rg("CWE-668"),
            res(
                AzureResourceType::StorageAccount,
                "st-cwe668",
                &["rg-668"],
                vec![("network_rules_default_action", json!("Allow"))],
                vec![mc(
                    "public_network",
                    "Storage exposed to all networks",
                    "network_rules.default_action",
                    json!("Allow"),
                    json!("Deny"),
                    "CWE-668",
                )],
            ),
        ],
        misconfig_descriptions: vec!["StorageAccount accessible from public internet".into()],
    }
}

fn cwe_552() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-552".into(),
        description: "BlobContainer with unrestricted public access".into(),
        resources: vec![
            rg("CWE-552"),
            res(
                AzureResourceType::BlobContainer,
                "blob-cwe552",
                &["rg-552"],
                vec![("container_access_type", json!("container"))],
                vec![mc(
                    "public_container",
                    "Blob container allows unrestricted access",
                    "container_access_type",
                    json!("container"),
                    json!("private"),
                    "CWE-552",
                )],
            ),
        ],
        misconfig_descriptions: vec!["BlobContainer allows unrestricted anonymous access".into()],
    }
}
