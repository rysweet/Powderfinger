use pf_types::resource::AzureResourceType;

use super::super::{TerrainRule, mc, res, rg};

pub fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    match cwe_id {
        "CWE-611" => Some(cwe_611()),
        "CWE-327" => Some(cwe_327()),
        "CWE-352" => Some(cwe_352()),
        "CWE-400" => Some(cwe_400()),
        "CWE-434" => Some(cwe_434()),
        "CWE-639" => Some(cwe_639()),
        _ => None,
    }
}

fn cwe_611() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-611".into(),
        description: "XXE via XML parser with external entities enabled".into(),
        resources: vec![
            rg("cwe611"),
            res(
                AzureResourceType::AppServicePlan,
                "plan-cwe611",
                &["rg-611"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::WebApp,
                "app-cwe611",
                &["plan-cwe611"],
                vec![("runtime", serde_json::json!("java17"))],
                vec![mc(
                    "xxe_enabled",
                    "XML parser resolves external entities",
                    "xml_parser.external_entities",
                    serde_json::json!(true),
                    serde_json::json!(false),
                    "CWE-611",
                )],
            ),
        ],
        misconfig_descriptions: vec!["XML endpoint processes external entities".into()],
    }
}

fn cwe_327() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-327".into(),
        description: "Use of broken cryptographic algorithm".into(),
        resources: vec![
            rg("cwe327"),
            res(
                AzureResourceType::StorageAccount,
                "sa-cwe327",
                &["rg-327"],
                vec![("min_tls", serde_json::json!("TLS1_0"))],
                vec![mc(
                    "weak_tls",
                    "Storage allows TLS 1.0",
                    "minimum_tls_version",
                    serde_json::json!("TLS1_0"),
                    serde_json::json!("TLS1_2"),
                    "CWE-327",
                )],
            ),
            res(
                AzureResourceType::KeyVault,
                "kv-cwe327",
                &["rg-327"],
                vec![("key_type", serde_json::json!("RSA-1024"))],
                vec![mc(
                    "weak_key",
                    "KeyVault key uses weak RSA-1024",
                    "key.key_size",
                    serde_json::json!(1024),
                    serde_json::json!(2048),
                    "CWE-327",
                )],
            ),
        ],
        misconfig_descriptions: vec!["Weak TLS and undersized crypto keys".into()],
    }
}

fn cwe_352() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-352".into(),
        description: "Web app missing CSRF protection".into(),
        resources: vec![
            rg("cwe352"),
            res(
                AzureResourceType::AppServicePlan,
                "plan-cwe352",
                &["rg-352"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::WebApp,
                "app-cwe352",
                &["plan-cwe352"],
                vec![("csrf_protection", serde_json::json!(false))],
                vec![mc(
                    "no_csrf",
                    "POST lacks anti-forgery token",
                    "csrf.enabled",
                    serde_json::json!(false),
                    serde_json::json!(true),
                    "CWE-352",
                )],
            ),
        ],
        misconfig_descriptions: vec!["Web form without CSRF token".into()],
    }
}

fn cwe_400() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-400".into(),
        description: "No rate limiting on public endpoint".into(),
        resources: vec![
            rg("cwe400"),
            res(
                AzureResourceType::AppServicePlan,
                "plan-cwe400",
                &["rg-400"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::WebApp,
                "app-cwe400",
                &["plan-cwe400"],
                vec![("rate_limit", serde_json::json!(null))],
                vec![mc(
                    "no_rate_limit",
                    "No rate limiting configured",
                    "rate_limiting.enabled",
                    serde_json::json!(false),
                    serde_json::json!(true),
                    "CWE-400",
                )],
            ),
            res(
                AzureResourceType::ApiManagement,
                "apim-cwe400",
                &["rg-400"],
                vec![("rate_limit_policy", serde_json::json!(null))],
                vec![mc(
                    "no_apim_throttle",
                    "APIM has no throttling policy",
                    "policy.rate_limit",
                    serde_json::json!(null),
                    serde_json::json!({"calls": 100, "period": 60}),
                    "CWE-400",
                )],
            ),
        ],
        misconfig_descriptions: vec!["Public API with no rate limiting".into()],
    }
}

fn cwe_434() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-434".into(),
        description: "Unrestricted file upload to storage".into(),
        resources: vec![
            rg("cwe434"),
            res(
                AzureResourceType::AppServicePlan,
                "plan-cwe434",
                &["rg-434"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::WebApp,
                "app-cwe434",
                &["plan-cwe434"],
                vec![("max_upload_mb", serde_json::json!(500))],
                vec![mc(
                    "no_upload_filter",
                    "No file type restriction on uploads",
                    "upload.allowed_extensions",
                    serde_json::json!("*"),
                    serde_json::json!([".jpg", ".png", ".pdf"]),
                    "CWE-434",
                )],
            ),
            res(
                AzureResourceType::StorageAccount,
                "sa-cwe434",
                &["rg-434"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::BlobContainer,
                "blob-cwe434",
                &["sa-cwe434"],
                vec![("public_access", serde_json::json!("blob"))],
                vec![mc(
                    "exec_blob",
                    "Uploaded blobs publicly executable",
                    "container_access_type",
                    serde_json::json!("blob"),
                    serde_json::json!("private"),
                    "CWE-434",
                )],
            ),
        ],
        misconfig_descriptions: vec!["Unrestricted upload to publicly accessible blob".into()],
    }
}

fn cwe_639() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-639".into(),
        description: "Insecure direct object reference via predictable IDs".into(),
        resources: vec![
            rg("cwe639"),
            res(
                AzureResourceType::AppServicePlan,
                "plan-cwe639",
                &["rg-639"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::WebApp,
                "app-cwe639",
                &["plan-cwe639"],
                vec![("runtime", serde_json::json!("dotnet8"))],
                vec![mc(
                    "idor",
                    "API uses sequential IDs without ownership check",
                    "authorization.object_level",
                    serde_json::json!("none"),
                    serde_json::json!("owner_check"),
                    "CWE-639",
                )],
            ),
            res(
                AzureResourceType::CosmosDb,
                "cosmos-cwe639",
                &["rg-639"],
                vec![("partition_key", serde_json::json!("/id"))],
                vec![],
            ),
        ],
        misconfig_descriptions: vec!["API endpoint allows access to other users' records".into()],
    }
}
