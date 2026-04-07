use pf_types::resource::AzureResourceType;

use super::super::{TerrainRule, mc, res, rg};

pub fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    match cwe_id {
        "CWE-311" => Some(cwe_311()),
        "CWE-798" => Some(cwe_798()),
        "CWE-862" => Some(cwe_862()),
        "CWE-918" => Some(cwe_918()),
        "CWE-732" => Some(cwe_732()),
        "CWE-306" => Some(cwe_306()),
        "CWE-502" => Some(cwe_502()),
        "CWE-611" => Some(cwe_611()),
        "CWE-327" => Some(cwe_327()),
        "CWE-352" => Some(cwe_352()),
        "CWE-400" => Some(cwe_400()),
        "CWE-434" => Some(cwe_434()),
        "CWE-639" => Some(cwe_639()),
        _ => None,
    }
}

fn cwe_311() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-311".into(),
        description: "Storage account with encryption at rest disabled".into(),
        resources: vec![
            rg("cwe311"),
            res(
                AzureResourceType::StorageAccount,
                "sa-cwe311",
                &["rg-311"],
                vec![("https_only", serde_json::json!(false))],
                vec![
                    mc(
                        "no_encryption",
                        "Blob encryption disabled",
                        "encryption.services.blob.enabled",
                        serde_json::json!(false),
                        serde_json::json!(true),
                        "CWE-311",
                    ),
                    mc(
                        "http_allowed",
                        "HTTP traffic allowed",
                        "https_traffic_only",
                        serde_json::json!(false),
                        serde_json::json!(true),
                        "CWE-311",
                    ),
                ],
            ),
        ],
        misconfig_descriptions: vec!["Storage unencrypted at rest and allows HTTP".into()],
    }
}

fn cwe_798() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-798".into(),
        description: "Hard-coded credentials stored in app configuration".into(),
        resources: vec![
            rg("cwe798"),
            res(
                AzureResourceType::AppServicePlan,
                "plan-cwe798",
                &["rg-798"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::WebApp,
                "app-cwe798",
                &["plan-cwe798"],
                vec![(
                    "app_settings",
                    serde_json::json!({"DB_PASSWORD": "P@ssw0rd123!"}),
                )],
                vec![mc(
                    "hardcoded_cred",
                    "Database password in app settings",
                    "app_settings.DB_PASSWORD",
                    serde_json::json!("P@ssw0rd123!"),
                    serde_json::json!("@Microsoft.KeyVault(SecretUri=...)"),
                    "CWE-798",
                )],
            ),
            res(
                AzureResourceType::KeyVault,
                "kv-cwe798",
                &["rg-798"],
                vec![],
                vec![],
            ),
        ],
        misconfig_descriptions: vec![
            "Credentials stored in app settings instead of KeyVault".into(),
        ],
    }
}

fn cwe_862() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-862".into(),
        description: "Function accesses CosmosDB without authorization check".into(),
        resources: vec![
            rg("cwe862"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe862",
                &["rg-862"],
                vec![("auth_level", serde_json::json!("anonymous"))],
                vec![mc(
                    "anon_function",
                    "Function has anonymous auth level",
                    "function.authLevel",
                    serde_json::json!("anonymous"),
                    serde_json::json!("function"),
                    "CWE-862",
                )],
            ),
            res(
                AzureResourceType::CosmosDb,
                "cosmos-cwe862",
                &["rg-862"],
                vec![("consistency", serde_json::json!("Session"))],
                vec![mc(
                    "no_rbac",
                    "CosmosDB uses master key instead of RBAC",
                    "access_method",
                    serde_json::json!("master_key"),
                    serde_json::json!("rbac"),
                    "CWE-862",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "Anonymous function with master-key access to CosmosDB".into(),
        ],
    }
}

fn cwe_918() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-918".into(),
        description: "SSRF via web app with VNet access to internal services".into(),
        resources: vec![
            rg("cwe918"),
            res(
                AzureResourceType::VirtualNetwork,
                "vnet-cwe918",
                &["rg-918"],
                vec![("address_space", serde_json::json!("10.0.0.0/16"))],
                vec![],
            ),
            res(
                AzureResourceType::Subnet,
                "subnet-cwe918",
                &["vnet-cwe918"],
                vec![("address_prefix", serde_json::json!("10.0.1.0/24"))],
                vec![],
            ),
            res(
                AzureResourceType::AppServicePlan,
                "plan-cwe918",
                &["rg-918"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::WebApp,
                "app-cwe918",
                &["plan-cwe918", "subnet-cwe918"],
                vec![("vnet_integration", serde_json::json!(true))],
                vec![mc(
                    "ssrf_endpoint",
                    "Endpoint fetches user-supplied URL without validation",
                    "app_code.url_validation",
                    serde_json::json!("none"),
                    serde_json::json!("allowlist"),
                    "CWE-918",
                )],
            ),
        ],
        misconfig_descriptions: vec!["Web app with VNet integration fetches arbitrary URLs".into()],
    }
}

fn cwe_732() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-732".into(),
        description: "Blob container with anonymous public access".into(),
        resources: vec![
            rg("cwe732"),
            res(
                AzureResourceType::StorageAccount,
                "sa-cwe732",
                &["rg-732"],
                vec![("allow_blob_public", serde_json::json!(true))],
                vec![],
            ),
            res(
                AzureResourceType::BlobContainer,
                "blob-cwe732",
                &["sa-cwe732"],
                vec![("public_access", serde_json::json!("blob"))],
                vec![mc(
                    "public_container",
                    "Blob container allows anonymous reads",
                    "container_access_type",
                    serde_json::json!("blob"),
                    serde_json::json!("private"),
                    "CWE-732",
                )],
            ),
        ],
        misconfig_descriptions: vec!["Blob container publicly readable".into()],
    }
}

fn cwe_306() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-306".into(),
        description: "Function app HTTP trigger with no authentication".into(),
        resources: vec![
            rg("cwe306"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe306",
                &["rg-306"],
                vec![("auth_level", serde_json::json!("anonymous"))],
                vec![mc(
                    "no_func_auth",
                    "HTTP trigger requires no auth key",
                    "function.authLevel",
                    serde_json::json!("anonymous"),
                    serde_json::json!("function"),
                    "CWE-306",
                )],
            ),
        ],
        misconfig_descriptions: vec!["HTTP-triggered function with anonymous access".into()],
    }
}

fn cwe_502() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-502".into(),
        description: "Insecure deserialization in web app endpoint".into(),
        resources: vec![
            rg("cwe502"),
            res(
                AzureResourceType::AppServicePlan,
                "plan-cwe502",
                &["rg-502"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::WebApp,
                "app-cwe502",
                &["plan-cwe502"],
                vec![("runtime", serde_json::json!("dotnet8"))],
                vec![mc(
                    "unsafe_deserialize",
                    "Endpoint deserializes untrusted binary data",
                    "deserialization.type_check",
                    serde_json::json!("none"),
                    serde_json::json!("allowlist"),
                    "CWE-502",
                )],
            ),
            res(
                AzureResourceType::RedisCache,
                "redis-cwe502",
                &["rg-502"],
                vec![("non_ssl_port", serde_json::json!(true))],
                vec![mc(
                    "redis_no_ssl",
                    "Redis allows non-SSL connections",
                    "non_ssl_port_enabled",
                    serde_json::json!(true),
                    serde_json::json!(false),
                    "CWE-502",
                )],
            ),
        ],
        misconfig_descriptions: vec!["App deserializes untrusted data from Redis".into()],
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
