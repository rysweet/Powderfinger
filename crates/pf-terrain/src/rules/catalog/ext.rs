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
        "CWE-287" => Some(cwe_287()),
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
                "sacwe311",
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
                "sacwe732",
                &["rg-732"],
                vec![("allow_blob_public", serde_json::json!(true))],
                vec![],
            ),
            res(
                AzureResourceType::BlobContainer,
                "blob-cwe732",
                &["sacwe732"],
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

fn cwe_287() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-287".into(),
        description: "API endpoint with no authentication".into(),
        resources: vec![
            rg("cwe287"),
            res(
                AzureResourceType::AppServicePlan,
                "plan-cwe287",
                &["rg-287"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::WebApp,
                "app-cwe287",
                &["plan-cwe287"],
                vec![("auth_enabled", serde_json::json!(false))],
                vec![mc(
                    "no_auth",
                    "Web app has no authentication configured",
                    "auth_settings.enabled",
                    serde_json::json!(false),
                    serde_json::json!(true),
                    "CWE-287",
                )],
            ),
            res(
                AzureResourceType::ApiManagement,
                "apim-cwe287",
                &["rg-287"],
                vec![("subscription_required", serde_json::json!(false))],
                vec![mc(
                    "no_sub_key",
                    "APIM does not require subscription key",
                    "subscription_required",
                    serde_json::json!(false),
                    serde_json::json!(true),
                    "CWE-287",
                )],
            ),
        ],
        misconfig_descriptions: vec!["API gateway and backend both lack authentication".into()],
    }
}
