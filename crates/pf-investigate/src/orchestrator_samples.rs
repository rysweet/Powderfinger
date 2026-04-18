//! Fabricated demo resources used when `--demo` is set and Azure is
//! unavailable. Kept in a separate module to bound the size of
//! `orchestrator_helpers`.

use pf_agent::context::AzureResource;
use std::collections::HashMap;

/// Sample Azure resources for demo/testing when az CLI is unavailable.
///
/// Returns six resources with properties that trigger common scanner rules.
/// Findings produced from these are SYNTHETIC — see [`crate::orchestrator`]
/// for how callers must surface that to end users.
pub(crate) fn sample_resources() -> Vec<AzureResource> {
    vec![
        azure_resource(
            "demostorage",
            "Microsoft.Storage/storageAccounts",
            HashMap::from([
                ("allowBlobPublicAccess".into(), serde_json::json!(true)),
                ("supportsHttpsTrafficOnly".into(), serde_json::json!(false)),
            ]),
        ),
        azure_resource(
            "demosql",
            "Microsoft.Sql/servers",
            HashMap::from([
                ("minimalTlsVersion".into(), serde_json::json!("1.0")),
                ("publicNetworkAccess".into(), serde_json::json!("Enabled")),
            ]),
        ),
        azure_resource(
            "demowebapp",
            "Microsoft.Web/sites",
            HashMap::from([
                ("httpsOnly".into(), serde_json::json!(false)),
                ("clientCertEnabled".into(), serde_json::json!(false)),
            ]),
        ),
        azure_resource(
            "demokv",
            "Microsoft.KeyVault/vaults",
            HashMap::from([
                ("enableSoftDelete".into(), serde_json::json!(false)),
                ("enablePurgeProtection".into(), serde_json::json!(false)),
            ]),
        ),
        azure_resource(
            "demonsg",
            "Microsoft.Network/networkSecurityGroups",
            HashMap::from([(
                "securityRules".into(),
                serde_json::json!([{
                    "name": "AllowAll",
                    "properties": {
                        "sourceAddressPrefix": "*",
                        "destinationPortRange": "*",
                        "access": "Allow",
                        "direction": "Inbound"
                    }
                }]),
            )]),
        ),
        azure_resource(
            "demoaks",
            "Microsoft.ContainerService/managedClusters",
            HashMap::from([
                ("enableRBAC".into(), serde_json::json!(false)),
                (
                    "networkProfile".into(),
                    serde_json::json!({"networkPolicy": "none"}),
                ),
            ]),
        ),
    ]
}

/// Shorthand builder for sample resources.
pub(crate) fn azure_resource(
    name: &str,
    rtype: &str,
    properties: HashMap<String, serde_json::Value>,
) -> AzureResource {
    AzureResource {
        resource_id: format!(
            "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/demo-rg/providers/{rtype}/{name}"
        ),
        resource_type: rtype.into(),
        name: name.into(),
        resource_group: "demo-rg".into(),
        location: "eastus".into(),
        properties,
    }
}
