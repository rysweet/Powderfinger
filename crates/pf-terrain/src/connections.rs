use pf_types::resource::{AzureResourceType, RelationType, Resource, ResourceRelation};

/// Infer inter-resource relationships from a set of resources.
///
/// Scans resources for common patterns (e.g. WebApp + KeyVault → AccessPolicy,
/// WebApp + Subnet → VnetIntegration) and returns the relations.
pub fn infer_relations(resources: &[Resource]) -> Vec<ResourceRelation> {
    let mut relations = Vec::new();
    let lookup: Vec<(&str, &AzureResourceType)> = resources
        .iter()
        .map(|r| (r.name.as_str(), &r.resource_type))
        .collect();

    for (i, (a_name, a_type)) in lookup.iter().enumerate() {
        for (b_name, b_type) in lookup.iter().skip(i + 1) {
            if let Some(rels) = pair_relations(a_name, a_type, b_name, b_type) {
                relations.extend(rels);
            }
            if let Some(rels) = pair_relations(b_name, b_type, a_name, a_type) {
                relations.extend(rels);
            }
        }
    }

    // de-duplicate (from,to,type) triples
    relations.sort_by(|a, b| {
        (&a.from_resource, &a.to_resource).cmp(&(&b.from_resource, &b.to_resource))
    });
    relations.dedup_by(|a, b| {
        a.from_resource == b.from_resource
            && a.to_resource == b.to_resource
            && a.relation_type == b.relation_type
    });
    relations
}

/// Check a directed pair and return any relations where `a → b`.
fn pair_relations(
    a_name: &str,
    a_type: &AzureResourceType,
    b_name: &str,
    b_type: &AzureResourceType,
) -> Option<Vec<ResourceRelation>> {
    use AzureResourceType::*;
    let mut out = Vec::new();

    match (a_type, b_type) {
        // WebApp / FunctionApp → KeyVault: access policy
        (WebApp | FunctionApp, KeyVault) => {
            out.push(rel(
                a_name,
                b_name,
                RelationType::AccessPolicy,
                "App accesses KeyVault secrets via access policy",
            ));
        }
        // WebApp / FunctionApp → StorageAccount: data connection
        (WebApp | FunctionApp, StorageAccount) => {
            out.push(rel(
                a_name,
                b_name,
                RelationType::DataConnection,
                "App reads/writes storage data",
            ));
        }
        // WebApp / FunctionApp → SqlDatabase / CosmosDb: data connection
        (WebApp | FunctionApp, SqlDatabase | CosmosDb) => {
            out.push(rel(
                a_name,
                b_name,
                RelationType::DataConnection,
                "App connects to database",
            ));
        }
        // WebApp / FunctionApp → Subnet: VNet integration
        (WebApp | FunctionApp, Subnet) => {
            out.push(rel(
                a_name,
                b_name,
                RelationType::VnetIntegration,
                "App integrated into VNet via subnet delegation",
            ));
        }
        // ManagedIdentity → any app: identity binding
        (ManagedIdentity, WebApp | FunctionApp | ContainerInstance | KubernetesCluster) => {
            out.push(rel(
                a_name,
                b_name,
                RelationType::IdentityBinding,
                "Managed identity assigned to compute resource",
            ));
        }
        // Any resource → LogAnalytics / AppInsights: diagnostic sink
        (_, LogAnalytics | AppInsights)
            if !matches!(a_type, LogAnalytics | AppInsights | ResourceGroup) =>
        {
            out.push(rel(
                a_name,
                b_name,
                RelationType::DiagnosticSink,
                "Resource sends diagnostics to log workspace",
            ));
        }
        // Subnet → VirtualNetwork
        (Subnet, VirtualNetwork) => {
            out.push(rel(
                a_name,
                b_name,
                RelationType::SubnetDelegation,
                "Subnet belongs to virtual network",
            ));
        }
        // ApiManagement → WebApp / FunctionApp: HTTP route
        (ApiManagement, WebApp | FunctionApp) => {
            out.push(rel(
                a_name,
                b_name,
                RelationType::HttpRoute,
                "API management proxies to backend app",
            ));
        }
        // PrivateEndpoint → anything except ResourceGroup
        (PrivateEndpoint, _) if !matches!(b_type, ResourceGroup | PrivateEndpoint) => {
            out.push(rel(
                a_name,
                b_name,
                RelationType::PrivateEndpoint,
                "Private endpoint to resource",
            ));
        }
        // BlobContainer → StorageAccount (ownership)
        (BlobContainer, StorageAccount) => {
            out.push(rel(
                a_name,
                b_name,
                RelationType::DataConnection,
                "Blob container lives in storage account",
            ));
        }
        _ => {}
    }

    if out.is_empty() { None } else { Some(out) }
}

fn rel(from: &str, to: &str, rtype: RelationType, desc: &str) -> ResourceRelation {
    ResourceRelation {
        from_resource: from.into(),
        to_resource: to.into(),
        relation_type: rtype,
        description: desc.into(),
    }
}

/// Network topology helper: does the resource set need a VNet?
pub fn needs_vnet(resources: &[Resource]) -> bool {
    resources.iter().any(|r| {
        matches!(
            r.resource_type,
            AzureResourceType::Subnet
                | AzureResourceType::VirtualNetwork
                | AzureResourceType::PrivateEndpoint
        ) || r
            .configuration
            .get("vnet_integration")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    })
}

/// Check whether a managed identity is present.
pub fn has_managed_identity(resources: &[Resource]) -> bool {
    resources
        .iter()
        .any(|r| r.resource_type == AzureResourceType::ManagedIdentity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn simple(rt: AzureResourceType, name: &str) -> Resource {
        Resource {
            resource_type: rt,
            name: name.into(),
            configuration: HashMap::new(),
            intentional_misconfigs: vec![],
            depends_on: vec![],
        }
    }

    #[test]
    fn test_webapp_keyvault_relation() {
        let resources = vec![
            simple(AzureResourceType::WebApp, "app"),
            simple(AzureResourceType::KeyVault, "kv"),
        ];
        let rels = infer_relations(&resources);
        assert_eq!(rels.len(), 1);
        assert_eq!(rels[0].relation_type, RelationType::AccessPolicy);
        assert_eq!(rels[0].from_resource, "app");
        assert_eq!(rels[0].to_resource, "kv");
    }

    #[test]
    fn test_functionapp_cosmosdb_relation() {
        let resources = vec![
            simple(AzureResourceType::FunctionApp, "func"),
            simple(AzureResourceType::CosmosDb, "db"),
        ];
        let rels = infer_relations(&resources);
        assert!(
            rels.iter()
                .any(|r| r.relation_type == RelationType::DataConnection)
        );
    }

    #[test]
    fn test_webapp_subnet_vnet_integration() {
        let resources = vec![
            simple(AzureResourceType::WebApp, "app"),
            simple(AzureResourceType::Subnet, "subnet"),
        ];
        let rels = infer_relations(&resources);
        assert!(
            rels.iter()
                .any(|r| r.relation_type == RelationType::VnetIntegration)
        );
    }

    #[test]
    fn test_apim_routes_to_webapp() {
        let resources = vec![
            simple(AzureResourceType::ApiManagement, "apim"),
            simple(AzureResourceType::WebApp, "app"),
        ];
        let rels = infer_relations(&resources);
        assert!(
            rels.iter()
                .any(|r| r.relation_type == RelationType::HttpRoute)
        );
    }

    #[test]
    fn test_diagnostic_sink_inference() {
        let resources = vec![
            simple(AzureResourceType::KeyVault, "kv"),
            simple(AzureResourceType::LogAnalytics, "log"),
        ];
        let rels = infer_relations(&resources);
        assert!(
            rels.iter()
                .any(|r| r.relation_type == RelationType::DiagnosticSink)
        );
    }

    #[test]
    fn test_needs_vnet() {
        let no_vnet = vec![simple(AzureResourceType::WebApp, "app")];
        assert!(!needs_vnet(&no_vnet));
        let with_vnet = vec![simple(AzureResourceType::VirtualNetwork, "vnet")];
        assert!(needs_vnet(&with_vnet));
    }

    #[test]
    fn test_no_duplicate_relations() {
        let resources = vec![
            simple(AzureResourceType::WebApp, "app"),
            simple(AzureResourceType::KeyVault, "kv"),
        ];
        let rels = infer_relations(&resources);
        // Should only have one access-policy relation, not duplicated
        let access = rels
            .iter()
            .filter(|r| r.relation_type == RelationType::AccessPolicy)
            .count();
        assert_eq!(access, 1);
    }
}
