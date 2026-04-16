//! End-to-end closed-loop pipeline — bridge layer.
//!
//! Provides the resource bridge that converts pf-terrain `Resource`s into
//! pf-agent `AzureResource`s suitable for the pf-investigate scanner, plus
//! shared result types used by both library tests and the CLI.

use pf_agent::context::AzureResource;
use pf_terraform::TerraformGenerator;
use pf_terrain::planner::TerrainPlanner;
use pf_terrain::rules;
use pf_types::resource::{AzureResourceType, Resource, ResourcePlan};
use pf_types::terraform::TerraformTemplate;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Errors that can occur during E2E pipeline execution.
#[derive(Debug, thiserror::Error)]
pub enum E2eError {
    #[error("CWE '{0}' not found in terrain rules")]
    CweNotFound(String),
    #[error("Terraform generation produced empty output for '{0}'")]
    EmptyTerraform(String),
}

// ---------------------------------------------------------------------------
// Result types
// ---------------------------------------------------------------------------

/// Outcome of a single CWE end-to-end pipeline run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eResult {
    pub cwe_id: String,
    pub terrain_generated: bool,
    pub terraform_generated: bool,
    pub scanner_detected: bool,
    pub score: f64,
    pub resource_count: usize,
    pub finding_count: usize,
    pub findings: Vec<pf_agent::context::Finding>,
    pub terraform_lines: usize,
}

/// Outcome of a batch E2E run across multiple CWEs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eBatchResult {
    pub results: Vec<E2eResult>,
    pub total: usize,
    pub detected: usize,
    pub overall_score: f64,
}

// ---------------------------------------------------------------------------
// Resource bridging: pf-types Resource → pf-agent AzureResource
// ---------------------------------------------------------------------------

/// Map a pf-types `AzureResourceType` to a scanner-compatible ARM type string.
pub fn resource_type_to_scanner_string(rt: &AzureResourceType) -> &'static str {
    match rt {
        AzureResourceType::KeyVault => "Microsoft.KeyVault/vaults",
        AzureResourceType::WebApp => "Microsoft.Web/sites",
        AzureResourceType::FunctionApp => "Microsoft.Web/sites",
        AzureResourceType::StorageAccount => "Microsoft.Storage/storageAccounts",
        AzureResourceType::SqlDatabase => "Microsoft.Sql/servers",
        AzureResourceType::CosmosDb => "Microsoft.DocumentDB/databaseAccounts",
        AzureResourceType::VirtualMachine => "Microsoft.Compute/virtualMachines",
        AzureResourceType::ContainerInstance => "Microsoft.ContainerInstance/containerGroups",
        AzureResourceType::ServiceBus => "Microsoft.ServiceBus/namespaces",
        AzureResourceType::EventHub => "Microsoft.EventHub/namespaces",
        AzureResourceType::LogAnalytics => "Microsoft.OperationalInsights/workspaces",
        AzureResourceType::AppInsights => "Microsoft.Insights/components",
        AzureResourceType::ManagedIdentity => "Microsoft.ManagedIdentity/userAssignedIdentities",
        AzureResourceType::ServicePrincipal => "Microsoft.AAD/servicePrincipals",
        AzureResourceType::RoleAssignment => "Microsoft.Authorization/roleAssignments",
        AzureResourceType::VirtualNetwork => "Microsoft.Network/virtualNetworks",
        AzureResourceType::Subnet => "Microsoft.Network/virtualNetworks/subnets",
        AzureResourceType::NetworkSecurityGroup => "Microsoft.Network/networkSecurityGroups",
        AzureResourceType::ApiManagement => "Microsoft.ApiManagement/service",
        AzureResourceType::RedisCache => "Microsoft.Cache/redis",
        AzureResourceType::ContainerRegistry => "Microsoft.ContainerRegistry/registries",
        AzureResourceType::KubernetesCluster => "Microsoft.ContainerService/managedClusters",
        AzureResourceType::ResourceGroup => "Microsoft.Resources/resourceGroups",
        AzureResourceType::BlobContainer => {
            "Microsoft.Storage/storageAccounts/blobServices/containers"
        }
        AzureResourceType::PrivateEndpoint => "Microsoft.Network/privateEndpoints",
        AzureResourceType::AppServicePlan => "Microsoft.Web/serverfarms",
        AzureResourceType::DiagnosticSetting => "Microsoft.Insights/diagnosticSettings",
        AzureResourceType::EntraIdUser => "Microsoft.AAD/users",
        AzureResourceType::EntraIdGroup => "Microsoft.AAD/groups",
        AzureResourceType::EntraIdDirectoryRole => "Microsoft.AAD/directoryRoles",
        AzureResourceType::AppRegistration => "Microsoft.AAD/applications",
        AzureResourceType::ExchangeOnlineMailbox => "Microsoft.Exchange/mailboxes",
        AzureResourceType::LogicApp => "Microsoft.Logic/workflows",
        AzureResourceType::PimRoleAssignment => {
            "Microsoft.Authorization/roleEligibilityScheduleRequests"
        }
        AzureResourceType::AccessPolicy => "Microsoft.KeyVault/vaults/accessPolicies",
    }
}

/// Convert snake_case to camelCase.
pub fn snake_to_camel(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut capitalize_next = false;
    for ch in s.chars() {
        if ch == '_' {
            capitalize_next = true;
        } else if capitalize_next {
            result.extend(ch.to_uppercase());
            capitalize_next = false;
        } else {
            result.push(ch);
        }
    }
    result
}

/// Bridge a pf-types `Resource` to a scanner-compatible `AzureResource`.
///
/// Properties are populated from both the resource configuration and from
/// intentional misconfigurations (using vulnerable values). Both the original
/// key and a camelCase alias are inserted so the scanner can match either.
pub fn resource_to_azure_resource(resource: &Resource, cwe_id: &str) -> AzureResource {
    let mut properties: HashMap<String, serde_json::Value> = HashMap::new();

    // Copy configuration entries, flattening one level of nested objects
    for (key, value) in &resource.configuration {
        properties.insert(key.clone(), value.clone());
        let camel = snake_to_camel(key);
        if camel != *key {
            properties.insert(camel, value.clone());
        }
        if let Some(obj) = value.as_object() {
            for (nested_key, nested_val) in obj {
                properties.insert(nested_key.clone(), nested_val.clone());
            }
        }
    }

    // Apply intentional misconfigurations as properties (vulnerable values)
    for mc in &resource.intentional_misconfigs {
        let setting = &mc.setting;
        properties.insert(setting.clone(), mc.vulnerable_value.clone());
        let camel = snake_to_camel(setting);
        if camel != *setting {
            properties.insert(camel, mc.vulnerable_value.clone());
        }
    }

    let resource_type = resource_type_to_scanner_string(&resource.resource_type);
    AzureResource {
        resource_id: format!(
            "/subscriptions/e2e/resourceGroups/rg-{cwe_id}/{}",
            resource.name
        ),
        resource_type: resource_type.to_string(),
        name: resource.name.clone(),
        resource_group: format!("rg-{cwe_id}"),
        location: "eastus".to_string(),
        properties,
    }
}

/// Bridge an entire `ResourcePlan` to a vector of `AzureResource`s.
pub fn plan_to_azure_resources(plan: &ResourcePlan) -> Vec<AzureResource> {
    plan.resources
        .iter()
        .map(|r| resource_to_azure_resource(r, &plan.weakness_id))
        .collect()
}

// ---------------------------------------------------------------------------
// Terrain + Terraform generation (scanner-free)
// ---------------------------------------------------------------------------

/// Generate terrain + terraform for a CWE, returning the plan, template,
/// and bridged AzureResources. Does NOT run the scanner (no pf-investigate dep).
pub fn generate_for_cwe(
    cwe_id: &str,
) -> Result<(ResourcePlan, TerraformTemplate, Vec<AzureResource>), E2eError> {
    let _rule = rules::rule_for_cwe(cwe_id).ok_or_else(|| E2eError::CweNotFound(cwe_id.into()))?;
    let planner = TerrainPlanner::new();
    let plan = planner.plan_for_cwe(cwe_id);
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);
    if template.main_tf.is_empty() {
        return Err(E2eError::EmptyTerraform(cwe_id.into()));
    }
    let azure_resources = plan_to_azure_resources(&plan);
    Ok((plan, template, azure_resources))
}

#[cfg(test)]
#[path = "e2e_tests.rs"]
mod tests;
