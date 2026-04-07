use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Azure resource types that can be provisioned for killchain terrain
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AzureResourceType {
    KeyVault,
    WebApp,
    FunctionApp,
    StorageAccount,
    SqlDatabase,
    CosmosDb,
    VirtualMachine,
    ContainerInstance,
    ServiceBus,
    EventHub,
    LogAnalytics,
    AppInsights,
    ManagedIdentity,
    ServicePrincipal,
    RoleAssignment,
    VirtualNetwork,
    Subnet,
    NetworkSecurityGroup,
    ApiManagement,
    RedisCache,
    ContainerRegistry,
    KubernetesCluster,
    ResourceGroup,
}

impl std::fmt::Display for AzureResourceType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = serde_json::to_value(self)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_else(|| format!("{:?}", self));
        write!(f, "{}", s)
    }
}

/// An intentional misconfiguration applied to a resource
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Misconfiguration {
    pub name: String,
    pub description: String,
    pub setting: String,
    pub vulnerable_value: serde_json::Value,
    pub secure_value: serde_json::Value,
    pub cwe_ids: Vec<String>,
}

/// A resource required for demonstrating a weakness
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Resource {
    pub resource_type: AzureResourceType,
    pub name: String,
    pub configuration: HashMap<String, serde_json::Value>,
    pub intentional_misconfigs: Vec<Misconfiguration>,
    pub depends_on: Vec<String>,
}

/// A complete resource plan for a weakness
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ResourcePlan {
    pub weakness_id: String,
    pub resources: Vec<Resource>,
    pub shared_config: HashMap<String, serde_json::Value>,
    pub notes: Vec<String>,
}

impl ResourcePlan {
    pub fn new(weakness_id: impl Into<String>) -> Self {
        Self {
            weakness_id: weakness_id.into(),
            resources: Vec::new(),
            shared_config: HashMap::new(),
            notes: Vec::new(),
        }
    }

    pub fn add_resource(&mut self, resource: Resource) {
        self.resources.push(resource);
    }

    pub fn resource_types(&self) -> Vec<&AzureResourceType> {
        self.resources.iter().map(|r| &r.resource_type).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_azure_resource_type_serialization() {
        let rt = AzureResourceType::KeyVault;
        let json = serde_json::to_string(&rt).unwrap();
        assert_eq!(json, "\"key_vault\"");
        let parsed: AzureResourceType = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, rt);
    }

    #[test]
    fn test_resource_plan_builder() {
        let mut plan = ResourcePlan::new("CWE-532");
        plan.add_resource(Resource {
            resource_type: AzureResourceType::LogAnalytics,
            name: "log-workspace".into(),
            configuration: HashMap::new(),
            intentional_misconfigs: vec![],
            depends_on: vec![],
        });
        plan.add_resource(Resource {
            resource_type: AzureResourceType::KeyVault,
            name: "secret-vault".into(),
            configuration: HashMap::new(),
            intentional_misconfigs: vec![Misconfiguration {
                name: "overly_permissive_access".into(),
                description: "Access policy allows all principals".into(),
                setting: "access_policy".into(),
                vulnerable_value: serde_json::json!({"permissions": "all"}),
                secure_value: serde_json::json!({"permissions": "minimal"}),
                cwe_ids: vec!["CWE-532".into()],
            }],
            depends_on: vec!["log-workspace".into()],
        });
        assert_eq!(plan.resources.len(), 2);
        assert_eq!(plan.resource_types().len(), 2);
    }

    #[test]
    fn test_misconfiguration_roundtrip() {
        let mc = Misconfiguration {
            name: "test".into(),
            description: "test desc".into(),
            setting: "test_setting".into(),
            vulnerable_value: serde_json::json!("bad"),
            secure_value: serde_json::json!("good"),
            cwe_ids: vec!["CWE-79".into()],
        };
        let json = serde_json::to_string(&mc).unwrap();
        let parsed: Misconfiguration = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, mc);
    }
}
