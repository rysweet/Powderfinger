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
    BlobContainer,
    PrivateEndpoint,
    AppServicePlan,
    DiagnosticSetting,
    EntraIdUser,
    EntraIdGroup,
    EntraIdDirectoryRole,
    AppRegistration,
    ExchangeOnlineMailbox,
    LogicApp,
    PimRoleAssignment,
    AccessPolicy,
}

// ─── Multi-cloud types (#222) ───────────────────────────────────────

/// Cloud provider for multi-cloud support.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum CloudProvider {
    Azure,
    Aws,
    Gcp,
}

impl std::fmt::Display for CloudProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Azure => write!(f, "Azure"),
            Self::Aws => write!(f, "AWS"),
            Self::Gcp => write!(f, "GCP"),
        }
    }
}

/// AWS resource types.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AwsResourceType {
    S3Bucket,
    Ec2Instance,
    IamRole,
    IamPolicy,
    LambdaFunction,
    RdsInstance,
    DynamoDbTable,
    SqsQueue,
    SnsTopicPolicy,
    CloudTrail,
    Vpc,
    SecurityGroup,
    KmsKey,
    SecretsManagerSecret,
    ElbLoadBalancer,
    EcsCluster,
    EksCluster,
    CloudFrontDistribution,
}

/// GCP resource types.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum GcpResourceType {
    CloudStorage,
    ComputeInstance,
    IamServiceAccount,
    CloudFunction,
    CloudSql,
    BigQueryDataset,
    PubSubTopic,
    GkeCluster,
    CloudKms,
    SecretManager,
    VpcNetwork,
    FirewallRule,
    CloudRun,
}

/// Cloud-agnostic resource type wrapper (preserves AzureResourceType).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(tag = "provider", content = "resource_type")]
pub enum CloudResourceType {
    Azure(AzureResourceType),
    Aws(AwsResourceType),
    Gcp(GcpResourceType),
}

impl CloudResourceType {
    /// Get the cloud provider for this resource type.
    pub fn provider(&self) -> CloudProvider {
        match self {
            Self::Azure(_) => CloudProvider::Azure,
            Self::Aws(_) => CloudProvider::Aws,
            Self::Gcp(_) => CloudProvider::Gcp,
        }
    }
}

/// Cross-cloud resource category for grouping equivalent resources.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ResourceCategory {
    Compute,
    Storage,
    Database,
    Network,
    Identity,
    Secrets,
    Messaging,
    Monitoring,
    Container,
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

/// Kind of relationship between two resources
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum RelationType {
    AccessPolicy,
    VnetIntegration,
    PrivateEndpoint,
    DataConnection,
    IdentityBinding,
    DiagnosticSink,
    NetworkPeering,
    SubnetDelegation,
    HttpRoute,
}

/// A directed relationship between two named resources.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ResourceRelation {
    pub from_resource: String,
    pub to_resource: String,
    pub relation_type: RelationType,
    pub description: String,
}

/// Describes a specific misconfiguration to apply to a resource.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MisconfigSpec {
    pub resource_ref: String,
    pub config_path: String,
    pub vulnerable_value: serde_json::Value,
    pub secure_value: serde_json::Value,
    pub description: String,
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
    pub relations: Vec<ResourceRelation>,
    pub misconfig_specs: Vec<MisconfigSpec>,
    pub shared_config: HashMap<String, serde_json::Value>,
    pub notes: Vec<String>,
}

impl ResourcePlan {
    pub fn new(weakness_id: impl Into<String>) -> Self {
        Self {
            weakness_id: weakness_id.into(),
            resources: Vec::new(),
            relations: Vec::new(),
            misconfig_specs: Vec::new(),
            shared_config: HashMap::new(),
            notes: Vec::new(),
        }
    }

    pub fn add_resource(&mut self, resource: Resource) {
        self.resources.push(resource);
    }

    pub fn add_relation(&mut self, relation: ResourceRelation) {
        self.relations.push(relation);
    }

    pub fn add_misconfig_spec(&mut self, spec: MisconfigSpec) {
        self.misconfig_specs.push(spec);
    }

    pub fn resource_types(&self) -> Vec<&AzureResourceType> {
        self.resources.iter().map(|r| &r.resource_type).collect()
    }

    /// Find a resource by name.
    pub fn find_resource(&self, name: &str) -> Option<&Resource> {
        self.resources.iter().find(|r| r.name == name)
    }

    /// Return relations where `name` is the source.
    pub fn relations_from(&self, name: &str) -> Vec<&ResourceRelation> {
        self.relations
            .iter()
            .filter(|r| r.from_resource == name)
            .collect()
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

    #[test]
    fn test_resource_relation_roundtrip() {
        let rel = ResourceRelation {
            from_resource: "app-cwe532".into(),
            to_resource: "kv-cwe532".into(),
            relation_type: RelationType::AccessPolicy,
            description: "webapp accesses keyvault secrets".into(),
        };
        let json = serde_json::to_string(&rel).unwrap();
        let parsed: ResourceRelation = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, rel);
    }

    #[test]
    fn test_misconfig_spec_roundtrip() {
        let spec = MisconfigSpec {
            resource_ref: "kv-cwe532".into(),
            config_path: "access_policy.permissions".into(),
            vulnerable_value: serde_json::json!("all"),
            secure_value: serde_json::json!("get"),
            description: "overly permissive access policy".into(),
        };
        let json = serde_json::to_string(&spec).unwrap();
        let parsed: MisconfigSpec = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, spec);
    }

    #[test]
    fn test_plan_relations_and_lookup() {
        let mut plan = ResourcePlan::new("CWE-test");
        plan.add_resource(Resource {
            resource_type: AzureResourceType::WebApp,
            name: "app".into(),
            configuration: HashMap::new(),
            intentional_misconfigs: vec![],
            depends_on: vec![],
        });
        plan.add_relation(ResourceRelation {
            from_resource: "app".into(),
            to_resource: "kv".into(),
            relation_type: RelationType::AccessPolicy,
            description: "test".into(),
        });
        assert!(plan.find_resource("app").is_some());
        assert!(plan.find_resource("missing").is_none());
        assert_eq!(plan.relations_from("app").len(), 1);
        assert_eq!(plan.relations_from("kv").len(), 0);
    }
}

#[cfg(test)]
#[path = "resource_multicloud_tests.rs"]
mod resource_multicloud_tests;
