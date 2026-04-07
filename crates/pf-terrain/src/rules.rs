use pf_types::resource::{AzureResourceType, Resource};
use std::collections::HashMap;

/// Rule-based mapping from CWE classes to required Azure resources
pub fn resources_for_cwe(cwe_id: &str) -> Vec<Resource> {
    match cwe_id {
        "CWE-532" => vec![
            Resource {
                resource_type: AzureResourceType::ResourceGroup,
                name: "rg-cwe532".into(),
                configuration: HashMap::new(),
                intentional_misconfigs: vec![],
                depends_on: vec![],
            },
            Resource {
                resource_type: AzureResourceType::LogAnalytics,
                name: "log-cwe532".into(),
                configuration: HashMap::new(),
                intentional_misconfigs: vec![],
                depends_on: vec!["rg-cwe532".into()],
            },
            Resource {
                resource_type: AzureResourceType::WebApp,
                name: "app-cwe532".into(),
                configuration: HashMap::new(),
                intentional_misconfigs: vec![],
                depends_on: vec!["rg-cwe532".into()],
            },
            Resource {
                resource_type: AzureResourceType::KeyVault,
                name: "kv-cwe532".into(),
                configuration: HashMap::new(),
                intentional_misconfigs: vec![],
                depends_on: vec!["rg-cwe532".into()],
            },
        ],
        "CWE-522" => vec![
            Resource {
                resource_type: AzureResourceType::ResourceGroup,
                name: "rg-cwe522".into(),
                configuration: HashMap::new(),
                intentional_misconfigs: vec![],
                depends_on: vec![],
            },
            Resource {
                resource_type: AzureResourceType::KeyVault,
                name: "kv-cwe522".into(),
                configuration: HashMap::new(),
                intentional_misconfigs: vec![],
                depends_on: vec!["rg-cwe522".into()],
            },
            Resource {
                resource_type: AzureResourceType::ManagedIdentity,
                name: "mi-cwe522".into(),
                configuration: HashMap::new(),
                intentional_misconfigs: vec![],
                depends_on: vec!["rg-cwe522".into()],
            },
        ],
        "CWE-269" => vec![
            Resource {
                resource_type: AzureResourceType::ResourceGroup,
                name: "rg-cwe269".into(),
                configuration: HashMap::new(),
                intentional_misconfigs: vec![],
                depends_on: vec![],
            },
            Resource {
                resource_type: AzureResourceType::ServicePrincipal,
                name: "sp-cwe269".into(),
                configuration: HashMap::new(),
                intentional_misconfigs: vec![],
                depends_on: vec![],
            },
            Resource {
                resource_type: AzureResourceType::RoleAssignment,
                name: "ra-cwe269".into(),
                configuration: HashMap::new(),
                intentional_misconfigs: vec![],
                depends_on: vec!["sp-cwe269".into()],
            },
        ],
        _ => vec![Resource {
            resource_type: AzureResourceType::ResourceGroup,
            name: format!("rg-{}", cwe_id.to_lowercase().replace('-', "")),
            configuration: HashMap::new(),
            intentional_misconfigs: vec![],
            depends_on: vec![],
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cwe_532_resources() {
        let resources = resources_for_cwe("CWE-532");
        assert_eq!(resources.len(), 4);
        let types: Vec<_> = resources.iter().map(|r| &r.resource_type).collect();
        assert!(types.contains(&&AzureResourceType::LogAnalytics));
        assert!(types.contains(&&AzureResourceType::KeyVault));
    }

    #[test]
    fn test_unknown_cwe_gets_resource_group() {
        let resources = resources_for_cwe("CWE-999");
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0].resource_type, AzureResourceType::ResourceGroup);
    }
}
