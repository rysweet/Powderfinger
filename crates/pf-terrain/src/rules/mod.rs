use pf_types::resource::{AzureResourceType, Misconfiguration, Resource};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

mod catalog;

/// A terrain rule mapping a CWE to required Azure resources and misconfigs
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerrainRule {
    pub cwe_id: String,
    pub description: String,
    pub resources: Vec<Resource>,
    pub misconfig_descriptions: Vec<String>,
}

/// Build a resource with optional config and misconfigs in one call.
pub(crate) fn res(
    rtype: AzureResourceType,
    name: &str,
    deps: &[&str],
    cfg: Vec<(&str, serde_json::Value)>,
    misconfigs: Vec<Misconfiguration>,
) -> Resource {
    Resource {
        resource_type: rtype,
        name: name.into(),
        configuration: cfg
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect::<HashMap<_, _>>(),
        intentional_misconfigs: misconfigs,
        depends_on: deps.iter().map(|s| s.to_string()).collect(),
    }
}

pub(crate) fn mc(
    name: &str,
    desc: &str,
    setting: &str,
    vuln: serde_json::Value,
    secure: serde_json::Value,
    cwe: &str,
) -> Misconfiguration {
    Misconfiguration {
        name: name.into(),
        description: desc.into(),
        setting: setting.into(),
        vulnerable_value: vuln,
        secure_value: secure,
        cwe_ids: vec![cwe.into()],
    }
}

pub(crate) fn rg(cwe: &str) -> Resource {
    res(
        AzureResourceType::ResourceGroup,
        &format!("rg-{}", &cwe[4..]),
        &[],
        vec![],
        vec![],
    )
}

/// Return terrain rule for a CWE, or None if unknown.
pub fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    catalog::rule_for_cwe(cwe_id)
}

/// List all CWE ids with terrain rules.
pub fn supported_cwes() -> Vec<&'static str> {
    vec![
        "CWE-79", "CWE-89", "CWE-94", "CWE-200", "CWE-250", "CWE-266", "CWE-269", "CWE-284",
        "CWE-285", "CWE-287", "CWE-290", "CWE-306", "CWE-311", "CWE-319", "CWE-326", "CWE-327",
        "CWE-352", "CWE-400", "CWE-434", "CWE-502", "CWE-522", "CWE-532", "CWE-611", "CWE-613",
        "CWE-639", "CWE-732", "CWE-770", "CWE-778", "CWE-798", "CWE-862", "CWE-863", "CWE-918",
        "CWE-942", "CWE-1021", "CWE-1236",
    ]
}

/// Legacy compatibility wrapper — returns resources for a CWE (or fallback).
pub fn resources_for_cwe(cwe_id: &str) -> Vec<Resource> {
    match rule_for_cwe(cwe_id) {
        Some(rule) => rule.resources,
        None => vec![Resource {
            resource_type: AzureResourceType::ResourceGroup,
            name: format!("rg-{}", cwe_id.to_lowercase().replace('-', "")),
            configuration: std::collections::HashMap::new(),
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

    #[test]
    fn test_all_supported_cwes_resolve() {
        for cwe in supported_cwes() {
            let rule = rule_for_cwe(cwe);
            assert!(rule.is_some(), "missing rule for {cwe}");
            let r = rule.unwrap();
            assert!(!r.resources.is_empty(), "no resources for {cwe}");
            assert!(
                !r.misconfig_descriptions.is_empty(),
                "no misconfig desc for {cwe}"
            );
        }
    }

    #[test]
    fn test_supported_cwes_count() {
        assert!(supported_cwes().len() >= 35);
    }

    #[test]
    fn test_cwe_89_has_sql_database() {
        let rule = rule_for_cwe("CWE-89").unwrap();
        let types: Vec<_> = rule.resources.iter().map(|r| &r.resource_type).collect();
        assert!(types.contains(&&AzureResourceType::SqlDatabase));
        assert!(types.contains(&&AzureResourceType::WebApp));
    }

    #[test]
    fn test_cwe_918_has_vnet() {
        let rule = rule_for_cwe("CWE-918").unwrap();
        let types: Vec<_> = rule.resources.iter().map(|r| &r.resource_type).collect();
        assert!(types.contains(&&AzureResourceType::VirtualNetwork));
        assert!(types.contains(&&AzureResourceType::Subnet));
    }

    #[test]
    fn test_terrain_rule_serialization() {
        let rule = rule_for_cwe("CWE-79").unwrap();
        let json = serde_json::to_string(&rule).unwrap();
        let parsed: TerrainRule = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.cwe_id, "CWE-79");
    }
}
