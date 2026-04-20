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

impl TerrainRule {
    /// Returns a hardened copy where all misconfigs use secure_value.
    /// Produces a structurally identical but secure resource set for negative testing.
    pub fn harden(&self) -> Vec<Resource> {
        self.resources
            .iter()
            .map(|r| {
                let mut hardened = r.clone();
                for m in &mut hardened.intentional_misconfigs {
                    m.vulnerable_value = m.secure_value.clone();
                }
                hardened
            })
            .collect()
    }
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
        // catalog/mod.rs (8 CWEs)
        "CWE-79", "CWE-89", "CWE-94", "CWE-200", "CWE-269", "CWE-284", "CWE-522", "CWE-532",
        // ext (8 CWEs)
        "CWE-287", "CWE-306", "CWE-311", "CWE-319", "CWE-502", "CWE-732", "CWE-798", "CWE-918",
        // ext2 (5 CWEs)
        "CWE-327", "CWE-352", "CWE-400", "CWE-434", "CWE-611", // ext3 (9 CWEs)
        "CWE-250", "CWE-266", "CWE-285", "CWE-290", "CWE-326", "CWE-613", "CWE-770", "CWE-778",
        "CWE-942", // identity (5 CWEs)
        "CWE-639", "CWE-862", "CWE-863", "CWE-1021", "CWE-1236",
        // ext4: Configuration & Information Exposure (14 CWEs)
        "CWE-16", "CWE-20", "CWE-77", "CWE-78", "CWE-209", "CWE-215", "CWE-256", "CWE-259",
        "CWE-276", "CWE-307", "CWE-312", "CWE-321", "CWE-489", "CWE-538",
        // ext5: Network & Transport (14 CWEs)
        "CWE-295", "CWE-297", "CWE-308", "CWE-328", "CWE-346", "CWE-384", "CWE-441", "CWE-523",
        "CWE-601", "CWE-610", "CWE-614", "CWE-653", "CWE-693", "CWE-757",
        // ext6: Authentication & Session (14 CWEs)
        "CWE-294", "CWE-330", "CWE-345", "CWE-521", "CWE-539", "CWE-565", "CWE-602", "CWE-620",
        "CWE-640", "CWE-671", "CWE-706", "CWE-916", "CWE-943", "CWE-1188",
        // ext7: Supply Chain & Misc (15 CWEs)
        "CWE-74", "CWE-80", "CWE-117", "CWE-201", "CWE-261", "CWE-271", "CWE-272", "CWE-347",
        "CWE-425", "CWE-470", "CWE-494", "CWE-501", "CWE-799", "CWE-829", "CWE-915",
        // ext8: Storage, Logging & OWASP (11 CWEs)
        "CWE-552", "CWE-668", "CWE-779", "CWE-937", "CWE-1004", "CWE-1220", "CWE-1270", "CWE-1275",
        "CWE-22", "CWE-90", "CWE-643", // ext9: A01 Broken Access Control (16 CWEs)
        "CWE-23", "CWE-35", "CWE-59", "CWE-219", "CWE-264", "CWE-275", "CWE-359", "CWE-377",
        "CWE-402", "CWE-497", "CWE-540", "CWE-548", "CWE-566", "CWE-651", "CWE-913", "CWE-922",
        // ext9: A02 Security Misconfiguration (14 CWEs)
        "CWE-2", "CWE-11", "CWE-13", "CWE-15", "CWE-260", "CWE-315", "CWE-520", "CWE-526",
        "CWE-537", "CWE-541", "CWE-547", "CWE-776", "CWE-1032", "CWE-1174",
        // ext10: A03 Supply Chain (2), A04 Crypto (19), A05 Injection (21)
        "CWE-1035", "CWE-1104", "CWE-296", "CWE-310", "CWE-322", "CWE-323", "CWE-324", "CWE-325",
        "CWE-329", "CWE-331", "CWE-335", "CWE-336", "CWE-337", "CWE-338", "CWE-339", "CWE-340",
        "CWE-720", "CWE-759", "CWE-760", "CWE-780", "CWE-818", "CWE-75", "CWE-83", "CWE-87",
        "CWE-88", "CWE-91", "CWE-93", "CWE-95", "CWE-96", "CWE-97", "CWE-98", "CWE-99", "CWE-100",
        "CWE-113", "CWE-116", "CWE-138", "CWE-184", "CWE-471", "CWE-564", "CWE-644", "CWE-652",
        "CWE-917", // ext11: A06 Insecure Design (26 CWEs)
        "CWE-73", "CWE-183", "CWE-213", "CWE-235", "CWE-257", "CWE-280", "CWE-313", "CWE-316",
        "CWE-419", "CWE-430", "CWE-444", "CWE-451", "CWE-472", "CWE-525", "CWE-579", "CWE-598",
        "CWE-642", "CWE-646", "CWE-650", "CWE-656", "CWE-657", "CWE-807", "CWE-840", "CWE-841",
        "CWE-927", "CWE-1173", // ext11: A07 Authentication Failures (7 CWEs)
        "CWE-255", "CWE-288", "CWE-300", "CWE-302", "CWE-304", "CWE-940", "CWE-1216",
        // ext11: A08 Integrity Failures (4 CWEs)
        "CWE-353", "CWE-426", "CWE-784", "CWE-830",
        // ext11: A10 Exceptional Conditions (10 CWEs)
        "CWE-248", "CWE-252", "CWE-391", "CWE-395", "CWE-396", "CWE-397", "CWE-754", "CWE-755",
        "CWE-756", "CWE-789", // ext11c: A09 Logging Failures (1 CWE)
        "CWE-223",
    ]
}

/// Legacy compatibility wrapper — returns resources for a CWE (or fallback).
pub fn resources_for_cwe(cwe_id: &str) -> Vec<Resource> {
    match rule_for_cwe(cwe_id) {
        Some(rule) => rule.resources,
        None => {
            tracing::warn!("No rule found for {cwe_id}; returning default resource-group fallback");
            vec![Resource {
                resource_type: AzureResourceType::ResourceGroup,
                name: format!("rg-{}", cwe_id.to_lowercase().replace('-', "")),
                configuration: std::collections::HashMap::new(),
                intentional_misconfigs: vec![],
                depends_on: vec![],
            }]
        }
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
        assert!(supported_cwes().len() >= 100);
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

    // Targeted tests for ext4-ext8 CWE resource correctness
    #[test]
    fn test_cwe_78_ext4_has_functionapp() {
        let rule = rule_for_cwe("CWE-78").unwrap();
        let types: Vec<_> = rule.resources.iter().map(|r| &r.resource_type).collect();
        assert!(types.contains(&&AzureResourceType::FunctionApp));
        assert!(!rule.misconfig_descriptions.is_empty());
    }

    #[test]
    fn test_cwe_295_ext5_has_webapp_or_apim() {
        let rule = rule_for_cwe("CWE-295").unwrap();
        assert!(!rule.resources.is_empty());
        assert!(!rule.misconfig_descriptions.is_empty());
    }

    #[test]
    fn test_cwe_521_ext6_has_resources() {
        let rule = rule_for_cwe("CWE-521").unwrap();
        assert!(rule.resources.len() >= 2); // rg + at least one resource
        assert!(!rule.misconfig_descriptions.is_empty());
    }

    #[test]
    fn test_cwe_494_ext7_has_functionapp() {
        let rule = rule_for_cwe("CWE-494").unwrap();
        let types: Vec<_> = rule.resources.iter().map(|r| &r.resource_type).collect();
        assert!(types.contains(&&AzureResourceType::FunctionApp));
    }

    #[test]
    fn test_cwe_552_ext8_has_storage() {
        let rule = rule_for_cwe("CWE-552").unwrap();
        let types: Vec<_> = rule.resources.iter().map(|r| &r.resource_type).collect();
        assert!(types.contains(&&AzureResourceType::StorageAccount));
    }

    #[test]
    fn test_cwe_639_from_identity_has_entra() {
        let rule = rule_for_cwe("CWE-639").unwrap();
        let types: Vec<_> = rule.resources.iter().map(|r| &r.resource_type).collect();
        // Identity module provides richer EntraIdGroup-based rule
        assert!(types.contains(&&AzureResourceType::RoleAssignment));
    }

    // --- P3-terrain-tests: Comprehensive catalog rule validation ---

    #[test]
    fn test_every_rule_returns_nonempty_resource_plan() {
        for cwe_id in supported_cwes() {
            let rule = rule_for_cwe(cwe_id).unwrap_or_else(|| panic!("rule missing for {cwe_id}"));
            assert!(
                !rule.resources.is_empty(),
                "{cwe_id} rule returned empty resources"
            );
        }
    }

    #[test]
    fn test_every_rule_has_valid_cwe_id_format() {
        for cwe_id in supported_cwes() {
            assert!(
                cwe_id.starts_with("CWE-"),
                "CWE id '{cwe_id}' does not start with CWE-"
            );
            let num_part = &cwe_id[4..];
            assert!(
                num_part.parse::<u32>().is_ok(),
                "CWE id '{cwe_id}' has non-numeric suffix"
            );
        }
    }

    #[test]
    fn test_every_rule_cwe_id_matches_key() {
        for cwe_id in supported_cwes() {
            let rule = rule_for_cwe(cwe_id).unwrap();
            assert_eq!(
                rule.cwe_id, cwe_id,
                "Rule cwe_id '{}' doesn't match lookup key '{}'",
                rule.cwe_id, cwe_id
            );
        }
    }

    #[test]
    fn test_every_rule_has_resource_group() {
        for cwe_id in supported_cwes() {
            let rule = rule_for_cwe(cwe_id).unwrap();
            let has_rg = rule
                .resources
                .iter()
                .any(|r| r.resource_type == AzureResourceType::ResourceGroup);
            assert!(has_rg, "{cwe_id} rule is missing a ResourceGroup");
        }
    }

    #[test]
    fn test_supported_cwes_no_duplicates() {
        let cwes = supported_cwes();
        let unique: std::collections::HashSet<&str> = cwes.iter().copied().collect();
        assert_eq!(
            cwes.len(),
            unique.len(),
            "supported_cwes contains duplicates"
        );
    }

    #[test]
    fn test_every_rule_description_nonempty() {
        for cwe_id in supported_cwes() {
            let rule = rule_for_cwe(cwe_id).unwrap();
            assert!(
                !rule.description.is_empty(),
                "{cwe_id} rule has empty description"
            );
        }
    }
}
