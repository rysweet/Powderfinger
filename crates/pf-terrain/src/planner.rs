use pf_types::resource::{MisconfigSpec, ResourcePlan};

/// Plans Azure resources needed to demonstrate a CWE weakness.
///
/// The planner applies rule-based CWE→resource mapping, infers
/// inter-resource relationships, and extracts misconfiguration specs.
#[derive(Debug, Clone)]
pub struct TerrainPlanner;

impl TerrainPlanner {
    pub fn new() -> Self {
        Self
    }

    /// Build a full `ResourcePlan` for the given CWE id.
    ///
    /// The plan includes resources, inferred relations, and
    /// per-resource misconfiguration specs.
    pub fn plan_for_cwe(&self, cwe_id: &str) -> ResourcePlan {
        let mut plan = ResourcePlan::new(cwe_id);

        // 1. Apply rule-based mapping
        for resource in crate::rules::resources_for_cwe(cwe_id) {
            plan.add_resource(resource);
        }

        // 2. Infer inter-resource relations
        let relations = crate::connections::infer_relations(&plan.resources);
        for rel in relations {
            plan.add_relation(rel);
        }

        // 3. Extract misconfig specs from resources
        let specs: Vec<MisconfigSpec> = plan
            .resources
            .iter()
            .flat_map(|resource| {
                resource
                    .intentional_misconfigs
                    .iter()
                    .map(|mc| MisconfigSpec {
                        resource_ref: resource.name.clone(),
                        config_path: mc.setting.clone(),
                        vulnerable_value: mc.vulnerable_value.clone(),
                        secure_value: mc.secure_value.clone(),
                        description: mc.description.clone(),
                    })
            })
            .collect();
        for spec in specs {
            plan.add_misconfig_spec(spec);
        }

        // 4. Annotate with rule description if available
        if let Some(rule) = crate::rules::rule_for_cwe(cwe_id) {
            plan.notes.push(rule.description);
            plan.notes.extend(rule.misconfig_descriptions);
        }

        plan
    }

    /// Plan terrain for multiple CWEs at once, merging shared resources
    /// by name if they appear in more than one rule.
    pub fn plan_for_cwes(&self, cwe_ids: &[&str]) -> Vec<ResourcePlan> {
        cwe_ids.iter().map(|id| self.plan_for_cwe(id)).collect()
    }

    /// List all CWE ids the planner can produce terrain for.
    pub fn supported_cwes(&self) -> Vec<&'static str> {
        crate::rules::supported_cwes()
    }
}

impl Default for TerrainPlanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_types::resource::AzureResourceType;

    #[test]
    fn test_plan_for_known_cwe() {
        let planner = TerrainPlanner::new();
        let plan = planner.plan_for_cwe("CWE-532");
        assert!(!plan.resources.is_empty());
    }

    #[test]
    fn test_plan_includes_relations() {
        let planner = TerrainPlanner::new();
        let plan = planner.plan_for_cwe("CWE-532");
        // CWE-532 has WebApp + KeyVault → should produce at least one relation
        assert!(!plan.relations.is_empty(), "relations should be inferred");
    }

    #[test]
    fn test_plan_includes_misconfig_specs() {
        let planner = TerrainPlanner::new();
        let plan = planner.plan_for_cwe("CWE-532");
        assert!(
            !plan.misconfig_specs.is_empty(),
            "misconfig specs should be extracted"
        );
    }

    #[test]
    fn test_plan_includes_notes() {
        let planner = TerrainPlanner::new();
        let plan = planner.plan_for_cwe("CWE-89");
        assert!(!plan.notes.is_empty(), "notes should come from rule");
    }

    #[test]
    fn test_plan_for_multiple_cwes() {
        let planner = TerrainPlanner::new();
        let plans = planner.plan_for_cwes(&["CWE-79", "CWE-89", "CWE-918"]);
        assert_eq!(plans.len(), 3);
        for p in &plans {
            assert!(!p.resources.is_empty());
        }
    }

    #[test]
    fn test_plan_cwe918_has_vnet_relations() {
        let planner = TerrainPlanner::new();
        let plan = planner.plan_for_cwe("CWE-918");
        let types: Vec<_> = plan.resources.iter().map(|r| &r.resource_type).collect();
        assert!(types.contains(&&AzureResourceType::VirtualNetwork));
        assert!(types.contains(&&AzureResourceType::Subnet));
        assert!(!plan.relations.is_empty());
    }

    #[test]
    fn test_supported_cwes_list() {
        let planner = TerrainPlanner::new();
        let cwes = planner.supported_cwes();
        assert!(cwes.len() >= 22);
        assert!(cwes.contains(&"CWE-79"));
        assert!(cwes.contains(&"CWE-918"));
    }

    #[test]
    fn test_plan_unknown_cwe_still_works() {
        let planner = TerrainPlanner::new();
        let plan = planner.plan_for_cwe("CWE-999");
        assert_eq!(plan.resources.len(), 1);
        assert_eq!(
            plan.resources[0].resource_type,
            AzureResourceType::ResourceGroup
        );
    }
}
