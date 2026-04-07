use pf_types::resource::ResourcePlan;

/// Plans Azure resources needed to demonstrate a CWE weakness
pub struct TerrainPlanner;

impl TerrainPlanner {
    pub fn new() -> Self {
        Self
    }

    pub fn plan_for_cwe(&self, cwe_id: &str) -> ResourcePlan {
        let mut plan = ResourcePlan::new(cwe_id);

        // Apply rule-based mapping
        for resource in crate::rules::resources_for_cwe(cwe_id) {
            plan.add_resource(resource);
        }

        plan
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

    #[test]
    fn test_plan_for_known_cwe() {
        let planner = TerrainPlanner::new();
        let plan = planner.plan_for_cwe("CWE-532");
        assert!(!plan.resources.is_empty());
    }
}
