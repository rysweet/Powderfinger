//! CWE to Azure resource terrain planning (default), plus an AWS pilot.

pub mod aws;
pub mod connections;
pub mod planner;
pub mod rules;

pub use planner::TerrainPlanner;

#[cfg(test)]
mod tests {
    #[test]
    fn test_crate_modules_accessible() {
        // Verify key re-exports are accessible
        let _planner = crate::TerrainPlanner::new();
        assert!(!crate::rules::supported_cwes().is_empty());
    }
}
