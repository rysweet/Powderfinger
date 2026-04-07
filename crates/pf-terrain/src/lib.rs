//! CWE to Azure resource terrain planning.

pub mod connections;
pub mod planner;
pub mod rules;

pub use planner::TerrainPlanner;

#[cfg(test)]
mod tests {
    #[test]
    fn test_crate_loads() {
        assert!(true);
    }
}
