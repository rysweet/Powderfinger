//! L1-L12 progressive evaluation framework for Powderfinger.

pub mod benchmark_index;
pub mod eval_history;
pub mod levels;
pub mod owasp;
pub mod owasp_top10;
pub mod runner;

pub use eval_history::EvalHistory;
pub use levels::EvalLevel;
pub use runner::EvalRunner;

#[cfg(test)]
mod tests {
    #[test]
    fn test_crate_modules_accessible() {
        // Verify key re-exports are accessible
        let _level = crate::EvalLevel::L1CweLookup;
        let runner = crate::EvalRunner::new();
        assert!(format!("{:?}", runner).contains("EvalRunner"));
    }
}
