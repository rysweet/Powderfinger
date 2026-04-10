use crate::levels::EvalLevel;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Result of running an evaluation at a specific level
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalResult {
    pub level: EvalLevel,
    pub passed: bool,
    pub total_tests: usize,
    pub passed_tests: usize,
    pub failed_tests: usize,
    pub details: Vec<String>,
    pub timestamp: DateTime<Utc>,
}

/// Runs evaluations at specified levels
#[derive(Debug, Clone)]
pub struct EvalRunner {
    results: Vec<EvalResult>,
}

impl EvalRunner {
    pub fn new() -> Self {
        Self {
            results: Vec::new(),
        }
    }

    #[tracing::instrument(skip_all, fields(level = ?result.level))]
    pub fn record_result(&mut self, result: EvalResult) {
        tracing::info!(passed = result.passed, "Recording eval result");
        self.results.push(result);
    }

    pub fn results(&self) -> &[EvalResult] {
        &self.results
    }

    pub fn passed_levels(&self) -> Vec<EvalLevel> {
        self.results
            .iter()
            .filter(|r| r.passed)
            .map(|r| r.level)
            .collect()
    }

    pub fn highest_passing_level(&self) -> Option<EvalLevel> {
        self.passed_levels().into_iter().max()
    }
}

impl Default for EvalRunner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_eval_runner() {
        let mut runner = EvalRunner::new();
        runner.record_result(EvalResult {
            level: EvalLevel::L1CweLookup,
            passed: true,
            total_tests: 10,
            passed_tests: 10,
            failed_tests: 0,
            details: vec!["All CWE lookups succeeded".into()],
            timestamp: Utc::now(),
        });
        assert_eq!(runner.passed_levels(), vec![EvalLevel::L1CweLookup]);
        assert_eq!(runner.highest_passing_level(), Some(EvalLevel::L1CweLookup));
    }
}
