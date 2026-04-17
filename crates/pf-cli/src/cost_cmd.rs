//! Shared pre-flight cost gate helpers for deploy + scenario commands.

use anyhow::Result;
use pf_deployer::{CostEstimate, estimate_for_dir};
use std::path::Path;

/// Exit code emitted when the estimate exceeds the `--max-cost` ceiling.
pub const EXIT_OVER_BUDGET: i32 = 6;

/// Outcome of the pre-flight gate.
pub enum GateOutcome {
    /// Caller may proceed with deploy.
    Proceed,
    /// `--estimate-cost` was supplied; estimate already printed, exit 0.
    EstimatedOnly,
}

/// Run the pre-flight cost gate.
///
/// * If `estimate_only` is true, prints the estimate and returns
///   [`GateOutcome::EstimatedOnly`] so the caller can return early.
/// * If `max_cost` is set and exceeded, prints the estimate and
///   terminates the process with exit [`EXIT_OVER_BUDGET`].
/// * Otherwise prints the estimate (when enforcement is active) and
///   returns [`GateOutcome::Proceed`].
pub fn run_gate(dir: &Path, max_cost: Option<f64>, estimate_only: bool) -> Result<GateOutcome> {
    if !estimate_only && max_cost.is_none() {
        return Ok(GateOutcome::Proceed);
    }
    let estimate = estimate_for_dir(dir)?;
    print!("{}", estimate.format_report());

    if estimate_only {
        return Ok(GateOutcome::EstimatedOnly);
    }
    if let Some(limit) = max_cost {
        enforce_limit(&estimate, limit);
    }
    Ok(GateOutcome::Proceed)
}

fn enforce_limit(estimate: &CostEstimate, limit: f64) {
    if estimate.exceeds(limit) {
        eprintln!(
            "❌ Cost gate: estimated ${:.2}/mo exceeds --max-cost ${:.2}/mo",
            estimate.estimated_monthly_usd, limit
        );
        std::process::exit(EXIT_OVER_BUDGET);
    }
    println!(
        "✓ Cost gate: estimated ${:.2}/mo ≤ --max-cost ${:.2}/mo",
        estimate.estimated_monthly_usd, limit
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_is_noop_when_no_flags() {
        let dir = tempfile::tempdir().unwrap();
        // No TF files, no flags → Proceed without touching the dir.
        let out = run_gate(dir.path(), None, false).unwrap();
        assert!(matches!(out, GateOutcome::Proceed));
    }

    #[test]
    fn gate_estimate_only_returns_early() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("main.tf"),
            r#"resource "azurerm_storage_account" "s" {}"#,
        )
        .unwrap();
        let out = run_gate(dir.path(), None, true).unwrap();
        assert!(matches!(out, GateOutcome::EstimatedOnly));
    }

    #[test]
    fn gate_proceeds_when_under_budget() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("main.tf"),
            r#"resource "azurerm_storage_account" "s" {}"#,
        )
        .unwrap();
        let out = run_gate(dir.path(), Some(1_000.0), false).unwrap();
        assert!(matches!(out, GateOutcome::Proceed));
    }
}
