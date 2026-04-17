//! Orchestration for the `powderfinger scan-plan` subcommand.
//!
//! Reads a `terraform show -json plan.out` document, normalizes its
//! create/update resource changes via [`crate::scan_plan_normalize`],
//! runs the static scanner from `pf-investigate`, applies severity
//! gating, and emits the chosen output format via
//! [`crate::scan_plan_format`].

#![warn(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

/// Hard cap on the size of a plan JSON we will load into memory.
/// Plans larger than this are rejected before parsing to bound DoS / OOM
/// risk on adversarial input. See SECURITY_REQUIREMENTS §2.
pub const MAX_PLAN_BYTES: u64 = 50 * 1024 * 1024;

use pf_investigate::scanner::StaticScanner;
use pf_types::weakness::Severity;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::scan_plan_format::{self, OutputFormat};
use crate::scan_plan_normalize;

/// Arguments accepted by `scan-plan`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanPlanArgs {
    /// Path to a `terraform show -json plan.out` document.
    pub plan: PathBuf,
    /// Output format (default: text).
    pub format: OutputFormat,
    /// Severity threshold at which the command exits non-zero.
    pub fail_on: Severity,
    /// Optional path to write the rendered output to (default: stdout).
    pub output: Option<PathBuf>,
}

#[derive(Debug, Error)]
pub enum ScanPlanError {
    #[error("failed to read plan file '{path}': {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("plan file '{path}' is {size} bytes; refusing to load (max {max} bytes)")]
    PlanTooLarge { path: String, size: u64, max: u64 },
    #[error("failed to parse plan JSON: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("normalize error: {0}")]
    Normalize(#[from] crate::scan_plan_normalize::NormalizeError),
    #[error("failed to write output '{path}': {source}")]
    Write {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// Run the scan-plan subcommand. Returns the process exit code.
///
/// Exit codes:
/// - `0` — clean (no findings ≥ fail-on threshold)
/// - `2` — findings ≥ fail-on threshold
pub fn run(args: ScanPlanArgs) -> Result<i32, ScanPlanError> {
    let meta = std::fs::metadata(&args.plan).map_err(|source| ScanPlanError::Read {
        path: args.plan.display().to_string(),
        source,
    })?;
    if meta.len() > MAX_PLAN_BYTES {
        return Err(ScanPlanError::PlanTooLarge {
            path: args.plan.display().to_string(),
            size: meta.len(),
            max: MAX_PLAN_BYTES,
        });
    }
    let bytes = std::fs::read(&args.plan).map_err(|source| ScanPlanError::Read {
        path: args.plan.display().to_string(),
        source,
    })?;
    let plan: serde_json::Value = serde_json::from_slice(&bytes)?;

    let resources = scan_plan_normalize::plan_to_resources(&plan)?;
    let scanner = StaticScanner::new();
    let findings = scanner.scan(&resources);

    let rendered = scan_plan_format::format(args.format, &findings);

    if let Some(path) = &args.output {
        std::fs::write(path, &rendered).map_err(|source| ScanPlanError::Write {
            path: path.display().to_string(),
            source,
        })?;
    } else {
        print!("{rendered}");
        if !rendered.ends_with('\n') {
            println!();
        }
    }

    let gated = findings.iter().any(|f| f.severity >= args.fail_on);
    Ok(if gated { 2 } else { 0 })
}
