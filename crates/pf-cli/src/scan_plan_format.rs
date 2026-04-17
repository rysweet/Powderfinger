//! Output formatting for `powderfinger scan-plan` findings.
//!
//! Four formats are supported:
//! - `text` — human-readable summary
//! - `json` — machine-readable findings array
//! - `sarif` — SARIF 2.1.0 (delegates to `pf_investigate::report_formats`)
//! - `github-pr-comment` — markdown table suitable for `gh pr comment --body-file`

use std::str::FromStr;

use pf_agent::context::Finding;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Selectable output format for the `scan-plan` subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OutputFormat {
    Text,
    Json,
    Sarif,
    GithubPrComment,
}

#[derive(Debug, Error)]
#[error("unknown output format '{0}' (expected: text, json, sarif, github-pr-comment)")]
pub struct ParseFormatError(pub String);

impl FromStr for OutputFormat {
    type Err = ParseFormatError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let _ = s;
        unimplemented!("OutputFormat::from_str — implementation pending")
    }
}

/// Maximum number of findings rendered into a `github-pr-comment` body.
///
/// GitHub caps issue/PR comment bodies at ~65 KB; we cap finding rows
/// well below that and append a truncation notice when applicable.
pub const PR_COMMENT_MAX_FINDINGS: usize = 50;

/// Render findings to the chosen output format.
pub fn format(format: OutputFormat, findings: &[Finding]) -> String {
    let _ = (format, findings);
    unimplemented!("scan_plan_format::format — implementation pending")
}

/// Render the markdown PR comment body. Public for direct unit testing.
pub fn render_pr_comment(findings: &[Finding]) -> String {
    let _ = findings;
    unimplemented!("scan_plan_format::render_pr_comment — implementation pending")
}

/// Render the human-readable text summary. Public for direct unit testing.
pub fn render_text(findings: &[Finding]) -> String {
    let _ = findings;
    unimplemented!("scan_plan_format::render_text — implementation pending")
}

/// Render the JSON findings array. Public for direct unit testing.
pub fn render_json(findings: &[Finding]) -> String {
    let _ = findings;
    unimplemented!("scan_plan_format::render_json — implementation pending")
}
