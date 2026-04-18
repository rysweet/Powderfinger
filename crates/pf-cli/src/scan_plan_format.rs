//! Output formatting for `powderfinger scan-plan` findings.
//!
//! Four formats are supported:
//! - `text` — human-readable summary
//! - `json` — machine-readable findings array
//! - `sarif` — SARIF 2.1.0 (delegates to `pf_investigate::report_formats`)
//! - `github-pr-comment` — markdown table suitable for `gh pr comment --body-file`

use std::fmt::Write as _;
use std::str::FromStr;

use pf_agent::context::Finding;
use pf_investigate::report_formats::to_sarif_string;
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
        match s.to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "sarif" => Ok(Self::Sarif),
            "github-pr-comment" | "github_pr_comment" => Ok(Self::GithubPrComment),
            other => Err(ParseFormatError(other.to_string())),
        }
    }
}

/// Maximum number of findings rendered into a `github-pr-comment` body.
///
/// GitHub caps issue/PR comment bodies at ~65 KB; we cap finding rows
/// well below that and append a truncation notice when applicable.
pub const PR_COMMENT_MAX_FINDINGS: usize = 50;

/// Render findings to the chosen output format.
pub fn format(format: OutputFormat, findings: &[Finding]) -> String {
    match format {
        OutputFormat::Text => render_text(findings),
        OutputFormat::Json => render_json(findings),
        OutputFormat::Sarif => to_sarif_string(findings),
        OutputFormat::GithubPrComment => render_pr_comment(findings),
    }
}

/// Render the human-readable text summary. Public for direct unit testing.
pub fn render_text(findings: &[Finding]) -> String {
    if findings.is_empty() {
        return "No findings — plan is clean.\n".to_string();
    }
    let mut out = String::new();
    // writeln! into String is infallible; expect makes intent explicit.
    writeln!(out, "Found {} finding(s):", findings.len()).expect("write to String is infallible");
    for f in findings {
        writeln!(
            out,
            "  [{:?}] {} — {} on {} ({})",
            f.severity, f.cwe_id, f.title, f.resource_id, f.resource_type
        )
        .expect("write to String is infallible");
        writeln!(out, "      evidence: {}", f.evidence).expect("write to String is infallible");
        if let Some(rem) = &f.remediation {
            writeln!(out, "      remediation: {rem}").expect("write to String is infallible");
        }
    }
    out
}

/// Render the JSON findings array. Public for direct unit testing.
pub fn render_json(findings: &[Finding]) -> String {
    serde_json::to_string_pretty(findings).unwrap_or_else(|_| "[]".to_string())
}

/// Render the markdown PR comment body. Public for direct unit testing.
pub fn render_pr_comment(findings: &[Finding]) -> String {
    let mut out = String::new();
    if findings.is_empty() {
        out.push_str("### 🟢 powderfinger scan-plan: no findings\n\n");
        out.push_str("Terraform plan scanned cleanly — no CWE matches.\n");
        return out;
    }
    writeln!(
        out,
        "### 🛑 powderfinger scan-plan: {} finding(s)\n",
        findings.len()
    )
    .expect("write to String is infallible");
    out.push_str("| Severity | CWE | Resource | Title | Evidence | Remediation |\n");
    out.push_str("| --- | --- | --- | --- | --- | --- |\n");
    let shown = findings.len().min(PR_COMMENT_MAX_FINDINGS);
    for f in &findings[..shown] {
        writeln!(
            out,
            "| {:?} | {} | `{}` | {} | {} | {} |",
            f.severity,
            f.cwe_id,
            md_escape(&f.resource_id),
            md_escape(&f.title),
            md_escape(&f.evidence),
            md_escape(f.remediation.as_deref().unwrap_or("—"))
        )
        .expect("write to String is infallible");
    }
    if findings.len() > shown {
        let extra = findings.len() - shown;
        writeln!(
            out,
            "\n_…{extra} more finding(s) truncated. Run `powderfinger scan-plan` locally for the full list._"
        )
        .expect("write to String is infallible");
    }
    out
}

fn md_escape(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}
