//! Output formatting for `powderfinger scan-plan` findings.
//!
//! Four formats are supported:
//! - `text` — human-readable summary
//! - `json` — machine-readable findings array
//! - `sarif` — SARIF 2.1.0 (delegates to `pf_investigate::report_formats`)
//! - `github-pr-comment` — markdown table suitable for `gh pr comment --body-file`

#![warn(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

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

/// Maximum length, in characters, of any single finding's evidence string
/// rendered into a `github-pr-comment` body. Bounds accidental disclosure
/// of credentials embedded in plan input. See SECURITY_REQUIREMENTS §3.
pub const PR_COMMENT_MAX_EVIDENCE: usize = 500;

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
    let _ = writeln!(out, "Found {} finding(s):", findings.len());
    for f in findings {
        let _ = writeln!(
            out,
            "  [{:?}] {} — {} on {} ({})",
            f.severity,
            sanitize_for_terminal(&f.cwe_id),
            sanitize_for_terminal(&f.title),
            sanitize_for_terminal(&f.resource_id),
            sanitize_for_terminal(&f.resource_type),
        );
        let _ = writeln!(
            out,
            "      evidence: {}",
            sanitize_for_terminal(&f.evidence)
        );
        if let Some(rem) = &f.remediation {
            let _ = writeln!(out, "      remediation: {}", sanitize_for_terminal(rem));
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
    let _ = writeln!(
        out,
        "### 🛑 powderfinger scan-plan: {} finding(s)\n",
        findings.len()
    );
    out.push_str("| Severity | CWE | Resource | Title | Evidence | Remediation |\n");
    out.push_str("| --- | --- | --- | --- | --- | --- |\n");
    let shown = findings.len().min(PR_COMMENT_MAX_FINDINGS);
    for f in &findings[..shown] {
        let evidence = truncate_chars(&f.evidence, PR_COMMENT_MAX_EVIDENCE);
        let remediation_owned = f.remediation.as_deref().unwrap_or("—").to_string();
        let _ = writeln!(
            out,
            "| {:?} | {} | `{}` | {} | {} | {} |",
            f.severity,
            md_escape(&f.cwe_id),
            md_escape_code(&f.resource_id),
            md_escape(&f.title),
            md_escape(&evidence),
            md_escape(&remediation_owned),
        );
    }
    if findings.len() > shown {
        let extra = findings.len() - shown;
        let _ = writeln!(
            out,
            "\n_…{extra} more finding(s) truncated. Run `powderfinger scan-plan` locally for the full list._"
        );
    }
    out
}

/// Escape a string for use as a Markdown table cell.
///
/// Strips C0 control characters (preventing ANSI / line-injection attacks
/// that could break out of the surrounding cell) and escapes the
/// metacharacters that have structural meaning in GFM tables / rendering:
/// pipe, backslash, backtick, angle brackets, and brackets. Newlines are
/// replaced with spaces so a single row stays on one line.
fn md_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\n' | '\r' | '\t' => out.push(' '),
            // Strip remaining C0 / DEL controls (incl. ESC \x1B used by ANSI).
            c if (c as u32) < 0x20 || c as u32 == 0x7F => {}
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '`' => out.push_str("\\`"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            c => out.push(c),
        }
    }
    out
}

/// Escape a string for use inside a backticked code span in a Markdown
/// table cell. Backticks must not appear (they would close the span);
/// pipe must be escaped (table delimiter); control chars stripped.
fn md_escape_code(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\n' | '\r' | '\t' => out.push(' '),
            c if (c as u32) < 0x20 || c as u32 == 0x7F => {}
            '`' => out.push('\''),
            '|' => out.push_str("\\|"),
            c => out.push(c),
        }
    }
    out
}

/// Strip C0 / DEL control characters from a string before printing to a
/// terminal. Prevents ANSI escape injection (terminal hijack) via
/// attacker-controlled resource names / property values surfaced in
/// finding text. Tab is preserved.
fn sanitize_for_terminal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\t' | '\n' => out.push(ch),
            c if (c as u32) < 0x20 || c as u32 == 0x7F => {}
            c => out.push(c),
        }
    }
    out
}

/// Truncate a string to at most `max_chars` Unicode scalar values, appending
/// `…` when truncation occurred. Char-aware, never panics on multibyte input.
fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars).collect();
    out.push('…');
    out
}
