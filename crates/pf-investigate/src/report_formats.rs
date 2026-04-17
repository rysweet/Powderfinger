//! Output format converters for findings — SARIF 2.1.0 and HTML.
//!
//! Implements typed SARIF 2.1.0 structs (no external SARIF dependency) and a
//! self-contained, dark-mode-ready HTML report. Both formats operate directly
//! on `&[Finding]` so they can be used independently of `InvestigationReport`.

use pf_agent::context::Finding;
use pf_types::weakness::Severity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const SARIF_SCHEMA: &str = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";
const TOOL_NAME: &str = "powderfinger";

// ---------------------------------------------------------------------------
// SARIF 2.1.0 typed structs (minimal subset needed for Code-Scanning uploads)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifLog {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub version: String,
    pub runs: Vec<SarifRun>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifRun {
    pub tool: SarifTool,
    pub results: Vec<SarifResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifTool {
    pub driver: SarifDriver,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifDriver {
    pub name: String,
    pub version: String,
    #[serde(rename = "informationUri", skip_serializing_if = "Option::is_none")]
    pub information_uri: Option<String>,
    pub rules: Vec<SarifRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifRule {
    pub id: String,
    pub name: String,
    #[serde(rename = "shortDescription")]
    pub short_description: SarifMessage,
    #[serde(rename = "fullDescription", skip_serializing_if = "Option::is_none")]
    pub full_description: Option<SarifMessage>,
    #[serde(rename = "helpUri", skip_serializing_if = "Option::is_none")]
    pub help_uri: Option<String>,
    #[serde(rename = "defaultConfiguration")]
    pub default_configuration: SarifRuleConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifRuleConfig {
    pub level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifResult {
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    pub level: String,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<SarifResultProperties>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifMessage {
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    pub physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    pub artifact_location: SarifArtifactLocation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifArtifactLocation {
    pub uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifResultProperties {
    pub severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(rename = "resourceType", skip_serializing_if = "Option::is_none")]
    pub resource_type: Option<String>,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Map a finding severity to a SARIF `level`.
///
/// Critical/High → `error`, Medium → `warning`, Low → `note`.
pub fn sarif_level(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

/// Build a SARIF 2.1.0 log as a typed struct.
pub fn build_sarif_log(findings: &[Finding]) -> SarifLog {
    let rules = build_rules(findings);
    let results: Vec<SarifResult> = findings.iter().map(finding_to_result).collect();

    SarifLog {
        schema: SARIF_SCHEMA.to_string(),
        version: SARIF_VERSION.to_string(),
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: TOOL_NAME.to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    information_uri: Some(
                        "https://github.com/cloud-ecosystem-security/Powderfinger".to_string(),
                    ),
                    rules,
                },
            },
            results,
        }],
    }
}

/// Build a SARIF 2.1.0 JSON value for the given findings.
pub fn to_sarif(findings: &[Finding]) -> serde_json::Value {
    serde_json::to_value(build_sarif_log(findings)).unwrap_or_else(|_| serde_json::json!({}))
}

/// Build a pretty-printed SARIF 2.1.0 JSON string for the given findings.
pub fn to_sarif_string(findings: &[Finding]) -> String {
    serde_json::to_string_pretty(&build_sarif_log(findings)).unwrap_or_else(|_| "{}".into())
}

fn build_rules(findings: &[Finding]) -> Vec<SarifRule> {
    let mut by_cwe: BTreeMap<String, &Finding> = BTreeMap::new();
    for f in findings {
        by_cwe.entry(f.cwe_id.clone()).or_insert(f);
    }
    by_cwe
        .into_iter()
        .map(|(cwe_id, f)| {
            let cwe_num = cwe_id.strip_prefix("CWE-").unwrap_or(&cwe_id);
            SarifRule {
                id: cwe_id.clone(),
                name: sanitize_rule_name(&f.title),
                short_description: SarifMessage {
                    text: f.title.clone(),
                },
                full_description: Some(SarifMessage {
                    text: f.description.clone(),
                }),
                help_uri: Some(format!(
                    "https://cwe.mitre.org/data/definitions/{cwe_num}.html"
                )),
                default_configuration: SarifRuleConfig {
                    level: sarif_level(&f.severity).to_string(),
                },
            }
        })
        .collect()
}

fn sanitize_rule_name(title: &str) -> String {
    title
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(64)
        .collect()
}

fn finding_to_result(f: &Finding) -> SarifResult {
    SarifResult {
        rule_id: f.cwe_id.clone(),
        level: sarif_level(&f.severity).to_string(),
        message: SarifMessage {
            text: f.description.clone(),
        },
        locations: vec![SarifLocation {
            physical_location: SarifPhysicalLocation {
                artifact_location: SarifArtifactLocation {
                    uri: normalize_uri(&f.resource_id),
                },
            },
        }],
        properties: Some(SarifResultProperties {
            severity: format!("{:?}", f.severity).to_lowercase(),
            remediation: f.remediation.clone(),
            resource_type: if f.resource_type.is_empty() {
                None
            } else {
                Some(f.resource_type.clone())
            },
        }),
    }
}

fn normalize_uri(resource_id: &str) -> String {
    if resource_id.is_empty() {
        "unknown".to_string()
    } else {
        resource_id.to_string()
    }
}

// ---------------------------------------------------------------------------
// HTML report
// ---------------------------------------------------------------------------

/// Build a standalone, dark-mode-ready HTML report for the findings.
pub fn to_html(findings: &[Finding]) -> String {
    let total = findings.len();
    let mut by_sev: BTreeMap<&'static str, usize> = BTreeMap::new();
    for f in findings {
        *by_sev.entry(severity_key(&f.severity)).or_insert(0) += 1;
    }
    let stat = |k: &str| by_sev.get(k).copied().unwrap_or(0);

    let mut grouped: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
    for f in findings {
        grouped.entry(f.resource_id.clone()).or_default().push(f);
    }

    let mut out = String::with_capacity(2048 + total * 256);
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    out.push_str("<title>Powderfinger Investigation Report</title>");
    out.push_str(HTML_STYLE);
    out.push_str("</head><body><main>");
    out.push_str("<h1>Powderfinger Investigation Report</h1>");
    out.push_str("<section class=\"summary\"><h2>Summary</h2><ul class=\"stats\">");
    out.push_str(&format!(
        "<li><span>Total</span><strong>{total}</strong></li>"
    ));
    out.push_str(&format!(
        "<li class=\"sev-critical\"><span>Critical</span><strong>{}</strong></li>",
        stat("critical")
    ));
    out.push_str(&format!(
        "<li class=\"sev-high\"><span>High</span><strong>{}</strong></li>",
        stat("high")
    ));
    out.push_str(&format!(
        "<li class=\"sev-medium\"><span>Medium</span><strong>{}</strong></li>",
        stat("medium")
    ));
    out.push_str(&format!(
        "<li class=\"sev-low\"><span>Low</span><strong>{}</strong></li>",
        stat("low")
    ));
    out.push_str("</ul></section>");

    out.push_str("<section><h2>Findings by Resource</h2>");
    if grouped.is_empty() {
        out.push_str("<p class=\"empty\">No findings.</p>");
    }
    for (resource_id, items) in &grouped {
        out.push_str("<details class=\"resource\"><summary><code>");
        out.push_str(&escape_html(resource_id));
        out.push_str(&format!(
            "</code> <span class=\"count\">{}</span></summary>",
            items.len()
        ));
        out.push_str("<ul class=\"findings\">");
        for f in items {
            let sev = severity_key(&f.severity);
            out.push_str(&format!("<li class=\"sev-{sev}\">"));
            out.push_str(&format!(
                "<div class=\"hdr\"><span class=\"badge sev-{sev}\">{}</span> <strong>{}</strong> <span class=\"cwe\">{}</span></div>",
                escape_html(&format!("{:?}", f.severity)),
                escape_html(&f.title),
                escape_html(&f.cwe_id),
            ));
            out.push_str(&format!(
                "<p class=\"desc\">{}</p>",
                escape_html(&f.description)
            ));
            if let Some(rem) = &f.remediation {
                out.push_str(&format!(
                    "<p class=\"rem\"><em>Remediation:</em> {}</p>",
                    escape_html(rem)
                ));
            }
            out.push_str("</li>");
        }
        out.push_str("</ul></details>");
    }
    out.push_str("</section></main></body></html>");
    out
}

fn severity_key(s: &Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

const HTML_STYLE: &str = "<style>
:root { color-scheme: light dark; --bg:#fff; --fg:#111; --muted:#666; --card:#f6f6f8; --border:#e2e2e8;
  --crit:#b3123b; --high:#d86d00; --med:#b59400; --low:#2a7a2a; }
@media (prefers-color-scheme: dark) { :root { --bg:#0f1115; --fg:#e8e8ea; --muted:#9aa0a6; --card:#161922; --border:#262a36;
  --crit:#ff5577; --high:#ffa15a; --med:#ffd45a; --low:#8fd98f; } }
* { box-sizing: border-box; } body { margin:0; font:15px/1.5 system-ui,sans-serif; background:var(--bg); color:var(--fg); }
main { max-width: 960px; margin: 0 auto; padding: 24px; } h1 { margin-top: 0; } h2 { border-bottom:1px solid var(--border); padding-bottom:4px; }
.stats { list-style:none; padding:0; margin:0; display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:12px; }
.stats li { background:var(--card); border:1px solid var(--border); padding:12px; border-radius:8px; display:flex; flex-direction:column; }
.stats span { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.5px; }
.stats strong { font-size:24px; }
.stats .sev-critical strong { color:var(--crit); } .stats .sev-high strong { color:var(--high); }
.stats .sev-medium strong { color:var(--med); } .stats .sev-low strong { color:var(--low); }
details.resource { background:var(--card); border:1px solid var(--border); border-radius:8px; margin:12px 0; padding:8px 12px; }
details.resource summary { cursor:pointer; font-weight:500; }
details.resource summary code { color:var(--muted); font-size:13px; word-break:break-all; }
details.resource .count { float:right; background:var(--border); padding:2px 8px; border-radius:12px; font-size:12px; }
ul.findings { list-style:none; padding:0; margin:8px 0 0; }
ul.findings li { border-left:3px solid var(--border); padding:8px 12px; margin:8px 0; background:var(--bg); border-radius:4px; }
ul.findings li.sev-critical { border-left-color:var(--crit); } ul.findings li.sev-high { border-left-color:var(--high); }
ul.findings li.sev-medium { border-left-color:var(--med); } ul.findings li.sev-low { border-left-color:var(--low); }
.badge { display:inline-block; padding:1px 6px; border-radius:4px; font-size:11px; font-weight:600; text-transform:uppercase; }
.badge.sev-critical { background:var(--crit); color:#fff; } .badge.sev-high { background:var(--high); color:#fff; }
.badge.sev-medium { background:var(--med); color:#222; } .badge.sev-low { background:var(--low); color:#fff; }
.cwe { color:var(--muted); font-family:monospace; font-size:12px; }
.desc { margin:6px 0; } .rem { color:var(--muted); margin:4px 0 0; font-size:13px; } .empty { color:var(--muted); }
</style>";

// ---------------------------------------------------------------------------
// Detected Killchains — chain-aware extensions (see report_formats_chains.rs)
// ---------------------------------------------------------------------------

pub use crate::report_formats_chains::{
    to_html_with_chains, to_sarif_string_with_chains, to_sarif_with_chains,
};

#[cfg(test)]
#[path = "report_formats_tests.rs"]
mod tests;
