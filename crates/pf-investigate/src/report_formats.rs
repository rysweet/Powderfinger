//! Output format converters for findings — SARIF 2.1.0.
//!
//! Canonical SARIF generation for the entire crate. Both [`crate::report::report_to_sarif`]
//! and direct callers delegate here so there is a single code path for SARIF output.
//!
//! Each rule includes `name`, `fullDescription`, `defaultConfiguration`, `help`
//! (with markdown remediation), and `properties` with a `security-severity` score
//! and tags derived from CWE category, MITRE ATT&CK techniques, and compliance
//! mappings (CIS Azure, NIST 800-53, SOC 2).
//!
//! Each result carries `properties.attack = { techniques, tactics }` populated
//! via [`crate::attack::attack_for_cwe`], plus `properties.compliance` with the
//! finding's compliance mappings, so downstream consumers (GitHub Code Scanning
//! dashboards, custom viewers) can pivot findings by ATT&CK tactic or compliance
//! control.
//!
//! The HTML renderer lives in [`crate::report_formats_html`] — both files are
//! kept under the 400 LOC module budget.

use crate::attack::{AttackInfo, attack_for_cwe};
use pf_agent::context::Finding;
use pf_cwe::{CweEntry, embedded_catalog};
use pf_types::weakness::Severity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use crate::report_formats_html::to_html;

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
    #[serde(default)]
    pub name: String,
    #[serde(rename = "shortDescription", default)]
    pub short_description: SarifMessage,
    #[serde(rename = "fullDescription", skip_serializing_if = "Option::is_none")]
    pub full_description: Option<SarifMessage>,
    #[serde(rename = "helpUri", skip_serializing_if = "Option::is_none")]
    pub help_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help: Option<SarifHelp>,
    #[serde(rename = "defaultConfiguration", default)]
    pub default_configuration: SarifRuleConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<SarifRuleProperties>,
}

/// SARIF rule `help` object — Code-Scanning surfaces `markdown` in the issue UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifHelp {
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub markdown: Option<String>,
}

/// SARIF rule `properties` — Code-Scanning reads `security-severity` (CVSS-style 0-10 score)
/// to bucket findings into Critical/High/Medium/Low in the GitHub UI, and uses `tags`
/// to filter by category.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifRuleProperties {
    #[serde(rename = "security-severity", skip_serializing_if = "Option::is_none")]
    pub security_severity: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SarifRuleConfig {
    #[serde(default = "default_rule_level")]
    pub level: String,
}

fn default_rule_level() -> String {
    "warning".to_string()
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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attack: Option<AttackInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compliance: Option<Vec<pf_types::compliance::ComplianceMapping>>,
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
    let catalog = embedded_catalog();
    by_cwe
        .into_iter()
        .map(|(cwe_id, f)| {
            let cwe_num = cwe_id.strip_prefix("CWE-").unwrap_or(&cwe_id);
            let entry = catalog.get(&cwe_id);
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
                help: Some(build_help(f, entry)),
                default_configuration: SarifRuleConfig {
                    level: sarif_level(&f.severity).to_string(),
                },
                properties: Some(SarifRuleProperties {
                    security_severity: Some(security_severity_score(&f.severity).to_string()),
                    tags: build_tags(entry, &f.compliance),
                }),
            }
        })
        .collect()
}

/// Map a finding severity to a CVSS-style 0-10 score for SARIF
/// `security-severity`. GitHub Code-Scanning uses these thresholds:
///   ≥ 9.0 → Critical, ≥ 7.0 → High, ≥ 4.0 → Medium, < 4.0 → Low.
pub fn security_severity_score(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.5",
        Severity::High => "7.5",
        Severity::Medium => "5.0",
        Severity::Low => "2.0",
    }
}

fn build_help(f: &Finding, entry: Option<&CweEntry>) -> SarifHelp {
    let cwe_num = f.cwe_id.strip_prefix("CWE-").unwrap_or(&f.cwe_id);
    let mut text = f.description.clone();
    let mut markdown = format!("## {}\n\n{}\n\n", f.title, f.description);

    if let Some(rem) = &f.remediation {
        text.push_str("\n\nRemediation: ");
        text.push_str(rem);
        markdown.push_str("### Remediation (finding-specific)\n\n");
        markdown.push_str(rem);
        markdown.push_str("\n\n");
    }

    if let Some(e) = entry
        && !e.mitigations.is_empty()
    {
        markdown.push_str("### Catalog mitigations\n\n");
        for m in &e.mitigations {
            markdown.push_str("- ");
            markdown.push_str(m);
            markdown.push('\n');
        }
        markdown.push('\n');
    }

    markdown.push_str(&format!(
        "### References\n\n- [CWE-{cwe_num} on cwe.mitre.org](https://cwe.mitre.org/data/definitions/{cwe_num}.html)\n"
    ));

    SarifHelp {
        text,
        markdown: Some(markdown),
    }
}

fn build_tags(
    entry: Option<&CweEntry>,
    compliance: &[pf_types::compliance::ComplianceMapping],
) -> Vec<String> {
    let mut tags = vec!["security".to_string()];
    if let Some(e) = entry {
        if let Some(cat) = &e.category {
            tags.push(format!("category:{cat}"));
        }
        for t in &e.mitre_techniques {
            tags.push(format!("mitre:{t}"));
        }
    }
    for m in compliance {
        let prefix = match m.framework {
            pf_types::compliance::ComplianceFramework::CisAzure => "cis-azure",
            pf_types::compliance::ComplianceFramework::Nist80053 => "nist",
            pf_types::compliance::ComplianceFramework::Soc2 => "soc2",
        };
        tags.push(format!("{prefix}:{}", m.control_id));
    }
    tags
}

fn sanitize_rule_name(title: &str) -> String {
    title
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(64)
        .collect()
}

fn finding_to_result(f: &Finding) -> SarifResult {
    // Use pre-populated techniques from Finding if available, otherwise resolve from CWE.
    let attack = if f.attack_techniques.is_empty() {
        attack_for_cwe(&f.cwe_id)
    } else {
        AttackInfo::from_techniques(&f.attack_techniques)
    };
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
            attack: if attack.is_empty() {
                None
            } else {
                Some(attack)
            },
            compliance: if f.compliance.is_empty() {
                None
            } else {
                Some(f.compliance.clone())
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
// Detected Killchains — chain-aware extensions (see report_formats_chains.rs)
// ---------------------------------------------------------------------------

pub use crate::report_formats_chains::{
    to_html_with_chains, to_sarif_string_with_chains, to_sarif_with_chains,
};

#[cfg(test)]
#[path = "report_formats_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "report_formats_compliance_tests.rs"]
mod compliance_tests;
