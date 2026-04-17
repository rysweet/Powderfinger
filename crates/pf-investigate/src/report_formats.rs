//! Output format converters for findings — SARIF 2.1.0.
//!
//! Implements typed SARIF 2.1.0 structs (no external SARIF dependency).
//! Each result carries `properties.attack = { techniques, tactics }` populated
//! via `crate::attack::attack_for_cwe` so downstream consumers (GitHub Code
//! Scanning dashboards, custom viewers) can pivot findings by ATT&CK tactic.
//!
//! The HTML renderer lives in [`crate::report_formats_html`] — both files are
//! kept under the 400 LOC module budget.

use crate::attack::{AttackInfo, attack_for_cwe};
use pf_agent::context::Finding;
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attack: Option<AttackInfo>,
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
    let attack = attack_for_cwe(&f.cwe_id);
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
