//! CLI handler for the `report dashboard` subcommand.
//!
//! Reads a SARIF 2.1.0 JSON file and generates an interactive HTML dashboard
//! with filterable findings table, severity charts, CWE drill-down, and
//! resource heatmap.

use anyhow::{Context, Result};
use pf_investigate::report_formats::SarifLog;
use std::path::Path;

use crate::report_dashboard;

/// Generate an interactive HTML dashboard from a SARIF file.
pub fn dashboard(sarif_path: &Path, output_path: &Path, open: bool) -> Result<()> {
    let raw = std::fs::read_to_string(sarif_path)
        .with_context(|| format!("failed to read SARIF file: {}", sarif_path.display()))?;

    let log: SarifLog = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse SARIF JSON: {}", sarif_path.display()))?;

    let html = report_dashboard::render(&log);

    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(output_path, &html)
        .with_context(|| format!("failed to write dashboard: {}", output_path.display()))?;

    println!(
        "Dashboard written to {} ({} bytes)",
        output_path.display(),
        html.len()
    );

    if open {
        let _ = open_browser(output_path);
    }

    Ok(())
}

fn open_browser(path: &Path) -> Result<()> {
    let abs = std::fs::canonicalize(path)?;
    let url = format!("file://{}", abs.display());
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("xdg-open").arg(&url).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(&url).spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", &url])
            .spawn();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_sarif() -> String {
        serde_json::to_string_pretty(&SarifLog {
            schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json".into(),
            version: "2.1.0".into(),
            runs: vec![pf_investigate::report_formats::SarifRun {
                tool: pf_investigate::report_formats::SarifTool {
                    driver: pf_investigate::report_formats::SarifDriver {
                        name: "powderfinger".into(),
                        version: "0.1.0".into(),
                        information_uri: None,
                        rules: vec![pf_investigate::report_formats::SarifRule {
                            id: "CWE-89".into(),
                            name: "SQLInjection".into(),
                            short_description: pf_investigate::report_formats::SarifMessage {
                                text: "SQL Injection".into(),
                            },
                            full_description: Some(pf_investigate::report_formats::SarifMessage {
                                text: "Improper neutralization of SQL commands".into(),
                            }),
                            help_uri: Some("https://cwe.mitre.org/data/definitions/89.html".into()),
                            help: None,
                            default_configuration: pf_investigate::report_formats::SarifRuleConfig {
                                level: "error".into(),
                            },
                            properties: Some(pf_investigate::report_formats::SarifRuleProperties {
                                security_severity: Some("7.5".into()),
                                tags: vec!["security".into()],
                            }),
                        }],
                    },
                },
                results: vec![pf_investigate::report_formats::SarifResult {
                    rule_id: "CWE-89".into(),
                    level: "error".into(),
                    message: pf_investigate::report_formats::SarifMessage {
                        text: "SQL injection in web app".into(),
                    },
                    locations: vec![pf_investigate::report_formats::SarifLocation {
                        physical_location: pf_investigate::report_formats::SarifPhysicalLocation {
                            artifact_location: pf_investigate::report_formats::SarifArtifactLocation {
                                uri: "azurerm_mssql_server.main".into(),
                            },
                        },
                    }],
                    properties: Some(pf_investigate::report_formats::SarifResultProperties {
                        severity: "high".into(),
                        remediation: Some("Enable auditing".into()),
                        resource_type: Some("azurerm_mssql_server".into()),
                        attack: None,
                        compliance: None,
                    }),
                }],
            }],
        })
        .unwrap()
    }

    #[test]
    fn test_dashboard_generates_html() {
        let tmp = TempDir::new().unwrap();
        let sarif_path = tmp.path().join("findings.sarif");
        std::fs::write(&sarif_path, sample_sarif()).unwrap();
        let out_path = tmp.path().join("dashboard.html");
        dashboard(&sarif_path, &out_path, false).unwrap();
        let html = std::fs::read_to_string(&out_path).unwrap();
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("CWE-89"));
        assert!(html.contains("Chart"));
    }

    #[test]
    fn test_dashboard_missing_sarif() {
        let tmp = TempDir::new().unwrap();
        let result = dashboard(
            &tmp.path().join("nonexistent.sarif"),
            &tmp.path().join("out.html"),
            false,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_dashboard_invalid_json() {
        let tmp = TempDir::new().unwrap();
        let sarif_path = tmp.path().join("bad.sarif");
        std::fs::write(&sarif_path, "not json").unwrap();
        let result = dashboard(&sarif_path, &tmp.path().join("out.html"), false);
        assert!(result.is_err());
    }
}
