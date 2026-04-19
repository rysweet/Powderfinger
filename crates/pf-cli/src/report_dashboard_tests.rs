use super::*;
use pf_investigate::report_formats::*;

fn minimal_log() -> SarifLog {
    SarifLog {
        schema: "https://sarif-schema".into(),
        version: "2.1.0".into(),
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "powderfinger".into(),
                    version: "0.1.0".into(),
                    information_uri: None,
                    rules: vec![SarifRule {
                        id: "CWE-79".into(),
                        name: "XSS".into(),
                        short_description: SarifMessage {
                            text: "Cross-site scripting".into(),
                        },
                        full_description: None,
                        help_uri: Some("https://cwe.mitre.org/data/definitions/79.html".into()),
                        help: None,
                        default_configuration: SarifRuleConfig {
                            level: "warning".into(),
                        },
                        properties: None,
                    }],
                },
            },
            results: vec![
                SarifResult {
                    rule_id: "CWE-79".into(),
                    level: "warning".into(),
                    message: SarifMessage {
                        text: "XSS in web app".into(),
                    },
                    locations: vec![SarifLocation {
                        physical_location: SarifPhysicalLocation {
                            artifact_location: SarifArtifactLocation {
                                uri: "azurerm_app_service.web".into(),
                            },
                        },
                    }],
                    properties: Some(SarifResultProperties {
                        severity: "medium".into(),
                        remediation: Some("Enable WAF".into()),
                        resource_type: Some("azurerm_app_service".into()),
                        attack: None,
                        compliance: None,
                    }),
                },
                SarifResult {
                    rule_id: "CWE-79".into(),
                    level: "warning".into(),
                    message: SarifMessage {
                        text: "XSS in API".into(),
                    },
                    locations: vec![SarifLocation {
                        physical_location: SarifPhysicalLocation {
                            artifact_location: SarifArtifactLocation {
                                uri: "azurerm_app_service.api".into(),
                            },
                        },
                    }],
                    properties: None,
                },
            ],
        }],
    }
}

#[test]
fn test_render_contains_structure() {
    let html = render(&minimal_log());
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("Powderfinger SARIF Dashboard"));
    assert!(html.contains("chart.js"));
    assert!(html.contains("CWE-79"));
    assert!(html.contains("XSS in web app"));
}

#[test]
fn test_render_empty_runs() {
    let log = SarifLog {
        schema: "s".into(),
        version: "2.1.0".into(),
        runs: vec![],
    };
    let html = render(&log);
    assert!(html.contains("\"total\":0"));
}

#[test]
fn test_view_model_counts() {
    let vm = build_view_model(&minimal_log());
    assert_eq!(vm.total, 2);
    assert_eq!(vm.by_level.get("warning"), Some(&2));
    assert_eq!(vm.by_cwe.get("CWE-79"), Some(&2));
    assert_eq!(vm.by_resource.len(), 2);
    assert_eq!(vm.findings.len(), 2);
    assert_eq!(vm.rules.len(), 1);
}

#[test]
fn test_view_model_rule_metadata() {
    let vm = build_view_model(&minimal_log());
    let rule = vm.rules.get("CWE-79").unwrap();
    assert_eq!(rule.name, "XSS");
    assert!(rule.help_uri.contains("79.html"));
}

#[test]
fn test_render_escapes_json_in_html() {
    let mut log = minimal_log();
    log.runs[0].results[0].message.text = "test <script>alert(1)</script>".into();
    let html = render(&log);
    // The </script escape ensures no premature tag closing
    assert!(!html.contains("<script>alert(1)</script>"));
}

#[test]
fn test_view_model_finding_without_properties() {
    let log = minimal_log();
    // Second result in minimal_log has properties: None
    let vm = build_view_model(&log);
    let f = &vm.findings[1];
    assert_eq!(f.severity, "");
    assert_eq!(f.resource_type, "");
    assert_eq!(f.remediation, "");
}

#[test]
fn test_view_model_finding_with_properties() {
    let log = minimal_log();
    let vm = build_view_model(&log);
    let f = &vm.findings[0];
    assert_eq!(f.severity, "medium");
    assert_eq!(f.resource_type, "azurerm_app_service");
    assert_eq!(f.remediation, "Enable WAF");
}

#[test]
fn test_view_model_empty_location() {
    let mut log = minimal_log();
    log.runs[0].results[0].locations.clear();
    let vm = build_view_model(&log);
    assert_eq!(vm.findings[0].uri, "");
    // Resource with empty URI should not be counted
    assert_eq!(vm.by_resource.len(), 1);
}

#[test]
fn test_view_model_multiple_runs() {
    let mut log = minimal_log();
    let mut second_run = log.runs[0].clone();
    second_run.results = vec![SarifResult {
        rule_id: "CWE-89".into(),
        level: "error".into(),
        message: SarifMessage {
            text: "SQL injection".into(),
        },
        locations: vec![SarifLocation {
            physical_location: SarifPhysicalLocation {
                artifact_location: SarifArtifactLocation {
                    uri: "azurerm_mssql_server.db".into(),
                },
            },
        }],
        properties: None,
    }];
    log.runs.push(second_run);
    let vm = build_view_model(&log);
    assert_eq!(vm.total, 3);
    assert_eq!(vm.by_level.get("error"), Some(&1));
    assert_eq!(vm.by_level.get("warning"), Some(&2));
    assert_eq!(vm.by_resource.len(), 3);
}

#[test]
fn test_view_model_rule_with_full_description() {
    let mut log = minimal_log();
    log.runs[0].tool.driver.rules[0].full_description = Some(SarifMessage {
        text: "Detailed XSS description".into(),
    });
    log.runs[0].tool.driver.rules[0].properties = Some(SarifRuleProperties {
        security_severity: Some("6.1".into()),
        tags: vec!["security".into(), "web".into()],
    });
    let vm = build_view_model(&log);
    let rule = vm.rules.get("CWE-79").unwrap();
    assert_eq!(rule.description, "Detailed XSS description");
    assert_eq!(rule.security_severity, "6.1");
    assert_eq!(rule.tags, vec!["security", "web"]);
}

#[test]
fn test_render_embeds_valid_json() {
    let html = render(&minimal_log());
    // The view model is serialised between the prefix and suffix; verify
    // it round-trips by checking the HTML contains the expected data keys.
    assert!(html.contains("\"total\":2"));
    assert!(html.contains("\"tool_name\":\"powderfinger\""));
    assert!(html.contains("\"by_level\":{"));
    assert!(html.contains("\"findings\":["));
    assert!(html.contains("\"by_resource\":{"));
    assert!(html.contains("\"rules\":{"));
}

#[test]
fn test_view_model_tool_info_from_first_run() {
    let log = minimal_log();
    let vm = build_view_model(&log);
    assert_eq!(vm.tool_name, "powderfinger");
    assert_eq!(vm.tool_version, "0.1.0");
}
