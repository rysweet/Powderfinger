//! External benchmark corpus integration — Tier 1/2 public IaC security datasets.
//!
//! Loads and converts external security test cases from public repositories
//! (TerraGoat, Checkov, KICS) into pf-gym CaseManifests for detection evaluation.

use crate::case::{CaseManifest, GymCase, InputType};
use pf_types::killchain::KillchainPhase;
use pf_types::weakness::Severity;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

/// Supported external corpus sources.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum CorpusSource {
    TerraGoat,
    Kics,
    Checkov,
}

/// A parsed external test case with CWE mapping.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalCase {
    pub id: String,
    pub source: CorpusSource,
    pub file_path: String,
    pub cwe_id: String,
    pub severity: Severity,
    pub description: String,
    pub is_negative: bool,
}

/// Mapping from Checkov/KICS check IDs to CWE IDs.
fn check_to_cwe_map() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        ("CKV_AZURE_3", "CWE-311"),
        ("CKV_AZURE_35", "CWE-311"),
        ("CKV_AZURE_33", "CWE-284"),
        ("CKV_AZURE_36", "CWE-284"),
        ("CKV_AZURE_24", "CWE-89"),
        ("CKV_AZURE_25", "CWE-311"),
        ("CKV_AZURE_27", "CWE-284"),
        ("CKV_AZURE_40", "CWE-320"),
        ("CKV_AZURE_42", "CWE-320"),
        ("CKV_AZURE_109", "CWE-284"),
        ("CKV_AZURE_9", "CWE-284"),
        ("CKV_AZURE_10", "CWE-284"),
        ("CKV_AZURE_12", "CWE-284"),
        ("CKV_AZURE_13", "CWE-319"),
        ("CKV_AZURE_14", "CWE-319"),
        ("CKV_AZURE_16", "CWE-532"),
        ("CKV_AZURE_17", "CWE-287"),
        ("CKV_AZURE_18", "CWE-319"),
        ("CKV_AZURE_37", "CWE-778"),
        ("CKV_AZURE_38", "CWE-778"),
        ("CKV_AZURE_1", "CWE-269"),
        ("azure_storage_no_https", "CWE-319"),
        ("azure_nsg_allow_ssh", "CWE-284"),
    ])
}

/// Convert extracted ExternalCases into GymCases and add to manifest.
fn push_cases(manifest: &mut CaseManifest, prefix: &str, cases: Vec<ExternalCase>) {
    for case in cases {
        manifest.cases.push(GymCase {
            id: format!("{prefix}-{}", case.id),
            source_eval: prefix.into(),
            source_step_id: case.id,
            input_type: InputType::TerraformHcl,
            expected_phase: cwe_to_phase(&case.cwe_id),
            expected_severity: case.severity,
            expected_cwe: case.cwe_id,
            expected_outputs: vec![],
            expected_resources: vec![],
            expected_connections: vec![],
            is_negative: case.is_negative,
        });
    }
}

/// Parse a TerraGoat repository directory into a CaseManifest.
pub fn load_terragoat_manifest(repo_dir: &Path) -> Result<CaseManifest, String> {
    let azure_dir = repo_dir.join("terraform").join("azure");
    if !azure_dir.exists() {
        return Err(format!(
            "TerraGoat azure dir not found: {}",
            azure_dir.display()
        ));
    }
    let mut manifest = CaseManifest::new("terragoat-azure");
    let cwe_map = check_to_cwe_map();
    for (i, tf_path) in walk_tf_files(&azure_dir).iter().enumerate() {
        let content = match std::fs::read_to_string(tf_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!(
                    "warn: failed to read TerraGoat file {}: {e}",
                    tf_path.display()
                );
                continue;
            }
        };
        push_cases(
            &mut manifest,
            "terragoat",
            extract_cases_from_hcl(&content, tf_path, &cwe_map, i),
        );
    }
    Ok(manifest)
}

/// Parse a KICS queries directory into a CaseManifest.
pub fn load_kics_manifest(repo_dir: &Path) -> Result<CaseManifest, String> {
    let queries_dir = repo_dir
        .join("assets")
        .join("queries")
        .join("terraform")
        .join("azure");
    if !queries_dir.exists() {
        return Err(format!(
            "KICS Azure queries dir not found: {}",
            queries_dir.display()
        ));
    }
    let mut manifest = CaseManifest::new("kics-azure");
    let cwe_map = check_to_cwe_map();
    if let Ok(dirs) = std::fs::read_dir(&queries_dir) {
        for (i, entry) in dirs.flatten().enumerate() {
            let query_dir = entry.path();
            if !query_dir.is_dir() {
                continue;
            }
            let test_dir = query_dir.join("test");
            if !test_dir.exists() {
                continue;
            }
            let qname = query_dir
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string();
            let cwe = cwe_map.get(qname.as_str()).copied().unwrap_or("CWE-284");
            for (is_neg, subdir) in [(false, "positive"), (true, "negative")] {
                let d = test_dir.join(subdir);
                if !d.exists() {
                    continue;
                }
                for tf in walk_tf_files(&d) {
                    let fname = tf
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_string();
                    let tag = if is_neg { "neg" } else { "pos" };
                    manifest.cases.push(GymCase {
                        id: format!("kics-{qname}-{tag}-{fname}"),
                        source_eval: "kics".into(),
                        source_step_id: format!("{qname}-{i}"),
                        input_type: InputType::TerraformHcl,
                        expected_cwe: cwe.into(),
                        expected_phase: cwe_to_phase(cwe),
                        expected_severity: if is_neg {
                            Severity::Low
                        } else {
                            Severity::Medium
                        },
                        expected_outputs: vec![],
                        expected_resources: vec![],
                        expected_connections: vec![],
                        is_negative: is_neg,
                    });
                }
            }
        }
    }
    Ok(manifest)
}

/// Load a Checkov test fixtures directory.
pub fn load_checkov_manifest(repo_dir: &Path) -> Result<CaseManifest, String> {
    let tests_dir = repo_dir.join("tests").join("resources").join("terraform");
    if !tests_dir.exists() {
        return Err(format!(
            "Checkov tests dir not found: {}",
            tests_dir.display()
        ));
    }
    let mut manifest = CaseManifest::new("checkov-azure");
    let cwe_map = check_to_cwe_map();
    for (i, tf_path) in walk_tf_files(&tests_dir).iter().enumerate() {
        let content = match std::fs::read_to_string(tf_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!(
                    "warn: failed to read Checkov file {}: {e}",
                    tf_path.display()
                );
                continue;
            }
        };
        push_cases(
            &mut manifest,
            "checkov",
            extract_cases_from_hcl(&content, tf_path, &cwe_map, i),
        );
    }
    Ok(manifest)
}

/// Summary of available external corpora.
pub fn corpus_summary() -> Vec<CorpusSummary> {
    vec![
        CorpusSummary {
            source: CorpusSource::TerraGoat,
            repo_url: "https://github.com/bridgecrewio/terragoat".into(),
            description: "Intentionally vulnerable Terraform".into(),
            cwe_count: 20,
            check_count: 30,
        },
        CorpusSummary {
            source: CorpusSource::Kics,
            repo_url: "https://github.com/Checkmarx/kics".into(),
            description: "KICS IaC security queries with fixtures".into(),
            cwe_count: 25,
            check_count: 50,
        },
        CorpusSummary {
            source: CorpusSource::Checkov,
            repo_url: "https://github.com/bridgecrewio/checkov".into(),
            description: "Checkov policy test fixtures".into(),
            cwe_count: 20,
            check_count: 40,
        },
    ]
}

/// Summary of an external corpus source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorpusSummary {
    pub source: CorpusSource,
    pub repo_url: String,
    pub description: String,
    pub cwe_count: usize,
    pub check_count: usize,
}

fn walk_tf_files(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                files.extend(walk_tf_files(&path));
            } else if path.extension().is_some_and(|e| e == "tf") {
                files.push(path);
            }
        }
    }
    files
}

/// Extract CWE-mapped cases from HCL content by matching resource patterns.
fn extract_cases_from_hcl(
    content: &str,
    tf_path: &Path,
    cwe_map: &HashMap<&str, &str>,
    index: usize,
) -> Vec<ExternalCase> {
    let mut cases = Vec::new();
    let fname = tf_path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let is_pass = fname.contains("pass") || fname.contains("good") || fname.contains("secure");

    let resource_cwe_patterns: &[(&str, &str, &str)] = &[
        ("azurerm_storage_account", "CWE-311", "storage encryption"),
        ("azurerm_mssql_server", "CWE-89", "SQL config"),
        ("azurerm_key_vault", "CWE-320", "key vault security"),
        ("azurerm_network_security_group", "CWE-284", "NSG rules"),
        ("azurerm_linux_web_app", "CWE-319", "web app TLS"),
        ("azurerm_app_service", "CWE-287", "app service auth"),
        ("azurerm_role_assignment", "CWE-269", "role assignment"),
        ("azurerm_log_analytics", "CWE-778", "logging config"),
    ];

    for (resource_type, cwe, desc) in resource_cwe_patterns {
        if content.contains(resource_type) {
            cases.push(ExternalCase {
                id: format!("{fname}-{index}-{cwe}"),
                source: CorpusSource::TerraGoat,
                file_path: tf_path.to_string_lossy().to_string(),
                cwe_id: cwe.to_string(),
                severity: if is_pass {
                    Severity::Low
                } else {
                    Severity::Medium
                },
                description: desc.to_string(),
                is_negative: is_pass,
            });
        }
    }

    for line in content.lines() {
        if let Some(check_start) = line.find("CKV_AZURE_") {
            let check_id: String = line[check_start..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if let Some(cwe) = cwe_map.get(check_id.as_str()) {
                cases.push(ExternalCase {
                    id: format!("{fname}-{index}-{check_id}"),
                    source: CorpusSource::Checkov,
                    file_path: tf_path.to_string_lossy().to_string(),
                    cwe_id: cwe.to_string(),
                    severity: Severity::Medium,
                    description: format!("{check_id} finding"),
                    is_negative: is_pass,
                });
            }
        }
    }
    cases
}

fn cwe_to_phase(cwe: &str) -> KillchainPhase {
    match cwe {
        "CWE-284" | "CWE-287" | "CWE-306" => KillchainPhase::InitialAccess,
        "CWE-269" | "CWE-732" => KillchainPhase::PrivilegeEscalation,
        "CWE-522" | "CWE-320" => KillchainPhase::CredentialAccess,
        "CWE-89" | "CWE-94" | "CWE-78" => KillchainPhase::Execution,
        "CWE-311" | "CWE-319" => KillchainPhase::Collection,
        "CWE-532" | "CWE-778" => KillchainPhase::Discovery,
        _ => KillchainPhase::InitialAccess,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_check_to_cwe_map_has_entries() {
        let map = check_to_cwe_map();
        assert!(map.len() >= 20);
    }

    #[test]
    fn test_corpus_summary() {
        let summaries = corpus_summary();
        assert_eq!(summaries.len(), 3);
        assert_eq!(summaries[0].source, CorpusSource::TerraGoat);
    }

    #[test]
    fn test_extract_cases_from_hcl() {
        let hcl = r#"
resource "azurerm_storage_account" "bad" {
  name = "vuln"
  enable_https_traffic_only = false
}
resource "azurerm_key_vault" "bad" { name = "vuln-kv" }
"#;
        let map = check_to_cwe_map();
        let cases = extract_cases_from_hcl(hcl, Path::new("test.tf"), &map, 0);
        assert!(cases.len() >= 2);
        assert!(cases.iter().any(|c| c.cwe_id == "CWE-311"));
        assert!(cases.iter().any(|c| c.cwe_id == "CWE-320"));
    }

    #[test]
    fn test_cwe_to_phase() {
        assert_eq!(cwe_to_phase("CWE-269"), KillchainPhase::PrivilegeEscalation);
        assert_eq!(cwe_to_phase("CWE-89"), KillchainPhase::Execution);
    }

    #[test]
    fn test_negative_detection() {
        let hcl = r#"resource "azurerm_storage_account" "good" { }"#;
        let map = check_to_cwe_map();
        let cases = extract_cases_from_hcl(hcl, Path::new("pass_storage.tf"), &map, 0);
        assert!(cases.iter().all(|c| c.is_negative));
    }
}
