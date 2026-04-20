//! Multi-viewpoint template validation workflow.
//!
//! Validates flashcard templates from multiple perspectives:
//! - Static analysis: checks TF structure, resource completeness
//! - Security review: verifies weakness is properly demonstrated
//! - Terraform binary validation: runs `terraform validate` when available
//! - Catalog quality: metadata completeness, categorization

use pf_catalog::CatalogEntry;
use pf_terrain::rules;
use serde::{Deserialize, Serialize};

use crate::terraform_check;

/// Result of multi-viewpoint validation for a single template
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateValidation {
    pub cwe_id: String,
    pub static_analysis: ViewpointResult,
    pub security_review: ViewpointResult,
    pub terraform_check: ViewpointResult,
    pub catalog_quality: ViewpointResult,
    pub overall_pass: bool,
    pub issues: Vec<ValidationIssue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewpointResult {
    pub viewpoint: String,
    pub passed: bool,
    pub checks_passed: usize,
    pub checks_total: usize,
    pub findings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub severity: IssueSeverity,
    pub viewpoint: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IssueSeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

/// Run multi-viewpoint validation on a flashcard entry.
pub fn validate_template(entry: &CatalogEntry) -> TemplateValidation {
    // Use all CWE IDs joined, consistent with reference matching
    let cwe_id = if entry.cwe_ids.is_empty() {
        "unknown".to_string()
    } else {
        entry.cwe_ids.join(",")
    };

    let static_result = run_static_analysis(entry);
    // Security review checks ALL CWE IDs for consistency with reference matching
    let security_result = run_security_review_all(entry);
    let tf_result = terraform_check::run_terraform_check(entry);
    let catalog_result = run_catalog_quality(entry);

    let mut issues = Vec::new();
    collect_issues(&static_result, IssueSeverity::Medium, &mut issues);
    collect_issues(&security_result, IssueSeverity::High, &mut issues);
    collect_issues(&tf_result, IssueSeverity::Medium, &mut issues);
    collect_issues(&catalog_result, IssueSeverity::Low, &mut issues);

    let overall_pass =
        static_result.passed && security_result.passed && tf_result.passed && catalog_result.passed;

    TemplateValidation {
        cwe_id,
        static_analysis: static_result,
        security_review: security_result,
        terraform_check: tf_result,
        catalog_quality: catalog_result,
        overall_pass,
        issues,
    }
}

fn collect_issues(
    result: &ViewpointResult,
    severity: IssueSeverity,
    out: &mut Vec<ValidationIssue>,
) {
    for f in &result.findings {
        out.push(ValidationIssue {
            severity: severity.clone(),
            viewpoint: result.viewpoint.clone(),
            message: f.clone(),
        });
    }
}

/// Validate all flashcard entries, returning results.
pub fn validate_all(entries: &[CatalogEntry]) -> Vec<TemplateValidation> {
    entries.iter().map(validate_template).collect()
}

fn run_static_analysis(entry: &CatalogEntry) -> ViewpointResult {
    let mut checks_passed = 0;
    let checks_total = 5;
    let mut findings = Vec::new();

    if !entry.template.main_tf.is_empty() {
        checks_passed += 1;
    } else {
        findings.push("main.tf is empty".into());
    }

    if entry.template.main_tf.contains("resource") || entry.template.main_tf.contains("azurerm") {
        checks_passed += 1;
    } else {
        findings.push("main.tf lacks resource blocks".into());
    }

    if entry.template.main_tf.contains("resource_group")
        || entry.template.main_tf.contains("azurerm_resource_group")
    {
        checks_passed += 1;
    } else {
        findings.push("missing resource group definition".into());
    }

    if !entry.template.variables_tf.is_empty() {
        checks_passed += 1;
    } else {
        findings.push("no variables.tf defined".into());
    }

    if !entry.content_hash.is_empty() {
        checks_passed += 1;
    } else {
        findings.push("content hash missing".into());
    }

    ViewpointResult {
        viewpoint: "static-analysis".into(),
        passed: checks_passed >= 4,
        checks_passed,
        checks_total,
        findings,
    }
}

/// Security review across ALL CWE IDs for multi-CWE consistency.
fn run_security_review_all(entry: &CatalogEntry) -> ViewpointResult {
    if entry.cwe_ids.is_empty() {
        return run_security_review(entry, "unknown");
    }
    // Run for each CWE, take best result (any CWE passing = pass)
    let mut best: Option<ViewpointResult> = None;
    for cwe in &entry.cwe_ids {
        let r = run_security_review(entry, cwe);
        if best
            .as_ref()
            .is_none_or(|b| r.checks_passed > b.checks_passed)
        {
            best = Some(r);
        }
    }
    best.unwrap_or_else(|| run_security_review(entry, "unknown"))
}

fn run_security_review(entry: &CatalogEntry, cwe_id: &str) -> ViewpointResult {
    let mut checks_passed = 0;
    let checks_total = 4;
    let mut findings = Vec::new();

    if rules::rule_for_cwe(cwe_id).is_some() {
        checks_passed += 1;
    } else {
        findings.push(format!("no terrain rule for {cwe_id}"));
    }

    if let Some(ref meta) = entry.flashcard {
        if !meta.validation_hints.is_empty() {
            checks_passed += 1;
        } else {
            findings.push("no validation hints for security review".into());
        }
    } else {
        findings.push("missing flashcard metadata".into());
    }

    let tf = &entry.template.main_tf;
    let has_vuln_marker = tf.contains("# INTENTIONAL")
        || tf.contains("disabled")
        || tf.contains("false")
        || tf.contains("public")
        || tf.contains("HTTP")
        || tf.contains("allow")
        || tf.contains("*");
    if has_vuln_marker {
        checks_passed += 1;
    } else {
        findings.push("no obvious vulnerability markers in template".into());
    }

    let supported = rules::supported_cwes();
    if supported.contains(&cwe_id) {
        checks_passed += 1;
    } else {
        findings.push(format!("{cwe_id} not in supported CWE list"));
    }

    ViewpointResult {
        viewpoint: "security-review".into(),
        passed: checks_passed >= 3,
        checks_passed,
        checks_total,
        findings,
    }
}

fn run_catalog_quality(entry: &CatalogEntry) -> ViewpointResult {
    let mut checks_passed = 0;
    let checks_total = 5;
    let mut findings = Vec::new();

    if !entry.cwe_ids.is_empty() {
        checks_passed += 1;
    } else {
        findings.push("no CWE IDs".into());
    }

    if entry.tags.len() >= 3 {
        checks_passed += 1;
    } else {
        findings.push(format!("only {} tags (need ≥3)", entry.tags.len()));
    }

    if let Some(ref meta) = entry.flashcard {
        checks_passed += 1;

        if !meta.attack_surface.is_empty() {
            checks_passed += 1;
        } else {
            findings.push("empty attack surface".into());
        }

        if !meta.azure_services.is_empty() {
            checks_passed += 1;
        } else {
            findings.push("no azure services listed".into());
        }
    } else {
        findings.push("missing flashcard metadata".into());
    }

    ViewpointResult {
        viewpoint: "catalog-quality".into(),
        passed: checks_passed >= 4,
        checks_passed,
        checks_total,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_mocks::ENV_LOCK;
    use pf_catalog::flashcard_gen;

    #[test]
    fn test_validate_known_cwe() {
        // Acquire ENV_LOCK because validate_template → run_terraform_check
        // spawns a real `terraform` binary found via PATH. Without this lock,
        // concurrent tests that replace PATH (exploit_executor::load_tests)
        // cause this test to find a fake terraform script and fail.
        let _guard = ENV_LOCK.read().unwrap_or_else(|e| e.into_inner());
        let entry = flashcard_gen::generate_flashcard("CWE-532").unwrap();
        let result = validate_template(&entry);
        assert!(result.overall_pass, "issues: {:?}", result.issues);
    }

    #[test]
    #[ignore] // Runs terraform validate on 100+ CWEs (~5min). Use: cargo test -- --ignored
    fn test_validate_all_flashcards() {
        let cards = flashcard_gen::generate_all_flashcards();
        let results = validate_all(&cards);
        let pass_count = results.iter().filter(|r| r.overall_pass).count();
        let total = results.len();
        assert!(
            pass_count as f64 / total as f64 >= 0.8,
            "only {pass_count}/{total} passed"
        );
    }

    #[test]
    fn test_static_analysis_checks() {
        let entry = flashcard_gen::generate_flashcard("CWE-79").unwrap();
        let result = run_static_analysis(&entry);
        assert!(result.checks_passed >= 4);
    }

    #[test]
    fn test_security_review_checks() {
        let entry = flashcard_gen::generate_flashcard("CWE-89").unwrap();
        let result = run_security_review(&entry, "CWE-89");
        assert!(result.passed, "findings: {:?}", result.findings);
    }

    #[test]
    fn test_catalog_quality_checks() {
        let entry = flashcard_gen::generate_flashcard("CWE-522").unwrap();
        let result = run_catalog_quality(&entry);
        assert!(result.passed, "findings: {:?}", result.findings);
    }
}
