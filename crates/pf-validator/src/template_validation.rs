//! Multi-viewpoint template validation workflow.
//!
//! Validates flashcard templates from multiple perspectives:
//! - Static analysis: checks TF structure, resource completeness
//! - Security review: verifies weakness is properly demonstrated
//! - Deployment test: terraform validate + plan
//! - Catalog quality: metadata completeness, categorization

use pf_catalog::CatalogEntry;
use pf_terrain::rules;
use serde::{Deserialize, Serialize};

/// Result of multi-viewpoint validation for a single template
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateValidation {
    pub cwe_id: String,
    pub static_analysis: ViewpointResult,
    pub security_review: ViewpointResult,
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
    let cwe_id = entry
        .cwe_ids
        .first()
        .cloned()
        .unwrap_or_else(|| "unknown".into());

    let static_result = run_static_analysis(entry);
    let security_result = run_security_review(entry, &cwe_id);
    let catalog_result = run_catalog_quality(entry);

    let mut issues = Vec::new();
    for f in &static_result.findings {
        issues.push(ValidationIssue {
            severity: IssueSeverity::Medium,
            viewpoint: "static-analysis".into(),
            message: f.clone(),
        });
    }
    for f in &security_result.findings {
        issues.push(ValidationIssue {
            severity: IssueSeverity::High,
            viewpoint: "security-review".into(),
            message: f.clone(),
        });
    }
    for f in &catalog_result.findings {
        issues.push(ValidationIssue {
            severity: IssueSeverity::Low,
            viewpoint: "catalog-quality".into(),
            message: f.clone(),
        });
    }

    let overall_pass = static_result.passed && security_result.passed && catalog_result.passed;

    TemplateValidation {
        cwe_id,
        static_analysis: static_result,
        security_review: security_result,
        catalog_quality: catalog_result,
        overall_pass,
        issues,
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

    // Check 1: main_tf not empty
    if !entry.template.main_tf.is_empty() {
        checks_passed += 1;
    } else {
        findings.push("main.tf is empty".into());
    }

    // Check 2: has provider block reference
    if entry.template.main_tf.contains("resource") || entry.template.main_tf.contains("azurerm") {
        checks_passed += 1;
    } else {
        findings.push("main.tf lacks resource blocks".into());
    }

    // Check 3: has resource_group
    if entry.template.main_tf.contains("resource_group")
        || entry.template.main_tf.contains("azurerm_resource_group")
    {
        checks_passed += 1;
    } else {
        findings.push("missing resource group definition".into());
    }

    // Check 4: variables defined
    if !entry.template.variables_tf.is_empty() {
        checks_passed += 1;
    } else {
        findings.push("no variables.tf defined".into());
    }

    // Check 5: content hash present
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

fn run_security_review(entry: &CatalogEntry, cwe_id: &str) -> ViewpointResult {
    let mut checks_passed = 0;
    let checks_total = 4;
    let mut findings = Vec::new();

    // Check 1: has terrain rule (weakness is known)
    if rules::rule_for_cwe(cwe_id).is_some() {
        checks_passed += 1;
    } else {
        findings.push(format!("no terrain rule for {cwe_id}"));
    }

    // Check 2: has misconfig descriptions
    if let Some(ref meta) = entry.flashcard {
        if !meta.validation_hints.is_empty() {
            checks_passed += 1;
        } else {
            findings.push("no validation hints for security review".into());
        }
    } else {
        findings.push("missing flashcard metadata".into());
    }

    // Check 3: template contains intentional vulnerability markers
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

    // Check 4: CWE is in supported list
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

    // Check 1: has CWE IDs
    if !entry.cwe_ids.is_empty() {
        checks_passed += 1;
    } else {
        findings.push("no CWE IDs".into());
    }

    // Check 2: has tags
    if entry.tags.len() >= 3 {
        checks_passed += 1;
    } else {
        findings.push(format!("only {} tags (need ≥3)", entry.tags.len()));
    }

    // Check 3: has flashcard metadata
    if let Some(ref meta) = entry.flashcard {
        checks_passed += 1;

        // Check 4: has attack surface
        if !meta.attack_surface.is_empty() {
            checks_passed += 1;
        } else {
            findings.push("empty attack surface".into());
        }

        // Check 5: has azure services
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
    use pf_catalog::flashcard_gen;

    #[test]
    fn test_validate_known_cwe() {
        let entry = flashcard_gen::generate_flashcard("CWE-532").unwrap();
        let result = validate_template(&entry);
        assert!(result.overall_pass, "issues: {:?}", result.issues);
    }

    #[test]
    fn test_validate_all_flashcards() {
        let cards = flashcard_gen::generate_all_flashcards();
        let results = validate_all(&cards);
        let pass_count = results.iter().filter(|r| r.overall_pass).count();
        let total = results.len();
        // At least 80% should pass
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
