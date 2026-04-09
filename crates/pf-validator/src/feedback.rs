//! Validation feedback for template quality assessment.
//!
//! Collects results from template validation (Loop 1) and reference matching
//! into feedback with an overall confidence score. For hierarchical loop-gated
//! scoring, see the `scoring` module.

use pf_catalog::CatalogEntry;
use serde::{Deserialize, Serialize};

use crate::reference_matching::{self, ReferenceMatchResult};
use crate::template_validation::{self, TemplateValidation, ViewpointResult};

/// Aggregated validation feedback for a single template.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationFeedback {
    pub cwe_id: String,
    pub template_syntax: SyntaxSummary,
    pub resource_coverage: CoverageSummary,
    pub confidence_score: f64,
    pub passed: bool,
    pub details: TemplateValidation,
}

/// Summary of template syntax validity (from P6-1 viewpoints).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyntaxSummary {
    pub valid: bool,
    pub method: String,
    pub checks_passed: usize,
    pub checks_total: usize,
}

/// Summary of resource coverage (from P6-2 reference matching).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageSummary {
    pub terrain_rule_found: bool,
    pub present_count: usize,
    pub missing_count: usize,
    pub coverage_pct: f64,
    pub missing_resources: Vec<String>,
}

impl ValidationFeedback {
    /// Build feedback from a template validation and reference match result.
    pub fn from_results(tv: TemplateValidation, rm: ReferenceMatchResult) -> Self {
        let syntax = SyntaxSummary {
            valid: tv.terraform_check.passed,
            method: tv.terraform_check.viewpoint.clone(),
            checks_passed: tv.terraform_check.checks_passed,
            checks_total: tv.terraform_check.checks_total,
        };

        let missing: Vec<String> = rm
            .required_resources
            .iter()
            .filter(|r| !r.present)
            .map(|r| r.terraform_name.clone())
            .collect();

        let coverage = CoverageSummary {
            terrain_rule_found: rm.terrain_rule_found,
            present_count: rm.present_count,
            missing_count: rm.missing_count,
            coverage_pct: rm.coverage_pct,
            missing_resources: missing,
        };

        let confidence = compute_confidence(&tv, &rm);
        let passed = tv.overall_pass && (rm.coverage_pct >= 50.0 || !rm.terrain_rule_found);

        Self {
            cwe_id: tv.cwe_id.clone(),
            template_syntax: syntax,
            resource_coverage: coverage,
            confidence_score: confidence,
            passed,
            details: tv,
        }
    }
}

/// Compute overall confidence as weighted average of category scores.
/// Each category contributes equally (20% each) regardless of check count.
fn compute_confidence(tv: &TemplateValidation, rm: &ReferenceMatchResult) -> f64 {
    let viewpoint_score = |v: &ViewpointResult| -> f64 {
        if v.checks_total == 0 {
            0.0
        } else {
            v.checks_passed as f64 / v.checks_total as f64
        }
    };

    let syntax_score = viewpoint_score(&tv.static_analysis);
    let security_score = viewpoint_score(&tv.security_review);
    let tf_score = viewpoint_score(&tv.terraform_check);
    let catalog_score = viewpoint_score(&tv.catalog_quality);

    // Reference matching score (resource coverage)
    let ref_score = if rm.required_resources.is_empty() {
        1.0 // No requirements = full marks
    } else {
        rm.present_count as f64 / rm.required_resources.len() as f64
    };

    // 5 categories, weighted equally at 20% each
    let combined = (syntax_score + security_score + tf_score + catalog_score + ref_score) / 5.0;
    combined * 100.0
}

/// Generate full validation feedback for a catalog entry.
pub fn generate_feedback(entry: &CatalogEntry) -> ValidationFeedback {
    let tv = template_validation::validate_template(entry);
    let rm = reference_matching::check_reference_match(entry);
    ValidationFeedback::from_results(tv, rm)
}

/// Generate feedback for multiple entries.
pub fn generate_feedback_all(entries: &[CatalogEntry]) -> Vec<ValidationFeedback> {
    entries.iter().map(generate_feedback).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_catalog::flashcard_gen;

    #[test]
    fn test_generate_feedback_known_cwe() {
        let entry = flashcard_gen::generate_flashcard("CWE-532").unwrap();
        let fb = generate_feedback(&entry);
        assert!(fb.confidence_score > 0.0);
        assert!(!fb.cwe_id.is_empty());
        assert!(fb.template_syntax.checks_total > 0);
    }

    #[test]
    fn test_feedback_confidence_reasonable() {
        let entry = flashcard_gen::generate_flashcard("CWE-89").unwrap();
        let fb = generate_feedback(&entry);
        assert!(
            fb.confidence_score >= 50.0,
            "confidence too low: {}",
            fb.confidence_score
        );
    }

    #[test]
    #[ignore] // Runs terraform validate on 100+ CWEs (~5min). Use: cargo test -- --ignored
    fn test_feedback_all_flashcards() {
        let cards = flashcard_gen::generate_all_flashcards();
        let feedbacks = generate_feedback_all(&cards);
        assert_eq!(feedbacks.len(), cards.len());
        let passing = feedbacks.iter().filter(|f| f.passed).count();
        let total = feedbacks.len();
        assert!(
            passing as f64 / total as f64 >= 0.7,
            "only {passing}/{total} passed feedback"
        );
    }

    #[test]
    fn test_feedback_empty_template() {
        use pf_catalog::{CatalogEntry, CatalogEntryKind};
        use pf_types::terraform::TerraformTemplate;
        let entry = CatalogEntry::new(
            CatalogEntryKind::Weakness,
            "empty",
            "empty",
            TerraformTemplate::new(""),
        );
        let fb = generate_feedback(&entry);
        assert!(!fb.passed);
        assert!(fb.confidence_score < 50.0);
    }

    #[test]
    fn test_from_results_serialization() {
        let entry = flashcard_gen::generate_flashcard("CWE-79").unwrap();
        let fb = generate_feedback(&entry);
        let json = serde_json::to_string(&fb).unwrap();
        let parsed: ValidationFeedback = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.cwe_id, fb.cwe_id);
    }
}
