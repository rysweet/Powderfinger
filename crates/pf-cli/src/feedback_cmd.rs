//! CLI command for template validation feedback reports.

use anyhow::Result;
use pf_catalog::flashcard_gen;
use pf_validator::feedback;

/// Run validation feedback on a CWE template from the flashcard generator.
pub fn feedback_for_cwe(cwe_id: &str) -> Result<()> {
    let entry = flashcard_gen::generate_flashcard(cwe_id)
        .ok_or_else(|| anyhow::anyhow!("No template for {cwe_id}"))?;
    let fb = feedback::generate_feedback(&entry);
    print_feedback(&fb);
    Ok(())
}

/// Run validation feedback on all templates in the embedded catalog.
pub fn feedback_all() -> Result<()> {
    let entries = flashcard_gen::generate_all_flashcards();
    let results = feedback::generate_feedback_all(&entries);
    let mut passed = 0;
    let mut failed = 0;
    for fb in &results {
        print_feedback(fb);
        println!();
        if fb.passed {
            passed += 1;
        } else {
            failed += 1;
        }
    }
    println!(
        "Summary: {passed} passed, {failed} failed, {} total",
        results.len()
    );
    Ok(())
}

fn print_feedback(fb: &feedback::ValidationFeedback) {
    let status = if fb.passed { "✓ PASS" } else { "✗ FAIL" };
    println!(
        "{} {} (confidence: {:.0}%)",
        status, fb.cwe_id, fb.confidence_score
    );
    println!(
        "  Syntax: {} ({}/{})",
        if fb.template_syntax.valid {
            "valid"
        } else {
            "invalid"
        },
        fb.template_syntax.checks_passed,
        fb.template_syntax.checks_total,
    );
    println!(
        "  Resources: {}/{} present ({:.0}%)",
        fb.resource_coverage.present_count,
        fb.resource_coverage.present_count + fb.resource_coverage.missing_count,
        fb.resource_coverage.coverage_pct,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_feedback_known_cwe() {
        let result = feedback_for_cwe("CWE-79");
        assert!(result.is_ok());
    }

    #[test]
    fn test_feedback_unknown_cwe() {
        let result = feedback_for_cwe("CWE-99999");
        assert!(result.is_err());
    }
}
