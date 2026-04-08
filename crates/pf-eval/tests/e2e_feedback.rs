//! E2E test: CWE description → terrain → terraform → feedback validation pipeline.

use pf_catalog::{CatalogEntry, CatalogEntryKind};
use pf_cwe::embedded_catalog;
use pf_terraform::TerraformGenerator;
use pf_terrain::TerrainPlanner;
use pf_validator::feedback;

/// Test that multiple CWEs flow through the full feedback pipeline.
#[test]
fn feedback_pipeline_multi_cwe() {
    let catalog = embedded_catalog();
    let planner = TerrainPlanner::new();
    let tf_gen = TerraformGenerator::new();
    let test_cwes = ["CWE-79", "CWE-89", "CWE-532", "CWE-522", "CWE-269"];
    let mut results = Vec::new();
    for cwe_id in &test_cwes {
        let entry = catalog.get(cwe_id).expect(cwe_id);
        let plan = planner.plan_for_cwe(cwe_id);
        assert!(!plan.resources.is_empty(), "{cwe_id}: needs resources");
        let template = tf_gen.generate(&plan);
        assert!(!template.main_tf.is_empty(), "{cwe_id}: needs terraform");
        let cat = CatalogEntry::new(
            CatalogEntryKind::Weakness,
            &entry.name,
            &entry.description,
            template,
        )
        .with_cwes(vec![cwe_id.to_string()]);
        let fb = feedback::generate_feedback(&cat);
        assert!(
            fb.confidence_score >= 0.0 && fb.confidence_score <= 100.0,
            "{cwe_id}: confidence must be 0..100, got {}",
            fb.confidence_score
        );
        assert!(!fb.cwe_id.is_empty(), "{cwe_id}: feedback must have cwe_id");
        results.push(fb);
    }
    assert_eq!(results.len(), 5);
    let nonzero = results.iter().filter(|r| r.confidence_score > 0.0).count();
    assert!(
        nonzero >= 3,
        "At least 3/5 should have non-zero confidence, got {nonzero}"
    );
}

/// Verify batch feedback produces consistent results.
#[test]
fn feedback_batch_consistency() {
    let catalog = embedded_catalog();
    let planner = TerrainPlanner::new();
    let tf_gen = TerraformGenerator::new();
    let mut entries = Vec::new();
    for cwe_id in &["CWE-532", "CWE-79"] {
        let e = catalog.get(cwe_id).expect(cwe_id);
        let plan = planner.plan_for_cwe(cwe_id);
        let template = tf_gen.generate(&plan);
        entries.push(
            CatalogEntry::new(
                CatalogEntryKind::Weakness,
                &e.name,
                &e.description,
                template,
            )
            .with_cwes(vec![cwe_id.to_string()]),
        );
    }
    let batch = feedback::generate_feedback_all(&entries);
    assert_eq!(batch.len(), 2);
    let individual: Vec<_> = entries
        .iter()
        .map(|e| feedback::generate_feedback(e))
        .collect();
    for (b, i) in batch.iter().zip(individual.iter()) {
        assert_eq!(
            b.cwe_id, i.cwe_id,
            "Batch and individual feedback CWE must match"
        );
        assert!(
            (b.confidence_score - i.confidence_score).abs() < 0.01,
            "Scores should be consistent: {} vs {}",
            b.confidence_score,
            i.confidence_score
        );
    }
}
