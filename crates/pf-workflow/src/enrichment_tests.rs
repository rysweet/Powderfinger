//! TDD tests for enrichment pipeline (#218, #221).
//! Tests FindingEnricher trait, EnrichmentPipeline, and SEC-ATT-3 (no overwrite).

use super::*;
use crate::merge::MergedFinding;
use pf_agent::context::Finding;

// ─── Test enricher implementations ──────────────────────────────────

struct CounterEnricher {
    name: String,
}

impl FindingEnricher for CounterEnricher {
    fn name(&self) -> &str {
        &self.name
    }

    fn enrich(&self, finding: &mut MergedFinding) {
        // Append enricher name to evidence as a marker
        finding
            .aggregated_evidence
            .push(format!("enriched-by:{}", self.name));
    }
}

struct NoopEnricher;

impl FindingEnricher for NoopEnricher {
    fn name(&self) -> &str {
        "noop"
    }

    fn enrich(&self, _finding: &mut MergedFinding) {
        // Does nothing
    }
}

fn make_test_finding(cwe: &str) -> MergedFinding {
    MergedFinding {
        finding: Finding {
            id: "test-id".into(),
            cwe_id: cwe.into(),
            title: "Test Finding".into(),
            description: "A test finding".into(),
            severity: pf_types::weakness::Severity::Medium,
            resource_id: "/subscriptions/test/resourceGroups/rg/providers/test".into(),
            resource_type: "test_resource".into(),
            evidence: "original evidence".into(),
            remediation: Some("fix it".into()),
            confidence: 0.8,
            agent_name: "test-agent".into(),
        },
        consensus_count: 1,
        contributing_agents: vec!["test-agent".into()],
        aggregated_evidence: vec!["original evidence".into()],
        consensus_confidence: 0.8,
    }
}

// ─── EnrichmentPipeline basics ──────────────────────────────────────

#[test]
fn pipeline_new_is_empty() {
    let pipeline = EnrichmentPipeline::new();
    assert!(pipeline.is_empty());
    assert_eq!(pipeline.len(), 0);
}

#[test]
fn pipeline_default_is_empty() {
    let pipeline = EnrichmentPipeline::default();
    assert!(pipeline.is_empty());
}

#[test]
fn pipeline_add_returns_mut_self() {
    let mut pipeline = EnrichmentPipeline::new();
    // Builder chaining: add returns &mut Self
    pipeline
        .add(Box::new(NoopEnricher))
        .add(Box::new(NoopEnricher));
    assert_eq!(pipeline.len(), 2);
}

#[test]
fn pipeline_enrich_all_applies_enrichers() {
    let mut pipeline = EnrichmentPipeline::new();
    pipeline.add(Box::new(CounterEnricher {
        name: "enricher-1".into(),
    }));
    pipeline.add(Box::new(CounterEnricher {
        name: "enricher-2".into(),
    }));

    let mut findings = vec![make_test_finding("CWE-798")];
    pipeline.enrich_all(&mut findings);

    assert!(
        findings[0]
            .aggregated_evidence
            .contains(&"enriched-by:enricher-1".to_string()),
        "enricher-1 should have run"
    );
    assert!(
        findings[0]
            .aggregated_evidence
            .contains(&"enriched-by:enricher-2".to_string()),
        "enricher-2 should have run"
    );
}

#[test]
fn pipeline_enriches_multiple_findings() {
    let mut pipeline = EnrichmentPipeline::new();
    pipeline.add(Box::new(CounterEnricher {
        name: "test".into(),
    }));

    let mut findings = vec![
        make_test_finding("CWE-798"),
        make_test_finding("CWE-89"),
        make_test_finding("CWE-79"),
    ];
    pipeline.enrich_all(&mut findings);

    for f in &findings {
        assert!(
            f.aggregated_evidence
                .contains(&"enriched-by:test".to_string()),
            "all findings should be enriched"
        );
    }
}

#[test]
fn pipeline_empty_findings_is_noop() {
    let mut pipeline = EnrichmentPipeline::new();
    pipeline.add(Box::new(CounterEnricher {
        name: "test".into(),
    }));
    let mut findings: Vec<MergedFinding> = vec![];
    pipeline.enrich_all(&mut findings); // should not panic
}

#[test]
fn pipeline_no_enrichers_preserves_findings() {
    let pipeline = EnrichmentPipeline::new();
    let mut findings = vec![make_test_finding("CWE-798")];
    let original_evidence = findings[0].aggregated_evidence.clone();
    pipeline.enrich_all(&mut findings);
    assert_eq!(
        findings[0].aggregated_evidence, original_evidence,
        "empty pipeline should not modify findings"
    );
}

// ─── Enricher order ─────────────────────────────────────────────────

#[test]
fn enrichers_run_in_order() {
    let mut pipeline = EnrichmentPipeline::new();
    pipeline.add(Box::new(CounterEnricher {
        name: "first".into(),
    }));
    pipeline.add(Box::new(CounterEnricher {
        name: "second".into(),
    }));

    let mut findings = vec![make_test_finding("CWE-798")];
    pipeline.enrich_all(&mut findings);

    let evidence = &findings[0].aggregated_evidence;
    let first_idx = evidence.iter().position(|e| e.contains("first")).unwrap();
    let second_idx = evidence.iter().position(|e| e.contains("second")).unwrap();
    assert!(
        first_idx < second_idx,
        "enrichers should run in addition order"
    );
}
