//! Finding enrichment pipeline (#218, #221).
//!
//! Provides a trait-based pipeline for enriching merged findings with
//! ATT&CK techniques, compliance mappings, and other metadata.
//! SEC-ATT-3: Don't overwrite agent-provided enrichment.

use crate::merge::MergedFinding;

/// A finding enricher that adds metadata to merged findings.
pub trait FindingEnricher: Send + Sync {
    /// Enricher name for diagnostics.
    fn name(&self) -> &str;

    /// Enrich a single finding in place.
    /// SEC-ATT-3: Implementations must not overwrite existing non-empty fields.
    fn enrich(&self, finding: &mut MergedFinding);
}

/// A pipeline of enrichers applied sequentially.
pub struct EnrichmentPipeline {
    enrichers: Vec<Box<dyn FindingEnricher>>,
}

impl EnrichmentPipeline {
    pub fn new() -> Self {
        Self {
            enrichers: Vec::new(),
        }
    }

    /// Add an enricher to the pipeline. Returns &mut Self for builder chaining.
    pub fn add(&mut self, enricher: Box<dyn FindingEnricher>) -> &mut Self {
        self.enrichers.push(enricher);
        self
    }

    /// Run all enrichers on a set of findings.
    pub fn enrich_all(&self, findings: &mut [MergedFinding]) {
        for finding in findings.iter_mut() {
            for enricher in &self.enrichers {
                enricher.enrich(finding);
            }
        }
    }

    /// Number of enrichers in the pipeline.
    pub fn len(&self) -> usize {
        self.enrichers.len()
    }

    /// Check if pipeline is empty.
    pub fn is_empty(&self) -> bool {
        self.enrichers.is_empty()
    }
}

impl Default for EnrichmentPipeline {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "enrichment_tests.rs"]
mod enrichment_tests;
