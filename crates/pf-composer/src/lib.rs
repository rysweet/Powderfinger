//! Killchain composition from individual weakness templates.

mod composer;
pub mod killchain_library;
mod merger;

pub use composer::{CompositionError, KillchainComposer};
pub use killchain_library::{KillchainStepDef, KillchainTemplate, all_library_chains};
pub use merger::TemplateMerger;

/// Return all library chains with `mitre_techniques` populated from the CWE catalog.
pub fn all_library_chains_enriched() -> Vec<KillchainTemplate> {
    let catalog = pf_cwe::embedded_catalog();
    let mut chains = all_library_chains();
    for chain in &mut chains {
        for step in &mut chain.steps {
            if let Some(entry) = catalog.get(&step.cwe_id) {
                step.mitre_techniques.clone_from(&entry.mitre_techniques);
            }
        }
    }
    chains
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enriched_chains_have_mitre_techniques() {
        let chains = all_library_chains_enriched();
        let has_techniques = chains
            .iter()
            .flat_map(|c| &c.steps)
            .any(|s| !s.mitre_techniques.is_empty());
        assert!(
            has_techniques,
            "Enriched chains should have MITRE techniques"
        );
    }

    #[test]
    fn enriched_ct01_has_techniques() {
        let chains = all_library_chains_enriched();
        let ct01 = chains.iter().find(|c| c.id == "CT-01").unwrap();
        let step = &ct01.steps[0];
        assert_eq!(step.cwe_id, "CWE-307");
        assert!(
            !step.mitre_techniques.is_empty(),
            "CWE-307 should have MITRE techniques after enrichment"
        );
    }
}
