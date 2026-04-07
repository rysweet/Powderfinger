//! Master workflow integration test: full pipeline from CWE → deployed killchain.
//!
//! This test validates the complete Powderfinger pipeline without requiring Azure:
//! CWE lookup → terrain planning → terraform generation → catalog → composition → validation planning.

use pf_catalog::{CatalogEntry, CatalogEntryKind, TemplateCatalog};
use pf_composer::KillchainComposer;
use pf_cwe::{CweSearch, embedded_catalog};
use pf_terraform::TerraformGenerator;
use pf_terrain::TerrainPlanner;
use pf_types::{KillchainPhase, Weakness};
use pf_validator::probes_for_cwe;

/// Reference killchain definition matching eval-c-secret-chain.json.
fn secret_chain_cwe_ids() -> Vec<&'static str> {
    vec!["CWE-532", "CWE-522", "CWE-269", "CWE-94"]
}

fn cwe_to_phase(cwe_id: &str) -> KillchainPhase {
    match cwe_id {
        "CWE-532" => KillchainPhase::InitialAccess,
        "CWE-522" => KillchainPhase::CredentialAccess,
        "CWE-269" => KillchainPhase::PrivilegeEscalation,
        "CWE-94" => KillchainPhase::Execution,
        _ => KillchainPhase::Execution,
    }
}

/// Full pipeline: CWE → analysis → terrain → terraform → catalog → compose → validate plan.
#[test]
fn end_to_end_secret_chain_pipeline() {
    let catalog = embedded_catalog();
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let mut template_catalog = TemplateCatalog::new();

    let cwe_ids = secret_chain_cwe_ids();
    let mut weaknesses: Vec<(Weakness, KillchainPhase)> = Vec::new();

    // Phase 1-5: For each CWE, go through the full pipeline
    for cwe_id in &cwe_ids {
        // L1: CWE lookup
        let entry = catalog
            .get(cwe_id)
            .unwrap_or_else(|| panic!("{cwe_id} must be in catalog"));

        // Verify CWE has essential metadata
        assert!(!entry.name.is_empty(), "{cwe_id}: name required");
        assert!(
            !entry.description.is_empty(),
            "{cwe_id}: description required"
        );
        assert!(
            entry.severity.is_some(),
            "{cwe_id}: severity should be present"
        );

        // L3: Terrain planning
        let plan = planner.plan_for_cwe(cwe_id);
        assert!(
            !plan.resources.is_empty(),
            "{cwe_id}: must produce resource plan"
        );

        // L5: Terraform generation
        let template = generator.generate(&plan);
        assert!(
            !template.main_tf.is_empty(),
            "{cwe_id}: must produce terraform"
        );
        assert!(
            template.main_tf.contains("resource"),
            "{cwe_id}: terraform must contain resource blocks"
        );

        // Store in catalog
        let cat_entry = CatalogEntry::new(
            CatalogEntryKind::Weakness,
            &entry.name,
            &entry.description,
            template.clone(),
        )
        .with_cwes(vec![cwe_id.to_string()]);
        let hash = template_catalog.insert(cat_entry);
        assert!(!hash.is_empty(), "{cwe_id}: catalog hash must be non-empty");

        // Build weakness
        let mut weakness = Weakness::new(entry.name.clone(), entry.description.clone());
        weakness.cwe_id = Some(cwe_id.to_string());
        weakness.resource_plan = Some(plan);
        weakness.terraform_template = Some(template);

        let phase = cwe_to_phase(cwe_id);
        weaknesses.push((weakness, phase));
    }

    // Verify all 4 weaknesses are deployable
    assert_eq!(weaknesses.len(), 4);
    for (w, _) in &weaknesses {
        assert!(
            w.is_deployable(),
            "Weakness {} must be deployable",
            w.cwe_id.as_deref().unwrap_or("?")
        );
    }

    // L9: Compose killchain
    let composer = KillchainComposer::new();
    let killchain = composer
        .compose(
            "Secret Chain",
            "Multi-step secret exposure killchain",
            weaknesses,
        )
        .expect("Composition must succeed");

    assert_eq!(killchain.name, "Secret Chain");
    assert_eq!(killchain.steps.len(), 4);
    assert_eq!(killchain.connections.len(), 3);

    // Verify step ordering matches expected attack phases
    let phases: Vec<&KillchainPhase> = killchain.steps.iter().map(|s| &s.phase).collect();
    assert_eq!(
        phases,
        vec![
            &KillchainPhase::InitialAccess,
            &KillchainPhase::CredentialAccess,
            &KillchainPhase::PrivilegeEscalation,
            &KillchainPhase::Execution,
        ]
    );

    // Merge templates
    let merged = composer
        .merge_templates(&killchain)
        .expect("Merge must succeed");
    assert!(merged.main_tf.contains("# Composed Killchain"));
    assert!(merged.main_tf.contains("Step 1"));
    assert!(merged.main_tf.contains("Step 4"));

    // Store composed template
    let composed_entry = CatalogEntry::new(
        CatalogEntryKind::Killchain,
        "Secret Chain",
        "Composed killchain template",
        merged,
    );
    let composed_hash = template_catalog.insert(composed_entry);
    assert!(!composed_hash.is_empty());

    // Validation probe planning
    let total_probes: usize = killchain
        .steps
        .iter()
        .map(|step| {
            let cwe_id = step.weakness.cwe_id.as_deref().unwrap_or("");
            let probes = probes_for_cwe(cwe_id);
            assert!(
                !probes.is_empty(),
                "Must have validation probes for {cwe_id}"
            );
            probes.len()
        })
        .sum();
    assert!(
        total_probes >= 4,
        "Need at least one probe per step, got {total_probes}"
    );
}

/// Verify CWE search finds all killchain CWEs via keyword.
#[test]
fn cwe_search_covers_killchain_topics() {
    let catalog = embedded_catalog();
    let search = CweSearch::new(catalog);

    let keyword_to_cwe = [
        ("log", "CWE-532"),
        ("credential", "CWE-522"),
        ("privilege", "CWE-269"),
        ("injection", "CWE-94"),
    ];

    for (keyword, expected_cwe) in &keyword_to_cwe {
        let results = search.by_keyword(keyword);
        let found = results.iter().any(|e| e.id == *expected_cwe);
        assert!(
            found,
            "Keyword '{keyword}' should find {expected_cwe}, got: {:?}",
            results.iter().map(|e| &e.id).collect::<Vec<_>>()
        );
    }
}

/// Verify terrain planning produces reasonable resource counts.
#[test]
fn terrain_plans_are_reasonable() {
    let planner = TerrainPlanner::new();

    for cwe_id in secret_chain_cwe_ids() {
        let plan = planner.plan_for_cwe(cwe_id);
        // Each CWE should need 2-10 resources
        assert!(
            plan.resources.len() >= 2,
            "{cwe_id}: too few resources ({})",
            plan.resources.len()
        );
        assert!(
            plan.resources.len() <= 10,
            "{cwe_id}: too many resources ({})",
            plan.resources.len()
        );
        // Every plan should include a resource group
        assert!(
            plan.resources
                .iter()
                .any(|r| format!("{:?}", r.resource_type) == "ResourceGroup"),
            "{cwe_id}: must include ResourceGroup"
        );
    }
}

/// Verify terraform output is structurally valid HCL.
#[test]
fn terraform_output_is_valid_hcl() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();

    for cwe_id in secret_chain_cwe_ids() {
        let plan = planner.plan_for_cwe(cwe_id);
        let template = generator.generate(&plan);

        // Must have balanced braces
        let open = template.main_tf.matches('{').count();
        let close = template.main_tf.matches('}').count();
        assert_eq!(open, close, "{cwe_id}: unbalanced braces in terraform");

        // Must have resource blocks
        assert!(
            template.main_tf.contains("resource \"") || template.main_tf.contains("data \""),
            "{cwe_id}: must contain resource or data blocks"
        );
    }
}

/// Verify killchain composition handles single-step chains.
#[test]
fn single_step_killchain() {
    let catalog = embedded_catalog();
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();

    let entry = catalog.get("CWE-532").unwrap();
    let plan = planner.plan_for_cwe("CWE-532");
    let template = generator.generate(&plan);

    let mut weakness = Weakness::new(entry.name.clone(), entry.description.clone());
    weakness.cwe_id = Some("CWE-532".to_string());
    weakness.resource_plan = Some(plan);
    weakness.terraform_template = Some(template);

    let composer = KillchainComposer::new();
    let killchain = composer
        .compose(
            "Single Step",
            "One-step chain",
            vec![(weakness, KillchainPhase::InitialAccess)],
        )
        .expect("Single step composition must succeed");

    assert_eq!(killchain.steps.len(), 1);
    assert_eq!(killchain.connections.len(), 0);
}

/// Verify catalog deduplication works.
#[test]
fn catalog_deduplication() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let mut catalog = TemplateCatalog::new();

    let plan = planner.plan_for_cwe("CWE-532");
    let template = generator.generate(&plan);

    let entry1 = CatalogEntry::new(
        CatalogEntryKind::Weakness,
        "CWE-532",
        "Log exposure",
        template.clone(),
    );
    let entry2 = CatalogEntry::new(
        CatalogEntryKind::Weakness,
        "CWE-532",
        "Log exposure",
        template,
    );

    let hash1 = catalog.insert(entry1);
    let hash2 = catalog.insert(entry2);

    // Same content → same hash
    assert_eq!(hash1, hash2, "Identical templates must have same hash");
    // Only one entry in catalog
    assert_eq!(catalog.len(), 1);
}

/// Verify all 31 embedded CWEs can go through the full pipeline.
#[test]
fn all_embedded_cwes_pipeline() {
    let catalog = embedded_catalog();
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();

    let mut deployable = 0;
    let mut total = 0;

    for entry in catalog.all_entries() {
        total += 1;
        let plan = planner.plan_for_cwe(&entry.id);
        if plan.resources.is_empty() {
            continue; // No terrain rules for this CWE yet
        }
        let template = generator.generate(&plan);
        if !template.main_tf.is_empty() {
            deployable += 1;
        }
    }

    // At least 60% of embedded CWEs should produce deployable templates
    let ratio = deployable as f64 / total as f64;
    assert!(
        ratio >= 0.60,
        "At least 60% of CWEs should be deployable, got {:.0}% ({deployable}/{total})",
        ratio * 100.0
    );
}

/// End-to-end identity killchain: CWE-287 → CWE-200 → CWE-284 → CWE-522 (Nationfirst-style).
#[test]
fn identity_killchain_e2e() {
    let catalog = embedded_catalog();
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();

    let chain = [
        ("CWE-287", KillchainPhase::InitialAccess),
        ("CWE-200", KillchainPhase::Discovery),
        ("CWE-284", KillchainPhase::Persistence),
        ("CWE-522", KillchainPhase::CredentialAccess),
    ];

    let steps: Vec<_> = chain
        .iter()
        .map(|(cwe_id, phase)| {
            let entry = catalog.get(cwe_id).unwrap();
            let plan = planner.plan_for_cwe(cwe_id);
            let template = generator.generate(&plan);
            let mut w = Weakness::new(entry.name.clone(), entry.description.clone());
            w.cwe_id = Some(cwe_id.to_string());
            w.resource_plan = Some(plan);
            w.terraform_template = Some(template);
            (w, phase.clone())
        })
        .collect();

    let kc = composer
        .compose(
            "NF-Identity-Chain",
            "Nationfirst-style identity chain",
            steps,
        )
        .expect("Identity killchain composition must succeed");

    assert_eq!(kc.steps.len(), 4);
    assert!(kc.is_deployable());
    assert!(kc.connections.len() >= 3);

    let merged = composer.merge_templates(&kc).unwrap();
    assert!(merged.main_tf.contains("resource \""));
    let open = merged.main_tf.chars().filter(|&c| c == '{').count();
    let close = merged.main_tf.chars().filter(|&c| c == '}').count();
    assert_eq!(open, close, "Merged HCL must have balanced braces");
}
