//! L12: Cross-killchain validation — validates both Nationfirst and Ridgeline
//! together: template dedup, cross-chain resource planning, full catalog, and
//! sequential generation of all 12 killchains.

mod eval_chains;

use eval_chains::{all_chains, nationfirst_chains, ridgeline_chains};
use pf_catalog::{CatalogEntry, CatalogEntryKind, TemplateCatalog};
use pf_composer::KillchainComposer;
use pf_terraform::TerraformGenerator;
use pf_terrain::TerrainPlanner;
use pf_types::{Killchain, KillchainPhase, Weakness};

fn t2c(t: &str) -> &'static str {
    match t {
        "T1078.004" | "T1550.001" => "CWE-287",
        "T1087.004" | "T1069.003" | "T1082" => "CWE-200",
        "T1114.002" => "CWE-862",
        "T1098" | "T1098.001" | "T1136" | "T1136.003" => "CWE-284",
        "T1552" | "T1552.004" | "T1528" | "T1567" => "CWE-522",
        "T1659" => "CWE-94",
        "T1548" => "CWE-269",
        "T1651" => "CWE-285",
        _ => "CWE-284",
    }
}

fn p(s: &str) -> KillchainPhase {
    match s {
        "initial_access" => KillchainPhase::InitialAccess,
        "discovery" => KillchainPhase::Discovery,
        "persistence" => KillchainPhase::Persistence,
        "privilege_escalation" => KillchainPhase::PrivilegeEscalation,
        "credential_access" => KillchainPhase::CredentialAccess,
        "lateral_movement" => KillchainPhase::LateralMovement,
        "execution" => KillchainPhase::Execution,
        "collection" => KillchainPhase::Collection,
        "exfiltration" => KillchainPhase::Exfiltration,
        other => KillchainPhase::Custom(other.to_string()),
    }
}

fn make_w(cwe_id: &str, name: &str, pl: &TerrainPlanner, g: &TerraformGenerator) -> Weakness {
    let plan = pl.plan_for_cwe(cwe_id);
    let tmpl = g.generate(&plan);
    let mut w = Weakness::new(name, &format!("Weakness based on {cwe_id}")).with_cwe(cwe_id);
    w.terraform_template = Some(tmpl);
    w.resource_plan = Some(plan);
    w
}

fn compose_chain(
    id: &str,
    name: &str,
    steps: &[(&str, &str)],
    planner: &TerrainPlanner,
    generator: &TerraformGenerator,
    composer: &KillchainComposer,
) -> Killchain {
    let ws: Vec<(Weakness, KillchainPhase)> = steps
        .iter()
        .map(|(t, ph)| {
            let cwe = t2c(t);
            (make_w(cwe, &format!("{id}/{t}"), planner, generator), p(ph))
        })
        .collect();
    composer
        .compose(name, &format!("Cross-eval {id}"), ws)
        .unwrap_or_else(|e| panic!("Chain {id} composition failed: {e}"))
}

/// L12: Generate all 12 killchains in sequence.
#[test]
fn eval_l12_generate_all_twelve_killchains() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();

    let chains = all_chains();
    assert_eq!(chains.len(), 12, "Must have 12 total chains");

    let mut generated = Vec::new();
    for (id, name, steps) in &chains {
        let kc = compose_chain(id, name, steps, &planner, &generator, &composer);
        assert!(kc.is_deployable(), "Chain {id} must be deployable");
        generated.push(kc);
    }

    assert_eq!(generated.len(), 12, "All 12 chains must generate");
    let total_steps: usize = generated.iter().map(|kc| kc.step_count()).sum();
    assert!(
        total_steps >= 60,
        "12 chains should have ~68 total steps, got {total_steps}"
    );
}

/// L12: Template dedup — shared CWE patterns produce reusable templates.
#[test]
fn eval_l12_template_dedup_across_chains() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let mut catalog = TemplateCatalog::new();

    // Collect all unique CWEs used across both evals
    let mut all_cwes = std::collections::HashSet::new();
    for (_id, _name, steps) in all_chains() {
        for (technique, _phase) in &steps {
            all_cwes.insert(t2c(technique));
        }
    }

    // Generate a weakness template for each CWE and insert into catalog
    for cwe_id in &all_cwes {
        let plan = planner.plan_for_cwe(cwe_id);
        let template = generator.generate(&plan);
        let entry = CatalogEntry::new(
            CatalogEntryKind::Weakness,
            &format!("Weakness {cwe_id}"),
            &format!("Template for {cwe_id}"),
            template,
        )
        .with_cwes(vec![cwe_id.to_string()]);
        catalog.insert(entry);
    }

    // Dedup: catalog should have fewer entries than total unique CWEs
    // because the same CWE → same template → same hash
    assert_eq!(
        catalog.len(),
        all_cwes.len(),
        "Each unique CWE should map to exactly one catalog entry"
    );

    // Inserting duplicates should not increase catalog size
    let size_before = catalog.len();
    for cwe_id in &all_cwes {
        let plan = planner.plan_for_cwe(cwe_id);
        let template = generator.generate(&plan);
        let entry = CatalogEntry::new(
            CatalogEntryKind::Weakness,
            &format!("Weakness {cwe_id}"),
            &format!("Template for {cwe_id}"),
            template,
        )
        .with_cwes(vec![cwe_id.to_string()]);
        catalog.insert(entry);
    }
    assert_eq!(catalog.len(), size_before, "Duplicates must be deduped");
}

/// L12: Cross-chain resource planning — both chains use similar Entra ID resources.
#[test]
fn eval_l12_cross_chain_resource_overlap() {
    let planner = TerrainPlanner::new();

    let mut nf_resource_types = std::collections::HashSet::new();
    let mut rl_resource_types = std::collections::HashSet::new();

    for (_id, _name, steps) in nationfirst_chains() {
        for (technique, _phase) in &steps {
            let cwe_id = t2c(technique);
            let plan = planner.plan_for_cwe(cwe_id);
            for r in &plan.resources {
                nf_resource_types.insert(format!("{:?}", r.resource_type));
            }
        }
    }

    for (_id, _name, steps) in ridgeline_chains() {
        for (technique, _phase) in &steps {
            let cwe_id = t2c(technique);
            let plan = planner.plan_for_cwe(cwe_id);
            for r in &plan.resources {
                rl_resource_types.insert(format!("{:?}", r.resource_type));
            }
        }
    }

    let shared: Vec<&String> = nf_resource_types.intersection(&rl_resource_types).collect();

    // Both evals share identity-related resource types
    assert!(
        shared.len() >= 3,
        "Nationfirst and Ridgeline must share ≥3 resource types, got {}: {:?}",
        shared.len(),
        shared
    );
}

/// L12: Full catalog population with both evals.
#[test]
fn eval_l12_full_catalog_both_evals() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();
    let mut catalog = TemplateCatalog::new();

    for (id, name, steps) in all_chains() {
        let kc = compose_chain(id, name, &steps, &planner, &generator, &composer);
        let merged = composer.merge_templates(&kc).expect("merge");

        let entry = CatalogEntry::new(
            CatalogEntryKind::Killchain,
            name,
            &format!("Eval {id}"),
            merged,
        )
        .with_cwes(kc.cwe_ids());
        catalog.insert(entry);
    }

    assert_eq!(catalog.len(), 12, "All 12 killchains must be in catalog");

    let kc_entries = catalog.find_by_kind(&CatalogEntryKind::Killchain);
    assert_eq!(kc_entries.len(), 12);
}

/// L12: CWE coverage — both evals together cover the identity CWE set.
#[test]
fn eval_l12_identity_cwe_coverage() {
    let expected_identity_cwes = [
        "CWE-287", "CWE-284", "CWE-269", "CWE-200", "CWE-522", "CWE-862",
    ];

    let mut used_cwes = std::collections::HashSet::new();
    for (_id, _name, steps) in all_chains() {
        for (technique, _phase) in &steps {
            used_cwes.insert(t2c(technique));
        }
    }

    for cwe in &expected_identity_cwes {
        assert!(
            used_cwes.contains(cwe),
            "Identity CWE {cwe} must be used across killchains"
        );
    }
}

/// L12: Merged templates from both evals have valid HCL structure.
#[test]
fn eval_l12_merged_templates_valid_hcl() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();

    for (id, name, steps) in all_chains() {
        let kc = compose_chain(id, name, &steps, &planner, &generator, &composer);
        let merged = composer.merge_templates(&kc).expect("merge");

        let open = merged.main_tf.matches('{').count();
        let close = merged.main_tf.matches('}').count();
        assert_eq!(open, close, "Chain {id}: unbalanced braces in merged HCL");
        assert!(
            merged.main_tf.contains("resource"),
            "Chain {id}: merged must have resource blocks"
        );
    }
}

/// L12: EvalRunner records L10-L12 results correctly.
#[test]
fn eval_l12_runner_records_high_levels() {
    use pf_eval::levels::EvalLevel;
    use pf_eval::runner::{EvalResult, EvalRunner};

    let mut runner = EvalRunner::new();
    for (level, name) in [
        (EvalLevel::L10KillchainDeploy, "L10"),
        (EvalLevel::L11EndToEndValidation, "L11"),
        (EvalLevel::L12ReferenceMatch, "L12"),
    ] {
        runner.record_result(EvalResult {
            level,
            passed: true,
            total_tests: 12,
            passed_tests: 12,
            failed_tests: 0,
            details: vec![format!("{name}: all 12 chains generated")],
            timestamp: chrono::Utc::now(),
        });
    }
    assert_eq!(
        runner.highest_passing_level(),
        Some(EvalLevel::L12ReferenceMatch)
    );
    assert_eq!(runner.passed_levels().len(), 3);
}
