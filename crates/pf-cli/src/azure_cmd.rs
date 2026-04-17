//! Azure provider command implementations (generate/compose).

use anyhow::Result;
use pf_catalog::{CatalogEntry, CatalogEntryKind, TemplateCatalog};
use pf_composer::KillchainComposer;
use pf_cwe::embedded_catalog;
use pf_terraform::TerraformGenerator;
use pf_terrain::planner::TerrainPlanner;
use pf_types::weakness::Weakness;
use pf_validator::Validator;

use crate::commands::cwe_to_phase;

pub fn generate_azure(cwe_id: &str) -> Result<()> {
    let catalog = embedded_catalog();
    let entry = catalog
        .get(cwe_id)
        .ok_or_else(|| anyhow::anyhow!("Unknown CWE: {cwe_id}"))?;

    println!("=== Generating template for {} ===", entry.name);

    let planner = TerrainPlanner::new();
    let plan = planner.plan_for_cwe(cwe_id);
    println!("  Terrain: {} resources planned", plan.resources.len());
    for r in &plan.resources {
        println!("    - {:?}: {}", r.resource_type, r.name);
    }

    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);
    println!("  Terraform: {} bytes generated", template.main_tf.len());

    println!("\n--- main.tf ---\n{}", template.main_tf);
    if !template.variables_tf.is_empty() {
        println!("\n--- variables.tf ---\n{}", template.variables_tf);
    }
    if !template.outputs_tf.is_empty() {
        println!("\n--- outputs.tf ---\n{}", template.outputs_tf);
    }
    Ok(())
}

pub fn compose_azure(cwe_ids: &[String]) -> Result<()> {
    let cwe_catalog = embedded_catalog();
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();

    println!("=== Composing killchain from {} CWEs ===", cwe_ids.len());

    let mut steps = Vec::new();
    for cwe_id in cwe_ids {
        let entry = cwe_catalog
            .get(cwe_id)
            .ok_or_else(|| anyhow::anyhow!("Unknown CWE: {cwe_id}"))?;

        let plan = planner.plan_for_cwe(cwe_id);
        let template = generator.generate(&plan);

        let mut weakness = Weakness::new(&entry.name, &entry.description).with_cwe(cwe_id);
        weakness.terraform_template = Some(template);
        weakness.resource_plan = Some(plan);

        let phase = cwe_to_phase(cwe_id);
        println!("  Step {}: {} ({:?})", steps.len() + 1, entry.name, phase);
        steps.push((weakness, phase));
    }

    let name = format!("Killchain-{}", cwe_ids.join("-"));
    let killchain = composer.compose(&name, "Auto-composed killchain", steps)?;

    println!(
        "\n  {} steps composed, {} connections",
        killchain.step_count(),
        killchain.connections.len()
    );
    println!("  Deployable: {}", killchain.is_deployable());

    let merged = composer.merge_templates(&killchain)?;
    println!("  Merged template: {} bytes", merged.main_tf.len());

    catalog_and_validate(&name, cwe_ids, &killchain, &merged)?;

    println!("\n--- Merged main.tf ---\n{}", merged.main_tf);
    Ok(())
}

fn catalog_and_validate(
    name: &str,
    cwe_ids: &[String],
    killchain: &pf_types::killchain::Killchain,
    merged: &pf_types::terraform::TerraformTemplate,
) -> Result<()> {
    let mut template_catalog = TemplateCatalog::new();
    let entry = CatalogEntry::new(
        CatalogEntryKind::Killchain,
        name,
        "Auto-composed",
        merged.clone(),
    )
    .with_cwes(cwe_ids.to_vec());
    let hash = template_catalog.insert(entry);
    println!("  Catalog hash: {}", &hash[..12]);

    let validator = Validator::new();
    let probes = validator.plan_probes(killchain);
    println!("  Validation probes planned: {}", probes.len());
    Ok(())
}
