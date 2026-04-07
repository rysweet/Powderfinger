//! CLI command implementations.

use anyhow::Result;
use pf_catalog::{CatalogEntry, CatalogEntryKind, TemplateCatalog};
use pf_composer::KillchainComposer;
use pf_cwe::CweSearch;
use pf_cwe::embedded_catalog;
use pf_terraform::TerraformGenerator;
use pf_terrain::planner::TerrainPlanner;
use pf_types::killchain::KillchainPhase;
use pf_types::weakness::Weakness;
use pf_validator::Validator;

/// Analyze a CWE or description
pub fn analyze(input: &str) -> Result<()> {
    let catalog = embedded_catalog();

    // Try direct CWE lookup first
    if let Some(entry) = input
        .starts_with("CWE-")
        .then(|| catalog.get(input))
        .flatten()
    {
        println!("╔══ CWE Analysis ══╗");
        println!("║ ID:       {}", entry.id);
        println!("║ Name:     {}", entry.name);
        println!("║ Severity: {}", entry.severity.as_deref().unwrap_or("N/A"));
        println!("║ Description:");
        println!("║   {}", entry.description);
        if !entry.related_cwes.is_empty() {
            println!("║ Related:  {}", entry.related_cwes.join(", "));
        }
        if !entry.capec_ids.is_empty() {
            println!("║ CAPEC:    {}", entry.capec_ids.join(", "));
        }
        if !entry.mitre_techniques.is_empty() {
            println!("║ ATT&CK:   {}", entry.mitre_techniques.join(", "));
        }
        println!("╚═══════════════════╝");
        return Ok(());
    }

    // Keyword search
    let search = CweSearch::new(catalog);
    let results = search.by_keyword(input);
    if results.is_empty() {
        println!("No CWEs found matching: {input}");
        return Ok(());
    }

    println!("Found {} matching CWEs:", results.len());
    for entry in results.iter().take(10) {
        println!(
            "  {} — {} [{}]",
            entry.id,
            entry.name,
            entry.severity.as_deref().unwrap_or("N/A")
        );
    }
    Ok(())
}

/// Generate Terraform templates for a CWE
pub fn generate(cwe_id: &str) -> Result<()> {
    let catalog = embedded_catalog();
    let entry = catalog
        .get(cwe_id)
        .ok_or_else(|| anyhow::anyhow!("Unknown CWE: {cwe_id}"))?;

    println!("=== Generating template for {} ===", entry.name);

    // Step 1: Plan terrain
    let planner = TerrainPlanner::new();
    let plan = planner.plan_for_cwe(cwe_id);
    println!("  Terrain: {} resources planned", plan.resources.len());
    for r in &plan.resources {
        println!("    - {:?}: {}", r.resource_type, r.name);
    }

    // Step 2: Generate Terraform
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);
    println!("  Terraform: {} bytes generated", template.main_tf.len());

    // Step 3: Output
    println!("\n--- main.tf ---");
    println!("{}", template.main_tf);
    if !template.variables_tf.is_empty() {
        println!("\n--- variables.tf ---");
        println!("{}", template.variables_tf);
    }
    if !template.outputs_tf.is_empty() {
        println!("\n--- outputs.tf ---");
        println!("{}", template.outputs_tf);
    }

    Ok(())
}

/// Map CWE to a default killchain phase
fn cwe_to_phase(cwe_id: &str) -> KillchainPhase {
    match cwe_id {
        "CWE-532" | "CWE-200" => KillchainPhase::InitialAccess,
        "CWE-522" | "CWE-798" => KillchainPhase::CredentialAccess,
        "CWE-269" | "CWE-284" | "CWE-862" => KillchainPhase::PrivilegeEscalation,
        "CWE-94" | "CWE-79" | "CWE-89" => KillchainPhase::Execution,
        "CWE-918" => KillchainPhase::LateralMovement,
        _ => KillchainPhase::Custom(cwe_id.to_string()),
    }
}

/// Compose a killchain from CWE IDs
pub fn compose(cwe_ids: &[String]) -> Result<()> {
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

    // Merge templates
    let merged = composer.merge_templates(&killchain)?;
    println!("  Merged template: {} bytes", merged.main_tf.len());

    // Store in catalog
    let mut template_catalog = TemplateCatalog::new();
    let entry = CatalogEntry::new(
        CatalogEntryKind::Killchain,
        &name,
        "Auto-composed",
        merged.clone(),
    )
    .with_cwes(cwe_ids.to_vec());
    let hash = template_catalog.insert(entry);
    println!("  Catalog hash: {}", &hash[..12]);

    // Plan validation
    let validator = Validator::new();
    let probes = validator.plan_probes(&killchain);
    println!("  Validation probes planned: {}", probes.len());

    // Output merged template
    println!("\n--- Merged main.tf ---");
    println!("{}", merged.main_tf);

    Ok(())
}

/// Deploy a killchain (dry-run or real)
pub fn deploy(cwe_ids: &[String], output_dir: &str, apply: bool) -> Result<()> {
    use pf_deployer::Deployer;

    let cwe_catalog = embedded_catalog();
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();

    println!("=== Deploying killchain from {} CWEs ===", cwe_ids.len());
    if !apply {
        println!("  Mode: DRY RUN (use --apply for real deployment)");
    }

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
        steps.push((weakness, cwe_to_phase(cwe_id)));
    }

    let name = format!("Killchain-{}", cwe_ids.join("-"));
    let killchain = composer.compose(&name, "Deployment killchain", steps)?;
    let merged = composer.merge_templates(&killchain)?;

    let deployer = Deployer::new(output_dir);
    let result = if apply {
        deployer.deploy_killchain(&killchain, &merged)?
    } else {
        let manifest = deployer.build_manifest(&killchain, &merged);
        println!("\n--- Deployment Manifest ---");
        println!("{}", serde_json::to_string_pretty(&manifest)?);
        deployer.dry_run(&merged)?
    };

    println!("\n  Deployment ID: {}", result.deployment_id);
    println!("  Resource Group: {}", result.resource_group);
    println!("  Status: {:?}", result.status);
    println!("  Resources: {}", result.resources_created.len());
    for r in &result.resources_created {
        println!("    - {r}");
    }
    println!("\n  Terraform files written to: {output_dir}/");

    Ok(())
}

/// Run evaluation framework
pub fn eval(max_level: u8) -> Result<()> {
    crate::eval_runner::eval(max_level)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_analyze_cwe() {
        assert!(analyze("CWE-532").is_ok());
    }

    #[test]
    fn test_analyze_keyword() {
        assert!(analyze("injection").is_ok());
    }

    #[test]
    fn test_generate() {
        assert!(generate("CWE-532").is_ok());
    }

    #[test]
    fn test_compose() {
        assert!(compose(&["CWE-532".into(), "CWE-522".into()]).is_ok());
    }

    #[test]
    fn test_eval() {
        assert!(eval(9).is_ok());
    }
}
