//! CLI command implementations.

use anyhow::Result;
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
pub fn generate(cwe_id: &str, provider: &str) -> Result<()> {
    match provider {
        "aws" => crate::aws_cmd::generate_aws(cwe_id),
        "azure" | "" => crate::azure_cmd::generate_azure(cwe_id),
        other => anyhow::bail!("Unknown provider: {other}. Use 'azure' or 'aws'"),
    }
}

/// Map CWE to a default killchain phase
pub fn cwe_to_phase(cwe_id: &str) -> KillchainPhase {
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
pub fn compose(cwe_ids: &[String], provider: &str) -> Result<()> {
    match provider {
        "aws" => crate::aws_cmd::compose_aws(cwe_ids),
        "azure" | "" => crate::azure_cmd::compose_azure(cwe_ids),
        other => anyhow::bail!("Unknown provider: {other}. Use 'azure' or 'aws'"),
    }
}

/// Run evaluation framework
pub fn eval(max_level: u8) -> Result<()> {
    crate::eval_runner::eval(max_level)
}

/// Build a Weakness + phase from a CWE ID, returning whether identity resources are needed.
pub(crate) fn build_weakness_from_cwe(
    cwe_id: &str,
    catalog: &pf_cwe::CweCatalog,
    planner: &TerrainPlanner,
    generator: &TerraformGenerator,
) -> Result<(Weakness, KillchainPhase, bool)> {
    let entry = catalog
        .get(cwe_id)
        .ok_or_else(|| anyhow::anyhow!("Unknown CWE: {cwe_id}"))?;
    let plan = planner.plan_for_cwe(cwe_id);
    let template = generator.generate(&plan);
    let identity = plan_needs_identity(&plan);
    let mut weakness = Weakness::new(&entry.name, &entry.description).with_cwe(cwe_id);
    weakness.terraform_template = Some(template);
    weakness.resource_plan = Some(plan);
    Ok((weakness, cwe_to_phase(cwe_id), identity))
}

/// Check if a resource plan includes identity resources
pub(crate) fn plan_needs_identity(plan: &pf_types::resource::ResourcePlan) -> bool {
    use pf_types::resource::AzureResourceType;
    plan.resources.iter().any(|r| {
        matches!(
            r.resource_type,
            AzureResourceType::EntraIdUser
                | AzureResourceType::EntraIdGroup
                | AzureResourceType::AppRegistration
                | AzureResourceType::EntraIdDirectoryRole
                | AzureResourceType::ExchangeOnlineMailbox
                | AzureResourceType::LogicApp
                | AzureResourceType::PimRoleAssignment
                | AzureResourceType::AccessPolicy
        )
    })
}

/// Run full pipeline for a reference killchain
pub fn pipeline(name: &str, output_dir: &str) -> Result<()> {
    let chains = resolve_chains(name)?;
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();
    let validator = Validator::new();

    println!(
        "=== Powderfinger Pipeline: {} ({} chains) ===\n",
        name,
        chains.len()
    );

    for (chain_id, chain_name, steps) in &chains {
        println!(
            "── Chain {chain_id}: {chain_name} ({} steps) ──",
            steps.len()
        );

        let ws = build_chain_weaknesses(steps, &planner, &generator, chain_name);

        match composer.compose(chain_name, &format!("Pipeline {chain_id}"), ws) {
            Ok(kc) => {
                write_chain_output(&kc, &composer, &validator, output_dir, chain_id)?;
            }
            Err(e) => tracing::error!("  Chain {chain_id} FAILED: {e}"),
        }
        println!();
    }

    println!("Pipeline complete. Terraform files in: {output_dir}/");
    Ok(())
}

/// Resolve chain name/id to chain definitions.
fn resolve_chains(name: &str) -> Result<Vec<crate::chain_defs::ChainDef>> {
    use crate::chain_defs::{nationfirst_chain_defs, ridgeline_chain_defs};

    match name.to_lowercase().as_str() {
        "nationfirst" | "eval-a" => Ok(nationfirst_chain_defs()),
        "ridgeline" | "eval-b" => Ok(ridgeline_chain_defs()),
        "all" => {
            let mut c = nationfirst_chain_defs();
            c.extend(ridgeline_chain_defs());
            Ok(c)
        }
        id => {
            let mut all = nationfirst_chain_defs();
            all.extend(ridgeline_chain_defs());
            all.retain(|c| c.0.eq_ignore_ascii_case(id));
            if all.is_empty() {
                anyhow::bail!(
                    "Unknown chain: {id}. Use nationfirst, ridgeline, all, or a chain ID (S1-EX-01)"
                )
            }
            Ok(all)
        }
    }
}

/// Build weaknesses for each step in a chain.
fn build_chain_weaknesses(
    steps: &[(&str, &str)],
    planner: &TerrainPlanner,
    generator: &TerraformGenerator,
    chain_name: &str,
) -> Vec<(Weakness, KillchainPhase)> {
    steps
        .iter()
        .map(|(technique, _phase)| {
            let cwe = crate::eval_runner::technique_to_cwe(technique);
            let plan = planner.plan_for_cwe(cwe);
            let tmpl = generator.generate(&plan);
            println!(
                "  Step: {technique} → {cwe} ({} resources, {} bytes HCL)",
                plan.resources.len(),
                tmpl.main_tf.len()
            );
            let mut w = Weakness::new(chain_name, "pipeline").with_cwe(cwe);
            w.terraform_template = Some(tmpl);
            w.resource_plan = Some(plan);
            (w, cwe_to_phase(cwe))
        })
        .collect()
}

/// Write composed killchain output to the filesystem.
fn write_chain_output(
    kc: &pf_types::killchain::Killchain,
    composer: &KillchainComposer,
    validator: &Validator,
    output_dir: &str,
    chain_id: &str,
) -> Result<()> {
    use pf_deployer::Deployer;

    println!(
        "  Composed: {} steps, {} connections, deployable={}",
        kc.step_count(),
        kc.connections.len(),
        kc.is_deployable()
    );

    let merged = composer.merge_templates(kc)?;
    println!("  Merged template: {} bytes", merged.main_tf.len());

    let probes = validator.plan_probes(kc);
    println!("  Validation probes: {}", probes.len());

    let deployer = Deployer::new(output_dir);
    let manifest = deployer.build_manifest(kc, &merged);
    let chain_dir = format!("{output_dir}/{chain_id}");
    std::fs::create_dir_all(&chain_dir)?;
    std::fs::write(
        format!("{chain_dir}/manifest.json"),
        serde_json::to_string_pretty(&manifest)?,
    )?;
    std::fs::write(format!("{chain_dir}/main.tf"), &merged.main_tf)?;
    std::fs::write(
        format!("{chain_dir}/providers.tf"),
        pf_terraform::providers_tf_with_identity("~> 4.0"),
    )?;
    if !merged.variables_tf.is_empty() {
        std::fs::write(format!("{chain_dir}/variables.tf"), &merged.variables_tf)?;
    }
    if !merged.outputs_tf.is_empty() {
        std::fs::write(format!("{chain_dir}/outputs.tf"), &merged.outputs_tf)?;
    }
    println!("  Written to: {chain_dir}/");
    Ok(())
}

/// Semantic CWE search moved to `semantic_cmd` module.
pub use crate::semantic_cmd::analyze_semantic;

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
        assert!(generate("CWE-532", "azure").is_ok());
    }

    #[test]
    fn test_generate_aws() {
        assert!(generate("CWE-22", "aws").is_ok());
    }

    #[test]
    fn test_compose() {
        assert!(compose(&["CWE-532".into(), "CWE-522".into()], "azure").is_ok());
    }

    #[test]
    fn test_compose_aws() {
        assert!(compose(&["CWE-22".into(), "CWE-79".into()], "aws").is_ok());
    }

    #[test]
    fn test_eval() {
        assert!(eval(9).is_ok());
    }
}
