//! CLI commands for deploying killchain library templates.
//! Resolves library chain IDs to deployable killchains with terraform generation.

use anyhow::Result;
use pf_composer::{KillchainComposer, KillchainTemplate, all_library_chains};
use pf_cwe::embedded_catalog;
use pf_terraform::TerraformGenerator;
use pf_terrain::planner::TerrainPlanner;
use pf_types::killchain::KillchainPhase;
use pf_types::weakness::Weakness;

use crate::commands::build_weakness_from_cwe;

/// List all available killchain library templates.
pub fn list_chains() -> Result<()> {
    let chains = all_library_chains();
    println!("=== Killchain Library ({} templates) ===\n", chains.len());
    let mut categories: Vec<String> = chains.iter().map(|c| c.category.clone()).collect();
    categories.sort();
    categories.dedup();
    for cat in &categories {
        let cat_chains: Vec<_> = chains.iter().filter(|c| &c.category == cat).collect();
        println!("── {cat} ({}) ──", cat_chains.len());
        for c in cat_chains {
            let steps: Vec<_> = c.steps.iter().map(|s| s.cwe_id.as_str()).collect();
            println!("  {:<8} {} → [{}]", c.id, c.name, steps.join(", "));
        }
        println!();
    }
    Ok(())
}

/// Shared context for multi-chain deployment operations.
struct DeployContext<'a> {
    catalog: &'a pf_cwe::CweCatalog,
    planner: TerrainPlanner,
    generator: TerraformGenerator,
    composer: KillchainComposer,
    output_dir: &'a str,
    action: &'a str,
    rid: String,
}

/// Deploy one or more killchain library templates.
/// Returns an error if any chain deployment fails.
pub fn deploy_library_chains(
    chain_ids: &[String],
    output_dir: &str,
    action: &str,
    run_id: Option<&str>,
) -> Result<()> {
    validate_action(action)?;
    let library = all_library_chains();
    let catalog = embedded_catalog();

    let rid = run_id
        .map(String::from)
        .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string()[..12].to_string());
    validate_run_id(&rid)?;

    let ctx = DeployContext {
        catalog,
        planner: TerrainPlanner::new(),
        generator: TerraformGenerator::new(),
        composer: KillchainComposer::new(),
        output_dir,
        action,
        rid,
    };

    let resolved = resolve_chain_ids(chain_ids, &library)?;
    println!(
        "=== Multi-Chain Deploy: {} chains, action={action} ===",
        resolved.len()
    );
    println!("  Run ID: {}\n", ctx.rid);

    let mut results = Vec::new();
    for template in &resolved {
        println!("── {} ({}) ──", template.name, template.id);
        let chain_result = deploy_single_library_chain(&ctx, template);
        match chain_result {
            Ok(info) => {
                println!("  ✓ {info}");
                results.push((template.id.clone(), true, info));
            }
            Err(e) => {
                println!("  ✗ FAILED: {e}");
                results.push((template.id.clone(), false, e.to_string()));
            }
        }
        println!();
    }

    let fail_count = results.iter().filter(|r| !r.1).count();
    print_summary(&results, output_dir, &ctx.rid);
    if fail_count > 0 {
        anyhow::bail!("{fail_count} chain(s) failed");
    }
    Ok(())
}

/// Deploy a single library chain template.
fn deploy_single_library_chain(
    ctx: &DeployContext,
    template: &KillchainTemplate,
) -> Result<String> {
    validate_chain_id(&template.id)?;
    let steps = build_steps_from_template(template, ctx.catalog, &ctx.planner, &ctx.generator)?;
    let killchain = ctx
        .composer
        .compose(&template.name, &template.description, steps)?;
    let merged = ctx.composer.merge_templates(&killchain)?;

    let chain_dir = format!("{}/{}-{}", ctx.output_dir, template.id, ctx.rid);
    std::fs::create_dir_all(&chain_dir)?;

    write_terraform_files(&chain_dir, &merged, &ctx.planner, template)?;
    write_manifest(&chain_dir, &killchain, &merged)?;

    match ctx.action {
        "dry-run" => {
            let deployer = pf_deployer::Deployer::new(&chain_dir);
            let result = deployer.dry_run(&merged)?;
            Ok(format!(
                "DRY RUN: {} resources in {}",
                result.resources_created.len(),
                chain_dir
            ))
        }
        "plan" | "apply" | "destroy" | "validate" => {
            run_terraform(ctx.action, &chain_dir, &template.id)
        }
        _ => unreachable!("action validated at entry"),
    }
}

/// Build Weakness + Phase pairs from a library template's step definitions.
fn build_steps_from_template(
    template: &KillchainTemplate,
    catalog: &pf_cwe::CweCatalog,
    planner: &TerrainPlanner,
    generator: &TerraformGenerator,
) -> Result<Vec<(Weakness, KillchainPhase)>> {
    template
        .steps
        .iter()
        .map(|step_def| {
            let (weakness, _, _) =
                build_weakness_from_cwe(&step_def.cwe_id, catalog, planner, generator)?;
            Ok((weakness, step_def.phase.clone()))
        })
        .collect()
}

/// Write terraform files to a chain directory.
fn write_terraform_files(
    chain_dir: &str,
    merged: &pf_types::terraform::TerraformTemplate,
    planner: &TerrainPlanner,
    template: &KillchainTemplate,
) -> Result<()> {
    let needs_identity = template.steps.iter().any(|s| {
        let plan = planner.plan_for_cwe(&s.cwe_id);
        crate::commands::plan_needs_identity(&plan)
    });
    let providers = if needs_identity {
        pf_terraform::providers_tf_with_identity("~> 4.0")
    } else {
        pf_terraform::providers_tf("~> 4.0")
    };
    std::fs::write(format!("{chain_dir}/providers.tf"), providers)?;
    std::fs::write(format!("{chain_dir}/main.tf"), &merged.main_tf)?;
    if !merged.variables_tf.is_empty() {
        std::fs::write(format!("{chain_dir}/variables.tf"), &merged.variables_tf)?;
    }
    if !merged.outputs_tf.is_empty() {
        std::fs::write(format!("{chain_dir}/outputs.tf"), &merged.outputs_tf)?;
    }
    Ok(())
}

/// Write deployment manifest JSON.
fn write_manifest(
    chain_dir: &str,
    killchain: &pf_types::killchain::Killchain,
    merged: &pf_types::terraform::TerraformTemplate,
) -> Result<()> {
    let manifest = pf_deployer::Deployer::new(chain_dir).build_manifest(killchain, merged);
    std::fs::write(
        format!("{chain_dir}/manifest.json"),
        serde_json::to_string_pretty(&manifest)?,
    )?;
    Ok(())
}

/// Run a terraform action via the terraform CLI.
fn run_terraform(action: &str, chain_dir: &str, chain_id: &str) -> Result<String> {
    let tf = pf_deployer::TerraformCli::new();
    if !tf.is_available() {
        anyhow::bail!("terraform CLI not found");
    }
    let path = std::path::Path::new(chain_dir);
    match action {
        "plan" => {
            tf.init(path)?;
            Ok(format!("PLANNED: {chain_id}\n{}", tf.plan(path)?))
        }
        "apply" => {
            tf.init(path)?;
            Ok(format!("APPLIED: {chain_id}\n{}", tf.apply(path)?))
        }
        "destroy" => {
            tf.destroy(path)?;
            Ok(format!("DESTROYED: {chain_id}"))
        }
        "validate" => {
            tf.init(path)?;
            Ok(format!("VALIDATED: {chain_id}\n{}", tf.validate(path)?))
        }
        _ => anyhow::bail!("Unknown action: {action}"),
    }
}

/// Resolve chain IDs to library templates, deduplicating results.
fn resolve_chain_ids<'a>(
    chain_ids: &[String],
    library: &'a [KillchainTemplate],
) -> Result<Vec<&'a KillchainTemplate>> {
    let mut seen = std::collections::HashSet::new();
    let mut resolved = Vec::new();
    for id in chain_ids {
        let lower = id.to_lowercase();
        if lower == "all" {
            if chain_ids.len() > 1 {
                anyhow::bail!("'all' cannot be combined with specific chain IDs");
            }
            return Ok(library.iter().collect());
        }
        if let Some(tmpl) = library.iter().find(|c| c.id.eq_ignore_ascii_case(id)) {
            if seen.insert(tmpl.id.as_str()) {
                resolved.push(tmpl);
            }
        } else {
            let by_cat: Vec<&KillchainTemplate> = library
                .iter()
                .filter(|c| c.category.to_lowercase().replace(' ', "-") == lower)
                .collect();
            if by_cat.is_empty() {
                anyhow::bail!(
                    "Unknown chain ID or category: '{id}'. Use `library list` to see available."
                );
            }
            for tmpl in by_cat {
                if seen.insert(tmpl.id.as_str()) {
                    resolved.push(tmpl);
                }
            }
        }
    }
    Ok(resolved)
}

/// Print deployment summary.
fn print_summary(results: &[(String, bool, String)], output_dir: &str, rid: &str) {
    let ok = results.iter().filter(|r| r.1).count();
    println!(
        "=== Summary: {ok}/{} succeeded, run={rid}, dir={output_dir}/ ===",
        results.len()
    );
    for (id, success, msg) in results {
        println!("  {} {id}: {msg}", if *success { "✓" } else { "✗" });
    }
}

/// Validate run ID: non-empty, alphanumeric/hyphens only.
fn validate_run_id(rid: &str) -> Result<()> {
    if rid.is_empty() || !rid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        anyhow::bail!("Invalid run_id: must be non-empty, alphanumeric or hyphens");
    }
    Ok(())
}

/// Validate chain ID: non-empty, alphanumeric/hyphens/underscores only.
fn validate_chain_id(cid: &str) -> Result<()> {
    if cid.is_empty()
        || !cid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        anyhow::bail!("Invalid chain_id '{cid}': alphanumeric, hyphens, underscores only");
    }
    Ok(())
}

/// Validate action is supported.
fn validate_action(action: &str) -> Result<()> {
    match action {
        "dry-run" | "plan" | "apply" | "destroy" | "validate" => Ok(()),
        _ => anyhow::bail!(
            "Unknown action: '{action}'. Use: dry-run, plan, apply, destroy, validate"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_list_chains() {
        assert!(list_chains().is_ok());
    }

    #[test]
    fn test_resolve_chain_ids() {
        let lib = all_library_chains();
        // Single ID
        let r = resolve_chain_ids(&["CT-01".into()], &lib).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].id, "CT-01");
        // Category
        let r = resolve_chain_ids(&["credential-theft".into()], &lib).unwrap();
        assert!(r.len() >= 3);
        assert!(r.iter().all(|c| c.category == "Credential Theft"));
        // All
        assert_eq!(
            resolve_chain_ids(&["all".into()], &lib).unwrap().len(),
            lib.len()
        );
        // Unknown fails
        assert!(resolve_chain_ids(&["NONEXISTENT".into()], &lib).is_err());
        // "all" + specific rejected
        assert!(resolve_chain_ids(&["all".into(), "CT-01".into()], &lib).is_err());
        // Dedup
        assert_eq!(
            resolve_chain_ids(&["CT-01".into(), "CT-01".into()], &lib)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn test_deploy_dry_run() {
        // Single chain
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().to_str().unwrap();
        assert!(deploy_library_chains(&["CT-01".into()], out, "dry-run", Some("t1")).is_ok());
        assert!(dir.path().join("CT-01-t1").join("main.tf").exists());
        assert!(dir.path().join("CT-01-t1").join("manifest.json").exists());
        // Multi chain
        let dir2 = tempfile::tempdir().unwrap();
        let out2 = dir2.path().to_str().unwrap();
        let ids: Vec<String> = vec!["CT-01".into(), "PE-01".into()];
        assert!(deploy_library_chains(&ids, out2, "dry-run", Some("m1")).is_ok());
        assert!(dir2.path().join("PE-01-m1").join("main.tf").exists());
        // Category
        let dir3 = tempfile::tempdir().unwrap();
        let out3 = dir3.path().to_str().unwrap();
        deploy_library_chains(&["credential-theft".into()], out3, "dry-run", Some("c1")).unwrap();
        let count = std::fs::read_dir(dir3.path())
            .unwrap()
            .flatten()
            .filter(|e| e.path().is_dir())
            .count();
        assert!(count >= 3, "expected 3+ chains, got {count}");
    }

    #[test]
    #[rustfmt::skip]
    fn test_build_steps_from_template() {
        let ct01 = all_library_chains().into_iter().find(|c| c.id == "CT-01").unwrap();
        let steps = build_steps_from_template(&ct01, embedded_catalog(), &TerrainPlanner::new(), &TerraformGenerator::new()).unwrap();
        assert_eq!(steps.len(), ct01.steps.len());
        assert!(steps.iter().all(|(w, _)| w.terraform_template.is_some()));
    }

    #[test]
    fn test_validators() {
        assert!(validate_action("dry-run").is_ok());
        assert!(validate_action("plan").is_ok());
        assert!(validate_action("invalid").is_err());
        assert!(validate_chain_id("CT-01").is_ok());
        assert!(validate_chain_id("my_chain").is_ok());
        assert!(validate_chain_id("").is_err());
        assert!(validate_chain_id("../etc").is_err());
        assert!(validate_chain_id("a/b").is_err());
        assert!(validate_run_id("abc123").is_ok());
        assert!(validate_run_id("test-run").is_ok());
        assert!(validate_run_id("").is_err());
        assert!(validate_run_id("a b").is_err());
        assert!(validate_run_id("../../x").is_err());
    }
}
