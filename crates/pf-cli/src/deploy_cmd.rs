//! Deploy CLI commands.

use anyhow::Result;
use pf_composer::KillchainComposer;
use pf_cwe::embedded_catalog;
use pf_terraform::TerraformGenerator;
use pf_terrain::planner::TerrainPlanner;
use tracing::warn;

use crate::commands::build_weakness_from_cwe;
/// Normalize a CWE identifier: accepts "89" or "CWE-89", returns "CWE-89".
pub(crate) fn normalize_cwe_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("CWE-") {
        trimmed.to_string()
    } else {
        format!("CWE-{trimmed}")
    }
}

/// Deploy a single CWE: generate Terraform files and write to disk.
///
/// Looks up the CWE in the terrain catalog, generates HCL via
/// `TerraformGenerator`, and writes `.tf` files to `output_dir`.
/// If `validate` is true, runs `terraform init` and `terraform validate`.
pub fn deploy_cwe(raw_cwe_id: &str, output_dir: Option<&str>, validate: bool) -> Result<()> {
    let cwe_id = normalize_cwe_id(raw_cwe_id);
    let catalog = embedded_catalog();
    let entry = catalog
        .get(&cwe_id)
        .ok_or_else(|| anyhow::anyhow!("Unknown CWE: {cwe_id}"))?;

    let out = match output_dir {
        Some(d) => d.to_string(),
        None => format!("./output/{}", cwe_id.to_lowercase()),
    };

    println!("=== Deploying Terraform for {cwe_id}: {} ===", entry.name);

    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();

    let plan = planner.plan_for_cwe(&cwe_id);
    println!("  Resources planned: {}", plan.resources.len());
    for r in &plan.resources {
        println!("    - {:?}: {}", r.resource_type, r.name);
    }

    let template = generator.generate(&plan);

    std::fs::create_dir_all(&out)?;

    let mut files_written = Vec::new();

    std::fs::write(format!("{out}/main.tf"), &template.main_tf)?;
    files_written.push(("main.tf", template.main_tf.len()));

    if !template.providers_tf.is_empty() {
        std::fs::write(format!("{out}/providers.tf"), &template.providers_tf)?;
        files_written.push(("providers.tf", template.providers_tf.len()));
    }

    if !template.variables_tf.is_empty() {
        std::fs::write(format!("{out}/variables.tf"), &template.variables_tf)?;
        files_written.push(("variables.tf", template.variables_tf.len()));
    }

    if !template.outputs_tf.is_empty() {
        std::fs::write(format!("{out}/outputs.tf"), &template.outputs_tf)?;
        files_written.push(("outputs.tf", template.outputs_tf.len()));
    }

    println!("\n  Files written to {out}/:");
    for (name, bytes) in &files_written {
        println!("    {name:<20} {bytes:>6} bytes");
    }
    println!(
        "  Total: {} files, {} bytes",
        files_written.len(),
        files_written.iter().map(|(_, b)| b).sum::<usize>()
    );

    if validate {
        run_terraform_validate(&out)?;
    }

    Ok(())
}

/// Run `terraform init` + `terraform validate` in the given directory.
fn run_terraform_validate(dir: &str) -> Result<()> {
    let tf = pf_deployer::TerraformCli::new();
    if !tf.is_available() {
        anyhow::bail!("terraform CLI not found in PATH. Install terraform to use --validate.");
    }
    let path = std::path::Path::new(dir);
    println!("\n  Running terraform init...");
    tf.init(path)?;
    println!("  Running terraform validate...");
    let output = tf.validate(path)?;
    println!("  {output}");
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
    let mut needs_identity = false;
    for cwe_id in cwe_ids {
        let (weakness, phase, identity) =
            build_weakness_from_cwe(cwe_id, cwe_catalog, &planner, &generator)?;
        needs_identity = needs_identity || identity;
        steps.push((weakness, phase));
    }

    let name = format!("Killchain-{}", cwe_ids.join("-"));
    let killchain = composer.compose(&name, "Deployment killchain", steps)?;
    let merged = composer.merge_templates(&killchain)?;

    std::fs::create_dir_all(output_dir)?;
    let providers = if needs_identity {
        pf_terraform::providers_tf_with_identity("~> 4.0")
    } else {
        pf_terraform::providers_tf("~> 4.0")
    };
    std::fs::write(format!("{output_dir}/providers.tf"), providers)?;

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

/// Validate that a run ID contains only safe characters (alphanumeric + hyphens).
fn validate_run_id(rid: &str) -> Result<()> {
    if rid.is_empty() || !rid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        anyhow::bail!("Invalid run_id '{rid}': must be non-empty, alphanumeric or hyphens only");
    }
    Ok(())
}

/// Validate chain_id to prevent path traversal.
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

/// Deploy a reference killchain to Azure (plan, apply, destroy, probe, exploit).
pub fn deploy_pipeline(
    chain_id: &str,
    output_dir: &str,
    action: &str,
    run_id: Option<&str>,
) -> Result<()> {
    validate_chain_id(chain_id)?;
    let rid = run_id
        .map(String::from)
        .unwrap_or_else(|| format!("{:08x}", generate_run_id()));
    validate_run_id(&rid)?;
    let chain_dir = if run_id.is_some() {
        format!("{output_dir}/{chain_id}-{rid}")
    } else {
        format!("{output_dir}/{chain_id}")
    };

    ensure_terraform_generated(chain_id, output_dir, &chain_dir, &rid)?;
    let tf = pf_deployer::TerraformCli::new();
    if !tf.is_available() {
        anyhow::bail!("terraform not found. Install terraform CLI.");
    }

    println!("  Run ID: {rid}");
    let chain_path = std::path::Path::new(&chain_dir);
    if action == "probe" {
        return crate::probe_cmd::run_live_validation(chain_id, &chain_dir);
    }
    if action == "exploit" {
        return crate::probe_cmd::run_exploit_probes(chain_id, &chain_dir);
    }

    run_terraform_action(&tf, chain_path, chain_id, &chain_dir, action)
}

/// Generate terraform files for a chain if not already present.
fn ensure_terraform_generated(
    chain_id: &str,
    output_dir: &str,
    chain_dir: &str,
    rid: &str,
) -> Result<()> {
    let main_tf = format!("{chain_dir}/main.tf");
    if std::path::Path::new(&main_tf).exists() {
        return Ok(());
    }
    println!("Generating terraform for {chain_id} (run_id={rid})...");
    let base_dir = format!("{output_dir}/{chain_id}");
    if !std::path::Path::new(&format!("{base_dir}/main.tf")).exists() {
        crate::commands::pipeline(chain_id, output_dir)?;
    }
    if chain_dir != base_dir {
        copy_dir_recursive(&base_dir, chain_dir)?;
    }
    Ok(())
}

/// Execute a terraform action (init/plan/apply/destroy/validate).
fn run_terraform_action(
    tf: &pf_deployer::TerraformCli,
    chain_path: &std::path::Path,
    chain_id: &str,
    chain_dir: &str,
    action: &str,
) -> Result<()> {
    match action {
        "init" => {
            println!("=== terraform init: {chain_id} ===");
            println!("{}", tf.init(chain_path)?);
        }
        "plan" => {
            println!("=== terraform plan: {chain_id} ===");
            tf.init(chain_path)?;
            println!("{}", tf.plan(chain_path)?);
        }
        "apply" => {
            println!("=== terraform apply: {chain_id} ===");
            println!("⚠️  Creating REAL Azure resources!");
            tf.init(chain_path)?;
            println!("{}", tf.apply(chain_path)?);
            capture_outputs(chain_path, chain_dir)?;
        }
        "destroy" => {
            println!("=== terraform destroy: {chain_id} ===");
            let kv_names = collect_kv_names(chain_path);
            tf.destroy(chain_path)?; // H1: propagate errors instead of swallowing
            println!("Resources destroyed.");
            purge_soft_deleted_kvs(&kv_names);
        }
        "validate" => {
            println!("=== terraform validate: {chain_id} ===");
            tf.init(chain_path)?;
            println!("{}", tf.validate(chain_path)?);
        }
        _ => anyhow::bail!("Unknown action: {action}. Use: init, plan, apply, destroy, validate"),
    }
    Ok(())
}

/// Generate a run ID from system time + process ID for reasonable uniqueness.
fn generate_run_id() -> u32 {
    use std::time::SystemTime;
    let t = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    t ^ (std::process::id() << 16)
}

/// Copy a directory tree recursively.
fn copy_dir_recursive(src: &str, dst: &str) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let dest_path = format!("{}/{}", dst, entry.file_name().to_string_lossy());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&entry.path().to_string_lossy(), &dest_path)?;
        } else {
            std::fs::copy(entry.path(), &dest_path)?;
        }
    }
    Ok(())
}

/// Parse Key Vault names from terraform state so we can purge them after destroy.
fn collect_kv_names(chain_path: &std::path::Path) -> Vec<String> {
    let output = std::process::Command::new("terraform")
        .current_dir(chain_path)
        .args(["state", "list"])
        .output();
    let mut names = Vec::new();
    let out = match output {
        Ok(o) if o.status.success() => o,
        Ok(o) => {
            warn!(
                "terraform state list failed: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            return names;
        }
        Err(e) => {
            warn!("failed to run terraform state list: {e}");
            return names;
        }
    };
    let state = String::from_utf8_lossy(&out.stdout);
    for line in state.lines() {
        if line.contains("azurerm_key_vault.") {
            names.extend(extract_kv_name(chain_path, line.trim()));
        }
    }
    names
}

/// Extract the `name` attribute from a terraform state resource.
fn extract_kv_name(chain_path: &std::path::Path, resource_addr: &str) -> Option<String> {
    let show = std::process::Command::new("terraform")
        .current_dir(chain_path)
        .args(["state", "show", resource_addr])
        .output();
    let show = match show {
        Ok(o) => o,
        Err(e) => {
            warn!("terraform state show {resource_addr} failed: {e}");
            return None;
        }
    };
    let detail = String::from_utf8_lossy(&show.stdout);
    for l in detail.lines() {
        let l = l.trim();
        if l.starts_with("name") && l.contains('=') {
            let n = l.split('=').nth(1)?.trim().trim_matches('"');
            if !n.is_empty() {
                return Some(n.to_string());
            }
        }
    }
    None
}

/// Purge soft-deleted Key Vaults to free names for reuse.
fn purge_soft_deleted_kvs(kv_names: &[String]) {
    for name in kv_names {
        println!("  Purging soft-deleted Key Vault: {name}");
        let status = std::process::Command::new("az")
            .args(["keyvault", "purge", "--name", name, "--no-wait"])
            .status();
        match status {
            Ok(s) if s.success() => println!("    Purged {name}"),
            Ok(_) => warn!("KV purge skipped (may already be purged): {name}"),
            Err(e) => warn!("KV purge failed for {name}: {e}"),
        }
    }
}

/// Capture terraform output values and write to outputs.json
fn capture_outputs(chain_path: &std::path::Path, chain_dir: &str) -> Result<()> {
    let output = std::process::Command::new("terraform")
        .current_dir(chain_path)
        .args(["output", "-json"])
        .output()?;
    if output.status.success() {
        let json = String::from_utf8_lossy(&output.stdout);
        std::fs::write(format!("{chain_dir}/outputs.json"), json.as_ref())?;
        println!("  Outputs saved to {chain_dir}/outputs.json");
    } else {
        warn!(
            "terraform output failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "deploy_cwe_tests.rs"]
mod deploy_cwe_tests;
#[cfg(test)]
#[path = "deploy_cmd_tests.rs"]
mod tests;
