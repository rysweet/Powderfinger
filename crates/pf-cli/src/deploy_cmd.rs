//! Deploy-related CLI commands.

use anyhow::Result;
use pf_composer::KillchainComposer;
use pf_cwe::embedded_catalog;
use pf_terraform::TerraformGenerator;
use pf_terrain::planner::TerrainPlanner;
use tracing::warn;

use crate::commands::build_weakness_from_cwe;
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

/// Deploy a reference killchain to Azure (plan, apply, or destroy).
///
/// When `run_id` is `Some`, a unique suffix is added to the output directory
/// and terraform is forced to regenerate, enabling parallel/repeatable runs.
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
mod tests {
    use super::*;
    use crate::commands::plan_needs_identity;

    #[test]
    fn test_deploy_dry_run() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().to_str().unwrap();
        assert!(deploy(&["CWE-532".into()], out, false).is_ok());
        assert!(dir.path().join("providers.tf").exists());
        assert!(dir.path().join("main.tf").exists());
    }

    #[test]
    fn test_plan_needs_identity_infra_only() {
        let planner = TerrainPlanner::new();
        assert!(!plan_needs_identity(&planner.plan_for_cwe("CWE-532")));
    }

    #[test]
    fn test_deploy_pipeline_generates_terraform() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().to_str().unwrap();
        // Without terraform CLI, validate will fail, but generation should work
        let result = deploy_pipeline("S1-EX-01", out, "validate", Some("test1"));
        // If terraform is not installed, it should fail gracefully
        if result.is_err() {
            let err = result.unwrap_err().to_string();
            assert!(
                err.contains("terraform") || err.contains("not found"),
                "unexpected error: {err}"
            );
        }
        // But the TF files should have been generated
        assert!(dir.path().join("S1-EX-01").join("main.tf").exists());
    }

    #[test]
    fn test_deploy_pipeline_run_id_creates_unique_dir() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().to_str().unwrap();
        let _ = deploy_pipeline("S1-EX-01", out, "validate", Some("abc123"));
        assert!(dir.path().join("S1-EX-01-abc123").exists());
        assert!(dir.path().join("S1-EX-01-abc123").join("main.tf").exists());
    }

    #[test]
    fn test_generate_run_id_uniqueness() {
        let id1 = generate_run_id();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let id2 = generate_run_id();
        assert_ne!(id1, id2, "consecutive run IDs should differ");
    }

    #[test]
    fn test_copy_dir_recursive() {
        let src = tempfile::tempdir().unwrap();
        std::fs::write(src.path().join("a.txt"), "hello").unwrap();
        std::fs::create_dir(src.path().join("sub")).unwrap();
        std::fs::write(src.path().join("sub").join("b.txt"), "world").unwrap();
        let dst = tempfile::tempdir().unwrap();
        let dst_path = dst.path().join("copy");
        copy_dir_recursive(src.path().to_str().unwrap(), dst_path.to_str().unwrap()).unwrap();
        assert_eq!(
            std::fs::read_to_string(dst_path.join("a.txt")).unwrap(),
            "hello"
        );
        assert_eq!(
            std::fs::read_to_string(dst_path.join("sub/b.txt")).unwrap(),
            "world"
        );
    }

    #[test]
    fn test_validate_run_id() {
        assert!(validate_run_id("../../foo").is_err());
        assert!(validate_run_id("abc/def").is_err());
        assert!(validate_run_id("").is_err());
        assert!(validate_run_id("abc 123").is_err());
        assert!(validate_run_id("abc123").is_ok());
        assert!(validate_run_id("test-run-01").is_ok());
    }

    #[test]
    fn test_validate_chain_id() {
        assert!(validate_chain_id("../../etc").is_err());
        assert!(validate_chain_id("abc/def").is_err());
        assert!(validate_chain_id("").is_err());
        assert!(validate_chain_id("chain;rm").is_err());
        assert!(validate_chain_id("S1-EX-01").is_ok());
        assert!(validate_chain_id("nationfirst_cred").is_ok());
        assert!(validate_chain_id("CWE-532").is_ok());
    }
}
