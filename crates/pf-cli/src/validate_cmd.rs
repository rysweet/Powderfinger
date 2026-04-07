//! Terraform validation command implementation.

use anyhow::Result;
use pf_deployer::TerraformCli;
use std::path::Path;

/// Validate generated Terraform files using `terraform init + validate`.
pub fn validate_terraform(dir: &str) -> Result<()> {
    let cli = TerraformCli::new();
    if !cli.is_available() {
        anyhow::bail!(
            "terraform CLI not found. Install from https://developer.hashicorp.com/terraform/install"
        );
    }

    let path = Path::new(dir);
    if !path.join("main.tf").exists() {
        anyhow::bail!("No main.tf found in {dir}. Run `pipeline` first.");
    }

    println!("Validating Terraform in: {dir}");
    println!("  terraform init...");
    match cli.init(path) {
        Ok(_) => println!("  ✓ init succeeded"),
        Err(e) => {
            println!("  ✗ init failed: {e}");
            return Err(e.into());
        }
    }

    println!("  terraform validate...");
    match cli.validate(path) {
        Ok(output) => {
            println!("  ✓ validate passed");
            if !output.is_empty() {
                println!("  {output}");
            }
        }
        Err(e) => {
            println!("  ✗ validate failed: {e}");
            return Err(e.into());
        }
    }

    println!("Validation complete.");
    Ok(())
}

/// Validate all chain directories under a parent directory.
pub fn validate_all(parent_dir: &str) -> Result<()> {
    let parent = Path::new(parent_dir);
    if !parent.exists() {
        anyhow::bail!("Directory not found: {parent_dir}");
    }

    let mut dirs: Vec<_> = std::fs::read_dir(parent)?
        .filter_map(|e| match e {
            Ok(entry) => Some(entry),
            Err(err) => {
                tracing::warn!("skipping unreadable dir entry in {parent_dir}: {err}");
                None
            }
        })
        .filter(|e| e.path().join("main.tf").exists())
        .collect();
    dirs.sort_by_key(|e| e.file_name());

    if dirs.is_empty() {
        anyhow::bail!("No Terraform directories found in {parent_dir}");
    }

    let mut passed = 0;
    let mut failed = 0;
    for entry in &dirs {
        let dir_str = entry.path().display().to_string();
        match validate_terraform(&dir_str) {
            Ok(()) => passed += 1,
            Err(e) => {
                eprintln!("  ERROR: {e}");
                failed += 1;
            }
        }
    }

    println!(
        "\nResults: {passed} passed, {failed} failed out of {} total",
        dirs.len()
    );
    if failed > 0 {
        anyhow::bail!("{failed} validation(s) failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_missing_dir() {
        let result = validate_terraform("/nonexistent/path");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_all_missing_dir() {
        let result = validate_all("/nonexistent/path");
        assert!(result.is_err());
    }
}
