//! Filesystem and Azure helper routines used by `deploy_cmd`.

use anyhow::Result;
use tracing::warn;

pub(crate) fn copy_dir_recursive(src: &str, dst: &str) -> Result<()> {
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
pub(crate) fn collect_kv_names(chain_path: &std::path::Path) -> Vec<String> {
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
pub(crate) fn purge_soft_deleted_kvs(kv_names: &[String]) {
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
pub(crate) fn capture_outputs(chain_path: &std::path::Path, chain_dir: &str) -> Result<()> {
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
