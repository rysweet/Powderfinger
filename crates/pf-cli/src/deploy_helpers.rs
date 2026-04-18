//! Filesystem and Azure helper routines used by `deploy_cmd`.

use anyhow::Result;
use pf_validator::cmd_timeout::{DEFAULT_CMD_TIMEOUT, output_with_timeout};
use std::time::Duration;
use tracing::warn;

/// Soft-deleted Key Vault purge can occasionally take a while server-side;
/// the `--no-wait` flag returns quickly but az still does ARM auth handshakes.
const KV_PURGE_TIMEOUT: Duration = Duration::from_secs(120);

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
    let mut cmd = std::process::Command::new("terraform");
    cmd.current_dir(chain_path).args(["state", "list"]);
    let output = output_with_timeout(cmd, DEFAULT_CMD_TIMEOUT);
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
    let mut cmd = std::process::Command::new("terraform");
    cmd.current_dir(chain_path)
        .args(["state", "show", resource_addr]);
    let show = output_with_timeout(cmd, DEFAULT_CMD_TIMEOUT);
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
        let mut cmd = std::process::Command::new("az");
        cmd.args(["keyvault", "purge", "--name", name, "--no-wait"]);
        let result = output_with_timeout(cmd, KV_PURGE_TIMEOUT);
        match result {
            Ok(o) if o.status.success() => println!("    Purged {name}"),
            Ok(_) => warn!("KV purge skipped (may already be purged): {name}"),
            Err(e) => warn!("KV purge failed for {name}: {e}"),
        }
    }
}

/// Capture terraform output values and write to outputs.json
pub(crate) fn capture_outputs(chain_path: &std::path::Path, chain_dir: &str) -> Result<()> {
    let mut cmd = std::process::Command::new("terraform");
    cmd.current_dir(chain_path).args(["output", "-json"]);
    let output = output_with_timeout(cmd, DEFAULT_CMD_TIMEOUT)?;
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
