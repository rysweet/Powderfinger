//! Terraform binary validation — runs `terraform init` + `terraform validate`.
//!
//! Used by template_validation as the primary check, with heuristic fallback
//! when the terraform binary is not installed.

use std::io::Write;
use std::process::Command;

use pf_catalog::CatalogEntry;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::cmd_timeout::{DEFAULT_CMD_TIMEOUT, TF_INIT_TIMEOUT, output_with_timeout};
use crate::template_validation::ViewpointResult;

/// Result from running `terraform validate` against a template.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerraformBinaryResult {
    pub available: bool,
    pub init_success: bool,
    pub validate_success: bool,
    pub error_output: Option<String>,
}

impl TerraformBinaryResult {
    fn unavailable() -> Self {
        Self {
            available: false,
            init_success: false,
            validate_success: false,
            error_output: None,
        }
    }
}

/// Check if the terraform binary is on PATH.
fn terraform_binary_available() -> bool {
    let mut cmd = Command::new("terraform");
    cmd.arg("--version");
    output_with_timeout(cmd, std::time::Duration::from_secs(10)).is_ok_and(|o| o.status.success())
}

/// Write template files to a directory, run `terraform init` + `terraform validate`.
fn run_terraform_validate(entry: &CatalogEntry) -> TerraformBinaryResult {
    if !terraform_binary_available() {
        return TerraformBinaryResult::unavailable();
    }

    let dir = match tempfile::tempdir() {
        Ok(d) => d,
        Err(e) => {
            warn!("failed to create temp dir for terraform validate: {e}");
            return TerraformBinaryResult::unavailable();
        }
    };

    let write_file = |name: &str, content: &str| -> std::io::Result<()> {
        let path = dir.path().join(name);
        let mut f = std::fs::File::create(path)?;
        f.write_all(content.as_bytes())
    };

    if let Err(e) = write_file("main.tf", &entry.template.main_tf) {
        warn!("failed to write main.tf: {e}");
        return TerraformBinaryResult::unavailable();
    }
    for (name, content) in [
        ("variables.tf", &entry.template.variables_tf),
        ("outputs.tf", &entry.template.outputs_tf),
        ("providers.tf", &entry.template.providers_tf),
    ] {
        if !content.is_empty() && write_file(name, content).is_err() {
            warn!("failed to write {name}");
            return TerraformBinaryResult::unavailable();
        }
    }

    let mut init_cmd = Command::new("terraform");
    init_cmd
        .args(["init", "-backend=false", "-no-color"])
        .current_dir(dir.path())
        // Isolate the provider cache per invocation to prevent race conditions
        // when multiple terraform init processes run concurrently (e.g. during
        // `cargo test --workspace`). Without this, concurrent inits corrupt the
        // shared ~/.terraform.d/providers/ directory.
        .env("TF_PLUGIN_CACHE_DIR", dir.path().join(".tf-cache"));
    let init = output_with_timeout(init_cmd, TF_INIT_TIMEOUT);

    let init_ok = match init {
        Ok(o) if o.status.success() => true,
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            info!("terraform init failed: {stderr}");
            return TerraformBinaryResult {
                available: true,
                init_success: false,
                validate_success: false,
                error_output: Some(stderr.into_owned()),
            };
        }
        Err(e) => {
            warn!("terraform init exec error or timeout: {e}");
            return TerraformBinaryResult::unavailable();
        }
    };

    let mut validate_cmd = Command::new("terraform");
    validate_cmd
        .args(["validate", "-no-color"])
        .current_dir(dir.path());
    let validate = output_with_timeout(validate_cmd, DEFAULT_CMD_TIMEOUT);

    match validate {
        Ok(o) if o.status.success() => TerraformBinaryResult {
            available: true,
            init_success: init_ok,
            validate_success: true,
            error_output: None,
        },
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            let stdout = String::from_utf8_lossy(&o.stdout);
            let combined = format!("{stdout}\n{stderr}");
            TerraformBinaryResult {
                available: true,
                init_success: init_ok,
                validate_success: false,
                error_output: Some(combined),
            }
        }
        Err(e) => {
            warn!("terraform validate exec error or timeout: {e}");
            TerraformBinaryResult {
                available: true,
                init_success: init_ok,
                validate_success: false,
                error_output: Some(format!("exec error: {e}")),
            }
        }
    }
}

/// P6-1: Try real terraform validate, fall back to heuristic checks.
pub(crate) fn run_terraform_check(entry: &CatalogEntry) -> ViewpointResult {
    let tf_result = run_terraform_validate(entry);

    if tf_result.available {
        let mut checks_passed = 0;
        let checks_total = 2;
        let mut findings = Vec::new();

        if tf_result.init_success {
            checks_passed += 1;
        } else {
            findings.push(format!(
                "terraform init failed: {}",
                tf_result.error_output.as_deref().unwrap_or("unknown")
            ));
        }
        if tf_result.validate_success {
            checks_passed += 1;
        } else if tf_result.init_success {
            findings.push(format!(
                "terraform validate failed: {}",
                tf_result.error_output.as_deref().unwrap_or("unknown")
            ));
        }

        ViewpointResult {
            viewpoint: "terraform-binary".into(),
            passed: checks_passed == checks_total,
            checks_passed,
            checks_total,
            findings,
        }
    } else {
        run_heuristic_terraform_check(entry)
    }
}

/// Heuristic fallback when terraform binary is not installed.
pub(crate) fn run_heuristic_terraform_check(entry: &CatalogEntry) -> ViewpointResult {
    let mut checks_passed = 0;
    let checks_total = 3;
    let mut findings = Vec::new();
    let tf = &entry.template.main_tf;

    if tf.contains("resource") || tf.contains("data") {
        checks_passed += 1;
    } else {
        findings.push("no resource/data blocks found (heuristic)".into());
    }

    if tf.contains("azurerm_") {
        checks_passed += 1;
    } else {
        findings.push("no azurerm_ provider references (heuristic)".into());
    }

    if tf.contains('{') && tf.contains('}') {
        checks_passed += 1;
    } else {
        findings.push("missing HCL block structure (heuristic)".into());
    }

    ViewpointResult {
        viewpoint: "terraform-heuristic".into(),
        passed: checks_passed >= 2,
        checks_passed,
        checks_total,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_mocks::ENV_LOCK;
    use pf_catalog::flashcard_gen;

    #[test]
    fn test_terraform_check_runs_without_panic() {
        // Acquire ENV_LOCK because run_terraform_check spawns a real
        // `terraform` binary found via PATH. Without this lock, concurrent
        // tests that replace PATH (exploit_executor::load_tests) cause
        // this test to find a fake terraform script and fail.
        let _guard = ENV_LOCK.read().unwrap_or_else(|e| e.into_inner());
        let entry = flashcard_gen::generate_flashcard("CWE-532").unwrap();
        let result = run_terraform_check(&entry);
        assert!(!result.viewpoint.is_empty());
        assert!(result.checks_total >= 2);
    }

    #[test]
    fn test_heuristic_fallback_passes_valid_template() {
        let entry = flashcard_gen::generate_flashcard("CWE-89").unwrap();
        let result = run_heuristic_terraform_check(&entry);
        assert_eq!(result.viewpoint, "terraform-heuristic");
        assert!(result.passed, "findings: {:?}", result.findings);
    }

    #[test]
    fn test_heuristic_fallback_rejects_empty() {
        use pf_catalog::{CatalogEntry, CatalogEntryKind};
        use pf_types::terraform::TerraformTemplate;
        let entry = CatalogEntry::new(
            CatalogEntryKind::Weakness,
            "empty",
            "empty template",
            TerraformTemplate::new(""),
        );
        let result = run_heuristic_terraform_check(&entry);
        assert!(!result.passed);
    }

    #[test]
    fn test_terraform_binary_result_unavailable() {
        let r = TerraformBinaryResult::unavailable();
        assert!(!r.available);
        assert!(!r.validate_success);
    }
}
