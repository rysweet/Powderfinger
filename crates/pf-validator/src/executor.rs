//! Probe execution engine — runs validation probes against live Azure infrastructure.

use std::process::Command;
use tracing::{info, warn};

use crate::checkers;
use crate::cmd_timeout::{DEFAULT_CMD_TIMEOUT, output_with_timeout};
use crate::probes::{Probe, ProbeKind, ProbeResult};

/// Context for executing probes against a deployed chain.
#[derive(Debug, Clone)]
pub struct ExecutionContext {
    /// Path to the terraform working directory (contains state)
    pub chain_dir: String,
    /// Resource group name (extracted from terraform state or outputs)
    pub resource_group: Option<String>,
}

impl ExecutionContext {
    pub fn new(chain_dir: impl Into<String>) -> Self {
        Self {
            chain_dir: chain_dir.into(),
            resource_group: None,
        }
    }

    /// Auto-detect resource group from terraform output.
    pub fn detect_resource_group(&mut self) -> Option<String> {
        if let Some(rg) = &self.resource_group {
            return Some(rg.clone());
        }
        let rg = tf_output(&self.chain_dir, "resource_group_name")
            .or_else(|| detect_rg_from_state(&self.chain_dir));
        self.resource_group = rg.clone();
        rg
    }
}

/// Execute a set of probes against live infrastructure.
pub fn execute_probes(probes: &[Probe], ctx: &mut ExecutionContext) -> Vec<ProbeResult> {
    let rg = ctx.detect_resource_group();
    info!(
        "Executing {} probes against {}",
        probes.len(),
        rg.as_deref().unwrap_or("unknown RG")
    );

    probes
        .iter()
        .map(|probe| execute_one(probe, ctx, rg.as_deref()))
        .collect()
}

/// Execute a single probe.
fn execute_one(probe: &Probe, ctx: &ExecutionContext, rg: Option<&str>) -> ProbeResult {
    info!(
        "  Probe [{}]: {} — {}",
        probe.kind_label(),
        probe.cwe_id,
        probe.description
    );
    match probe.kind {
        ProbeKind::HttpProbe => execute_http_probe(probe, ctx, rg),
        ProbeKind::AzureSdkQuery => execute_azure_query(probe, rg),
        ProbeKind::CliCheck => execute_cli_check(probe, ctx),
        ProbeKind::LogQuery => execute_log_query(probe, rg),
        ProbeKind::AccessControlTest => execute_access_test(probe, rg),
        ProbeKind::CustomScript => execute_custom(probe, ctx),
    }
}

/// HTTP probe — check endpoint responds and optionally inspect body.
fn execute_http_probe(probe: &Probe, ctx: &ExecutionContext, rg: Option<&str>) -> ProbeResult {
    let url = match checkers::resolve_webapp_url(ctx, rg) {
        Some(url) => url,
        None => return ProbeResult::fail(probe, "Could not resolve web app URL"),
    };
    let result = Command::new("curl")
        .args(["-s", "-w", "\n%{http_code}", "--max-time", "10", &url])
        .output();
    let output = match result {
        Ok(o) => o,
        Err(e) => return ProbeResult::fail(probe, format!("curl failed: {e}")),
    };
    let raw = String::from_utf8_lossy(&output.stdout).to_string();
    let (body, code) = match raw.rsplit_once('\n') {
        Some((b, c)) => (b.to_string(), c.trim().to_string()),
        None => (String::new(), raw.trim().to_string()),
    };
    if !code.starts_with('2') && !code.starts_with('3') {
        return ProbeResult::fail(probe, format!("HTTP {code} from {url}"));
    }
    let expect = &probe.expected_behavior;
    let body_match = !expect.is_empty() && !expect.starts_with("HTTP");
    if body_match && body.contains(expect.as_str()) {
        ProbeResult::pass(probe, format!("HTTP {code}, body contains evidence")).with_evidence(body)
    } else if body_match {
        ProbeResult::fail(probe, format!("HTTP {code}, missing: {expect}")).with_evidence(body)
    } else {
        let msg = format!("HTTP {code} from {url}");
        ProbeResult::pass(probe, &msg).with_evidence(msg)
    }
}

/// Azure SDK/CLI query — delegates to resource-specific checkers.
fn execute_azure_query(probe: &Probe, rg: Option<&str>) -> ProbeResult {
    let rg = match rg {
        Some(rg) => rg,
        None => return ProbeResult::fail(probe, "No resource group detected"),
    };
    match probe.target.as_str() {
        "key_vault_access_policies" => checkers::check_keyvault_access(probe, rg),
        "diagnostic_settings" => checkers::check_diagnostic_settings(probe, rg),
        t if t.contains("keyvault") || t.contains("key_vault") => {
            checkers::check_keyvault_exists(probe, rg)
        }
        t if t.contains("webapp") || t.contains("web_app") => {
            checkers::check_webapp_exists(probe, rg)
        }
        _ => checkers::check_resource_group_resources(probe, rg),
    }
}

/// Log query — delegates to log analytics checker.
fn execute_log_query(probe: &Probe, rg: Option<&str>) -> ProbeResult {
    let rg = match rg {
        Some(rg) => rg,
        None => return ProbeResult::fail(probe, "No resource group detected"),
    };
    checkers::check_log_analytics(probe, rg)
}

/// Access control test — delegates to role assignment checker.
fn execute_access_test(probe: &Probe, rg: Option<&str>) -> ProbeResult {
    let rg = match rg {
        Some(rg) => rg,
        None => return ProbeResult::fail(probe, "No resource group detected"),
    };
    checkers::check_role_assignments(probe, rg)
}

/// CLI check probe — split into program + args (no shell), allowlisted programs only.
fn execute_cli_check(probe: &Probe, ctx: &ExecutionContext) -> ProbeResult {
    match &probe.command {
        Some(cmd) => {
            let parts: Vec<&str> = cmd.split_whitespace().collect();
            if parts.is_empty() {
                return ProbeResult::fail(probe, "Empty command");
            }
            let program = parts[0];
            if !is_allowed_probe_program(program) {
                return ProbeResult::fail(
                    probe,
                    format!("Program '{program}' not in probe allowlist"),
                );
            }
            // Reject any remaining shell metacharacters in arguments
            if !is_safe_probe_command(cmd) {
                let safe_preview: String = cmd.chars().take(80).collect();
                return ProbeResult::fail(
                    probe,
                    format!("Rejected unsafe characters: {safe_preview}"),
                );
            }
            let mut command = Command::new(program);
            command.args(&parts[1..]).current_dir(&ctx.chain_dir);
            let output = output_with_timeout(command, DEFAULT_CMD_TIMEOUT);
            match output {
                Ok(o) if o.status.success() => {
                    let stdout = String::from_utf8_lossy(&o.stdout).to_string();
                    ProbeResult::pass(probe, "Command succeeded").with_evidence(stdout)
                }
                Ok(o) => {
                    let stderr = String::from_utf8_lossy(&o.stderr).to_string();
                    ProbeResult::fail(probe, format!("Command failed: {stderr}"))
                }
                Err(e) => ProbeResult::fail(probe, format!("Failed to run command: {e}")),
            }
        }
        None => ProbeResult::fail(probe, "No command specified for CLI check"),
    }
}

/// Allowlisted programs for probe execution.
fn is_allowed_probe_program(program: &str) -> bool {
    const ALLOWED: &[&str] = &[
        "az",
        "curl",
        "terraform",
        "jq",
        "grep",
        "cat",
        "head",
        "tail",
        "wc",
        "test",
    ];
    ALLOWED.contains(&program)
}

/// Validate that a probe command is safe to execute.
/// Rejects shell metacharacters that could enable injection.
fn is_safe_probe_command(cmd: &str) -> bool {
    const DANGEROUS: &[&str] = &[
        "`", "$(", "${", ";", "&&", "||", "|", ">>", "<<", ">", "<", "\n", "\r", "#",
    ];
    if DANGEROUS.iter().any(|d| cmd.contains(d)) {
        return false;
    }
    // Reject standalone & (background exec) — && is already caught above
    if cmd.contains('&') && !cmd.contains("&&") {
        return false;
    }
    true
}

/// Custom script probe — delegates to CLI check if command present.
fn execute_custom(probe: &Probe, ctx: &ExecutionContext) -> ProbeResult {
    if probe.command.is_some() {
        return execute_cli_check(probe, ctx);
    }
    ProbeResult::fail(probe, "Custom probe: no script provided")
}

// ── Azure/Terraform helpers ──

/// Run an `az` CLI command and return stdout.
pub(crate) fn az_query(args: &[&str]) -> Option<String> {
    let mut cmd = Command::new("az");
    cmd.args(args);
    let output = output_with_timeout(cmd, DEFAULT_CMD_TIMEOUT);
    match output {
        Ok(o) if o.status.success() => Some(String::from_utf8_lossy(&o.stdout).trim().to_string()),
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            warn!("az command failed: {stderr}");
            None
        }
        Err(e) => {
            warn!("az not available or timed out: {e}");
            None
        }
    }
}

/// Get a terraform output value. Logs failures for diagnostics.
pub(crate) fn tf_output(chain_dir: &str, key: &str) -> Option<String> {
    let mut cmd = Command::new("terraform");
    cmd.current_dir(chain_dir).args(["output", "-raw", key]);
    let output = output_with_timeout(cmd, DEFAULT_CMD_TIMEOUT);
    match output {
        Ok(o) if o.status.success() => {
            let val = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if val.is_empty() { None } else { Some(val) }
        }
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            warn!("terraform output {key} failed: {stderr}");
            None
        }
        Err(e) => {
            warn!("terraform not available or timed out for output {key}: {e}");
            None
        }
    }
}

/// Detect resource group name from terraform state. Logs failures for diagnostics.
fn detect_rg_from_state(chain_dir: &str) -> Option<String> {
    let mut cmd = Command::new("terraform");
    cmd.current_dir(chain_dir).args(["state", "list"]);
    let output = output_with_timeout(cmd, DEFAULT_CMD_TIMEOUT);
    match output {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            for line in stdout.lines() {
                if line.contains("azurerm_resource_group") {
                    return extract_tf_attr(chain_dir, line.trim(), "name");
                }
            }
            warn!("No azurerm_resource_group found in terraform state");
            None
        }
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            warn!("terraform state list failed: {stderr}");
            None
        }
        Err(e) => {
            warn!("terraform not available or timed out for state list: {e}");
            None
        }
    }
}

/// Extract an attribute from a terraform state resource.
fn extract_tf_attr(chain_dir: &str, resource_addr: &str, attr: &str) -> Option<String> {
    let mut cmd = Command::new("terraform");
    cmd.current_dir(chain_dir)
        .args(["state", "show", resource_addr]);
    let output = output_with_timeout(cmd, DEFAULT_CMD_TIMEOUT);
    let output = match output {
        Ok(o) => o,
        Err(e) => {
            warn!("terraform state show {resource_addr} failed: {e}");
            return None;
        }
    };
    let detail = String::from_utf8_lossy(&output.stdout);
    for line in detail.lines() {
        let line = line.trim();
        if line.starts_with(attr) && line.contains('=') {
            let val = line.split('=').nth(1)?.trim().trim_matches('"');
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_execution_context_new() {
        let ctx = ExecutionContext::new("/tmp/test");
        assert_eq!(ctx.chain_dir, "/tmp/test");
        assert!(ctx.resource_group.is_none());
    }

    #[test]
    fn test_execution_context_with_rg() {
        let mut ctx = ExecutionContext::new("/tmp/test");
        ctx.resource_group = Some("rg-test".into());
        assert_eq!(ctx.detect_resource_group(), Some("rg-test".into()));
    }

    #[test]
    fn test_execute_custom_no_script() {
        let probe = Probe::new(
            ProbeKind::CustomScript,
            "CWE-999",
            "test",
            "target",
            "expected",
        );
        let ctx = ExecutionContext::new("/tmp");
        let result = execute_custom(&probe, &ctx);
        assert!(!result.passed);
        assert!(result.actual_behavior.contains("no script"));
    }

    #[test]
    fn test_execute_probes_empty() {
        let mut ctx = ExecutionContext::new("/tmp");
        let results = execute_probes(&[], &mut ctx);
        assert!(results.is_empty());
    }

    #[test]
    fn test_is_safe_probe_command_rejects_injection() {
        for cmd in [
            "az list; rm -rf /",
            "$(whoami)",
            "az list | grep secret",
            "echo `id`",
            "cat > /tmp/out",
            "cmd1 && cmd2",
            "cmd1 || cmd2",
            "cmd1\ncmd2",
            "echo # comment",
            "bg &",
        ] {
            assert!(!is_safe_probe_command(cmd), "should reject: {cmd}");
        }
    }

    #[test]
    fn test_is_safe_probe_command_allows_safe() {
        assert!(is_safe_probe_command(
            "az keyvault list --resource-group rg-test"
        ));
        assert!(is_safe_probe_command("curl -s https://example.com"));
    }

    #[test]
    fn test_allowlist_and_safety_rejection() {
        let mut probe = Probe::new(ProbeKind::CliCheck, "CWE-999", "test", "t", "e");
        // Unknown program rejected
        probe.command = Some("python3 -c 'import os'".into());
        let r = execute_cli_check(&probe, &ExecutionContext::new("/tmp"));
        assert!(!r.passed && r.actual_behavior.contains("not in probe allowlist"));
        // Shell injection rejected
        probe.command = Some("az list; rm -rf /".into());
        let r = execute_cli_check(&probe, &ExecutionContext::new("/tmp"));
        assert!(!r.passed);
    }
}
