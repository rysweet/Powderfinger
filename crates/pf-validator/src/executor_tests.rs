//! Inline tests for [`crate::executor`].
//!
//! Included via `#[path = "executor_tests.rs"] mod tests;` so the
//! `executor.rs` module stays under the workspace's 400-line cap.
//!
//! These tests exercise the dispatch and error paths without requiring
//! a live Azure subscription: probes are constructed with `rg = None`
//! (forcing the early `ProbeResult::fail` branches in each Azure-bound
//! handler) or with a non-terraform `chain_dir` (forcing `terraform`
//! to error out fast). Both `az` and `terraform` are present in the
//! build environment but exit non-zero almost immediately when called
//! against a non-existent subscription/state directory.

use super::*;
use crate::probes::{Probe, ProbeKind};
use crate::test_mocks::{push_az, push_tf, reset};

/// A path guaranteed not to exist on the filesystem. Using a nonexistent
/// `current_dir` makes `Command::spawn` fail immediately with NotFound,
/// which is the most reliable way to drive `tf_output` and friends down
/// their error branches without depending on terraform's exit codes
/// (e.g. `terraform output -raw foo` exits 0 and prints a warning to
/// stdout when no outputs are defined).
const NO_DIR: &str = "/nonexistent/pf-validator-executor-tests/12345";

fn probe(kind: ProbeKind) -> Probe {
    Probe::new(kind, "CWE-000", "test probe", "target", "expected")
}

// ── ExecutionContext ──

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
fn test_detect_resource_group_uses_cache() {
    // When resource_group is already set, detect_resource_group must
    // return early without invoking terraform.
    let mut ctx = ExecutionContext::new("/no/such/dir");
    ctx.resource_group = Some("cached-rg".into());
    assert_eq!(ctx.detect_resource_group(), Some("cached-rg".into()));
    // Calling twice keeps the cached value.
    assert_eq!(ctx.detect_resource_group(), Some("cached-rg".into()));
}

#[test]
fn test_detect_resource_group_missing_state() {
    reset();
    push_tf(None); // tf_output → None, avoids spawning real terraform
    // detect_rg_from_state still calls real terraform with NO_DIR which fails
    // fast (ENOENT on spawn), so no mock needed for that path.
    let mut ctx = ExecutionContext::new(NO_DIR.to_string());
    assert!(ctx.detect_resource_group().is_none());
    assert!(ctx.resource_group.is_none());
}

// ── execute_probes / execute_one dispatch ──

#[test]
fn test_execute_probes_empty() {
    reset();
    let mut ctx = ExecutionContext::new("/tmp");
    let results = execute_probes(&[], &mut ctx);
    assert!(results.is_empty());
}

#[test]
fn test_execute_probes_dispatches_each_kind() {
    reset();
    // Mock TF responses to prevent spawning real terraform processes under
    // high parallelism. detect_resource_group pops #1, resolve_webapp_url
    // (HttpProbe) pops #2.
    push_tf(None); // detect_resource_group → None
    push_tf(None); // resolve_webapp_url → None
    // No resource group → the Azure-bound handlers all early-return fail,
    // exercising every branch of `execute_one`'s match without any az
    // round-trip. The HTTP probe also fails fast (no URL resolvable).
    let mut ctx = ExecutionContext::new(NO_DIR.to_string());

    let probes = vec![
        probe(ProbeKind::HttpProbe),
        probe(ProbeKind::AzureSdkQuery),
        probe(ProbeKind::CliCheck),
        probe(ProbeKind::LogQuery),
        probe(ProbeKind::AccessControlTest),
        probe(ProbeKind::CustomScript),
    ];
    let results = execute_probes(&probes, &mut ctx);
    assert_eq!(results.len(), 6);
    // Every probe fails because no infrastructure exists.
    for r in &results {
        assert!(!r.passed, "probe unexpectedly passed: {r:?}");
    }
}

// ── execute_http_probe ──

#[test]
fn test_execute_http_probe_no_url() {
    reset();
    push_tf(None); // detect_resource_group → None
    push_tf(None); // resolve_webapp_url → None
    // Empty chain_dir + no rg → resolve_webapp_url returns None.
    let ctx = ExecutionContext::new(NO_DIR.to_string());
    let p = probe(ProbeKind::HttpProbe);
    let mut probes_ctx = ctx.clone();
    let results = execute_probes(std::slice::from_ref(&p), &mut probes_ctx);
    assert_eq!(results.len(), 1);
    assert!(!results[0].passed);
    assert!(
        results[0].actual_behavior.contains("Could not resolve")
            || results[0].actual_behavior.contains("No resource group")
    );
}

// ── execute_azure_query routing (rg = Some, all target arms) ──

#[test]
fn test_azure_query_routing_targets() {
    reset();
    // Routes through every match arm in execute_azure_query. Uses mock AZ
    // responses to avoid spawning real `az` processes (which have 60s timeouts
    // and cause resource exhaustion under high parallelism).
    let mut ctx = ExecutionContext::new(NO_DIR.to_string());
    ctx.resource_group = Some("pf-validator-test-nonexistent-rg".into());

    for (target, mock_count) in [
        ("key_vault_access_policies", 1), // check_keyvault_access: 1 az call
        ("diagnostic_settings", 2),       // check_diagnostic_settings: 2 az calls (webapp + diag)
        ("my_keyvault_thing", 1),         // check_keyvault_exists: 1 az call
        ("the_webapp_target", 1),         // check_webapp_exists: 1 az call
        ("something_else_entirely", 1),   // check_resource_group_resources: 1 az call
    ] {
        for _ in 0..mock_count {
            push_az(None);
        }
        let mut p = probe(ProbeKind::AzureSdkQuery);
        p.target = target.into();
        let results = execute_probes(std::slice::from_ref(&p), &mut ctx);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].cwe_id, "CWE-000");
    }
}

// ── execute_cli_check ──

#[test]
fn test_cli_check_no_command() {
    reset();
    push_tf(None); // detect_resource_group → avoid real terraform
    let p = probe(ProbeKind::CliCheck);
    let ctx = ExecutionContext::new("/tmp");
    let mut probes_ctx = ctx.clone();
    let results = execute_probes(std::slice::from_ref(&p), &mut probes_ctx);
    assert!(!results[0].passed);
    assert!(results[0].actual_behavior.contains("No command"));
}

#[test]
fn test_cli_check_empty_command() {
    reset();
    push_tf(None); // detect_resource_group → avoid real terraform
    let mut p = probe(ProbeKind::CliCheck);
    p.command = Some("   ".into());
    let mut ctx = ExecutionContext::new("/tmp");
    let results = execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert!(!results[0].passed);
    assert!(results[0].actual_behavior.contains("Empty command"));
}

#[test]
fn test_cli_check_program_not_in_allowlist() {
    reset();
    push_tf(None); // detect_resource_group → avoid real terraform
    let mut p = probe(ProbeKind::CliCheck);
    p.command = Some("python3 --version".into());
    let mut ctx = ExecutionContext::new("/tmp");
    let results = execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert!(!results[0].passed);
    assert!(
        results[0]
            .actual_behavior
            .contains("not in probe allowlist")
    );
}

#[test]
fn test_cli_check_rejects_shell_metacharacters() {
    reset();
    let tmp = tempfile::tempdir().unwrap();
    let mut p = probe(ProbeKind::CliCheck);
    p.command = Some("az list; rm -rf /".into());
    let mut ctx = ExecutionContext::new(tmp.path().to_str().unwrap());
    ctx.resource_group = Some("mock-rg".into());
    let results = execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert!(!results[0].passed);
}

#[test]
fn test_cli_check_runs_safe_succeeding_command() {
    // `test -d /tmp` is allowlisted, has no metacharacters, and exits 0
    // → exercises the success branch (Ok(o) if o.status.success()).
    // Pre-set resource_group to skip detect_resource_group() which runs
    // real terraform and races with parallel tests.
    let tmp = tempfile::tempdir().unwrap();
    let mut p = probe(ProbeKind::CliCheck);
    p.command = Some("test -d /tmp".into());
    let mut ctx = ExecutionContext::new(tmp.path().to_str().unwrap());
    ctx.resource_group = Some("mock-rg".into());
    let results = execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert!(results[0].passed, "expected success: {:?}", results[0]);
    assert!(results[0].actual_behavior.contains("Command succeeded"));
}

#[test]
fn test_cli_check_runs_safe_failing_command() {
    // `test -d /no/such/path/exists` returns non-zero → exercises the
    // Ok(o) (status not success) branch.
    let tmp = tempfile::tempdir().unwrap();
    let mut p = probe(ProbeKind::CliCheck);
    p.command = Some("test -d /no/such/path/exists/here".into());
    let mut ctx = ExecutionContext::new(tmp.path().to_str().unwrap());
    ctx.resource_group = Some("mock-rg".into());
    let results = execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert!(!results[0].passed);
    assert!(results[0].actual_behavior.contains("Command failed"));
}

// ── execute_custom ──

#[test]
fn test_execute_custom_no_script() {
    let tmp = tempfile::tempdir().unwrap();
    let p = probe(ProbeKind::CustomScript);
    let mut ctx = ExecutionContext::new(tmp.path().to_str().unwrap());
    ctx.resource_group = Some("mock-rg".into());
    let results = execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert!(!results[0].passed);
    assert!(results[0].actual_behavior.contains("no script"));
}

#[test]
fn test_execute_custom_with_command_delegates() {
    let tmp = tempfile::tempdir().unwrap();
    let mut p = probe(ProbeKind::CustomScript);
    p.command = Some("test -d /tmp".into());
    let mut ctx = ExecutionContext::new(tmp.path().to_str().unwrap());
    ctx.resource_group = Some("mock-rg".into());
    let results = execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert!(results[0].passed);
}

// ── is_safe_probe_command ──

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
        "echo ${HOME}",
        "cat << EOF",
        "echo >> /tmp/x",
        "cat < /etc/passwd",
        "cmd\rmore",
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
    assert!(is_safe_probe_command("test -d /tmp"));
}

// ── tf_output / detect_rg_from_state / extract_tf_attr ──

#[test]
fn test_tf_output_missing_state_returns_none() {
    reset();
    push_tf(None); // mock tf returning nothing
    assert!(super::tf_output(NO_DIR, "any_key").is_none());
}

#[test]
fn test_az_query_failure_returns_none() {
    reset();
    push_az(None); // mock az returning failure
    assert!(super::az_query(&["this-subcommand-does-not-exist"]).is_none());
}

#[test]
fn test_detect_rg_from_state_missing_state() {
    reset();
    push_tf(None); // tf_output → None, avoids spawning real terraform
    // detect_rg_from_state is module-private; reach it via the public
    // ExecutionContext::detect_resource_group helper.
    // detect_rg_from_state uses NO_DIR → terraform spawn fails fast (ENOENT).
    let mut ctx = ExecutionContext::new(NO_DIR.to_string());
    assert!(ctx.detect_resource_group().is_none());
}

#[test]
fn test_allowlist_and_safety_rejection() {
    reset();
    push_tf(None); // detect_resource_group → avoid real terraform (call 1)
    let mut probe = Probe::new(ProbeKind::CliCheck, "CWE-999", "test", "t", "e");
    probe.command = Some("python3 -c 'import os'".into());
    let r = execute_probes(
        std::slice::from_ref(&probe),
        &mut ExecutionContext::new("/tmp"),
    );
    assert!(!r[0].passed && r[0].actual_behavior.contains("not in probe allowlist"));
    push_tf(None); // detect_resource_group → avoid real terraform (call 2)
    probe.command = Some("az list; rm -rf /".into());
    let r = execute_probes(
        std::slice::from_ref(&probe),
        &mut ExecutionContext::new("/tmp"),
    );
    assert!(!r[0].passed);
}

// ── Routing tests for log query / access control with rg = Some ──

#[test]
fn test_log_query_routing_with_rg() {
    reset();
    push_az(None); // mock az response to avoid spawning real process
    let mut ctx = ExecutionContext::new(NO_DIR.to_string());
    ctx.resource_group = Some("pf-validator-test-nonexistent-rg".into());
    let p = probe(ProbeKind::LogQuery);
    let results = execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].cwe_id, "CWE-000");
}

#[test]
fn test_access_control_routing_with_rg() {
    reset();
    push_az(None); // mock az response to avoid spawning real process
    let mut ctx = ExecutionContext::new(NO_DIR.to_string());
    ctx.resource_group = Some("pf-validator-test-nonexistent-rg".into());
    let p = probe(ProbeKind::AccessControlTest);
    let results = execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].cwe_id, "CWE-000");
}

#[test]
fn test_cli_check_spawn_failure() {
    reset();
    push_tf(None); // detect_resource_group → avoid real terraform
    // `terraform` is allowlisted but the cwd does not exist, so spawn
    // returns Err — exercises the `Err(e)` arm of execute_cli_check.
    let mut p = probe(ProbeKind::CliCheck);
    p.command = Some("terraform version".into());
    let mut ctx = ExecutionContext::new(NO_DIR.to_string());
    let results = execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert!(!results[0].passed);
    assert!(results[0].actual_behavior.contains("Failed to run command"));
}
