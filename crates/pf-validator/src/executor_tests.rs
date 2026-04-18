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
