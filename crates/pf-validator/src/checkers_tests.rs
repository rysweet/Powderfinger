use super::*;
use crate::probes::ProbeKind;
use crate::test_mocks;

fn probe() -> Probe {
    Probe::new(
        ProbeKind::AzureSdkQuery,
        "CWE-1",
        "desc",
        "target",
        "expected",
    )
}

fn ctx() -> ExecutionContext {
    ExecutionContext::new("/tmp/test")
}

// ── resolve_webapp_url ──

#[test]
fn resolve_webapp_url_uses_terraform_output_when_available() {
    test_mocks::reset();
    test_mocks::push_tf(Some("https://app.example.com"));
    let result = resolve_webapp_url(&ctx(), Some("rg-x"));
    assert_eq!(result.as_deref(), Some("https://app.example.com"));
}

#[test]
fn resolve_webapp_url_returns_none_without_rg() {
    test_mocks::reset();
    test_mocks::push_tf(None);
    assert!(resolve_webapp_url(&ctx(), None).is_none());
}

#[test]
fn resolve_webapp_url_falls_back_to_az_query() {
    test_mocks::reset();
    test_mocks::push_tf(None);
    test_mocks::push_az(Some("app.example.com"));
    let result = resolve_webapp_url(&ctx(), Some("rg-x"));
    assert_eq!(result.as_deref(), Some("https://app.example.com"));
}

#[test]
fn resolve_webapp_url_returns_none_when_az_returns_empty() {
    test_mocks::reset();
    test_mocks::push_tf(None);
    test_mocks::push_az(Some(""));
    assert!(resolve_webapp_url(&ctx(), Some("rg-x")).is_none());
}

#[test]
fn resolve_webapp_url_returns_none_when_az_fails() {
    test_mocks::reset();
    test_mocks::push_tf(None);
    test_mocks::push_az(None);
    assert!(resolve_webapp_url(&ctx(), Some("rg-x")).is_none());
}

// ── check_keyvault_exists ──

#[test]
fn check_keyvault_exists_passes_when_found() {
    test_mocks::reset();
    test_mocks::push_az(Some("kv-prod\tEnabled"));
    let r = check_keyvault_exists(&probe(), "rg-x");
    assert!(r.passed);
    assert!(r.evidence.is_some());
}

#[test]
fn check_keyvault_exists_fails_when_empty() {
    test_mocks::reset();
    test_mocks::push_az(Some(""));
    assert!(!check_keyvault_exists(&probe(), "rg-x").passed);
}

#[test]
fn check_keyvault_exists_fails_when_query_fails() {
    test_mocks::reset();
    test_mocks::push_az(None);
    assert!(!check_keyvault_exists(&probe(), "rg-x").passed);
}

// ── check_keyvault_access ──

#[test]
fn check_keyvault_access_flags_all_perms_as_overly_permissive() {
    test_mocks::reset();
    test_mocks::push_az(Some(r#"[{"keys":["all"]}]"#));
    let r = check_keyvault_access(&probe(), "rg-x");
    assert!(
        r.passed,
        "overly permissive should be detected as 'pass' for the probe"
    );
}

#[test]
fn check_keyvault_access_fails_when_restrictive() {
    test_mocks::reset();
    test_mocks::push_az(Some(r#"[{"keys":["get"]}]"#));
    assert!(!check_keyvault_access(&probe(), "rg-x").passed);
}

#[test]
fn check_keyvault_access_fails_on_null_or_empty() {
    test_mocks::reset();
    test_mocks::push_az(Some("null"));
    assert!(!check_keyvault_access(&probe(), "rg-x").passed);
    test_mocks::push_az(Some(""));
    assert!(!check_keyvault_access(&probe(), "rg-x").passed);
    test_mocks::push_az(None);
    assert!(!check_keyvault_access(&probe(), "rg-x").passed);
}

// ── check_diagnostic_settings ──

#[test]
fn check_diagnostic_settings_passes_when_settings_present() {
    test_mocks::reset();
    test_mocks::push_az(Some(
        "/subscriptions/sub/resourceGroups/rg/providers/.../sites/app1",
    ));
    test_mocks::push_az(Some("diag1\tworkspace-id"));
    let r = check_diagnostic_settings(&probe(), "rg-x");
    assert!(r.passed);
}

#[test]
fn check_diagnostic_settings_fails_when_no_diag() {
    test_mocks::reset();
    test_mocks::push_az(Some("app-id-1"));
    test_mocks::push_az(Some(""));
    assert!(!check_diagnostic_settings(&probe(), "rg-x").passed);
}

#[test]
fn check_diagnostic_settings_fails_when_no_webapp() {
    test_mocks::reset();
    test_mocks::push_az(Some(""));
    assert!(!check_diagnostic_settings(&probe(), "rg-x").passed);
    test_mocks::push_az(None);
    assert!(!check_diagnostic_settings(&probe(), "rg-x").passed);
}

// ── check_webapp_exists ──

#[test]
fn check_webapp_exists_passes_when_found() {
    test_mocks::reset();
    test_mocks::push_az(Some("app1\tapp1.azurewebsites.net\tRunning"));
    assert!(check_webapp_exists(&probe(), "rg-x").passed);
}

#[test]
fn check_webapp_exists_fails_when_missing() {
    test_mocks::reset();
    test_mocks::push_az(Some(""));
    assert!(!check_webapp_exists(&probe(), "rg-x").passed);
    test_mocks::push_az(None);
    assert!(!check_webapp_exists(&probe(), "rg-x").passed);
}

// ── check_log_analytics ──

#[test]
fn check_log_analytics_passes_with_workspace_no_query() {
    test_mocks::reset();
    test_mocks::push_az(Some("ws-prod\twsid-123"));
    assert!(check_log_analytics(&probe(), "rg-x").passed);
}

#[test]
fn check_log_analytics_runs_query_when_command_set() {
    test_mocks::reset();
    test_mocks::push_az(Some("ws-prod\twsid-123"));
    test_mocks::push_az(Some("matched-row-data"));
    let mut p = probe();
    p.command = Some("AppRequests | take 1".into());
    let r = check_log_analytics(&p, "rg-x");
    assert!(r.passed);
    assert!(
        r.evidence
            .as_deref()
            .unwrap_or("")
            .contains("matched-row-data")
    );
}

#[test]
fn check_log_analytics_query_returns_no_results_fails() {
    test_mocks::reset();
    test_mocks::push_az(Some("ws-prod\twsid-123"));
    test_mocks::push_az(Some(""));
    let mut p = probe();
    p.command = Some("AppRequests | take 1".into());
    assert!(!check_log_analytics(&p, "rg-x").passed);
}

#[test]
fn check_log_analytics_no_workspace_fails() {
    test_mocks::reset();
    test_mocks::push_az(Some(""));
    assert!(!check_log_analytics(&probe(), "rg-x").passed);
    test_mocks::push_az(None);
    assert!(!check_log_analytics(&probe(), "rg-x").passed);
}

// ── check_role_assignments ──

#[test]
fn check_role_assignments_passes_for_privileged_role() {
    test_mocks::reset();
    test_mocks::push_az(Some("Owner\nReader\nContributor"));
    let r = check_role_assignments(&probe(), "rg-x");
    assert!(r.passed);
    assert!(r.evidence.is_some());
}

#[test]
fn check_role_assignments_fails_when_only_unprivileged() {
    test_mocks::reset();
    test_mocks::push_az(Some("Reader\nMonitoring Reader"));
    assert!(!check_role_assignments(&probe(), "rg-x").passed);
}

#[test]
fn check_role_assignments_handles_count_response() {
    test_mocks::reset();
    test_mocks::push_az(Some("3"));
    // "3" is not in privileged list and not whitespace-empty: falls into role names branch and rejects
    let r = check_role_assignments(&probe(), "rg-x");
    assert!(!r.passed);
}

#[test]
fn check_role_assignments_fails_when_query_fails() {
    test_mocks::reset();
    test_mocks::push_az(None);
    assert!(!check_role_assignments(&probe(), "rg-x").passed);
}

// ── check_resource_group_resources ──

#[test]
fn check_resource_group_resources_passes_when_count_positive() {
    test_mocks::reset();
    test_mocks::push_az(Some("5"));
    let r = check_resource_group_resources(&probe(), "rg-x");
    assert!(r.passed);
}

#[test]
fn check_resource_group_resources_fails_when_zero() {
    test_mocks::reset();
    test_mocks::push_az(Some("0"));
    assert!(!check_resource_group_resources(&probe(), "rg-x").passed);
}

#[test]
fn check_resource_group_resources_fails_on_unparseable_count() {
    test_mocks::reset();
    test_mocks::push_az(Some("notanumber"));
    assert!(!check_resource_group_resources(&probe(), "rg-x").passed);
}

#[test]
fn check_resource_group_resources_fails_when_query_fails() {
    test_mocks::reset();
    test_mocks::push_az(None);
    assert!(!check_resource_group_resources(&probe(), "rg-x").passed);
}
