//! Integration tests for the pf-watcher crate.
//!
//! These tests use a [`StaticSource`] fixture that mimics the JSON payload
//! produced by `az monitor activity-log list --output json`, plus a
//! [`RecordingDispatcher`] so nothing actually shells out to
//! `powderfinger investigate run`.

use std::sync::Arc;
use std::time::Duration;

use pf_watcher::az::parse_az_json;
use pf_watcher::{RecordingDispatcher, StaticSource, TriggerPattern, WatchConfig, Watcher};

fn fixture_config() -> WatchConfig {
    WatchConfig {
        subscription: "11111111-1111-1111-1111-111111111111".into(),
        tenant: "22222222-2222-2222-2222-222222222222".into(),
        poll_interval: Duration::from_millis(1),
        dedup_cap: 1024,
        patterns: vec![
            TriggerPattern {
                name: "key-vault-access-anomaly".into(),
                activity_log_query: "Microsoft.KeyVault/vaults/secrets/getSecret/action".into(),
                investigation_pattern: "kv-exfil-debate".into(),
            },
            TriggerPattern {
                name: "storage-key-listing".into(),
                activity_log_query: "Microsoft.Storage/storageAccounts/listKeys/action".into(),
                investigation_pattern: "storage-exfil".into(),
            },
        ],
    }
}

/// Raw JSON that closely resembles the real `az monitor activity-log list`
/// output so we exercise both the parser and the watcher.
const AZ_FIXTURE: &str = r#"[
  {
    "operationName": "Microsoft.KeyVault/vaults/secrets/getSecret/action",
    "caller": "mallory@example.com",
    "resourceId": "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/v1/secrets/prod-db-pw",
    "correlationId": "11111111-aaaa-bbbb-cccc-000000000001"
  },
  {
    "operationName": "Microsoft.Storage/storageAccounts/listKeys/action",
    "caller": "svc-principal",
    "resourceId": "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/sa1",
    "correlationId": "22222222-aaaa-bbbb-cccc-000000000002"
  },
  {
    "operationName": "Microsoft.Compute/virtualMachines/read",
    "caller": "alice@example.com",
    "resourceId": "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1",
    "correlationId": "33333333-aaaa-bbbb-cccc-000000000003"
  }
]"#;

#[test]
fn parses_az_cli_json_output() {
    let events = parse_az_json(AZ_FIXTURE.as_bytes()).expect("parse");
    assert_eq!(events.len(), 3);
    assert_eq!(
        events[0].operation_name,
        "Microsoft.KeyVault/vaults/secrets/getSecret/action"
    );
    assert_eq!(events[0].caller.as_deref(), Some("mallory@example.com"));
    assert_eq!(
        events[0].correlation_id.as_deref(),
        Some("11111111-aaaa-bbbb-cccc-000000000001")
    );
}

#[tokio::test]
async fn watcher_dispatches_on_kv_match() {
    let events = parse_az_json(AZ_FIXTURE.as_bytes()).unwrap();
    let source = Arc::new(StaticSource::new(events));
    let dispatcher = Arc::new(RecordingDispatcher::new());
    let mut watcher = Watcher::new(fixture_config(), source, dispatcher.clone());

    let outcome = watcher.run_once().await.expect("run_once");

    // key-vault pattern matches 1 event, storage pattern matches 1 event;
    // the VM read event must NOT be dispatched.
    assert_eq!(outcome.matches, 2, "should match 2 of 3 fixture events");
    assert_eq!(outcome.dispatches, 2);

    let calls = dispatcher.calls();
    assert_eq!(calls.len(), 2);
    let triggers: Vec<_> = calls.iter().map(|c| c.trigger_name.as_str()).collect();
    assert!(triggers.contains(&"key-vault-access-anomaly"));
    assert!(triggers.contains(&"storage-key-listing"));

    let kv = calls
        .iter()
        .find(|c| c.trigger_name == "key-vault-access-anomaly")
        .unwrap();
    assert_eq!(kv.investigation_pattern, "kv-exfil-debate");
    assert_eq!(
        kv.operation_name,
        "Microsoft.KeyVault/vaults/secrets/getSecret/action"
    );
    assert_eq!(kv.subscription, "11111111-1111-1111-1111-111111111111");
}

#[tokio::test]
async fn watcher_run_until_first_dispatch_exits() {
    let events = parse_az_json(AZ_FIXTURE.as_bytes()).unwrap();
    let source = Arc::new(StaticSource::new(events));
    let dispatcher = Arc::new(RecordingDispatcher::new());
    let mut watcher = Watcher::new(fixture_config(), source, dispatcher.clone());

    let outcome = watcher
        .run_until_first_dispatch()
        .await
        .expect("run_until_first_dispatch");
    assert!(outcome.dispatches >= 1);
}

#[test]
fn example_config_is_valid_yaml() {
    // The crate ships an example config committed at the repo root.
    // We locate it relative to the workspace.
    let ws_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .unwrap()
        .to_path_buf();
    let example = ws_root.join("examples").join("watch.yaml");
    if !example.exists() {
        eprintln!("skipping: {} not present", example.display());
        return;
    }
    let cfg = WatchConfig::from_yaml_file(&example).expect("parse example config");
    assert!(!cfg.patterns.is_empty());
    assert!(cfg.patterns.len() >= 3, "example should ship ≥3 patterns");
    for p in &cfg.patterns {
        assert!(!p.name.is_empty());
        assert!(!p.activity_log_query.is_empty());
        assert!(!p.investigation_pattern.is_empty());
    }
}

#[test]
fn rejects_empty_patterns_in_config() {
    let yaml = "subscription: s\ntenant: t\npatterns: []\n";
    let err = WatchConfig::from_yaml_slice(yaml.as_bytes()).unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("no trigger patterns"), "{msg}");
}
