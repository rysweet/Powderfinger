//! Integration tests for pf-shift-left. These tests exercise the public
//! contract; they FAIL initially because parse_events / get_token /
//! put_assessment / get_resource are stubbed with `unimplemented!()`.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use pf_shift_left::{AppState, Config, adapter, defender, eventgrid, metrics::Metrics};
use std::net::SocketAddr;
use tower::ServiceExt;
use wiremock::matchers::{header, method, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

const FIX_VALIDATION: &str = include_str!("fixtures/eventgrid/validation.json");
const FIX_STORAGE: &str = include_str!("fixtures/eventgrid/write_storage.json");
const FIX_SQL: &str = include_str!("fixtures/eventgrid/write_sql.json");

fn test_state() -> AppState {
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    AppState::new(Config::defaults_for(
        bind,
        "11111111-1111-1111-1111-111111111111",
    ))
}

// ---------- eventgrid parsing -------------------------------------------

#[test]
fn parse_validation_event_yields_validation_code() {
    let evts = eventgrid::parse_events(FIX_VALIDATION.as_bytes()).expect("parse");
    assert_eq!(evts.len(), 1);
    assert_eq!(evts[0].event_type, eventgrid::VALIDATION_EVENT_TYPE);
    assert_eq!(
        evts[0].validation_code().as_deref(),
        Some("512d38b6-c7b8-40c8-89fe-f46f9e9622b6")
    );
}

#[test]
fn parse_resource_write_storage_extracts_uri_and_provider() {
    let evts = eventgrid::parse_events(FIX_STORAGE.as_bytes()).expect("parse");
    assert_eq!(evts.len(), 1);
    assert_eq!(evts[0].event_type, eventgrid::RESOURCE_WRITE_SUCCESS_TYPE);
    assert!(
        evts[0]
            .resource_uri()
            .unwrap()
            .contains("Microsoft.Storage/storageAccounts/pfdemo01")
    );
    assert_eq!(
        evts[0].resource_provider().as_deref(),
        Some("Microsoft.Storage")
    );
}

#[test]
fn parse_resource_write_sql_extracts_uri() {
    let evts = eventgrid::parse_events(FIX_SQL.as_bytes()).expect("parse");
    assert_eq!(evts.len(), 1);
    assert!(
        evts[0]
            .resource_uri()
            .unwrap()
            .contains("Microsoft.Sql/servers/pf-sql-demo")
    );
}

#[test]
fn parse_supports_cloudevents_1_0() {
    let ce = serde_json::json!([{
        "specversion": "1.0",
        "type": "Microsoft.Resources.ResourceWriteSuccess",
        "source": "/subscriptions/xx",
        "id": "abc",
        "time": "2024-01-01T00:00:00Z",
        "data": {"resourceUri": "/subscriptions/xx/resourceGroups/r/providers/Microsoft.Storage/storageAccounts/s",
                 "resourceProvider": "Microsoft.Storage"}
    }]);
    let evts = eventgrid::parse_events(ce.to_string().as_bytes()).expect("parse");
    assert_eq!(evts.len(), 1);
    assert_eq!(evts[0].event_type, eventgrid::RESOURCE_WRITE_SUCCESS_TYPE);
    assert_eq!(
        evts[0].resource_provider().as_deref(),
        Some("Microsoft.Storage")
    );
}

// ---------- adapter ------------------------------------------------------

#[test]
fn adapter_flattens_arm_properties() {
    let arm = serde_json::json!({
        "id": "/subscriptions/sub/resourceGroups/RG-Demo/providers/Microsoft.Storage/storageAccounts/sa1",
        "type": "Microsoft.Storage/storageAccounts",
        "name": "sa1",
        "location": "eastus",
        "properties": {"supportsHttpsTrafficOnly": false, "minimumTlsVersion": "TLS1_0"}
    });
    let r = adapter::to_azure_resource(&arm).expect("adapt");
    assert_eq!(
        r.resource_id.to_lowercase(),
        "/subscriptions/sub/resourcegroups/rg-demo/providers/microsoft.storage/storageaccounts/sa1"
    );
    assert_eq!(r.resource_type, "Microsoft.Storage/storageAccounts");
    assert_eq!(r.name, "sa1");
    assert_eq!(r.location, "eastus");
    assert_eq!(r.resource_group.to_lowercase(), "rg-demo");
    assert_eq!(
        r.properties
            .get("minimumTlsVersion")
            .and_then(|v| v.as_str()),
        Some("TLS1_0")
    );
    assert_eq!(
        r.properties
            .get("supportsHttpsTrafficOnly")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
}

#[test]
fn adapter_parses_resource_group_case_insensitively() {
    assert_eq!(
        adapter::parse_resource_group("/subscriptions/x/resourceGroups/MyRG/providers/Foo/bar/baz"),
        Some("MyRG".into())
    );
}

// ---------- defender payload --------------------------------------------

fn sample_finding(sev: pf_types::weakness::Severity) -> pf_agent::context::Finding {
    pf_agent::context::Finding {
        id: "f1".into(),
        cwe_id: "CWE-319".into(),
        title: "Cleartext transmission".into(),
        description: "TLS not enforced".into(),
        severity: sev,
        resource_id:
            "/subscriptions/x/resourceGroups/r/providers/Microsoft.Storage/storageAccounts/sa"
                .into(),
        resource_type: "Microsoft.Storage/storageAccounts".into(),
        evidence: "supportsHttpsTrafficOnly=false".into(),
        remediation: Some("Enable HTTPS only".into()),
        confidence: 0.95,
        agent_name: "scanner".into(),
    }
}

#[test]
fn defender_severity_mapping_is_unhealthy_for_all_real_severities() {
    use pf_types::weakness::Severity::*;
    for s in [Low, Medium, High, Critical] {
        assert_eq!(defender::status_code_for(s.clone()), "Unhealthy", "{:?}", s);
    }
}

#[test]
fn defender_assessment_id_is_deterministic_and_uuid_v5() {
    let uri = "/subscriptions/x/resourceGroups/r/providers/Microsoft.Storage/storageAccounts/sa";
    let a = defender::assessment_id(uri, "CWE-319");
    let b = defender::assessment_id(uri, "CWE-319");
    let c = defender::assessment_id(uri, "CWE-200");
    assert_eq!(a, b, "must be idempotent");
    assert_ne!(a, c, "different cwe must differ");
    assert_eq!(a.get_version_num(), 5, "must be UUIDv5");
}

#[test]
fn defender_payload_shape_matches_contract() {
    use pf_types::weakness::Severity;
    let f = sample_finding(Severity::High);
    let p = defender::build_payload(&f, &f.resource_id);
    assert_eq!(p.properties.resource_details.source, "Azure");
    assert_eq!(p.properties.resource_details.id, f.resource_id);
    assert!(p.properties.display_name.starts_with("[Powderfinger]"));
    assert_eq!(p.properties.status.code, "Unhealthy");
    assert_eq!(p.properties.status.cause, "CWE-319");
    assert_eq!(
        p.properties
            .additional_data
            .get("agent")
            .map(String::as_str),
        Some("powderfinger-shift-left")
    );
    assert_eq!(
        p.properties
            .additional_data
            .get("cweId")
            .map(String::as_str),
        Some("CWE-319")
    );
    assert!(p.properties.additional_data.contains_key("evidence"));
    assert!(p.properties.additional_data.contains_key("remediation"));
}

#[test]
fn defender_assessment_url_format() {
    let uuid = uuid::Uuid::nil();
    let url = defender::assessment_url(
        "https://management.azure.com",
        "/subscriptions/x/resourceGroups/r/providers/Microsoft.Storage/storageAccounts/sa",
        &uuid,
        "2021-06-01",
    );
    assert_eq!(
        url,
        "https://management.azure.com/subscriptions/x/resourceGroups/r/providers/Microsoft.Storage/storageAccounts/sa/providers/Microsoft.Security/assessments/00000000-0000-0000-0000-000000000000?api-version=2021-06-01"
    );
}

// ---------- auth cache --------------------------------------------------

#[test]
fn auth_cache_returns_unexpired_token() {
    let p = pf_shift_left::auth::TokenProvider::new();
    p.put(
        "https://management.azure.com",
        pf_shift_left::auth::CachedToken {
            access_token: "tok".into(),
            expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(600),
        },
    );
    let t = p.cached("https://management.azure.com").expect("cached");
    assert_eq!(t.access_token, "tok");
}

#[test]
fn auth_cache_expires_within_60s_grace() {
    let p = pf_shift_left::auth::TokenProvider::new();
    p.put(
        "r",
        pf_shift_left::auth::CachedToken {
            access_token: "tok".into(),
            expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(10),
        },
    );
    assert!(p.cached("r").is_none(), "<60s remaining must miss cache");
}

// ---------- metrics ------------------------------------------------------

#[test]
fn metrics_render_includes_all_counter_names() {
    let m = Metrics::new();
    m.events_received.with_label_values(&["x"]).inc();
    m.events_processed.with_label_values(&["ok"]).inc();
    m.findings.with_label_values(&["High"]).inc();
    m.assessments_published.with_label_values(&["ok"]).inc();
    m.errors.with_label_values(&["arm"]).inc();
    let s = m.render();
    for name in [
        "pf_shift_left_events_received_total",
        "pf_shift_left_events_processed_total",
        "pf_shift_left_findings_total",
        "pf_shift_left_assessments_published_total",
        "pf_shift_left_errors_total",
        "pf_shift_left_arm_latency_seconds",
    ] {
        assert!(s.contains(name), "missing {}", name);
    }
}

// ---------- HTTP server: /healthz, /metrics, OPTIONS, validation --------

#[tokio::test]
async fn healthz_returns_200_ok() {
    let app = pf_shift_left::build_router(test_state());
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn metrics_endpoint_returns_prometheus_text() {
    let app = pf_shift_left::build_router(test_state());
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let body = String::from_utf8_lossy(&bytes);
    assert!(body.contains("pf_shift_left_"), "got: {}", body);
}

#[tokio::test]
async fn options_events_echoes_webhook_request_origin() {
    let app = pf_shift_left::build_router(test_state());
    let resp = app
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/events")
                .header("WebHook-Request-Origin", "eventgrid.azure.net")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("WebHook-Allowed-Origin")
            .and_then(|v| v.to_str().ok()),
        Some("eventgrid.azure.net")
    );
}

#[tokio::test]
async fn post_validation_event_returns_validation_response() {
    let app = pf_shift_left::build_router(test_state());
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/events")
                .header("content-type", "application/json")
                .body(Body::from(FIX_VALIDATION))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        v.get("validationResponse").and_then(|x| x.as_str()),
        Some("512d38b6-c7b8-40c8-89fe-f46f9e9622b6")
    );
}

// ---------- end-to-end with mocked ARM + Defender -----------------------
//
// The handler must, when given a ResourceWriteSuccess fixture, perform an
// ARM GET against {arm_endpoint}{resourceUri}?api-version=... and PUT a
// Defender assessment to .../providers/Microsoft.Security/assessments/...
// We point arm_endpoint at a wiremock server and assert both calls happen.

async fn mock_state(server: &MockServer) -> AppState {
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut cfg = Config::defaults_for(bind, "11111111-1111-1111-1111-111111111111");
    cfg.arm_endpoint = server.uri();
    let state = AppState::new(cfg);
    // pre-seed token cache so handler does not hit IMDS / az
    state.token.put(
        "https://management.azure.com",
        pf_shift_left::auth::CachedToken {
            access_token: "fake-token".into(),
            expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(3600),
        },
    );
    state.token.put(
        &state.cfg.arm_endpoint,
        pf_shift_left::auth::CachedToken {
            access_token: "fake-token".into(),
            expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(3600),
        },
    );
    state
}

#[tokio::test]
async fn end_to_end_storage_event_triggers_arm_get_and_defender_put() {
    let server = MockServer::start().await;

    // Mock ARM GET for the storage account
    Mock::given(method("GET"))
        .and(path_regex(
            r"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Storage/storageAccounts/[^/]+$",
        ))
        .and(header("authorization", "Bearer fake-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-demo/providers/Microsoft.Storage/storageAccounts/pfdemo01",
            "type": "Microsoft.Storage/storageAccounts",
            "name": "pfdemo01",
            "location": "eastus",
            "properties": {
                "supportsHttpsTrafficOnly": false,
                "minimumTlsVersion": "TLS1_0",
                "allowBlobPublicAccess": true
            }
        })))
        .expect(1..)
        .mount(&server)
        .await;

    // Mock Defender assessment PUT
    Mock::given(method("PUT"))
        .and(path_regex(
            r"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Storage/storageAccounts/[^/]+/providers/Microsoft\.Security/assessments/[0-9a-fA-F-]+$",
        ))
        .and(header("authorization", "Bearer fake-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true})))
        .expect(1..)
        .mount(&server)
        .await;

    let app = pf_shift_left::build_router(mock_state(&server).await);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/events")
                .header("content-type", "application/json")
                .body(Body::from(FIX_STORAGE))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // wiremock's `expect` is verified on Drop of MockServer
}

#[tokio::test]
async fn end_to_end_sql_event_triggers_arm_and_defender() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path_regex(
            r"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Sql/servers/[^/]+$",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-demo/providers/Microsoft.Sql/servers/pf-sql-demo",
            "type": "Microsoft.Sql/servers",
            "name": "pf-sql-demo",
            "location": "eastus",
            "properties": {
                "publicNetworkAccess": "Enabled",
                "minimalTlsVersion": "1.0"
            }
        })))
        .expect(1..)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path_regex(
            r"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Sql/servers/[^/]+/providers/Microsoft\.Security/assessments/[0-9a-fA-F-]+$",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true})))
        .expect(1..)
        .mount(&server)
        .await;

    let app = pf_shift_left::build_router(mock_state(&server).await);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/events")
                .header("content-type", "application/json")
                .body(Body::from(FIX_SQL))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn dry_run_does_not_call_defender_put() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path_regex(r"^/subscriptions/.+$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-demo/providers/Microsoft.Storage/storageAccounts/pfdemo01",
            "type": "Microsoft.Storage/storageAccounts",
            "name": "pfdemo01",
            "location": "eastus",
            "properties": {"supportsHttpsTrafficOnly": false}
        })))
        .mount(&server)
        .await;

    // Any PUT is unexpected in dry-run: expect 0
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut cfg = Config::defaults_for(bind, "11111111-1111-1111-1111-111111111111");
    cfg.arm_endpoint = server.uri();
    cfg.dry_run = true;
    let state = AppState::new(cfg);
    state.token.put(
        "https://management.azure.com",
        pf_shift_left::auth::CachedToken {
            access_token: "fake-token".into(),
            expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(3600),
        },
    );
    state.token.put(
        &state.cfg.arm_endpoint,
        pf_shift_left::auth::CachedToken {
            access_token: "fake-token".into(),
            expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(3600),
        },
    );
    let app = pf_shift_left::build_router(state);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/events")
                .header("content-type", "application/json")
                .body(Body::from(FIX_STORAGE))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}
