//! Integration tests for pf-shift-left. These tests exercise the public
//! contract; they FAIL initially because parse_events / get_token /
//! put_assessment / get_resource are stubbed with `unimplemented!()`.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use pf_shift_left::{AppState, Config};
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
