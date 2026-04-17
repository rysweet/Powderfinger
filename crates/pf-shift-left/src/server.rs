//! axum router and request handlers.

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::json;
use tracing::{info, warn};

use crate::{AppState, eventgrid};

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route("/events", post(events_post).options(events_options))
        .with_state(state)
}

pub async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "OK")
}

pub async fn metrics(State(s): State<AppState>) -> impl IntoResponse {
    (StatusCode::OK, s.metrics.render())
}

pub async fn events_options(headers: HeaderMap) -> Response {
    if let Some(origin) = headers.get("WebHook-Request-Origin") {
        let mut resp = StatusCode::OK.into_response();
        if let Ok(val) = origin.to_str()
            && let Ok(parsed) = val.parse()
        {
            resp.headers_mut().insert("WebHook-Allowed-Origin", parsed);
        }
        return resp;
    }
    StatusCode::OK.into_response()
}

pub async fn events_post(State(s): State<AppState>, body: axum::body::Bytes) -> Response {
    let events = match eventgrid::parse_events(&body) {
        Ok(p) => p,
        Err(e) => {
            s.metrics.errors.with_label_values(&["parse"]).inc();
            return (StatusCode::BAD_REQUEST, format!("bad request: {e}")).into_response();
        }
    };

    // Legacy Event Grid validation handshake.
    if let Some(v) = events
        .iter()
        .find(|e| e.event_type == eventgrid::VALIDATION_EVENT_TYPE)
        && let Some(code) = v.validation_code()
    {
        s.metrics
            .events_received
            .with_label_values(&["validation"])
            .inc();
        return (StatusCode::OK, Json(json!({ "validationResponse": code }))).into_response();
    }

    let mut accepted = 0usize;
    for evt in &events {
        s.metrics
            .events_received
            .with_label_values(&[&evt.event_type])
            .inc();
        if evt.event_type != eventgrid::RESOURCE_WRITE_SUCCESS_TYPE {
            continue;
        }
        match handle_resource_write(&s, evt).await {
            Ok(()) => {
                s.metrics.events_processed.with_label_values(&["ok"]).inc();
                accepted += 1;
            }
            Err(e) => {
                s.metrics
                    .events_processed
                    .with_label_values(&["error"])
                    .inc();
                warn!(event_type = %evt.event_type, error = %e, "handler failed");
            }
        }
    }

    (StatusCode::OK, Json(json!({ "accepted": accepted }))).into_response()
}

async fn handle_resource_write(
    s: &AppState,
    evt: &eventgrid::ParsedEvent,
) -> Result<(), crate::ShiftLeftError> {
    use crate::ShiftLeftError;

    let resource_uri = evt
        .resource_uri()
        .ok_or_else(|| ShiftLeftError::EventGrid("missing resourceUri".into()))?;
    let provider = evt.resource_provider().unwrap_or_default();
    let api_version = crate::arm::ArmClient::api_version_for(&provider);

    let token = s.token.get_token(&s.cfg.arm_endpoint).await?;
    let arm = crate::arm::ArmClient {
        endpoint: s.cfg.arm_endpoint.clone(),
        http: s.http.clone(),
    };

    let timer = s.metrics.arm_latency.start_timer();
    let arm_json = arm.get_resource(&token, &resource_uri, api_version).await;
    timer.observe_duration();
    let arm_json = match arm_json {
        Ok(j) => j,
        Err(e) => {
            s.metrics.errors.with_label_values(&["arm"]).inc();
            return Err(e);
        }
    };

    let resource = match crate::adapter::to_azure_resource(&arm_json) {
        Some(r) => r,
        None => {
            s.metrics.errors.with_label_values(&["adapter"]).inc();
            return Err(ShiftLeftError::Arm("malformed ARM payload".into()));
        }
    };

    let findings = s.scanner.scan(&[resource]);
    info!(uri = %resource_uri, count = findings.len(), "scan complete");

    for f in &findings {
        s.metrics
            .findings
            .with_label_values(&[&format!("{:?}", f.severity)])
            .inc();

        if s.cfg.dry_run {
            info!(cwe = %f.cwe_id, title = %f.title, "[dry-run] would PUT assessment");
            continue;
        }

        let id = crate::defender::assessment_id(&resource_uri, &f.cwe_id);
        let url = crate::defender::assessment_url(
            &s.cfg.arm_endpoint,
            &resource_uri,
            &id,
            &s.cfg.assessments_api_version,
        );
        let payload = crate::defender::build_payload(f, &resource_uri);
        match crate::defender::put_assessment(&s.http, &token, &url, &payload).await {
            Ok(()) => {
                s.metrics
                    .assessments_published
                    .with_label_values(&["ok"])
                    .inc();
            }
            Err(e) => {
                s.metrics
                    .assessments_published
                    .with_label_values(&["error"])
                    .inc();
                s.metrics.errors.with_label_values(&["defender"]).inc();
                warn!(url = %url, error = %e, "defender PUT failed");
            }
        }
    }
    Ok(())
}
