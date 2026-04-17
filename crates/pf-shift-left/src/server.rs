//! axum router. Handler bodies are stubs in the TDD test step.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::json;

use crate::AppState;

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
        if let Ok(val) = origin.to_str() {
            resp.headers_mut()
                .insert("WebHook-Allowed-Origin", val.parse().unwrap());
        }
        return resp;
    }
    StatusCode::OK.into_response()
}

pub async fn events_post(
    State(_s): State<AppState>,
    body: axum::body::Bytes,
) -> Response {
    // Minimal stub: parse and respond with validationResponse if validation,
    // otherwise return 200 with accepted=N. Full implementation lands later.
    let parsed = match crate::eventgrid::parse_events(&body) {
        Ok(p) => p,
        Err(_) => return (StatusCode::BAD_REQUEST, "bad request").into_response(),
    };
    if let Some(v) = parsed
        .iter()
        .find(|e| e.event_type == crate::eventgrid::VALIDATION_EVENT_TYPE)
    {
        if let Some(code) = v.validation_code() {
            return (StatusCode::OK, Json(json!({"validationResponse": code})))
                .into_response();
        }
    }
    (StatusCode::OK, Json(json!({"accepted": parsed.len()}))).into_response()
}
