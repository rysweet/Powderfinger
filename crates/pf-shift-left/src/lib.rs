//! pf-shift-left — Deploy-time shift-left webhook for Azure Event Grid.
//!
//! Stub module surface; implementation lands in subsequent TDD steps.

pub mod adapter;
pub mod arm;
pub mod auth;
pub mod defender;
pub mod error;
pub mod eventgrid;
pub mod metrics;
pub mod server;

pub use error::ShiftLeftError;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// Default timeout for outbound HTTP calls (ARM, Defender) made by the
/// shift-left server. Bounds tail latency so a hung Azure endpoint cannot
/// stall request handlers indefinitely.
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

fn build_default_http_client() -> reqwest::Client {
    // The fixed-timeout configuration above cannot fail at runtime; a panic
    // here surfaces a build-environment bug instead of silently degrading to
    // an unbounded `Client::new()` that would defeat DEFAULT_HTTP_TIMEOUT.
    reqwest::Client::builder()
        .timeout(DEFAULT_HTTP_TIMEOUT)
        .connect_timeout(DEFAULT_HTTP_CONNECT_TIMEOUT)
        .build()
        .expect("reqwest client builder with fixed timeouts must succeed")
}

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub bind: SocketAddr,
    pub subscription_id: String,
    pub arm_endpoint: String,
    pub assessments_api_version: String,
    #[serde(default)]
    pub dry_run: bool,
}

impl Config {
    pub fn defaults_for(bind: SocketAddr, subscription_id: impl Into<String>) -> Self {
        Self {
            bind,
            subscription_id: subscription_id.into(),
            arm_endpoint: "https://management.azure.com".into(),
            assessments_api_version: "2021-06-01".into(),
            dry_run: false,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub http: reqwest::Client,
    pub token: Arc<auth::TokenProvider>,
    pub scanner: Arc<pf_investigate::scanner::StaticScanner>,
    pub metrics: Arc<metrics::Metrics>,
}

impl AppState {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg: Arc::new(cfg),
            http: build_default_http_client(),
            token: Arc::new(auth::TokenProvider::new()),
            scanner: Arc::new(pf_investigate::scanner::StaticScanner::new()),
            metrics: Arc::new(metrics::Metrics::new()),
        }
    }
}

pub fn build_router(state: AppState) -> axum::Router {
    server::router(state)
}

pub async fn run_server(cfg: Config) -> Result<(), ShiftLeftError> {
    let bind = cfg.bind;
    let state = AppState::new(cfg);
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, "pf-shift-left server listening");
    axum::serve(listener, app)
        .await
        .map_err(|e| ShiftLeftError::Auth(format!("serve: {e}")))?;
    Ok(())
}
