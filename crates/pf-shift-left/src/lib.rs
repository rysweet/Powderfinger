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
            http: reqwest::Client::new(),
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
