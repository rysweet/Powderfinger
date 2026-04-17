//! Thin wrapper over `pf_shift_left::run_server` for the CLI.

use anyhow::{Context, Result};
use std::net::SocketAddr;

pub async fn run(
    bind: SocketAddr,
    subscription: String,
    arm_endpoint: String,
    assessments_api_version: String,
    dry_run: bool,
) -> Result<()> {
    let mut cfg = pf_shift_left::Config::defaults_for(bind, subscription);
    cfg.arm_endpoint = arm_endpoint;
    cfg.assessments_api_version = assessments_api_version;
    cfg.dry_run = dry_run;
    pf_shift_left::run_server(cfg)
        .await
        .context("pf-shift-left server exited with error")
}
