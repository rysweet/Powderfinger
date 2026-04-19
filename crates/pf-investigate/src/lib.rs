//! pf-investigate — Cloud weakness investigation orchestrator.
//!
//! Coordinates multi-agent workflows to investigate Azure tenants for
//! security weaknesses, producing structured findings with CWE mappings
//! and remediation recommendations.

pub mod agent_metrics;
pub mod attack;
pub mod attack_graph;
pub mod bridge;
pub mod chain_detector;
pub mod choke_points;
pub(crate) mod choke_points_graph;
pub mod convergence;
pub mod enrichment;
pub mod fixture_gen;
pub mod metrics;
pub mod orchestrator;
mod orchestrator_samples;
pub mod persistence;
pub mod phases;
pub mod report;
pub mod report_formats;
pub mod report_formats_chains;
pub mod report_formats_html;
pub mod risk_score;
pub mod risk_trend;
pub mod scanner;
pub mod scanner_rules;
pub mod scanner_rules_access;
pub mod scanner_rules_api;
pub mod scanner_rules_auth;
pub mod scanner_rules_cache;
pub mod scanner_rules_compute;
pub mod scanner_rules_config;
pub mod scanner_rules_container;
pub mod scanner_rules_container_ext;
pub mod scanner_rules_cosmos;
pub mod scanner_rules_crypto;
pub mod scanner_rules_data;
pub mod scanner_rules_ext;
pub mod scanner_rules_gap1;
pub mod scanner_rules_gap2;
pub mod scanner_rules_gap3;
pub mod scanner_rules_gap4;
pub mod scanner_rules_gap5;
pub mod scanner_rules_gap6;
pub mod scanner_rules_iam;
pub mod scanner_rules_identity;
pub mod scanner_rules_input;
pub mod scanner_rules_logging;
pub mod scanner_rules_messaging;
pub mod scanner_rules_monitoring;
pub mod scanner_rules_network;
pub mod scanner_rules_resilience;
pub mod scanner_rules_secrets;
pub mod scanner_rules_sql;
pub mod scanner_rules_storage_ext;
pub mod scanner_rules_webapp;

use pf_workflow::WorkflowPattern;
use pf_workflow::bus::MessageBus;
use serde::{Deserialize, Serialize};

/// Configuration for a tenant investigation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvestigationConfig {
    pub tenant_id: String,
    pub subscription_filter: Option<Vec<String>>,
    pub resource_group_filter: Option<Vec<String>>,
    pub pattern: WorkflowPattern,
    pub agents_dir: String,
    pub max_depth: u32,
    /// Optional path to Azure CLI config dir (for multi-tenant scenarios).
    pub azure_config_dir: Option<String>,
    /// Optional message bus for streaming findings.
    #[serde(skip)]
    pub message_bus: Option<MessageBus>,
    /// Opt-in to fabricated demo resources when az CLI is unavailable or
    /// returns no resources. Default `false` — without this, an empty Azure
    /// enumeration produces an empty resource set rather than synthetic
    /// findings about resources that do not exist in the user's tenant.
    #[serde(default)]
    pub demo_mode: bool,
}

impl InvestigationConfig {
    pub fn new(tenant_id: &str) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            subscription_filter: None,
            resource_group_filter: None,
            pattern: WorkflowPattern::Pipeline,
            agents_dir: "agents".into(),
            max_depth: 3,
            azure_config_dir: None,
            message_bus: None,
            demo_mode: false,
        }
    }

    pub fn with_pattern(mut self, pattern: WorkflowPattern) -> Self {
        self.pattern = pattern;
        self
    }
}

/// Summary of an investigation run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvestigationSummary {
    pub tenant_id: String,
    pub pattern: WorkflowPattern,
    pub resources_scanned: usize,
    pub findings_count: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub total_cost_usd: f64,
    pub duration_ms: u64,
    /// Fraction of agentic (non-static) agents that completed successfully (0.0–1.0).
    /// `None` when no agentic agents were invoked.
    #[serde(default)]
    pub agentic_success_rate: Option<f64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_defaults() {
        let cfg = InvestigationConfig::new("tenant-abc");
        assert_eq!(cfg.tenant_id, "tenant-abc");
        assert_eq!(cfg.pattern, WorkflowPattern::Pipeline);
        assert_eq!(cfg.max_depth, 3);
    }

    #[test]
    fn test_config_with_pattern() {
        let cfg = InvestigationConfig::new("t1").with_pattern(WorkflowPattern::Debate);
        assert_eq!(cfg.pattern, WorkflowPattern::Debate);
    }
}
