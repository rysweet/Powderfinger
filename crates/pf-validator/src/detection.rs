//! Detection validation loop — verify security tools caught deployed weaknesses.
//!
//! Queries for security alerts after deployment, correlates them to deployed CWEs,
//! and produces a detection coverage score with gap analysis.

use serde::{Deserialize, Serialize};
use thiserror::Error;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Error, Debug, Clone, Serialize, Deserialize)]
pub enum DetectionError {
    #[error("no deployed weaknesses to validate")]
    NoWeaknesses,
    #[error("detection query failed: {0}")]
    QueryFailed(String),
    #[error("correlation failed: {0}")]
    CorrelationFailed(String),
    #[error("timeout after {0} seconds waiting for detections")]
    Timeout(u64),
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// Configuration for the detection validation loop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionConfig {
    /// Seconds to wait between polling cycles (default: 300).
    pub wait_interval_secs: u64,
    /// Maximum number of polling retries before giving up.
    pub max_retries: u32,
    /// Azure tenant ID for Graph Security API calls.
    pub tenant_id: String,
    /// Azure subscription ID scoping the deployed resources.
    pub subscription_id: String,
    /// When true, use simulated alerts instead of live API calls.
    pub simulated: bool,
}

impl Default for DetectionConfig {
    fn default() -> Self {
        Self {
            wait_interval_secs: 300,
            max_retries: 3,
            tenant_id: String::new(),
            subscription_id: String::new(),
            simulated: true,
        }
    }
}

// ---------------------------------------------------------------------------
// Domain types
// ---------------------------------------------------------------------------

/// A weakness that has been deployed and is awaiting detection validation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployedWeakness {
    pub cwe_id: String,
    pub resource_id: String,
    pub weakness_name: String,
    pub description: String,
}

/// Source that produced the detection alert.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DetectionSource {
    MicrosoftDefender,
    MicrosoftSentinel,
    DefenderForCloud,
    Custom(String),
}

/// Result of detection validation for a single deployed weakness.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionResult {
    pub cwe_id: String,
    pub resource_id: String,
    pub detected: bool,
    pub alert_ids: Vec<String>,
    pub detection_source: Option<DetectionSource>,
    /// Seconds between deployment and first detection alert.
    pub latency_secs: Option<u64>,
}

/// A CWE that was NOT detected — produced by gap analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionGap {
    pub cwe_id: String,
    pub description: String,
    pub recommendation: String,
}

/// Aggregate report across all deployed weaknesses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionReport {
    pub total_deployed: usize,
    pub total_detected: usize,
    pub coverage_pct: f64,
    pub results: Vec<DetectionResult>,
    pub gaps: Vec<DetectionGap>,
}

impl DetectionReport {
    /// Build a report from individual results.
    pub fn from_results(results: Vec<DetectionResult>) -> Self {
        let total_deployed = results.len();
        let total_detected = results.iter().filter(|r| r.detected).count();
        let coverage_pct = if total_deployed == 0 {
            0.0
        } else {
            (total_detected as f64 / total_deployed as f64) * 100.0
        };
        let gaps = results
            .iter()
            .filter(|r| !r.detected)
            .map(|r| DetectionGap {
                cwe_id: r.cwe_id.clone(),
                description: format!("{} was not detected by any security tool", r.cwe_id),
                recommendation: format!(
                    "Verify that detection rules exist for {} on resource {}",
                    r.cwe_id, r.resource_id
                ),
            })
            .collect();

        Self {
            total_deployed,
            total_detected,
            coverage_pct,
            results,
            gaps,
        }
    }

    /// Percentage of CWEs that were detected (0.0–100.0).
    pub fn coverage_score(&self) -> f64 {
        self.coverage_pct
    }

    /// CWEs that were NOT detected.
    pub fn gap_analysis(&self) -> &[DetectionGap] {
        &self.gaps
    }
}

// ---------------------------------------------------------------------------
// Simulated alert data (for testing / demo)
// ---------------------------------------------------------------------------

/// A simulated security alert returned from the mock provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SecurityAlert {
    alert_id: String,
    resource_id: String,
    category: String,
    source: DetectionSource,
    latency_secs: u64,
}

/// Generate simulated alerts: every other CWE gets a detection.
fn simulated_alerts(deployed: &[DeployedWeakness]) -> Vec<SecurityAlert> {
    deployed
        .iter()
        .enumerate()
        .filter(|(i, _)| i % 2 == 0)
        .map(|(i, w)| SecurityAlert {
            alert_id: format!("alert-{i}"),
            resource_id: w.resource_id.clone(),
            category: w.cwe_id.clone(),
            source: DetectionSource::MicrosoftDefender,
            latency_secs: 120 + (i as u64 * 30),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Validator
// ---------------------------------------------------------------------------

/// Orchestrates the detection validation loop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionValidator {
    config: DetectionConfig,
}

impl DetectionValidator {
    pub fn new(config: DetectionConfig) -> Self {
        Self { config }
    }

    /// Validate whether security tools detected the deployed weaknesses.
    ///
    /// In simulated mode this uses locally-generated mock alerts.
    /// In live mode (future) this would call the Microsoft Graph Security API:
    /// `GET https://graph.microsoft.com/v1.0/security/alerts_v2`
    pub async fn validate_detections(
        &self,
        deployed: &[DeployedWeakness],
    ) -> Result<DetectionReport, DetectionError> {
        if deployed.is_empty() {
            return Err(DetectionError::NoWeaknesses);
        }

        let alerts = if self.config.simulated {
            tracing::info!(
                count = deployed.len(),
                "running simulated detection validation"
            );
            simulated_alerts(deployed)
        } else {
            tracing::info!(
                tenant = %self.config.tenant_id,
                subscription = %self.config.subscription_id,
                "live detection validation not yet implemented — falling back to empty"
            );
            // Future: call Graph Security API with retries / polling
            Vec::new()
        };

        let results = self.correlate(deployed, &alerts);
        Ok(DetectionReport::from_results(results))
    }

    /// Match alerts to deployed weaknesses by resource ID and CWE category.
    fn correlate(
        &self,
        deployed: &[DeployedWeakness],
        alerts: &[SecurityAlert],
    ) -> Vec<DetectionResult> {
        deployed
            .iter()
            .map(|w| {
                let matching: Vec<&SecurityAlert> = alerts
                    .iter()
                    .filter(|a| a.resource_id == w.resource_id && a.category == w.cwe_id)
                    .collect();

                let detected = !matching.is_empty();
                let alert_ids = matching.iter().map(|a| a.alert_id.clone()).collect();
                let detection_source = matching.first().map(|a| a.source.clone());
                let latency_secs = matching.first().map(|a| a.latency_secs);

                DetectionResult {
                    cwe_id: w.cwe_id.clone(),
                    resource_id: w.resource_id.clone(),
                    detected,
                    alert_ids,
                    detection_source,
                    latency_secs,
                }
            })
            .collect()
    }
}

#[cfg(test)]
#[path = "detection_tests.rs"]
mod tests;
