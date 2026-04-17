//! Defender for Cloud custom assessment publisher.

use pf_agent::context::Finding;
use pf_types::weakness::Severity;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::ShiftLeftError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssessmentPayload {
    pub properties: AssessmentProperties,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssessmentProperties {
    #[serde(rename = "resourceDetails")]
    pub resource_details: ResourceDetails,
    #[serde(rename = "displayName")]
    pub display_name: String,
    pub status: AssessmentStatus,
    #[serde(rename = "additionalData")]
    pub additional_data: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceDetails {
    pub source: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssessmentStatus {
    pub code: String,
    pub cause: String,
    pub description: String,
}

/// Map severity to Defender assessment code.
/// All real `Severity` variants (Low/Medium/High/Critical) map to "Unhealthy".
pub fn status_code_for(_sev: Severity) -> &'static str {
    "Unhealthy"
}

/// Idempotent UUIDv5 derived from (resource_uri, cwe_id).
pub fn assessment_id(resource_uri: &str, cwe_id: &str) -> Uuid {
    let mut h = Sha256::new();
    h.update(resource_uri.as_bytes());
    h.update(b"|");
    h.update(cwe_id.as_bytes());
    let digest = h.finalize();
    Uuid::new_v5(&Uuid::NAMESPACE_OID, &digest)
}

pub fn build_payload(finding: &Finding, resource_uri: &str) -> AssessmentPayload {
    let mut additional = std::collections::BTreeMap::new();
    additional.insert("cweId".into(), finding.cwe_id.clone());
    additional.insert("severity".into(), format!("{:?}", finding.severity));
    additional.insert("evidence".into(), finding.evidence.clone());
    if let Some(r) = &finding.remediation {
        additional.insert("remediation".into(), r.clone());
    }
    additional.insert("agent".into(), "powderfinger-shift-left".into());

    AssessmentPayload {
        properties: AssessmentProperties {
            resource_details: ResourceDetails {
                source: "Azure".into(),
                id: resource_uri.into(),
            },
            display_name: format!("[Powderfinger] {}", finding.title),
            status: AssessmentStatus {
                code: status_code_for(finding.severity.clone()).into(),
                cause: finding.cwe_id.clone(),
                description: finding.description.clone(),
            },
            additional_data: additional,
        },
    }
}

pub fn assessment_url(
    arm_endpoint: &str,
    resource_uri: &str,
    assessment_id: &Uuid,
    api_version: &str,
) -> String {
    format!(
        "{}{}/providers/Microsoft.Security/assessments/{}?api-version={}",
        arm_endpoint.trim_end_matches('/'),
        resource_uri,
        assessment_id,
        api_version
    )
}

pub async fn put_assessment(
    http: &reqwest::Client,
    bearer: &str,
    url: &str,
    payload: &AssessmentPayload,
) -> Result<(), ShiftLeftError> {
    let resp = http
        .put(url)
        .bearer_auth(bearer)
        .json(payload)
        .send()
        .await
        .map_err(|e| ShiftLeftError::Defender(format!("PUT {url}: {e}")))?;
    if !resp.status().is_success() {
        return Err(ShiftLeftError::Defender(format!(
            "PUT {url} -> {}",
            resp.status()
        )));
    }
    Ok(())
}
