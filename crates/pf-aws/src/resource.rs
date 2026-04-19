//! AWS resource representation for scanner input.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// An AWS resource to scan for misconfigurations.
///
/// Cloud-agnostic scanner input — callers populate this from AWS APIs,
/// CloudFormation exports, or synthetic test fixtures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwsResource {
    /// ARN or unique identifier (e.g. `arn:aws:s3:::my-bucket`).
    pub resource_id: String,
    /// AWS resource type (e.g. `aws_s3_bucket`, `aws_iam_policy`).
    pub resource_type: String,
    /// Human-readable name.
    pub name: String,
    /// AWS region (e.g. `us-east-1`).
    pub region: String,
    /// AWS account ID.
    pub account_id: String,
    /// Flattened configuration properties for rule matching.
    pub properties: HashMap<String, serde_json::Value>,
}

/// A weakness finding produced by the AWS scanner.
///
/// Reuses the same shape as `pf-agent::context::Finding` so callers can
/// merge AWS and Azure findings into a single report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub cwe_id: String,
    pub title: String,
    pub description: String,
    pub severity: pf_types::weakness::Severity,
    pub resource_id: String,
    pub resource_type: String,
    pub evidence: String,
    pub remediation: Option<String>,
    pub confidence: f64,
    pub agent_name: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_roundtrip_json() {
        let r = AwsResource {
            resource_id: "arn:aws:s3:::test".into(),
            resource_type: "aws_s3_bucket".into(),
            name: "test".into(),
            region: "us-east-1".into(),
            account_id: "123456789012".into(),
            properties: HashMap::new(),
        };
        let json = serde_json::to_string(&r).unwrap();
        let r2: AwsResource = serde_json::from_str(&json).unwrap();
        assert_eq!(r.resource_id, r2.resource_id);
    }

    #[test]
    fn finding_roundtrip_json() {
        let f = Finding {
            id: "f-1".into(),
            cwe_id: "CWE-284".into(),
            title: "test".into(),
            description: "desc".into(),
            severity: pf_types::weakness::Severity::High,
            resource_id: "arn:aws:s3:::x".into(),
            resource_type: "aws_s3_bucket".into(),
            evidence: "evidence".into(),
            remediation: None,
            confidence: 0.9,
            agent_name: "aws-scanner".into(),
        };
        let json = serde_json::to_string(&f).unwrap();
        let f2: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(f.cwe_id, f2.cwe_id);
    }
}
