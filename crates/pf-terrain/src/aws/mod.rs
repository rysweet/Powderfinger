//! AWS provider pilot — CWE → AWS resource terrain mapping.
//!
//! This module is intentionally self-contained: it defines its own resource,
//! misconfig, and rule types so that the AWS path has **no runtime Azure
//! dependency**. The Azure terrain under `crate::rules` remains the default.
//!
//! The submodule `rules_core` supplies 25 CWE rules covering the AWS
//! misconfigurations most commonly seen in cloud security assessments.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub mod rules_core;
pub mod rules_ext;

/// Kinds of AWS resources currently supported by the pilot generator.
///
/// Keep this enum small and focused — each variant must be handled by
/// `pf_terraform::aws_generator`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AwsResourceKind {
    S3Bucket,
    S3BucketPublicAccessBlock,
    S3BucketPolicy,
    IamPolicy,
    IamRole,
    IamUser,
    IamAccessKey,
    RdsInstance,
    Ec2SecurityGroup,
    Ec2Instance,
    CloudTrail,
    CloudWatchLogGroup,
    KmsKey,
    Lambda,
    DynamoDb,
    ElbListener,
    ApiGatewayRestApi,
    SecretsManagerSecret,
    SsmParameter,
    SnsTopic,
    SqsQueue,
}

impl AwsResourceKind {
    /// Terraform resource type string (e.g. `aws_s3_bucket`).
    pub fn terraform_type(&self) -> &'static str {
        use AwsResourceKind::*;
        match self {
            S3Bucket => "aws_s3_bucket",
            S3BucketPublicAccessBlock => "aws_s3_bucket_public_access_block",
            S3BucketPolicy => "aws_s3_bucket_policy",
            IamPolicy => "aws_iam_policy",
            IamRole => "aws_iam_role",
            IamUser => "aws_iam_user",
            IamAccessKey => "aws_iam_access_key",
            RdsInstance => "aws_db_instance",
            Ec2SecurityGroup => "aws_security_group",
            Ec2Instance => "aws_instance",
            CloudTrail => "aws_cloudtrail",
            CloudWatchLogGroup => "aws_cloudwatch_log_group",
            KmsKey => "aws_kms_key",
            Lambda => "aws_lambda_function",
            DynamoDb => "aws_dynamodb_table",
            ElbListener => "aws_lb_listener",
            ApiGatewayRestApi => "aws_api_gateway_rest_api",
            SecretsManagerSecret => "aws_secretsmanager_secret",
            SsmParameter => "aws_ssm_parameter",
            SnsTopic => "aws_sns_topic",
            SqsQueue => "aws_sqs_queue",
        }
    }
}

/// Intentional misconfiguration paired with a secure value for remediation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwsMisconfig {
    pub name: String,
    pub description: String,
    pub setting: String,
    pub vulnerable_value: serde_json::Value,
    pub secure_value: serde_json::Value,
    pub cwe_ids: Vec<String>,
}

/// A single AWS resource in a terrain plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwsResource {
    pub kind: AwsResourceKind,
    pub name: String,
    pub configuration: HashMap<String, serde_json::Value>,
    pub misconfigs: Vec<AwsMisconfig>,
    pub depends_on: Vec<String>,
}

impl AwsResource {
    pub fn new(kind: AwsResourceKind, name: &str) -> Self {
        Self {
            kind,
            name: name.into(),
            configuration: HashMap::new(),
            misconfigs: Vec::new(),
            depends_on: Vec::new(),
        }
    }

    pub fn with_cfg(mut self, key: &str, value: serde_json::Value) -> Self {
        self.configuration.insert(key.into(), value);
        self
    }

    pub fn with_misconfig(mut self, mc: AwsMisconfig) -> Self {
        self.misconfigs.push(mc);
        self
    }

    pub fn with_dependency(mut self, dep: &str) -> Self {
        self.depends_on.push(dep.into());
        self
    }
}

/// A terrain rule mapping a CWE to required AWS resources and misconfigs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwsTerrainRule {
    pub cwe_id: String,
    pub description: String,
    pub resources: Vec<AwsResource>,
    pub misconfig_descriptions: Vec<String>,
}

impl AwsTerrainRule {
    /// Returns a hardened copy where misconfigs use `secure_value`.
    pub fn harden(&self) -> Vec<AwsResource> {
        self.resources
            .iter()
            .map(|r| {
                let mut hardened = r.clone();
                for m in &mut hardened.misconfigs {
                    m.vulnerable_value = m.secure_value.clone();
                }
                hardened
            })
            .collect()
    }
}

/// Lookup rule for a CWE id (`"CWE-22"`, `"CWE-79"`, …).
pub fn rule_for_cwe(cwe_id: &str) -> Option<AwsTerrainRule> {
    rules_core::rule_for_cwe(cwe_id)
}

/// List all CWE ids with an AWS terrain rule.
pub fn supported_cwes() -> Vec<&'static str> {
    rules_core::SUPPORTED_CWES.to_vec()
}

// ---------------------------------------------------------------------------
// Helpers shared by rules_core (pub(crate) so we can keep rule file compact).

pub(crate) fn mc(
    name: &str,
    desc: &str,
    setting: &str,
    vuln: serde_json::Value,
    secure: serde_json::Value,
    cwe: &str,
) -> AwsMisconfig {
    AwsMisconfig {
        name: name.into(),
        description: desc.into(),
        setting: setting.into(),
        vulnerable_value: vuln,
        secure_value: secure,
        cwe_ids: vec![cwe.into()],
    }
}

pub(crate) fn mc_bool(
    name: &str,
    desc: &str,
    setting: &str,
    vuln: bool,
    cwe: &str,
) -> AwsMisconfig {
    mc(
        name,
        desc,
        setting,
        serde_json::Value::Bool(vuln),
        serde_json::Value::Bool(!vuln),
        cwe,
    )
}

pub(crate) fn mc_str(
    name: &str,
    desc: &str,
    setting: &str,
    vuln: &str,
    secure: &str,
    cwe: &str,
) -> AwsMisconfig {
    mc(
        name,
        desc,
        setting,
        serde_json::Value::String(vuln.into()),
        serde_json::Value::String(secure.into()),
        cwe,
    )
}

// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_supported_cwes_count() {
        assert_eq!(supported_cwes().len(), 25);
    }

    #[test]
    fn test_required_cwes_present() {
        let required = [
            "CWE-22", "CWE-79", "CWE-284", "CWE-287", "CWE-306", "CWE-311", "CWE-319", "CWE-522",
            "CWE-532", "CWE-548", "CWE-611", "CWE-732", "CWE-798", "CWE-863", "CWE-922",
        ];
        let supported = supported_cwes();
        for c in &required {
            assert!(supported.contains(c), "missing required CWE: {c}");
        }
    }

    #[test]
    fn test_every_rule_resolves() {
        for cwe in supported_cwes() {
            let rule = rule_for_cwe(cwe).expect(cwe);
            assert!(!rule.resources.is_empty(), "no resources for {cwe}");
            assert_eq!(rule.cwe_id, cwe);
        }
    }

    #[test]
    fn test_unknown_cwe_returns_none() {
        assert!(rule_for_cwe("CWE-99999").is_none());
    }

    #[test]
    fn test_harden_clears_vulnerable_values() {
        let rule = rule_for_cwe("CWE-311").unwrap();
        let hardened = rule.harden();
        for r in &hardened {
            for m in &r.misconfigs {
                assert_eq!(m.vulnerable_value, m.secure_value);
            }
        }
    }

    #[test]
    fn test_terraform_type_strings() {
        assert_eq!(AwsResourceKind::S3Bucket.terraform_type(), "aws_s3_bucket");
        assert_eq!(AwsResourceKind::KmsKey.terraform_type(), "aws_kms_key");
        assert_eq!(
            AwsResourceKind::Lambda.terraform_type(),
            "aws_lambda_function"
        );
    }
}
