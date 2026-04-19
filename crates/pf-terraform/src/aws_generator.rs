//! AWS provider Terraform HCL generator.
//!
//! Produces valid AWS provider 5.x configurations from an `AwsTerrainRule`.
//! The actual per-resource HCL emission lives in [`crate::aws_resources`].

use pf_terrain::aws::{AwsResourceKind, AwsTerrainRule};
use pf_types::terraform::TerraformTemplate;
use serde::{Deserialize, Serialize};

use crate::aws_resources as emit;
use crate::hcl::{self, HclBlock, HclValue};

/// Generates AWS Terraform HCL from `AwsTerrainRule` values.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwsTerraformGenerator {
    aws_version: String,
    region: String,
}

impl AwsTerraformGenerator {
    pub fn new() -> Self {
        Self {
            aws_version: "~> 5.0".into(),
            region: "us-east-1".into(),
        }
    }

    pub fn with_version(mut self, version: &str) -> Self {
        self.aws_version = version.into();
        self
    }

    pub fn with_region(mut self, region: &str) -> Self {
        self.region = region.into();
        self
    }

    /// Generate a full Terraform bundle for a single rule.
    pub fn generate(&self, rule: &AwsTerrainRule) -> TerraformTemplate {
        let mut blocks = self.preamble_for(rule);
        for r in &rule.resources {
            blocks.extend(emit::resource_to_hcl(r));
        }
        let main_tf = hcl::render_blocks(&blocks);
        let providers_tf = self.providers_tf();
        let variables_tf = self.variables_tf(rule);
        let outputs_tf = self.outputs_tf(rule);
        TerraformTemplate::new(main_tf)
            .with_providers(providers_tf)
            .with_variables(variables_tf)
            .with_outputs(outputs_tf)
    }

    /// `terraform { required_providers { aws = ... } }` + `provider "aws"` blocks.
    pub fn providers_tf(&self) -> String {
        let rp = HclBlock::terraform().block(HclBlock::nested("required_providers").attr(
            "aws",
            HclValue::Map(vec![
                ("source".into(), HclValue::String("hashicorp/aws".into())),
                ("version".into(), HclValue::String(self.aws_version.clone())),
            ]),
        ));
        // skip_* flags make `terraform init -backend=false && terraform validate`
        // succeed without AWS credentials present.
        let provider = HclBlock::provider("aws")
            .attr_ref("region", "var.region")
            .attr_bool("skip_credentials_validation", true)
            .attr_bool("skip_requesting_account_id", true)
            .attr_bool("skip_metadata_api_check", true);
        hcl::render_blocks(&[rp, provider])
    }

    fn variables_tf(&self, rule: &AwsTerrainRule) -> String {
        let mut blocks = vec![
            HclBlock::variable("region")
                .attr_ref("type", "string")
                .attr_str("default", &self.region)
                .attr_str("description", "AWS region for resources"),
            HclBlock::variable("weakness_id")
                .attr_ref("type", "string")
                .attr_str("default", &rule.cwe_id)
                .attr_str("description", "CWE identifier"),
        ];
        if rule
            .resources
            .iter()
            .any(|r| r.kind == AwsResourceKind::RdsInstance)
        {
            blocks.push(
                HclBlock::variable("rds_password")
                    .attr_ref("type", "string")
                    .attr_bool("sensitive", true)
                    .attr_str("description", "RDS administrator password"),
            );
        }
        hcl::render_blocks(&blocks)
    }

    fn outputs_tf(&self, rule: &AwsTerrainRule) -> String {
        let mut blocks = Vec::new();
        for r in &rule.resources {
            if let AwsResourceKind::S3Bucket = r.kind {
                blocks.push(
                    HclBlock::output(&format!("{}_bucket", r.name))
                        .attr_ref("value", &format!("aws_s3_bucket.{}.bucket", r.name)),
                );
            }
        }
        hcl::render_blocks(&blocks)
    }

    /// Emit shared supporting resources (naming suffix, IAM role for Lambda,
    /// load balancer + target group for ELB listeners, etc.) when required.
    fn preamble_for(&self, rule: &AwsTerrainRule) -> Vec<HclBlock> {
        let mut out = Vec::new();
        let has = |k: AwsResourceKind| rule.resources.iter().any(|r| r.kind == k);

        if has(AwsResourceKind::S3Bucket) {
            out.push(
                HclBlock::resource("random_string", "suffix")
                    .attr_int("length", 6)
                    .attr_bool("special", false)
                    .attr_bool("upper", false),
            );
        }
        if has(AwsResourceKind::Lambda) {
            out.extend(emit::lambda_support());
        }
        if has(AwsResourceKind::ElbListener) {
            out.extend(emit::elb_support());
        }
        if has(AwsResourceKind::CloudTrail) {
            out.extend(emit::cloudtrail_support());
        }
        out
    }
}

impl Default for AwsTerraformGenerator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_terrain::aws::{rule_for_cwe, supported_cwes};

    #[test]
    fn providers_block_is_aws_5x() {
        let p = AwsTerraformGenerator::new().providers_tf();
        assert!(p.contains("hashicorp/aws"));
        assert!(p.contains("~> 5.0"));
        assert!(p.contains("provider \"aws\""));
    }

    #[test]
    fn every_supported_cwe_generates_balanced_hcl() {
        let g = AwsTerraformGenerator::new();
        for cwe in supported_cwes() {
            let rule = rule_for_cwe(cwe).unwrap();
            let tpl = g.generate(&rule);
            assert!(!tpl.main_tf.is_empty(), "{cwe}");
            assert_eq!(
                tpl.main_tf.matches('{').count(),
                tpl.main_tf.matches('}').count(),
                "{cwe} unbalanced braces"
            );
            assert!(tpl.providers_tf.contains("hashicorp/aws"));
        }
    }

    #[test]
    fn custom_region_propagates() {
        let g = AwsTerraformGenerator::new().with_region("eu-west-1");
        let tpl = g.generate(&rule_for_cwe("CWE-311").unwrap());
        assert!(tpl.variables_tf.contains("eu-west-1"));
    }
}
