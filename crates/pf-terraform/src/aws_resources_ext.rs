//! AWS resource HCL emitters — messaging and misc services.
use pf_terrain::aws::AwsResource;

use super::{annotate, cfg_str, misconfig_str, tf_label};
use crate::hcl::HclBlock;

pub(super) fn api_gateway(r: &AwsResource) -> Vec<HclBlock> {
    let b = HclBlock::resource("aws_api_gateway_rest_api", &tf_label(&r.name))
        .attr_str("name", &format!("pf-{}", r.name))
        .attr_str("description", "Powderfinger pilot API");
    vec![annotate(b, r)]
}

pub(super) fn secrets_manager(r: &AwsResource) -> Vec<HclBlock> {
    let kms = misconfig_str(r, "kms_key_id")
        .unwrap_or("alias/aws/secretsmanager")
        .to_string();
    let b = HclBlock::resource("aws_secretsmanager_secret", &tf_label(&r.name))
        .attr_str("name", &format!("pf-{}", r.name))
        .attr_str("kms_key_id", &kms)
        .attr_int("recovery_window_in_days", 0);
    vec![annotate(b, r)]
}

pub(super) fn ssm_parameter(r: &AwsResource) -> Vec<HclBlock> {
    let ptype = misconfig_str(r, "type").unwrap_or("String").to_string();
    let b = HclBlock::resource("aws_ssm_parameter", &tf_label(&r.name))
        .attr_str("name", &format!("/pf/{}", r.name))
        .attr_str("type", &ptype)
        .attr_str("value", &cfg_str(r, "value", "placeholder"));
    vec![annotate(b, r)]
}

pub(super) fn sns_topic(r: &AwsResource) -> Vec<HclBlock> {
    let b = HclBlock::resource("aws_sns_topic", &tf_label(&r.name))
        .attr_str("name", &format!("pf-{}", r.name));
    vec![annotate(b, r)]
}

pub(super) fn sqs_queue(r: &AwsResource) -> Vec<HclBlock> {
    let max_size = misconfig_str(r, "max_message_size")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(262144);
    let b = HclBlock::resource("aws_sqs_queue", &tf_label(&r.name))
        .attr_str("name", &format!("pf-{}", r.name))
        .attr_int("max_message_size", max_size);
    vec![annotate(b, r)]
}
