//! Per-resource HCL emitters for the AWS provider pilot.
//!
//! Each function takes an `AwsResource` (or is a preamble helper) and returns
//! one or more `HclBlock`s. Misconfig values are surfaced verbatim so that
//! the rendered HCL is actually insecure — matching the intent of the rule.
use pf_terrain::aws::{AwsResource, AwsResourceKind};
use serde_json::Value as JsonValue;

use crate::hcl::{self, HclBlock, HclValue};

pub(crate) fn resource_to_hcl(r: &AwsResource) -> Vec<HclBlock> {
    match r.kind {
        AwsResourceKind::S3Bucket => s3_bucket(r),
        AwsResourceKind::S3BucketPublicAccessBlock => s3_pab(r),
        AwsResourceKind::S3BucketPolicy => s3_policy(r),
        AwsResourceKind::IamPolicy => iam_policy(r),
        AwsResourceKind::IamRole => iam_role(r),
        AwsResourceKind::IamUser => iam_user(r),
        AwsResourceKind::IamAccessKey => iam_access_key(r),
        AwsResourceKind::RdsInstance => rds_instance(r),
        AwsResourceKind::Ec2SecurityGroup => ec2_sg(r),
        AwsResourceKind::Ec2Instance => ec2_instance(r),
        AwsResourceKind::CloudTrail => cloudtrail(r),
        AwsResourceKind::CloudWatchLogGroup => log_group(r),
        AwsResourceKind::KmsKey => kms_key(r),
        AwsResourceKind::Lambda => lambda(r),
        AwsResourceKind::DynamoDb => dynamodb(r),
        AwsResourceKind::ElbListener => elb_listener(r),
        AwsResourceKind::ApiGatewayRestApi => api_gateway(r),
        AwsResourceKind::SecretsManagerSecret => secrets_manager(r),
        AwsResourceKind::SsmParameter => ssm_parameter(r),
        AwsResourceKind::SnsTopic => sns_topic(r),
        AwsResourceKind::SqsQueue => sqs_queue(r),
    }
}

// --------- preamble helpers ---------

pub(crate) fn lambda_support() -> Vec<HclBlock> {
    let assume = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}"#;
    vec![
        HclBlock::resource("aws_iam_role", "lambda_exec")
            .attr_str("name", "pf-lambda-exec")
            .attr_str("assume_role_policy", assume),
        // Deterministic placeholder zip so `terraform validate` passes.
        HclBlock::data("archive_file", "lambda_zip")
            .attr_str("type", "zip")
            .attr_str(
                "source_content",
                "exports.handler = async () => ({ok:true});",
            )
            .attr_str("source_content_filename", "index.js")
            .attr_str("output_path", "lambda.zip"),
    ]
}

pub(crate) fn elb_support() -> Vec<HclBlock> {
    vec![
        HclBlock::resource("aws_vpc", "app").attr_str("cidr_block", "10.0.0.0/16"),
        HclBlock::resource("aws_subnet", "a")
            .attr_ref("vpc_id", "aws_vpc.app.id")
            .attr_str("cidr_block", "10.0.1.0/24")
            .attr_str("availability_zone", "us-east-1a"),
        HclBlock::resource("aws_subnet", "b")
            .attr_ref("vpc_id", "aws_vpc.app.id")
            .attr_str("cidr_block", "10.0.2.0/24")
            .attr_str("availability_zone", "us-east-1b"),
        HclBlock::resource("aws_lb", "app")
            .attr_str("name", "pf-lb")
            .attr_str("load_balancer_type", "application")
            .attr(
                "subnets",
                HclValue::List(vec![
                    HclValue::Reference("aws_subnet.a.id".into()),
                    HclValue::Reference("aws_subnet.b.id".into()),
                ]),
            ),
    ]
}

pub(crate) fn cloudtrail_support() -> Vec<HclBlock> {
    vec![
        HclBlock::resource("aws_s3_bucket", "trail")
            .attr_interpolated("bucket", "pf-trail-${random_string.suffix.result}")
            .attr_bool("force_destroy", true),
    ]
}

// --------- common helpers ---------

fn tf_label(name: &str) -> String {
    hcl::sanitize_hcl_label(name)
}

fn cfg_str(r: &AwsResource, key: &str, default: &str) -> String {
    r.configuration
        .get(key)
        .and_then(|v| v.as_str())
        .unwrap_or(default)
        .to_string()
}

fn cfg_bool(r: &AwsResource, key: &str, default: bool) -> bool {
    r.configuration
        .get(key)
        .and_then(|v| v.as_bool())
        .unwrap_or(default)
}

fn misconfig_str<'a>(r: &'a AwsResource, setting: &str) -> Option<&'a str> {
    r.misconfigs
        .iter()
        .find(|m| m.setting == setting)
        .and_then(|m| m.vulnerable_value.as_str())
}

fn misconfig_bool(r: &AwsResource, setting: &str) -> Option<bool> {
    r.misconfigs
        .iter()
        .find(|m| m.setting == setting)
        .and_then(|m| m.vulnerable_value.as_bool())
}

fn annotate(mut block: HclBlock, r: &AwsResource) -> HclBlock {
    for m in &r.misconfigs {
        block = block.comment(&format!(
            "INTENTIONAL MISCONFIG: {} ({})",
            m.name, m.description
        ));
    }
    block
}

fn bucket_ref_id(r: &AwsResource) -> String {
    let b = cfg_str(r, "bucket_ref", "b");
    format!("aws_s3_bucket.{b}.id")
}

// --------- emitters ---------

fn s3_bucket(r: &AwsResource) -> Vec<HclBlock> {
    let b = HclBlock::resource("aws_s3_bucket", &tf_label(&r.name))
        .attr_interpolated(
            "bucket",
            &format!("pf-{}-${{random_string.suffix.result}}", r.name),
        )
        .attr_bool("force_destroy", cfg_bool(r, "force_destroy", true));
    vec![annotate(b, r)]
}

fn s3_pab(r: &AwsResource) -> Vec<HclBlock> {
    let bucket = bucket_ref_id(r);
    let vuln = |setting: &str, dflt: bool| misconfig_bool(r, setting).unwrap_or(dflt);
    let block = HclBlock::resource("aws_s3_bucket_public_access_block", &tf_label(&r.name))
        .attr_ref("bucket", &bucket)
        .attr_bool("block_public_acls", vuln("block_public_acls", true))
        .attr_bool("block_public_policy", vuln("block_public_policy", true))
        .attr_bool("ignore_public_acls", vuln("ignore_public_acls", true))
        .attr_bool(
            "restrict_public_buckets",
            vuln("restrict_public_buckets", true),
        );
    vec![annotate(block, r)]
}

fn s3_policy(r: &AwsResource) -> Vec<HclBlock> {
    let bucket = bucket_ref_id(r);
    let doc = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}]}"#;
    let b = HclBlock::resource("aws_s3_bucket_policy", &tf_label(&r.name))
        .attr_ref("bucket", &bucket)
        .attr_str("policy", doc);
    vec![annotate(b, r)]
}

fn iam_policy(r: &AwsResource) -> Vec<HclBlock> {
    let doc =
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#;
    let b = HclBlock::resource("aws_iam_policy", &tf_label(&r.name))
        .attr_str("name", &format!("pf-{}", r.name))
        .attr_str("policy", doc);
    vec![annotate(b, r)]
}

fn iam_role(r: &AwsResource) -> Vec<HclBlock> {
    let assume = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}"#;
    let admin = misconfig_str(r, "managed_policy_arns")
        .unwrap_or("arn:aws:iam::aws:policy/AdministratorAccess")
        .to_string();
    let b = HclBlock::resource("aws_iam_role", &tf_label(&r.name))
        .attr_str("name", &format!("pf-{}", r.name))
        .attr_str("assume_role_policy", assume)
        .attr_str_list("managed_policy_arns", &[admin.as_str()]);
    vec![annotate(b, r)]
}

fn iam_user(r: &AwsResource) -> Vec<HclBlock> {
    let b = HclBlock::resource("aws_iam_user", &tf_label(&r.name))
        .attr_str("name", &format!("pf-{}", r.name));
    vec![annotate(b, r)]
}

fn iam_access_key(r: &AwsResource) -> Vec<HclBlock> {
    let b = HclBlock::resource("aws_iam_access_key", &tf_label(&r.name))
        .attr_ref("user", &cfg_str(r, "user", "aws_iam_user.u.name"));
    vec![annotate(b, r)]
}

fn rds_instance(r: &AwsResource) -> Vec<HclBlock> {
    let encrypted = misconfig_bool(r, "storage_encrypted").unwrap_or(false);
    let ident = format!("pf-{}", r.name).replace('_', "-");
    let b = HclBlock::resource("aws_db_instance", &tf_label(&r.name))
        .attr_str("identifier", &ident)
        .attr_str("engine", &cfg_str(r, "engine", "postgres"))
        .attr_str("instance_class", "db.t3.micro")
        .attr_int("allocated_storage", 20)
        .attr_str("username", "admin")
        .attr_ref("password", "var.rds_password")
        .attr_bool("skip_final_snapshot", true)
        .attr_bool("storage_encrypted", encrypted)
        .attr_bool("publicly_accessible", false);
    vec![annotate(b, r)]
}

fn ec2_sg(r: &AwsResource) -> Vec<HclBlock> {
    let cidr = misconfig_str(r, "ingress[0].cidr_blocks[0]")
        .unwrap_or("0.0.0.0/0")
        .to_string();
    let ingress = HclBlock::nested("ingress")
        .attr_int("from_port", 22)
        .attr_int("to_port", 22)
        .attr_str("protocol", "tcp")
        .attr_str_list("cidr_blocks", &[cidr.as_str()]);
    let b = HclBlock::resource("aws_security_group", &tf_label(&r.name))
        .attr_str("name", &format!("pf-{}", r.name))
        .attr_str("description", "Powderfinger pilot security group")
        .block(ingress);
    vec![annotate(b, r)]
}

fn ec2_instance(r: &AwsResource) -> Vec<HclBlock> {
    let b = HclBlock::resource("aws_instance", &tf_label(&r.name))
        .attr_str("ami", "ami-0c02fb55956c7d316")
        .attr_str("instance_type", "t3.micro");
    vec![annotate(b, r)]
}

fn cloudtrail(r: &AwsResource) -> Vec<HclBlock> {
    let b = HclBlock::resource("aws_cloudtrail", &tf_label(&r.name))
        .attr_str("name", &format!("pf-{}", r.name))
        .attr_ref("s3_bucket_name", "aws_s3_bucket.trail.bucket")
        .attr_bool("include_global_service_events", true);
    vec![annotate(b, r)]
}

fn log_group(r: &AwsResource) -> Vec<HclBlock> {
    let kms = misconfig_str(r, "kms_key_id").unwrap_or("");
    let mut b = HclBlock::resource("aws_cloudwatch_log_group", &tf_label(&r.name))
        .attr_str("name", &format!("/pf/{}", r.name))
        .attr_int("retention_in_days", 7);
    if !kms.is_empty() {
        b = b.attr_str("kms_key_id", kms);
    }
    vec![annotate(b, r)]
}

fn kms_key(r: &AwsResource) -> Vec<HclBlock> {
    let rotation = misconfig_bool(r, "enable_key_rotation").unwrap_or(false);
    let b = HclBlock::resource("aws_kms_key", &tf_label(&r.name))
        .attr_str("description", &format!("pf-{}", r.name))
        .attr_bool("enable_key_rotation", rotation)
        .attr_int("deletion_window_in_days", 7);
    vec![annotate(b, r)]
}

fn lambda(r: &AwsResource) -> Vec<HclBlock> {
    let runtime = cfg_str(r, "runtime", "python3.11");
    let handler = cfg_str(r, "handler", "index.handler");
    let env = env_vars_from_misconfigs(r);
    let mut b = HclBlock::resource("aws_lambda_function", &tf_label(&r.name))
        .attr_str("function_name", &format!("pf-{}", r.name))
        .attr_ref("role", "aws_iam_role.lambda_exec.arn")
        .attr_str("runtime", &runtime)
        .attr_str("handler", &handler)
        .attr_ref("filename", "data.archive_file.lambda_zip.output_path")
        .attr_ref(
            "source_code_hash",
            "data.archive_file.lambda_zip.output_base64sha256",
        );
    if !env.is_empty() {
        b = b.block(HclBlock::nested("environment").attr("variables", HclValue::Map(env)));
    }
    if let Some(cc) = reserved_concurrency(r) {
        b = b.attr_int("reserved_concurrent_executions", cc);
    }
    vec![annotate(b, r)]
}

fn env_vars_from_misconfigs(r: &AwsResource) -> Vec<(String, HclValue)> {
    r.misconfigs
        .iter()
        .filter_map(|m| {
            let suffix = m.setting.strip_prefix("environment.variables.")?;
            let val = match &m.vulnerable_value {
                JsonValue::Bool(b) => HclValue::String(b.to_string()),
                JsonValue::String(s) => HclValue::String(s.clone()),
                other => HclValue::String(other.to_string()),
            };
            Some((suffix.to_string(), val))
        })
        .collect()
}

fn reserved_concurrency(r: &AwsResource) -> Option<i64> {
    r.misconfigs
        .iter()
        .find(|m| m.setting == "reserved_concurrent_executions")
        .and_then(|m| {
            m.vulnerable_value
                .as_str()
                .and_then(|s| s.parse().ok())
                .or_else(|| m.vulnerable_value.as_i64())
        })
}

fn dynamodb(r: &AwsResource) -> Vec<HclBlock> {
    let sse = misconfig_bool(r, "server_side_encryption.enabled").unwrap_or(false);
    let hash = cfg_str(r, "hash_key", "id");
    let b = HclBlock::resource("aws_dynamodb_table", &tf_label(&r.name))
        .attr_str("name", &format!("pf-{}", r.name))
        .attr_str("billing_mode", "PAY_PER_REQUEST")
        .attr_str("hash_key", &hash)
        .block(
            HclBlock::nested("attribute")
                .attr_str("name", &hash)
                .attr_str("type", "S"),
        )
        .block(HclBlock::nested("server_side_encryption").attr_bool("enabled", sse));
    vec![annotate(b, r)]
}

fn elb_listener(r: &AwsResource) -> Vec<HclBlock> {
    let protocol = misconfig_str(r, "protocol").unwrap_or("HTTP").to_string();
    let b = HclBlock::resource("aws_lb_listener", &tf_label(&r.name))
        .attr_ref("load_balancer_arn", "aws_lb.app.arn")
        .attr_int("port", 80)
        .attr_str("protocol", &protocol)
        .block(
            HclBlock::nested("default_action")
                .attr_str("type", "fixed-response")
                .block(
                    HclBlock::nested("fixed_response")
                        .attr_str("content_type", "text/plain")
                        .attr_str("status_code", "200"),
                ),
        );
    vec![annotate(b, r)]
}

fn api_gateway(r: &AwsResource) -> Vec<HclBlock> {
    let b = HclBlock::resource("aws_api_gateway_rest_api", &tf_label(&r.name))
        .attr_str("name", &format!("pf-{}", r.name))
        .attr_str("description", "Powderfinger pilot API");
    vec![annotate(b, r)]
}

fn secrets_manager(r: &AwsResource) -> Vec<HclBlock> {
    let kms = misconfig_str(r, "kms_key_id")
        .unwrap_or("alias/aws/secretsmanager")
        .to_string();
    let b = HclBlock::resource("aws_secretsmanager_secret", &tf_label(&r.name))
        .attr_str("name", &format!("pf-{}", r.name))
        .attr_str("kms_key_id", &kms)
        .attr_int("recovery_window_in_days", 0);
    vec![annotate(b, r)]
}

fn ssm_parameter(r: &AwsResource) -> Vec<HclBlock> {
    let ptype = misconfig_str(r, "type").unwrap_or("String").to_string();
    let b = HclBlock::resource("aws_ssm_parameter", &tf_label(&r.name))
        .attr_str("name", &format!("/pf/{}", r.name))
        .attr_str("type", &ptype)
        .attr_str("value", &cfg_str(r, "value", "placeholder"));
    vec![annotate(b, r)]
}

fn sns_topic(r: &AwsResource) -> Vec<HclBlock> {
    let b = HclBlock::resource("aws_sns_topic", &tf_label(&r.name))
        .attr_str("name", &format!("pf-{}", r.name));
    vec![annotate(b, r)]
}

fn sqs_queue(r: &AwsResource) -> Vec<HclBlock> {
    let max_size = misconfig_str(r, "max_message_size")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(262144);
    let b = HclBlock::resource("aws_sqs_queue", &tf_label(&r.name))
        .attr_str("name", &format!("pf-{}", r.name))
        .attr_int("max_message_size", max_size);
    vec![annotate(b, r)]
}
