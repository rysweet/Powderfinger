//! CWE → AWS terrain rules (part 2: 12 rules). Shared helpers live in
//! `rules_core`.

use super::rules_core::{lambda, pab, s3, s3_policy};
use super::{AwsResource, AwsResourceKind as K, AwsTerrainRule, mc_bool, mc_str};
use serde_json::json;

pub(super) fn build_ext(cwe_id: &str) -> Option<AwsTerrainRule> {
    let (desc, resources, notes) = match cwe_id {
        "CWE-327" => (
            "Use of broken/weak crypto lifecycle: KMS key rotation disabled.",
            vec![
                AwsResource::new(K::KmsKey, "weak_kms").with_misconfig(mc_bool(
                    "key_rotation",
                    "Customer-managed KMS key with automatic rotation disabled",
                    "enable_key_rotation",
                    false,
                    "CWE-327",
                )),
            ],
            vec!["enable_key_rotation=false."],
        ),
        "CWE-400" => (
            "Resource exhaustion: Lambda without concurrency limits.",
            vec![lambda(
                "unbounded_lambda",
                "python3.11",
                "index.handler",
                vec![mc_str(
                    "reserved_concurrency",
                    "Lambda has no reserved concurrency, enabling exhaustion",
                    "reserved_concurrent_executions",
                    "-1",
                    "50",
                    "CWE-400",
                )],
            )],
            vec!["Unbounded concurrency budget."],
        ),
        "CWE-434" => (
            "Unrestricted file upload to S3 bucket.",
            vec![
                s3("upload_target"),
                s3_policy(
                    "any_upload_policy",
                    "upload_target",
                    mc_bool(
                        "allow_any_upload",
                        "S3 bucket accepts any content-type with no size cap",
                        "policy.allow_any_upload",
                        true,
                        "CWE-434",
                    ),
                ),
            ],
            vec!["Uploads unvalidated by type or size."],
        ),
        "CWE-522" => (
            "Insufficiently protected credentials: default KMS on Secrets Manager.",
            vec![
                AwsResource::new(K::SecretsManagerSecret, "db_password").with_misconfig(mc_str(
                    "kms_key_id",
                    "Secret uses the default AWS-managed key instead of CMK",
                    "kms_key_id",
                    "alias/aws/secretsmanager",
                    "arn:aws:kms:us-east-1:ACCOUNT:key/CMK",
                    "CWE-522",
                )),
            ],
            vec!["Default KMS key used for credential secret."],
        ),
        "CWE-532" => (
            "Insertion of sensitive info into log file (CloudWatch Logs).",
            vec![
                AwsResource::new(K::CloudWatchLogGroup, "leaky_logs").with_misconfig(mc_str(
                    "kms_key_id",
                    "Log group is unencrypted, allowing insertion of sensitive info",
                    "kms_key_id",
                    "",
                    "arn:aws:kms:us-east-1:ACCOUNT:key/logs",
                    "CWE-532",
                )),
            ],
            vec!["Unencrypted log group may retain secrets."],
        ),
        "CWE-548" => (
            "Information exposure via directory listing on S3 static site.",
            vec![
                s3("directory_listing"),
                pab(
                    "directory_listing_pab",
                    "directory_listing",
                    mc_bool(
                        "ignore_public_acls",
                        "Allows ListBucket to anonymous principals — directory listing",
                        "ignore_public_acls",
                        false,
                        "CWE-548",
                    ),
                ),
            ],
            vec!["Anonymous ListBucket allowed."],
        ),
        "CWE-611" => (
            "XXE via Lambda XML parser with external entity resolution on.",
            vec![lambda(
                "xxe_parser",
                "java17",
                "com.example.Handler",
                vec![mc_bool(
                    "xxe_allowed",
                    "Lambda parses untrusted XML without disabling external entities",
                    "environment.variables.XXE_ALLOWED",
                    true,
                    "CWE-611",
                )],
            )],
            vec!["External entities not disabled."],
        ),
        "CWE-732" => (
            "Incorrect permission assignment for S3 bucket (world-writable).",
            vec![
                s3("world_writable"),
                pab(
                    "world_writable_pab",
                    "world_writable",
                    mc_bool(
                        "block_public_policy",
                        "Bucket policy allowed to be public — world-writable",
                        "block_public_policy",
                        false,
                        "CWE-732",
                    ),
                ),
            ],
            vec!["block_public_policy=false."],
        ),
        "CWE-770" => (
            "Allocation of resources without limits: SQS queue without DLQ or caps.",
            vec![
                AwsResource::new(K::SqsQueue, "unbounded_queue").with_misconfig(mc_str(
                    "max_message_size",
                    "SQS queue with maximum message size at the 256KB cap and no DLQ",
                    "max_message_size",
                    "262144",
                    "65536",
                    "CWE-770",
                )),
            ],
            vec!["No DLQ; message size at max."],
        ),
        "CWE-798" => (
            "Use of hard-coded credentials in Lambda env vars.",
            vec![lambda(
                "hardcoded_creds",
                "python3.11",
                "index.handler",
                vec![mc_str(
                    "hardcoded_aws_key",
                    "AWS access key embedded in Lambda environment variable",
                    "environment.variables.AWS_ACCESS_KEY_ID",
                    "AKIAIOSFODNN7EXAMPLE",
                    "fetch-from-secrets-manager",
                    "CWE-798",
                )],
            )],
            vec!["AWS_ACCESS_KEY_ID baked into env."],
        ),
        "CWE-863" => (
            "Incorrect authorization — missing IAM policy condition keys.",
            vec![
                AwsResource::new(K::IamPolicy, "incorrect_authz_policy").with_misconfig(mc_str(
                    "condition_missing",
                    "IAM policy lacks aws:PrincipalOrgID / aws:SourceAccount condition",
                    "policy.Statement[0].Condition",
                    "null",
                    "aws:PrincipalOrgID=o-xxxx",
                    "CWE-863",
                )),
            ],
            vec!["Policy applied without Condition restricting principals."],
        ),
        "CWE-922" => (
            "Insecure storage of sensitive info: SSM parameter type=String.",
            vec![
                AwsResource::new(K::SsmParameter, "insecure_secret")
                    .with_cfg("value", json!("placeholder"))
                    .with_misconfig(mc_str(
                        "parameter_type",
                        "Secret stored as String parameter instead of SecureString",
                        "type",
                        "String",
                        "SecureString",
                        "CWE-922",
                    )),
            ],
            vec!["Should be SecureString with KMS."],
        ),
        _ => return None,
    };
    Some(AwsTerrainRule {
        cwe_id: cwe_id.into(),
        description: desc.into(),
        resources,
        misconfig_descriptions: notes.into_iter().map(Into::into).collect(),
    })
}
