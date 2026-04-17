//! 25 CWE → AWS terrain rules (part 1: 13 rules).
//!
//! Part 2 (`rules_ext`) supplies the remaining 12.

use super::{AwsMisconfig, AwsResource, AwsResourceKind as K, AwsTerrainRule, mc_bool, mc_str};
use serde_json::json;

pub const SUPPORTED_CWES: [&str; 25] = [
    // core 13
    "CWE-22", "CWE-79", "CWE-200", "CWE-209", "CWE-250", "CWE-269", "CWE-276", "CWE-284", "CWE-287",
    "CWE-306", "CWE-311", "CWE-312", "CWE-319", // ext 12
    "CWE-327", "CWE-400", "CWE-434", "CWE-522", "CWE-532", "CWE-548", "CWE-611", "CWE-732",
    "CWE-770", "CWE-798", "CWE-863", "CWE-922",
];

pub fn rule_for_cwe(cwe_id: &str) -> Option<AwsTerrainRule> {
    build_core(cwe_id).or_else(|| super::rules_ext::build_ext(cwe_id))
}

fn build_core(cwe_id: &str) -> Option<AwsTerrainRule> {
    let (desc, resources, notes) = match cwe_id {
        "CWE-22" => (
            "Path traversal via Lambda reading S3 keys from user input without canonicalization.",
            vec![
                s3("traversal_target"),
                lambda(
                    "path_traversal_handler",
                    "python3.11",
                    "index.handler",
                    vec![mc_bool(
                        "unsanitized_path",
                        "Lambda reads arbitrary user-provided path without canonicalization",
                        "environment.variables.ALLOW_RELATIVE_PATHS",
                        true,
                        "CWE-22",
                    )],
                ),
            ],
            vec!["Lambda forwards raw request paths to S3 GetObject calls."],
        ),
        "CWE-79" => (
            "Reflected XSS served by API Gateway without a WAF rule for script tags.",
            vec![api_gw(
                "reflected_xss_api",
                mc_bool(
                    "no_waf",
                    "API Gateway has no WAF attached, allowing reflected XSS payloads",
                    "web_acl_arn",
                    false,
                    "CWE-79",
                ),
            )],
            vec!["No WAF means reflected user input is returned unescaped."],
        ),
        "CWE-200" => (
            "S3 bucket with public access block disabled leaks sensitive objects.",
            vec![
                s3("public_disclosure"),
                pab(
                    "public_disclosure_pab",
                    "public_disclosure",
                    mc_bool(
                        "block_public_acls",
                        "Public ACLs are permitted, exposing bucket contents",
                        "block_public_acls",
                        false,
                        "CWE-200",
                    ),
                ),
            ],
            vec!["block_public_acls=false → information exposure."],
        ),
        "CWE-209" => (
            "Lambda returns stack traces in error responses.",
            vec![lambda(
                "verbose_errors",
                "nodejs20.x",
                "index.handler",
                vec![mc_bool(
                    "debug_errors",
                    "Lambda returns raw stack traces in API responses",
                    "environment.variables.DEBUG",
                    true,
                    "CWE-209",
                )],
            )],
            vec!["DEBUG=true exposes internal error details."],
        ),
        "CWE-250" => (
            "Lambda executes with unnecessary privileges (AdministratorAccess).",
            vec![
                AwsResource::new(K::IamRole, "overprivileged_lambda_role").with_misconfig(mc_str(
                    "admin_role",
                    "Lambda runs with AdministratorAccess instead of least privilege",
                    "managed_policy_arns",
                    "arn:aws:iam::aws:policy/AdministratorAccess",
                    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
                    "CWE-250",
                )),
            ],
            vec!["Managed policy grants full admin rights."],
        ),
        "CWE-269" => (
            "IAM policy grants * on * enabling improper privilege escalation.",
            vec![
                AwsResource::new(K::IamPolicy, "star_star_policy").with_misconfig(mc_str(
                    "wildcard_actions",
                    "Policy grants Action=* Resource=* — improper privilege management",
                    "policy.Statement[0].Action",
                    "*",
                    "s3:GetObject",
                    "CWE-269",
                )),
            ],
            vec!["Action=* Resource=* is a textbook privilege management failure."],
        ),
        "CWE-276" => (
            "S3 bucket policy retains insecure defaults (Principal=*).",
            vec![
                s3("default_perms"),
                s3_policy(
                    "default_perms_policy",
                    "default_perms",
                    mc_str(
                        "principal_star",
                        "Bucket policy grants read to Principal=*",
                        "policy.Statement[0].Principal",
                        "*",
                        "arn:aws:iam::ACCOUNT:role/authorized",
                        "CWE-276",
                    ),
                ),
            ],
            vec!["Principal=* on the bucket policy leaves defaults wide open."],
        ),
        "CWE-284" => (
            "Improper access control: SG opens SSH to the world.",
            vec![
                AwsResource::new(K::Ec2SecurityGroup, "open_ingress").with_misconfig(mc_str(
                    "ingress_any",
                    "Security group allows 0.0.0.0/0 on port 22",
                    "ingress[0].cidr_blocks[0]",
                    "0.0.0.0/0",
                    "10.0.0.0/16",
                    "CWE-284",
                )),
            ],
            vec!["Ingress 22/tcp from 0.0.0.0/0."],
        ),
        "CWE-287" => (
            "API Gateway method has authorization=NONE — improper authentication.",
            vec![api_gw(
                "no_authn_api",
                mc_str(
                    "authorization",
                    "API Gateway method set to authorization=NONE",
                    "authorization",
                    "NONE",
                    "AWS_IAM",
                    "CWE-287",
                ),
            )],
            vec!["Missing authorizer exposes the endpoint."],
        ),
        "CWE-306" => (
            "Missing authentication for critical function: S3 object reads are unauthenticated.",
            vec![
                s3("anon_read"),
                s3_policy(
                    "anon_read_policy",
                    "anon_read",
                    mc_bool(
                        "allow_anonymous",
                        "Bucket policy grants anonymous s3:GetObject",
                        "policy.allow_anonymous",
                        true,
                        "CWE-306",
                    ),
                ),
            ],
            vec!["Policy allows anonymous GetObject."],
        ),
        "CWE-311" => (
            "Missing encryption of sensitive data at rest (RDS).",
            vec![
                AwsResource::new(K::RdsInstance, "unencrypted_rds")
                    .with_cfg("engine", json!("postgres"))
                    .with_misconfig(mc_bool(
                        "storage_encrypted",
                        "RDS storage is not encrypted at rest",
                        "storage_encrypted",
                        false,
                        "CWE-311",
                    )),
            ],
            vec!["storage_encrypted=false."],
        ),
        "CWE-312" => (
            "Cleartext storage of sensitive information in DynamoDB.",
            vec![
                AwsResource::new(K::DynamoDb, "cleartext_table")
                    .with_cfg("hash_key", json!("id"))
                    .with_misconfig(mc_bool(
                        "server_side_encryption",
                        "DynamoDB table stores sensitive data without SSE",
                        "server_side_encryption.enabled",
                        false,
                        "CWE-312",
                    )),
            ],
            vec!["SSE disabled on the table."],
        ),
        "CWE-319" => (
            "Cleartext transmission: ELB listener speaks HTTP.",
            vec![
                AwsResource::new(K::ElbListener, "http_listener").with_misconfig(mc_str(
                    "protocol_http",
                    "ELB listener uses HTTP instead of HTTPS",
                    "protocol",
                    "HTTP",
                    "HTTPS",
                    "CWE-319",
                )),
            ],
            vec!["protocol=HTTP on port 80."],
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

// ---------------- shared helpers (also used by rules_ext) ----------------

pub(super) fn s3(name: &str) -> AwsResource {
    AwsResource::new(K::S3Bucket, name).with_cfg("force_destroy", json!(true))
}

pub(super) fn pab(name: &str, bucket_ref: &str, misc: AwsMisconfig) -> AwsResource {
    AwsResource::new(K::S3BucketPublicAccessBlock, name)
        .with_cfg("bucket_ref", json!(bucket_ref))
        .with_misconfig(misc)
        .with_dependency(&format!("aws_s3_bucket.{bucket_ref}"))
}

pub(super) fn s3_policy(name: &str, bucket_ref: &str, misc: AwsMisconfig) -> AwsResource {
    AwsResource::new(K::S3BucketPolicy, name)
        .with_cfg("bucket_ref", json!(bucket_ref))
        .with_misconfig(misc)
        .with_dependency(&format!("aws_s3_bucket.{bucket_ref}"))
}

pub(super) fn api_gw(name: &str, misc: AwsMisconfig) -> AwsResource {
    AwsResource::new(K::ApiGatewayRestApi, name).with_misconfig(misc)
}

pub(super) fn lambda(
    name: &str,
    runtime: &str,
    handler: &str,
    miscs: Vec<AwsMisconfig>,
) -> AwsResource {
    let mut r = AwsResource::new(K::Lambda, name)
        .with_cfg("runtime", json!(runtime))
        .with_cfg("handler", json!(handler));
    for m in miscs {
        r = r.with_misconfig(m);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_supported_resolve() {
        for cwe in SUPPORTED_CWES {
            let r = rule_for_cwe(cwe).expect(cwe);
            assert!(!r.resources.is_empty());
            assert!(!r.description.is_empty());
        }
    }

    #[test]
    fn every_rule_has_at_least_one_misconfig() {
        for cwe in SUPPORTED_CWES {
            let r = rule_for_cwe(cwe).unwrap();
            let total: usize = r.resources.iter().map(|x| x.misconfigs.len()).sum();
            assert!(total >= 1, "{cwe} has no misconfigs");
        }
    }

    #[test]
    fn no_duplicate_cwes() {
        let mut v = SUPPORTED_CWES.to_vec();
        v.sort();
        v.dedup();
        assert_eq!(v.len(), SUPPORTED_CWES.len());
    }
}
