use super::*;
use crate::resource::AwsResource;
use std::collections::HashMap;

fn make_aws(resource_type: &str, props: Vec<(&str, serde_json::Value)>) -> AwsResource {
    let mut properties = HashMap::new();
    for (k, v) in props {
        properties.insert(k.to_string(), v);
    }
    AwsResource {
        resource_id: format!("arn:aws:test:us-east-1:123456789012:{resource_type}/test"),
        resource_type: resource_type.to_string(),
        name: "test-resource".into(),
        region: "us-east-1".into(),
        account_id: "123456789012".into(),
        properties,
    }
}

#[test]
fn scanner_has_rules() {
    let scanner = AwsScanner::new();
    assert!(
        scanner.rule_count() >= 10,
        "expected >=10 rules, got {}",
        scanner.rule_count()
    );
}

#[test]
fn scanner_default_trait() {
    let scanner = AwsScanner::default();
    assert!(scanner.rule_count() >= 10);
}

#[test]
fn empty_resources_no_findings() {
    let scanner = AwsScanner::new();
    assert!(scanner.scan(&[]).is_empty());
}

#[test]
fn s3_public_acl_detected() {
    let scanner = AwsScanner::new();
    let r = make_aws(
        "aws_s3_bucket",
        vec![("acl", serde_json::json!("public-read"))],
    );
    let findings = scanner.scan(&[r]);
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-284"));
}

#[test]
fn s3_private_no_finding() {
    let scanner = AwsScanner::new();
    let r = make_aws(
        "aws_s3_bucket",
        vec![
            ("acl", serde_json::json!("private")),
            ("server_side_encryption", serde_json::json!(true)),
        ],
    );
    let findings = scanner.scan(&[r]);
    assert!(!findings.iter().any(|f| f.cwe_id == "CWE-284"));
}

#[test]
fn s3_no_encryption_detected() {
    let scanner = AwsScanner::new();
    let r = make_aws("aws_s3_bucket", vec![("acl", serde_json::json!("private"))]);
    let findings = scanner.scan(&[r]);
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-311"));
}

#[test]
fn iam_admin_policy_detected() {
    let scanner = AwsScanner::new();
    let r = make_aws(
        "aws_iam_policy",
        vec![
            ("action", serde_json::json!("*")),
            ("resource", serde_json::json!("*")),
            ("effect", serde_json::json!("Allow")),
        ],
    );
    let findings = scanner.scan(&[r]);
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-269"));
}

#[test]
fn iam_scoped_policy_no_finding() {
    let scanner = AwsScanner::new();
    let r = make_aws(
        "aws_iam_policy",
        vec![
            ("action", serde_json::json!("s3:GetObject")),
            ("resource", serde_json::json!("arn:aws:s3:::bucket/*")),
            ("effect", serde_json::json!("Allow")),
        ],
    );
    let findings = scanner.scan(&[r]);
    assert!(
        !findings.iter().any(|f| f.cwe_id == "CWE-269"),
        "scoped IAM policy should not fire"
    );
}

#[test]
fn rds_public_detected() {
    let scanner = AwsScanner::new();
    let r = make_aws(
        "aws_db_instance",
        vec![("publicly_accessible", serde_json::json!(true))],
    );
    let findings = scanner.scan(&[r]);
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-284"));
}

#[test]
fn rds_private_no_finding() {
    let scanner = AwsScanner::new();
    let r = make_aws(
        "aws_db_instance",
        vec![
            ("publicly_accessible", serde_json::json!(false)),
            ("storage_encrypted", serde_json::json!(true)),
        ],
    );
    let findings = scanner.scan(&[r]);
    let rds_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.resource_type == "aws_db_instance")
        .collect();
    assert!(rds_findings.is_empty());
}

#[test]
fn rds_no_encryption_detected() {
    let scanner = AwsScanner::new();
    let r = make_aws(
        "aws_db_instance",
        vec![("publicly_accessible", serde_json::json!(false))],
    );
    let findings = scanner.scan(&[r]);
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-311"));
}

#[test]
fn security_group_open_ssh_detected() {
    let scanner = AwsScanner::new();
    let r = make_aws(
        "aws_security_group",
        vec![(
            "ingress",
            serde_json::json!([{
                "from_port": 22,
                "cidr_blocks": ["0.0.0.0/0"]
            }]),
        )],
    );
    let findings = scanner.scan(&[r]);
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-284"));
}

#[test]
fn security_group_restricted_no_finding() {
    let scanner = AwsScanner::new();
    let r = make_aws(
        "aws_security_group",
        vec![(
            "ingress",
            serde_json::json!([{
                "from_port": 22,
                "cidr_blocks": ["10.0.0.0/8"]
            }]),
        )],
    );
    let findings = scanner.scan(&[r]);
    let sg_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.resource_type == "aws_security_group")
        .collect();
    assert!(sg_findings.is_empty());
}

#[test]
fn ec2_no_imdsv2_detected() {
    let scanner = AwsScanner::new();
    let r = make_aws(
        "aws_instance",
        vec![("metadata_http_tokens", serde_json::json!("optional"))],
    );
    let findings = scanner.scan(&[r]);
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-918"));
}

#[test]
fn ec2_imdsv2_required_no_finding() {
    let scanner = AwsScanner::new();
    let r = make_aws(
        "aws_instance",
        vec![("metadata_http_tokens", serde_json::json!("required"))],
    );
    let findings = scanner.scan(&[r]);
    assert!(
        !findings.iter().any(|f| f.cwe_id == "CWE-918"),
        "IMDSv2 required should not fire"
    );
}

#[test]
fn cloudtrail_not_multiregion_detected() {
    let scanner = AwsScanner::new();
    let r = make_aws(
        "aws_cloudtrail",
        vec![
            ("is_multi_region_trail", serde_json::json!(false)),
            ("is_logging", serde_json::json!(true)),
        ],
    );
    let findings = scanner.scan(&[r]);
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-778"));
}

#[test]
fn cloudtrail_ok_no_finding() {
    let scanner = AwsScanner::new();
    let r = make_aws(
        "aws_cloudtrail",
        vec![
            ("is_multi_region_trail", serde_json::json!(true)),
            ("is_logging", serde_json::json!(true)),
        ],
    );
    let findings = scanner.scan(&[r]);
    assert!(!findings.iter().any(|f| f.cwe_id == "CWE-778"));
}

#[test]
fn root_access_keys_detected() {
    let scanner = AwsScanner::new();
    let r = make_aws(
        "aws_iam_account",
        vec![("root_access_keys_present", serde_json::json!(true))],
    );
    let findings = scanner.scan(&[r]);
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-250"));
}

#[test]
fn root_no_access_keys_no_finding() {
    let scanner = AwsScanner::new();
    let r = make_aws(
        "aws_iam_account",
        vec![("root_access_keys_present", serde_json::json!(false))],
    );
    let findings = scanner.scan(&[r]);
    assert!(!findings.iter().any(|f| f.cwe_id == "CWE-250"));
}

#[test]
fn finding_ids_are_unique() {
    let scanner = AwsScanner::new();
    let r1 = make_aws(
        "aws_s3_bucket",
        vec![("acl", serde_json::json!("public-read"))],
    );
    let r2 = make_aws(
        "aws_s3_bucket",
        vec![("acl", serde_json::json!("public-read-write"))],
    );
    let findings = scanner.scan(&[r1, r2]);
    let ids: Vec<_> = findings.iter().map(|f| &f.id).collect();
    let unique: std::collections::HashSet<_> = ids.iter().collect();
    assert_eq!(ids.len(), unique.len(), "finding IDs must be unique");
}

#[test]
fn iam_user_inline_policies_detected() {
    let scanner = AwsScanner::new();
    let r = make_aws(
        "aws_iam_user",
        vec![(
            "inline_policies",
            serde_json::json!(["policy-a", "policy-b"]),
        )],
    );
    let findings = scanner.scan(&[r]);
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-269"));
}

#[test]
fn scanner_debug_format() {
    let scanner = AwsScanner::new();
    let dbg = format!("{scanner:?}");
    assert!(dbg.contains("AwsScanner"));
    assert!(dbg.contains("rule_count"));
}

#[test]
fn resource_matches_case_insensitive() {
    assert!(resource_matches("s3", "AWS_S3_Bucket"));
    assert!(resource_matches("aws_s3_bucket", "aws_s3_bucket"));
    assert!(!resource_matches("rds", "aws_s3_bucket"));
}

#[test]
fn resource_matches_wildcard() {
    assert!(resource_matches("*", "anything"));
}
