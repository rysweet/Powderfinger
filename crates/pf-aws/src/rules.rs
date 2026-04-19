//! AWS scanner rule catalog — 10 most common AWS misconfigurations.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Build the complete AWS rule catalog.
pub fn default_rules() -> Vec<ScanRule> {
    vec![
        // 1. Public S3 bucket
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["aws_s3_bucket", "s3"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let acl = r
                    .properties
                    .get("acl")
                    .and_then(|v| v.as_str())
                    .unwrap_or("private");
                if acl == "public-read" || acl == "public-read-write" {
                    Some(format!("S3 bucket ACL is '{acl}', should be private"))
                } else {
                    None
                }
            })),
            severity: Severity::Critical,
            title: "S3 bucket has public ACL",
            description: "S3 bucket allows public access via ACL, risking \
                          data exposure to the internet.",
            remediation: Some("Set the bucket ACL to 'private' and enable S3 Block Public Access."),
        },
        // 2. S3 bucket without encryption
        ScanRule {
            cwe_id: "CWE-311",
            resource_type_patterns: &["aws_s3_bucket", "s3"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let encrypted = r
                    .properties
                    .get("server_side_encryption")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if encrypted {
                    None
                } else {
                    Some("S3 bucket does not have server-side encryption enabled".into())
                }
            })),
            severity: Severity::High,
            title: "S3 bucket without server-side encryption",
            description: "Data at rest in the S3 bucket is not encrypted, \
                          violating data protection best practices.",
            remediation: Some("Enable default SSE-S3 or SSE-KMS encryption on the bucket."),
        },
        // 3. IAM policy allows *:*
        ScanRule {
            cwe_id: "CWE-269",
            resource_type_patterns: &["aws_iam_policy", "iam_policy"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let action = r
                    .properties
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let resource = r
                    .properties
                    .get("resource")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let effect = r
                    .properties
                    .get("effect")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Allow");
                if action == "*" && resource == "*" && effect == "Allow" {
                    Some("IAM policy grants Allow *:* (admin access)".into())
                } else {
                    None
                }
            })),
            severity: Severity::Critical,
            title: "IAM policy grants full admin access",
            description: "An IAM policy allows all actions on all resources, \
                          violating the principle of least privilege.",
            remediation: Some("Scope the policy to specific actions and resources."),
        },
        // 4. IAM user has inline policy
        ScanRule {
            cwe_id: "CWE-269",
            resource_type_patterns: &["aws_iam_user", "iam_user"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let has_inline = r
                    .properties
                    .get("inline_policies")
                    .and_then(|v| v.as_array())
                    .is_some_and(|a| !a.is_empty());
                if has_inline {
                    Some("IAM user has inline policies; use managed policies instead".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "IAM user has inline policies",
            description: "Inline policies are harder to audit and reuse. \
                          Prefer managed policies attached via groups or roles.",
            remediation: Some(
                "Migrate inline policies to managed policies attached via IAM groups.",
            ),
        },
        // 5. RDS instance publicly accessible
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["aws_db_instance", "rds"],
            check: PropertyCheck::Equals {
                key: "publicly_accessible".into(),
                expected: serde_json::Value::Bool(false),
            },
            severity: Severity::Critical,
            title: "RDS instance is publicly accessible",
            description: "The RDS instance is reachable from the internet, \
                          exposing the database to unauthorized access.",
            remediation: Some("Set publicly_accessible to false and use VPC security groups."),
        },
        // 6. RDS instance without encryption
        ScanRule {
            cwe_id: "CWE-311",
            resource_type_patterns: &["aws_db_instance", "rds"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let encrypted = r
                    .properties
                    .get("storage_encrypted")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if encrypted {
                    None
                } else {
                    Some("RDS storage encryption is not enabled".into())
                }
            })),
            severity: Severity::High,
            title: "RDS instance without storage encryption",
            description: "Database storage is not encrypted at rest, risking \
                          data exposure if underlying disks are compromised.",
            remediation: Some("Enable storage_encrypted on the RDS instance."),
        },
        // 7. Security group allows unrestricted SSH
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["aws_security_group", "security_group"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ingress = r.properties.get("ingress").and_then(|v| v.as_array());
                if let Some(rules) = ingress {
                    for rule in rules {
                        let port = rule.get("from_port").and_then(|v| v.as_i64()).unwrap_or(0);
                        let cidr = rule
                            .get("cidr_blocks")
                            .and_then(|v| v.as_array())
                            .map(|arr| arr.iter().any(|c| c.as_str() == Some("0.0.0.0/0")))
                            .unwrap_or(false);
                        if (port == 22 || port == 3389) && cidr {
                            return Some(format!("Security group allows 0.0.0.0/0 on port {port}"));
                        }
                    }
                }
                None
            })),
            severity: Severity::Critical,
            title: "Security group allows unrestricted SSH/RDP",
            description: "A security group ingress rule allows SSH (22) or RDP \
                          (3389) from any IP address (0.0.0.0/0).",
            remediation: Some("Restrict ingress CIDR blocks to known IP ranges."),
        },
        // 8. EC2 instance with public IP and no IMDSv2
        ScanRule {
            cwe_id: "CWE-918",
            resource_type_patterns: &["aws_instance", "ec2"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let imds_v2 = r
                    .properties
                    .get("metadata_http_tokens")
                    .and_then(|v| v.as_str())
                    .unwrap_or("optional");
                if imds_v2 != "required" {
                    Some(format!(
                        "IMDSv2 is '{imds_v2}', should be 'required' to prevent SSRF"
                    ))
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "EC2 instance does not require IMDSv2",
            description: "Instance Metadata Service v1 is vulnerable to SSRF \
                          attacks that can steal IAM credentials.",
            remediation: Some("Set http_tokens to 'required' in the instance metadata options."),
        },
        // 9. CloudTrail not enabled (account-level)
        ScanRule {
            cwe_id: "CWE-778",
            resource_type_patterns: &["aws_cloudtrail", "cloudtrail"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let enabled = r
                    .properties
                    .get("is_multi_region_trail")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let logging = r
                    .properties
                    .get("is_logging")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if !enabled {
                    Some("CloudTrail is not configured as multi-region".into())
                } else if !logging {
                    Some("CloudTrail logging is disabled".into())
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "CloudTrail not configured for multi-region logging",
            description: "Without multi-region CloudTrail, API activity in \
                          other regions goes unrecorded, hindering forensics.",
            remediation: Some("Enable a multi-region trail with is_logging=true."),
        },
        // 10. Root account access key exists
        ScanRule {
            cwe_id: "CWE-250",
            resource_type_patterns: &["aws_iam_account", "iam_account_summary"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let keys = r
                    .properties
                    .get("root_access_keys_present")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if keys {
                    Some("Root account has active access keys".into())
                } else {
                    None
                }
            })),
            severity: Severity::Critical,
            title: "Root account has active access keys",
            description: "Access keys on the root account provide unrestricted \
                          access and cannot be scoped. Compromise is catastrophic.",
            remediation: Some("Delete root access keys and use IAM roles for programmatic access."),
        },
    ]
}

#[cfg(test)]
#[path = "rules_tests.rs"]
mod tests;
