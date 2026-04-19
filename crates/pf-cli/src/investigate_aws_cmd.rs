//! CLI handler for `investigate run --cloud aws`.
//!
//! Runs the pf-aws static scanner against AWS resources. In demo mode,
//! generates synthetic resources to demonstrate scanner capabilities.

use anyhow::Result;
use pf_aws::{AwsResource, AwsScanner};
use pf_types::weakness::Severity;

/// Run an AWS investigation scan.
pub fn run(
    account_id: &str,
    output_dir: &str,
    format: Option<&str>,
    output: Option<&str>,
    demo: bool,
) -> Result<()> {
    println!("╔══ Powderfinger AWS Investigation ══╗");
    println!("║ Account:      {account_id}");
    println!("║ Output:       {output_dir}");
    if demo {
        println!("║ ⚠ DEMO MODE:  synthetic sample resources");
    }
    println!("╚═══════════════════════════════════╝\n");

    let resources = if demo {
        demo_resources(account_id)
    } else {
        eprintln!("AWS live enumeration not yet implemented — use --demo for sample resources");
        vec![]
    };

    let scanner = AwsScanner::new();
    let findings = scanner.scan(&resources);

    println!("=== AWS Investigation Report ===");
    println!("  Resources:     {}", resources.len());
    println!("  Findings:      {}", findings.len());
    println!(
        "  Critical:      {}",
        findings
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .count()
    );
    println!(
        "  High:          {}",
        findings
            .iter()
            .filter(|f| f.severity == Severity::High)
            .count()
    );

    let body = serde_json::to_string_pretty(&findings)?;

    if let Some(fmt) = format {
        let rendered = match fmt {
            "json" => body.clone(),
            _ => render_text(&findings),
        };
        match output {
            None | Some("-") => println!("\n{rendered}"),
            Some(path) => {
                if let Some(parent) = std::path::Path::new(path).parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(path, &rendered)?;
                println!("  Written to: {path}");
            }
        }
        return Ok(());
    }

    std::fs::create_dir_all(output_dir)?;
    let report_path = format!("{output_dir}/aws-findings.json");
    std::fs::write(&report_path, &body)?;
    println!("\n  Report written to: {report_path}");
    Ok(())
}

fn render_text(findings: &[pf_aws::resource::Finding]) -> String {
    let mut out = String::from("=== AWS Findings ===\n\n");
    for (i, f) in findings.iter().enumerate() {
        out.push_str(&format!(
            "{:>3}. [{:?}] {} {}\n     resource: {}\n     {}\n",
            i + 1,
            f.severity,
            f.cwe_id,
            f.title,
            f.resource_id,
            f.evidence,
        ));
        if let Some(rem) = &f.remediation {
            out.push_str(&format!("     remediation: {rem}\n"));
        }
    }
    out
}

/// Generate synthetic AWS resources for demo mode.
fn demo_resources(account_id: &str) -> Vec<AwsResource> {
    use std::collections::HashMap;

    let mut resources = Vec::new();

    let make = |rtype: &str, name: &str, props: Vec<(&str, serde_json::Value)>| -> AwsResource {
        let mut properties = HashMap::new();
        for (k, v) in props {
            properties.insert(k.to_string(), v);
        }
        AwsResource {
            resource_id: format!("arn:aws:{rtype}:us-east-1:{account_id}:{name}"),
            resource_type: rtype.to_string(),
            name: name.to_string(),
            region: "us-east-1".into(),
            account_id: account_id.to_string(),
            properties,
        }
    };

    // Public S3 bucket
    resources.push(make(
        "aws_s3_bucket",
        "demo-public-data",
        vec![("acl", serde_json::json!("public-read"))],
    ));
    // Private S3 but no encryption
    resources.push(make(
        "aws_s3_bucket",
        "demo-internal-data",
        vec![("acl", serde_json::json!("private"))],
    ));
    // Overprivileged IAM policy
    resources.push(make(
        "aws_iam_policy",
        "admin-full",
        vec![
            ("action", serde_json::json!("*")),
            ("resource", serde_json::json!("*")),
            ("effect", serde_json::json!("Allow")),
        ],
    ));
    // Public RDS
    resources.push(make(
        "aws_db_instance",
        "demo-db",
        vec![("publicly_accessible", serde_json::json!(true))],
    ));
    // Open security group
    resources.push(make(
        "aws_security_group",
        "demo-sg",
        vec![(
            "ingress",
            serde_json::json!([{"from_port": 22, "cidr_blocks": ["0.0.0.0/0"]}]),
        )],
    ));
    // EC2 without IMDSv2
    resources.push(make(
        "aws_instance",
        "demo-web-server",
        vec![("metadata_http_tokens", serde_json::json!("optional"))],
    ));
    // CloudTrail not multi-region
    resources.push(make(
        "aws_cloudtrail",
        "demo-trail",
        vec![
            ("is_multi_region_trail", serde_json::json!(false)),
            ("is_logging", serde_json::json!(true)),
        ],
    ));
    // Root access keys present
    resources.push(make(
        "aws_iam_account",
        "account-summary",
        vec![("root_access_keys_present", serde_json::json!(true))],
    ));

    resources
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_resources_non_empty() {
        let resources = demo_resources("123456789012");
        assert!(resources.len() >= 5);
    }

    #[test]
    fn demo_scan_finds_issues() {
        let resources = demo_resources("123456789012");
        let scanner = AwsScanner::new();
        let findings = scanner.scan(&resources);
        assert!(
            findings.len() >= 5,
            "demo should produce multiple findings, got {}",
            findings.len()
        );
    }

    #[test]
    fn render_text_output() {
        let resources = demo_resources("123456789012");
        let scanner = AwsScanner::new();
        let findings = scanner.scan(&resources);
        let text = render_text(&findings);
        assert!(text.contains("CWE-"));
        assert!(text.contains("arn:aws:"));
    }
}
