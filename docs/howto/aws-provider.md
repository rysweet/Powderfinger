# How-To: AWS Provider Pilot

Powderfinger now supports generating intentionally vulnerable **AWS** Terraform
templates alongside the default Azure backend. The AWS path is independent from
the Azure runtime — no Azure SDKs are loaded when `--provider aws` is used.

## Quickstart

Generate a single CWE terrain against AWS:

```bash
powderfinger generate CWE-22 --provider aws
```

Compose multiple CWEs into one killchain:

```bash
powderfinger compose CWE-79,CWE-798,CWE-532 --provider aws
```

Generate an end-to-end scenario from a natural-language description:

```bash
powderfinger scenario "public s3 with cleartext secrets" \
    --output ./scenario-out \
    --provider aws
```

The default provider remains `azure`; omit `--provider` (or pass `--provider
azure`) for the existing Azure behaviour.

## Supported CWEs (25)

The AWS pilot covers the following weaknesses:

CWE-22, CWE-79, CWE-200, CWE-209, CWE-250, CWE-269, CWE-276, CWE-284,
CWE-287, CWE-306, CWE-311, CWE-312, CWE-319, CWE-327, CWE-400, CWE-434,
CWE-522, CWE-532, CWE-548, CWE-611, CWE-732, CWE-770, CWE-798, CWE-863,
CWE-922.

Resource kinds exercised: S3 buckets & policies, IAM users/roles/policies,
KMS keys, RDS instances, EC2 security groups, CloudTrail, Lambda + API
Gateway, DynamoDB, SNS/SQS, ELB listeners, Secrets Manager, and SSM
parameters.

## Provider configuration

Generated templates pin `hashicorp/aws ~> 5.0` and configure the provider
with:

```hcl
provider "aws" {
  region                      = var.region
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}
```

This lets you run `terraform init -backend=false && terraform validate`
without live AWS credentials — the pilot's own CI check.

Variables emitted:

- `region` — defaults to `us-east-1`
- `rds_password` — required (sensitive) for any template that includes an
  RDS instance. Set it via `TF_VAR_rds_password` before `terraform apply`.

## Validating a generated template locally

```bash
powderfinger generate CWE-311 --provider aws --output ./t-311
cd ./t-311
terraform init -backend=false -input=false
terraform validate
```

The integration test at `crates/pf-terraform/tests/aws_terrain.rs` exercises
this same flow across five CWEs (22, 284, 311, 319, 798) and is part of
`cargo test --workspace`.

## Notes

- Bucket names include a `random_string.suffix` to stay globally unique.
- RDS resources rewrite underscores in their identifiers to hyphens to meet
  AWS's `[a-z0-9-]` naming rule.
- Lambda terrain uses a deterministic placeholder zip built by the
  `archive_file` data source — no external artifacts required.
