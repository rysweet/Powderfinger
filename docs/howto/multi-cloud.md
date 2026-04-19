# How to Deploy and Investigate on AWS and GCP

Powderfinger supports three cloud providers: **Azure** (default), **AWS**, and
**GCP**. The `--provider` flag selects the target for generation, deployment,
and investigation commands.

!!! note "AWS Provider Pilot"
    The [AWS Provider Pilot](aws-provider.md) how-to covers the original 25-CWE
    AWS generation support. This page covers the full multi-cloud feature
    including AWS investigation, GCP support, and cross-provider workflows.

## Quickstart

### Generate Templates

```bash
# Azure (default — no flag needed)
powderfinger generate CWE-79

# AWS
powderfinger generate CWE-79 --provider aws

# GCP
powderfinger generate CWE-79 --provider gcp
```

### Compose Killchains

```bash
powderfinger compose CWE-532 CWE-522 CWE-269 --provider aws -o ./killchain-aws
```

### Investigate

```bash
# Azure tenant
powderfinger investigate run $TENANT_ID --pattern swarm

# AWS account
powderfinger investigate run $ACCOUNT_ID --provider aws --pattern swarm

# GCP project
powderfinger investigate run $PROJECT_ID --provider gcp --pattern swarm
```

## Provider Coverage

### CWE Coverage by Provider

| Provider | Terrain Rules | Scanner Rules | Resource Types |
|----------|--------------|---------------|----------------|
| Azure | 223 CWEs | 80 CWEs | 22 types |
| AWS | 50 CWEs | 45 CWEs | 14 types |
| GCP | 35 CWEs | 30 CWEs | 11 types |

All providers share the same 959-CWE knowledge graph. Coverage differs because
each cloud has different resource types and vulnerability patterns.

### AWS Resource Types

S3, IAM, KMS, RDS, EC2, Lambda, API Gateway, DynamoDB, SNS, SQS, ELB,
Secrets Manager, SSM, CloudTrail.

### GCP Resource Types

Cloud Storage, IAM, KMS, Cloud SQL, Compute Engine, Cloud Functions,
Cloud Run, BigQuery, Pub/Sub, Secret Manager, Cloud Logging.

## Authentication

Each provider uses its standard credential chain:

| Provider | Credential Source | Env Variable |
|----------|------------------|--------------|
| Azure | `az login` / managed identity | `AZURE_SUBSCRIPTION_ID` |
| AWS | `~/.aws/credentials` / IAM role | `AWS_PROFILE`, `AWS_REGION` |
| GCP | `gcloud auth` / service account | `GOOGLE_PROJECT`, `GOOGLE_APPLICATION_CREDENTIALS` |

Powderfinger validates that credentials are available before starting a scan.
If authentication fails, the command exits immediately with an actionable error
message.

```bash
# Verify AWS credentials before scanning
powderfinger investigate run $ACCOUNT_ID --provider aws
```

```
Error: AWS credentials not found. Run 'aws configure' or set AWS_PROFILE.
```

## Terraform Provider Configuration

### AWS

Generated templates use `hashicorp/aws ~> 5.0`:

```hcl
provider "aws" {
  region = var.region   # default: us-east-1
}
```

### GCP

Generated templates use `hashicorp/google ~> 5.0`:

```hcl
provider "google" {
  project = var.project_id
  region  = var.region   # default: us-central1
}
```

### Azure (unchanged)

```hcl
provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}
```

## Cross-Provider Workflows

### Compare Coverage Across Clouds

```bash
# Generate the same killchain for all providers
powderfinger compose CWE-532 CWE-522 CWE-269 --provider azure -o ./azure
powderfinger compose CWE-532 CWE-522 CWE-269 --provider aws -o ./aws
powderfinger compose CWE-532 CWE-522 CWE-269 --provider gcp -o ./gcp
```

CWEs that don't have a terrain rule for the target provider are skipped with a
warning. The output shows which CWEs were included and which were unsupported.

### Multi-Provider Investigation

Run investigations across all your cloud accounts and import results into a
single dashboard:

```bash
# Investigate each provider
powderfinger investigate run $TENANT_ID --format sarif -O azure.sarif
powderfinger investigate run $ACCOUNT_ID --provider aws --format sarif -O aws.sarif
powderfinger investigate run $PROJECT_ID --provider gcp --format sarif -O gcp.sarif

# Import all into the findings dashboard
powderfinger findings import azure.sarif --label "azure-prod"
powderfinger findings import aws.sarif --label "aws-prod"
powderfinger findings import gcp.sarif --label "gcp-prod"

# View unified dashboard
powderfinger findings serve
```

### Compliance Reports Across Providers

Compliance reports are CWE-based and work identically regardless of provider:

```bash
powderfinger compliance report ./aws-investigate --framework pci-dss
powderfinger compliance report ./gcp-investigate --framework pci-dss
```

## Terraform State Security

For all providers, Powderfinger protects Terraform state files:

- State files are created with `0600` permissions (owner read/write only)
- Sensitive outputs are redacted from logs and console output
- Credentials are never written to state — use environment variables

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Command succeeded |
| 1 | Unsupported CWE for the target provider |
| 2 | Authentication failure |
| 3 | Provider-specific API error |

## See Also

- [AWS Provider Pilot](aws-provider.md) — Original AWS generation support (25 CWEs)
- [Generate Killchains](generate-killchain.md) — Core generation workflow
- [Investigate a Tenant](investigate-tenant.md) — Investigation workflow
- [CLI Reference](../reference/cli.md) — Full `--provider` flag documentation
