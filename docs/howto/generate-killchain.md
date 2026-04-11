# How to Generate a Custom Killchain

Generate Terraform templates for any combination of CWEs.

## Single CWE

```bash
powderfinger generate CWE-79
```

This produces a Terraform template that provisions Azure resources exhibiting Cross-Site Scripting (CWE-79).

## Multi-Step Killchain

Compose multiple CWEs into a connected attack chain:

```bash
powderfinger compose CWE-532 CWE-522 CWE-269
```

The composer automatically:

- Resolves each CWE's required Azure resources
- Merges shared infrastructure (App Service Plans, Storage Accounts)
- Creates logical step connections between weaknesses
- Outputs a single deployable Terraform template

## Deploy and Validate

```bash
# Generate + validate only (no Azure changes)
powderfinger deploy CWE-532 CWE-522 CWE-269 --output-dir ./my-chain

# Generate + validate + apply to Azure
powderfinger deploy CWE-532 CWE-522 CWE-269 --output-dir ./my-chain --apply
```

## Use Reference Pipelines

Pre-built multi-step killchains:

```bash
# Generate all reference pipelines
powderfinger pipeline all --output-dir ./deploy

# Generate a specific one
powderfinger pipeline nationfirst --output-dir ./deploy
```

## Natural Language Input

Describe the attack scenario in plain English:

```bash
powderfinger scenario "Attacker exploits SQL injection in a web app, \
  escalates privileges via misconfigured RBAC, \
  then exfiltrates data from blob storage" \
  -a generate \
  -o ./deploy
```

The scenario resolver matches against 96 concept keywords to select appropriate CWEs.

## OWASP-Based Generation

Generate from OWASP categories:

```bash
# Show OWASP Top 10 coverage
powderfinger owasp top10

# Generate for a specific OWASP category
powderfinger owasp generate A01

# List all OWASP benchmark test cases
powderfinger owasp list
```

## Validate the Output

After generation, validate the Terraform:

```bash
powderfinger validate ./deploy
```

This runs `terraform init` and `terraform validate` against the generated templates.
