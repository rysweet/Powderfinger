# Tutorial: Detect Runtime Threats with Activity Log Streaming

This tutorial walks you through setting up runtime threat detection to find active adversary behavior in your Azure tenant using Activity Logs and Entra ID Sign-in Logs.

**Time:** ~15 minutes. **Azure required:** Yes — read access to Activity Logs.

## What You'll Learn

- How runtime detection complements static scanning
- How to run runtime detection as part of an investigation
- How to interpret runtime findings
- How to combine runtime detection with continuous validation

## Prerequisites

- Powderfinger binary built (`cargo build --release --bin powderfinger`)
- Azure CLI authenticated (`az login`) with **Log Analytics Reader** role
- Activity Logs enabled on your Azure subscription (enabled by default)
- (Optional) Entra ID Sign-in Logs for identity threat detection

## Step 1: Understand the Difference

Powderfinger has two detection engines:

| Engine | Finds | Data Source |
|--------|-------|-------------|
| **Static scanner** | Misconfigurations (CWE-based) | ARM resource properties |
| **Runtime detector** | Active threats | Activity Logs + Sign-in Logs |

The static scanner answers: "Is this storage account missing encryption?"
The runtime detector answers: "Is someone enumerating Key Vault secrets right now?"

Both run during `powderfinger investigate run` when the relevant log sources are accessible.

## Step 2: Run an Investigation with Runtime Detection

Runtime detection is included automatically in the standard investigation pipeline:

```bash
powderfinger investigate run YOUR_TENANT_ID \
    --pattern pipeline \
    --subscription YOUR_SUBSCRIPTION_ID \
    -o /tmp/runtime-demo
```

The investigation output includes both static and runtime findings. Runtime findings are tagged with their detection domain (identity, RBAC, resource, network).

## Step 3: Review Runtime Findings

Open the findings summary:

```bash
cat /tmp/runtime-demo/findings-summary.md
```

Runtime findings appear alongside static findings with a `[runtime]` tag. Example:

```
## Runtime Findings

| Severity | Rule | Description |
|----------|------|-------------|
| Critical | impossible-travel | Sign-in from US and CN within 5 minutes |
| High | role-assignment-burst | 12 role assignments in 3 minutes |
| Medium | keyvault-enumeration | 47 Key Vault list operations in 10 minutes |
```

## Step 4: Understand the Detection Rules

Powderfinger ships with 22 runtime detection rules across 4 domains:

### Identity (6 rules)
Impossible travel, credential stuffing, brute force, MFA fatigue, legacy auth usage, anomalous sign-in patterns.

### RBAC (5 rules)
Role assignment bursts, Owner/UAA escalation, custom role creation with dangerous permissions, cross-subscription writes, policy exemption creation.

### Resource (6 rules)
Key Vault enumeration, diagnostic settings deletion, resource group deletion, storage exfiltration, mass resource modification, deployment history access.

### Network (5 rules)
NSG allow-all rules, firewall opened to 0.0.0.0/0, public IP creation, VNet peering to unknown tenants, DNS zone modification.

## Step 5: Generate a Visual Report

View findings in the interactive dashboard:

```bash
# Export as SARIF first
powderfinger investigate run YOUR_TENANT_ID --format sarif -O findings.sarif

# Generate dashboard
powderfinger report dashboard findings.sarif -o dashboard.html --open
```

Runtime findings appear in the dashboard with their ATT&CK technique mappings, showing how runtime behavior maps to adversary TTPs.

## Step 6: Set Up Continuous Monitoring

For ongoing runtime monitoring, pair with `powderfinger watch`:

```bash
# Re-run every 30 minutes, including runtime detection
powderfinger watch YOUR_TENANT_ID --interval 1800 --subscription YOUR_SUBSCRIPTION_ID
```

Each run produces a delta report showing new runtime threats since the last check. This is the recommended production setup for continuous threat detection.

## Deeper dive

- [All Features End-to-End](all-features-end-to-end.md) — every CLI command in one tutorial
- [Walkthrough](walkthrough.md) — narrative demo for screen-recording
- [Attack Paths & Choke Points](attack-paths-choke-points.md) — choke-point analysis deep-dive
- [Self-Improvement](self-improvement.md) — gym climbing in depth
- [Getting Started](getting-started.md) — quick-start guide

## Next Steps

- [Concept: Runtime Threat Detection](../concepts/runtime-threat-detection.md) — architecture and rule details
- [Continuous Validation](../howto/continuous-validation.md) — scheduled monitoring setup
- [Visualize Attack Paths](../howto/visualize-attack-paths.md) — see how runtime findings chain with static findings
- [SARIF Dashboard Reference](../reference/sarif-dashboard.md) — dashboard components
