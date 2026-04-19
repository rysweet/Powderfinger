# How-To: Runtime Threat Detection

Detect active threats in your Azure tenant by analyzing Activity Logs and Entra ID Sign-in Logs. This complements the static scanner, which finds misconfigurations.

## Prerequisites

- Azure CLI authenticated (`az login`) with **Log Analytics Reader** role
- An Azure subscription with Activity Logs and (optionally) Entra ID Sign-in Logs enabled

## Run Runtime Detection

The `pf-runtime` crate provides 22 detection rules across 4 domains. It is integrated into the investigation pipeline:

```bash
# Standard investigation includes runtime detection when Activity Logs are accessible
powderfinger investigate run <tenant-id> --pattern pipeline
```

Runtime findings appear alongside static findings in the report, tagged with their detection source.

## What Gets Detected

### Identity Threats
- Impossible travel (sign-ins from geographically distant locations within a short window)
- Credential stuffing (high-volume failed sign-ins across many accounts)
- Brute force (repeated failures from a single source IP)
- MFA fatigue (repeated MFA prompts suggesting push-notification abuse)
- Legacy auth (use of deprecated protocols like POP3, IMAP, SMTP)

### RBAC Abuse
- Role assignment burst (many role assignments in a short window)
- Owner escalation (assignment to Owner/User Access Administrator)
- Custom role creation with dangerous permissions
- Cross-subscription writes
- Policy exemption creation

### Resource Manipulation
- Key Vault enumeration (listing secrets/keys across vaults)
- Diagnostic settings deletion (covering tracks)
- Resource group deletion
- Storage exfiltration (unusual download patterns)

### Network Changes
- NSG allow-all rules
- Firewall opened to 0.0.0.0/0
- Public IP creation
- VNet peering to unknown tenants

## Combine with Continuous Validation

For ongoing monitoring, pair runtime detection with [`powderfinger watch`](continuous-validation.md):

```bash
# Re-run investigation (including runtime detection) every 30 minutes
powderfinger watch <tenant-id> --interval 1800
```

New runtime findings will appear in the delta report as "new findings."

## See Also

- [Concept: Runtime Threat Detection](../concepts/runtime-threat-detection.md) for architecture and rule details
- [Tutorial: Runtime Threats](../tutorials/runtime-threats.md) for a guided walkthrough
- [Concept: Continuous Validation](../concepts/continuous-validation.md) for scheduled monitoring
- [Crate Reference — pf-runtime](../reference/crates.md#pf-runtime) for the API
