# Runtime Threat Detection

Runtime threat detection analyzes Azure Activity Logs and Entra ID Sign-in Logs to find active adversary behavior — attacks that are happening *now*, not just misconfigurations that *could* be exploited.

## How It Differs from Static Scanning

| | Static Scanner | Runtime Detector |
|--|---------------|-----------------|
| **Data source** | ARM resource properties | Activity Logs + Sign-in Logs |
| **Finds** | Misconfigurations (CWE-based) | Active threats (behavior-based) |
| **Timing** | Point-in-time snapshot | Time-window analysis |
| **Example** | "Storage account lacks encryption" | "Someone is enumerating Key Vault secrets" |

Both engines run during `powderfinger investigate run` when their data sources are available.

## Detection Domains

The `pf-runtime` crate implements 22 detection rules across 4 domains:

### Identity (6 rules)
Impossible travel, credential stuffing, brute force, MFA fatigue, legacy auth usage, anomalous sign-in patterns.

### RBAC (5 rules)
Role assignment bursts, Owner/UAA escalation, custom role creation with dangerous permissions, cross-subscription writes, policy exemption creation.

### Resource (6 rules)
Key Vault enumeration, diagnostic settings deletion, resource group deletion, storage exfiltration, mass resource modification, deployment history access.

### Network (5 rules)
NSG allow-all rules, firewall opened to 0.0.0.0/0, public IP creation, VNet peering to unknown tenants, DNS zone modification.

## Architecture

```mermaid
graph LR
    AL[Activity Logs] --> Engine[Detection Engine]
    SL[Sign-in Logs] --> Engine
    Engine --> Rules[22 Detection Rules]
    Rules --> Findings[Runtime Findings]
    Findings --> Merge[Finding Merger]
```

The runtime detector pulls logs via the Azure Monitor REST API, applies time-window analysis, and produces findings with the same `Finding` type used by the static scanner — so they merge seamlessly in the investigation output.

## Relationship to Other Features

- [Continuous Validation](continuous-validation.md) — pairs with `powderfinger watch` for ongoing monitoring
- [MITRE ATT&CK Mapping](mitre-attack-mapping.md) — runtime findings carry ATT&CK technique tags
- [How-To: Runtime Threat Detection](../howto/runtime-threat-detection.md) — step-by-step usage
- [Tutorial: Runtime Threats](../tutorials/runtime-threats.md) — guided walkthrough
- [Crate Reference — pf-runtime](../reference/crates.md#pf-runtime) for the API
