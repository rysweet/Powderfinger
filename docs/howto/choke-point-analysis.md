# How to Use Choke-Point Analysis

Choke-point analysis identifies the highest-impact remediation targets from investigation findings. This guide shows how to use it in your investigation workflow.

> **Status: Stub** — Choke-point analysis types exist but are not yet wired into the investigation pipeline or CLI. This guide describes the intended usage once the feature is complete.

## Prerequisites

- A completed investigation run (see `powderfinger investigate run`)
- Investigation findings (static scanner or LLM agents)

## Planned CLI Usage

Once integrated, choke-point analysis will run automatically during `powderfinger investigate run`. The report will appear in the investigation output alongside the attack graph and risk score:

```bash
powderfinger investigate run TENANT_ID --subscription SUB_ID --pattern swarm
```

The output directory will contain:

```
investigation-output/
├── investigation-report.json    # Full report including choke points
├── findings.sarif               # SARIF findings
├── attack-graph.html            # Interactive Cytoscape.js visualization
└── choke-point-report.json      # Standalone choke-point report
```

## Reading the Choke-Point Report

The `choke-point-report.json` will list resources ranked by path coverage:

```json
{
  "choke_points": [
    {
      "resource_id": "/subscriptions/.../kv-prod-01",
      "label": "kv-prod-01",
      "path_count": 7,
      "cwe_ids": ["CWE-522", "CWE-798"]
    }
  ],
  "total_paths": 15
}
```

Key fields:

| Field | Meaning |
|-------|---------|
| `path_count` | Number of attack paths passing through this resource |
| `cwe_ids` | Specific weaknesses to address on this resource |

## Prioritizing Remediation

Use choke points to build a remediation plan:

1. **Start with the highest `path_count`** — this resource sits on the most attack paths.

2. **Check `cwe_ids`** — the specific CWEs tell you what to fix. For example, CWE-522 on a Key Vault means insufficient credential protection.

3. **Compare with `risk_score`** — if the overall risk score is already Low, choke-point remediation may be lower priority than new feature work.

## Combining with Other Analysis Views

Choke-point analysis is one of three complementary views in the investigation output:

| View | Question Answered | Best For |
|------|-------------------|----------|
| Attack Graph | "What can attackers reach?" | Visual topology review |
| Risk Score | "How bad is it overall?" | Executive dashboards, trend tracking |
| Choke Points | "Where should I fix first?" | Remediation planning, sprint prioritization |

## Programmatic Access

The types are available from the `pf-investigate` crate:

```rust
use pf_investigate::choke_points::{ChokePoint, ChokePointReport};
```

The analysis algorithm and constructor methods are not yet implemented. Currently only the data types (`ChokePoint`, `ChokePointReport`) are defined. See `crates/pf-investigate/src/choke_points.rs` for the current stub.

## Troubleshooting

**No choke points found**: This happens when all findings are on isolated resources with no shared attack paths. The attack graph has nodes but no edges. This is good — it means no multi-step attack chains exist.

**Choke points don't match my expectations**: Check the attack graph HTML visualization to verify the topology. Choke-point analysis is only as good as the underlying findings — improve scanner coverage or add LLM agents for better results.
