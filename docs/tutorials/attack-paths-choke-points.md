# Tutorial: Visualize Attack Paths and Choke Points

This tutorial walks you through generating attack path graphs, identifying choke points, and using the interactive HTML visualization to understand how vulnerabilities chain together.

**Time:** ~15 minutes. **Azure required:** No (uses offline CWE data).

## What You'll Learn

- How to generate attack path graphs from CWE killchains
- How to read exploitability scores
- How to identify choke points for remediation prioritization
- How to use the interactive HTML visualization

## Prerequisites

- Powderfinger binary built (`cargo build --release --bin powderfinger`)

## Step 1: Generate an Attack Path Graph

Start with a simple killchain of three CWEs:

```bash
powderfinger report attack-paths CWE-532 CWE-522 CWE-269
```

This outputs a Mermaid diagram showing the attack path:

```mermaid
graph LR
    CWE-532["CWE-532: Log Exposure<br/>Score: 6.2"] --> CWE-522["CWE-522: Weak Credentials<br/>Score: 7.8"]
    CWE-522 --> CWE-269["CWE-269: Privilege Escalation<br/>Score: 9.1"]
    style CWE-532 fill:#ff6666
    style CWE-269 fill:#ffd700
```

The path tells a story: an attacker finds exposed logs (CWE-532), extracts weak credentials (CWE-522), and escalates privileges (CWE-269).

## Step 2: Understand Exploitability Scores

Each node carries a score from 0 to 10:

| Range | Rating | Meaning |
|-------|--------|---------|
| 0–3 | Low | Requires significant effort or insider access |
| 4–6 | Medium | Exploitable with moderate skill |
| 7–10 | High/Critical | Easily exploitable, high impact |

The **critical path** (printed to stderr) shows the highest-scoring route through the graph:

```
Graph: CWE-532 → CWE-522 → CWE-269
  Nodes: 3  Edges: 2
  Risk Score: 9.1
  Critical Path: CWE-532 (6.2) → CWE-522 (7.8) → CWE-269 (9.1)
```

## Step 3: Try Different Output Formats

### GraphViz PNG

```bash
powderfinger report attack-paths CWE-532 CWE-522 CWE-269 --format dot \
  | dot -Tpng -o attack-path.png
```

Color coding:

- **Red nodes** — entry points (internet-exposed, attacker's first foothold)
- **Orange nodes** — exploit steps (lateral movement)
- **Gold nodes** — high-value targets (attacker's goal)

### JSON (programmatic)

```bash
powderfinger report attack-paths CWE-532 CWE-522 CWE-269 --format json | jq .
```

The JSON output includes the full `AttackGraph` struct with nodes, edges, and scores.

## Step 4: Generate an Interactive HTML Visualization

After running an investigation, the HTML report includes an interactive Cytoscape.js attack path visualization:

```bash
# Run investigation with HTML output
powderfinger investigate run <TENANT_ID> --format html -O report.html

# Or generate a SARIF dashboard with attack paths
powderfinger investigate run <TENANT_ID> --format sarif -O findings.sarif
powderfinger report dashboard findings.sarif -o dashboard.html --open
```

In the interactive view:

- **Click** a node to see its CWE details, severity, and associated findings
- **Drag** nodes to rearrange the layout
- **Zoom** with scroll wheel
- **Hover** edges to see the attack step description

## Step 5: Identify Choke Points

Choke points are resources that sit on multiple attack paths. Remediating a choke point eliminates several attack chains at once.

After an investigation, the choke-point report appears in the output:

```bash
cat /tmp/investigation/choke-point-report.json | jq '.choke_points[:3]'
```

```json
[
  {
    "resource_id": "/subscriptions/.../kv-prod-01",
    "label": "kv-prod-01",
    "path_count": 7,
    "cwe_ids": ["CWE-522", "CWE-798"]
  },
  {
    "resource_id": "/subscriptions/.../sa-prod-01",
    "label": "sa-prod-01",
    "path_count": 5,
    "cwe_ids": ["CWE-200", "CWE-732"]
  }
]
```

**Interpretation**: Remediating `kv-prod-01` eliminates 7 out of 15 attack paths. It should be the first remediation target.

## Step 6: Build a Larger Killchain

Try a more realistic multi-step killchain:

```bash
powderfinger report attack-paths \
  CWE-287 CWE-200 CWE-284 CWE-522 CWE-269 CWE-311 \
  --format dot | dot -Tpng -o complex-path.png
```

This models: broken auth → info leak → access control failure → weak credentials → privilege escalation → missing encryption. The graph reveals which steps are most exploitable and where defenses should focus.

## Deeper dive

- [All Features End-to-End](all-features-end-to-end.md) — every CLI command in one tutorial
- [Walkthrough](walkthrough.md) — narrative demo for screen-recording
- [Runtime Threats](runtime-threats.md) — Activity-Log + Sign-in-Log threat hunting
- [Self-Improvement](self-improvement.md) — gym climbing in depth
- [Getting Started](getting-started.md) — quick-start guide

## Next Steps

- [Concept: Attack Path Graph](../concepts/attack-path-graph.md) — data model and scoring algorithm
- [Concept: Choke-Point Analysis](../concepts/choke-point-analysis.md) — how choke points are identified
- [How-To: Choke-Point Analysis](../howto/choke-point-analysis.md) — using choke points for remediation planning
- [CLI Reference — report attack-paths](../reference/cli.md#report-attack-paths) for full command options
- [SARIF Dashboard Reference](../reference/sarif-dashboard.md) — dashboard details
