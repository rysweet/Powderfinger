# How-To: Visualize Attack Paths

Generate visual attack path graphs from CWE killchains to understand how vulnerabilities chain together and where the critical paths are.

## Quick Start

```bash
# Mermaid diagram (paste into any Markdown renderer)
powderfinger report attack-paths CWE-532 CWE-522 CWE-269

# GraphViz PNG
powderfinger report attack-paths CWE-532 CWE-522 CWE-269 --format dot \
  | dot -Tpng -o attack-paths.png

# JSON for programmatic use
powderfinger report attack-paths CWE-532 CWE-522 CWE-269 --format json
```

## Understanding the Output

### Mermaid Format

```mermaid
graph LR
    CWE-532["CWE-532: Log Exposure<br/>Score: 6.2"] --> CWE-522["CWE-522: Weak Credentials<br/>Score: 7.8"]
    CWE-522 --> CWE-269["CWE-269: Privilege Escalation<br/>Score: 9.1"]
    style CWE-532 fill:#ff6666
    style CWE-269 fill:#ffd700
```

- **Red nodes** — entry points (internet-exposed, attacker's first foothold)
- **Orange nodes** — exploit steps (lateral movement, data flow)
- **Gold nodes** — high-value targets (the attacker's goal)

### Score Annotations

Each node shows an exploitability score (0–10):

- **0–3**: Low — requires significant effort or insider access
- **4–6**: Medium — exploitable with moderate skill
- **7–10**: High/Critical — easily exploitable, high impact

### Summary Output

The command prints a summary to stderr:

```
Graph: CWE-532 → CWE-522 → CWE-269
  Nodes: 3  Edges: 2
  Risk Score: 9.1
  Critical Path: CWE-532 (6.2) → CWE-522 (7.8) → CWE-269 (9.1)
```

## Combine with Investigation Results

After an investigation, use the SARIF findings to generate a dashboard:

```bash
# Run investigation with SARIF output
powderfinger investigate run <tenant-id> --format sarif -O findings.sarif

# Generate interactive HTML dashboard
powderfinger report dashboard findings.sarif -o dashboard.html --open
```

The HTML dashboard includes an interactive Cytoscape.js attack path visualization with click-to-inspect nodes.

## Identifying Choke Points

Use attack path graphs as input to choke-point analysis — see [Choke-Point Analysis](choke-point-analysis.md) for how to identify which resources to remediate first.

## See Also

- [Concept: Attack Path Graph](../concepts/attack-path-graph.md) for the data model and scoring
- [Concept: Choke-Point Analysis](../concepts/choke-point-analysis.md) for remediation prioritization
- [Tutorial: Attack Paths & Choke Points](../tutorials/attack-paths-choke-points.md) for a guided walkthrough
- [CLI Reference — report attack-paths](../reference/cli.md#report-attack-paths) for full options
