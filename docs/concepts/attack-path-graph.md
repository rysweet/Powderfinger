# Attack Path Graph

The attack path graph models how individual findings chain together into exploitable attack paths — from internet-exposed entry points to high-value resources. Each node carries an exploitability score, and the graph reveals which paths pose the greatest risk.

## Data Model

### AttackGraph

```rust
pub struct AttackGraph {
    pub name: String,
    pub nodes: Vec<AttackNode>,
    pub edges: Vec<AttackEdge>,
    pub risk_score: f64,
    pub critical_path: Vec<String>,
}
```

### AttackNode

```rust
pub struct AttackNode {
    pub id: String,
    pub cwe_id: String,
    pub label: String,
    pub exploitability_score: f64,  // 0.0–10.0
    pub node_type: NodeType,        // Entry, ExploitStep, HighValue
}
```

### Scoring

Each node's exploitability score (0–10) is derived from:

- CWE severity (CVSS-aligned)
- Position in the chain (entry points score lower than targets)
- Reachability from internet-exposed surfaces

The graph-level `risk_score` is the maximum exploitability along the critical path.

## Output Formats

Generate attack path graphs with `powderfinger report attack-paths`:

| Format | Use Case |
|--------|----------|
| `mermaid` | Embed in Markdown, README, PRs |
| `dot` | Render with GraphViz (`dot -Tpng`) |
| `json` | Programmatic consumption |

## Visual Encoding

- **Red nodes** — entry points (internet-exposed, attacker's first foothold)
- **Orange nodes** — exploit steps (lateral movement, data flow)
- **Gold nodes** — high-value targets (attacker's goal)

## Interactive HTML Visualization

Investigation HTML output includes an interactive Cytoscape.js attack path visualization. Click nodes to inspect CWE details, drag to rearrange, zoom to navigate.

## Relationship to Other Modules

- [Choke-Point Analysis](choke-point-analysis.md) — identifies high-impact remediation targets from the graph
- [Risk Scoring](risk-scoring.md) — the graph's `risk_score` feeds the aggregate risk dashboard
- [How-To: Visualize Attack Paths](../howto/visualize-attack-paths.md) — step-by-step usage
- [CLI Reference — report attack-paths](../reference/cli.md#report-attack-paths) for full options
