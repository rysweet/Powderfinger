# How to Visualize Attack Path Graphs

Generate and render attack path graphs from killchains or investigation findings.

## Prerequisites

A completed investigation run or a composed killchain. The graph builder works
with both.

## Generate a Graph from a Killchain

```bash
powderfinger graph render CWE-532 CWE-522 CWE-269 --format mermaid
```

Output (stdout):

```mermaid
graph TD
    N0["CWE-532<br/>Log Info Exposure<br/>score: 7.2"]
    N1["CWE-522<br/>Weak Credentials<br/>score: 8.1"]
    N2["CWE-269<br/>Privilege Escalation<br/>score: 9.0"]
    N0 -->|"exploitability: 0.85"| N1
    N1 -->|"exploitability: 0.72"| N2
```

Supported formats: `mermaid` (default), `dot` (Graphviz), `json` (raw graph structure).

## Generate from Investigation Findings

Point `graph render` at a completed investigation run directory:

```bash
powderfinger graph render --from-findings ./investigate --format dot -o attack.dot
```

The command reads `findings.json` or `investigation-report.json`, extracts the
CWE chain, and builds the graph automatically. Findings without valid CWE IDs
are excluded.

## Find Critical Paths

Compute the highest-exploitability paths through the graph:

```bash
powderfinger graph paths CWE-532 CWE-522 CWE-269 CWE-798 CWE-284 \
    --max-paths 5
```

```
Critical Paths (top 5 of 8):

  Path 1 (score: 24.3):
    CWE-532 → CWE-522 → CWE-798 → CWE-284
    Exploitability: 0.85 → 0.72 → 0.91

  Path 2 (score: 21.7):
    CWE-532 → CWE-522 → CWE-269
    Exploitability: 0.85 → 0.72

  ...
```

Default `--max-paths` is 10. The DFS is bounded to depth 100 and 10,000
visited nodes to prevent runaway computation on large graphs.

## Validate a Graph

Check for cycles, disconnected components, and limit violations:

```bash
powderfinger graph validate CWE-79 CWE-89 CWE-269 CWE-284
```

```
✓ Graph valid: 4 nodes, 3 edges, 0 cycles, 1 connected component
```

If the killchain produces more than 1,000 nodes or 5,000 edges, the command
fails with a clear error:

```
Error: graph exceeds maximum node count (1203 > 1000)
```

## Render to HTML

Generate a self-contained HTML file with an interactive graph:

```bash
powderfinger graph render CWE-532 CWE-522 CWE-269 \
    --format mermaid \
    -o graph.html \
    --html
```

The `--html` flag wraps the Mermaid output in a standalone HTML page with
embedded rendering. No external CDN or JavaScript is loaded.

## Combine with Investigation Output

A common workflow: investigate, then visualize the attack surface.

```bash
# Step 1: Investigate
powderfinger investigate run $TENANT_ID \
    --pattern swarm -o ./investigate

# Step 2: Render attack graph
powderfinger graph render --from-findings ./investigate \
    --format mermaid -o attack-graph.md

# Step 3: Find critical paths
powderfinger graph paths --from-findings ./investigate --max-paths 3
```

## Render Formats

| Format | Flag | Use Case |
|--------|------|----------|
| Mermaid | `--format mermaid` | Markdown docs, GitHub rendering |
| Graphviz DOT | `--format dot` | `dot -Tpng` or other Graphviz tools |
| JSON | `--format json` | Programmatic consumption |
| HTML | `--format mermaid --html` | Standalone browser viewing |

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Graph generated successfully |
| 1 | Invalid CWE ID or missing findings |
| 2 | Graph exceeds node/edge limits |
| 3 | Cycle detected in graph |

## Safety Limits

Attack path computation enforces hard limits to prevent denial-of-service on
large inputs:

- **Max nodes**: 1,000
- **Max edges**: 5,000
- **DFS depth**: 100
- **Visited set**: 10,000

These are not configurable. If your killchain exceeds these limits, split it
into smaller sub-chains.

## See Also

- [Attack Graph API Reference](../reference/attack-graph-api.md) — Types and programmatic API
- [Enrichment Pipeline](../concepts/enrichment-pipeline.md) — How findings are enriched before graph construction
- [Generate Killchains](generate-killchain.md) — Creating the input killchains
