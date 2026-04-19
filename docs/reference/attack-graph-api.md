# Attack Graph API Reference

Types, construction, rendering, and safety limits for attack path graphs.

## Overview

The attack graph system converts killchains into directed acyclic graphs where
nodes represent CWE-based attack steps and edges carry exploitability scores.
The graph supports critical path analysis, cycle detection, and multiple
rendering formats.

## Types

All types are in `pf_types::attack_graph` and derive
`Serialize, Deserialize, Debug, Clone`.

### AttackGraph

```rust
pub struct AttackGraph {
    pub name: String,
    pub nodes: Vec<AttackNode>,
    pub edges: Vec<AttackEdge>,
}
```

**Methods:**

| Method | Signature | Description |
|--------|-----------|-------------|
| `node_count` | `(&self) -> usize` | Number of nodes |
| `edge_count` | `(&self) -> usize` | Number of edges |
| `compute_critical_paths` | `(&self, max_paths: usize) -> Vec<AttackPath>` | Top-N highest-score paths (default: 10) |
| `to_mermaid` | `(&self) -> String` | Render as Mermaid graph TD |
| `to_dot` | `(&self) -> String` | Render as Graphviz DOT |
| `to_json` | `(&self) -> String` | Serialize as JSON |

### AttackNode

```rust
pub struct AttackNode {
    pub id: String,
    pub cwe_id: String,
    pub label: String,
    pub node_type: AttackNodeType,
    pub severity: Severity,
    pub attack_techniques: Vec<AttackTechnique>,
}
```

### AttackNodeType

```rust
pub enum AttackNodeType {
    Entry,
    Step,
    Pivot,
    Goal,
}
```

### AttackEdge

```rust
pub struct AttackEdge {
    pub source: String,
    pub target: String,
    pub exploitability: ExploitabilityScore,
    pub label: String,
}
```

### ExploitabilityScore

```rust
pub struct ExploitabilityScore(f64);
```

Score in `[0.0, 10.0]`. Construction enforces:

- NaN → 0.0
- +infinity → 0.0
- -infinity → 0.0
- Values > 10.0 → 10.0
- Values < 0.0 → 0.0

```rust
let score = ExploitabilityScore::new(7.5);   // Ok: 7.5
let score = ExploitabilityScore::new(f64::NAN); // Becomes 0.0
let score = ExploitabilityScore::new(15.0);  // Clamped to 10.0
```

### AttackPath

```rust
pub struct AttackPath {
    pub nodes: Vec<String>,
    pub edges: Vec<ExploitabilityScore>,
    pub total_score: f64,
}
```

### AttackComplexity

```rust
pub enum AttackComplexity {
    Low,
    Medium,
    High,
}
```

### GraphError

```rust
#[derive(Debug, thiserror::Error)]
pub enum GraphError {
    #[error("graph exceeds maximum node count ({0} > {1})")]
    TooManyNodes(usize, usize),

    #[error("graph exceeds maximum edge count ({0} > {1})")]
    TooManyEdges(usize, usize),

    #[error("cycle detected at node {0}")]
    CycleDetected(String),
}
```

## Construction

### From a Killchain

```rust
use pf_composer::graph_builder::build_attack_graph;
use pf_types::Killchain;

let killchain: Killchain = /* ... */;
let graph = build_attack_graph(&killchain)?; // Result<AttackGraph, GraphError>
```

### Composite Graph (Multiple Killchains)

```rust
use pf_composer::graph_builder::build_composite_graph;

let killchains: Vec<Killchain> = /* ... */;
let graph = build_composite_graph(&killchains, "combined-attack-surface")?;
```

Both functions return `Result<AttackGraph, GraphError>`. They enforce:

- **Max nodes**: 1,000
- **Max edges**: 5,000

If the killchain exceeds these limits, a `GraphError::TooManyNodes` or
`GraphError::TooManyEdges` error is returned.

## Scoring

Edge exploitability scores are computed by `pf_composer::scoring`:

```rust
use pf_composer::scoring::compute_exploitability;

let score = compute_exploitability(&source_weakness, &target_weakness);
// ExploitabilityScore in [0.0, 10.0]
```

Factors:

| Factor | Weight | Source |
|--------|--------|--------|
| CVSS base score | 0.4 | CWE severity |
| Attack complexity | 0.3 | CWE metadata |
| Resource adjacency | 0.2 | Terraform resource graph |
| Privilege delta | 0.1 | Step connection type |

## Critical Path Analysis

```rust
let paths = graph.compute_critical_paths(5); // top 5 paths
for path in &paths {
    println!("Score: {:.1}, Steps: {}", path.total_score, path.nodes.join(" → "));
}
```

The DFS is bounded:

- **Max depth**: 100
- **Max visited**: 10,000

If these limits are hit, the search returns the best paths found so far rather
than erroring.

## Rendering

### Mermaid

```rust
let mermaid = graph.to_mermaid();
```

All node labels and edge labels are escaped to prevent Mermaid injection.
Characters `"`, `<`, `>`, `&`, and backticks are HTML-entity-encoded.

### Graphviz DOT

```rust
let dot = graph.to_dot();
```

Labels are escaped for DOT syntax. Pipe to `dot -Tpng` or `dot -Tsvg` for
image output.

### JSON

```rust
let json = graph.to_json();
```

Standard serde JSON serialization of the `AttackGraph` struct.

## Safety Invariants

1. **No non-finite scores** — `ExploitabilityScore::new()` replaces NaN/infinity with 0.0
2. **No oversized graphs** — Construction fails at 1,000 nodes / 5,000 edges
3. **No unbounded DFS** — Path computation caps at depth 100 / 10,000 visited
4. **No injection in output** — Mermaid and DOT renderers escape all labels
5. **No cycles** — Graph construction detects and rejects cyclic inputs

## See Also

- [How to Visualize Attack Graphs](../howto/attack-graphs.md) — CLI usage guide
- [Enrichment Pipeline](../concepts/enrichment-pipeline.md) — How ATT&CK data flows into graph nodes
- [Crate Reference](crates.md) — `pf-composer` crate details
