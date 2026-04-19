//! Interactive attack path visualization as self-contained HTML.
//!
//! Converts investigation findings into a directed graph rendered with
//! Cytoscape.js.  Nodes represent Azure resources, edges represent attack
//! steps labeled with CWE IDs.  Severity drives color-coding.

use std::collections::HashMap;

use pf_agent::context::Finding;
use pf_types::Severity;
use serde::{Deserialize, Serialize};

// ── Severity helpers ────────────────────────────────────────────────

fn severity_color(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical => "#dc2626",
        Severity::High => "#ea580c",
        Severity::Medium => "#d97706",
        Severity::Low => "#65a30d",
    }
}

fn severity_rank(severity: &Severity) -> u8 {
    match severity {
        Severity::Low => 0,
        Severity::Medium => 1,
        Severity::High => 2,
        Severity::Critical => 3,
    }
}

// ── Core types ──────────────────────────────────────────────────────

/// A node in the attack graph representing an Azure resource.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackNode {
    pub id: String,
    pub label: String,
    pub resource_type: String,
    pub severity: Severity,
    pub metadata: HashMap<String, String>,
}

/// A directed edge representing an attack step between resources.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackEdge {
    pub source: String,
    pub target: String,
    pub cwe_id: String,
    pub label: String,
    pub severity: Severity,
}

/// Metadata attached to the overall attack graph.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AttackGraphMeta {
    pub title: String,
    pub generated_at: String,
    pub finding_count: usize,
}

/// A complete attack graph ready for visualization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackGraph {
    pub nodes: Vec<AttackNode>,
    pub edges: Vec<AttackEdge>,
    pub metadata: AttackGraphMeta,
}

// ── Construction ────────────────────────────────────────────────────

impl AttackGraph {
    /// Build a graph from investigation findings.
    ///
    /// Findings on the same `resource_id` are collapsed into one node whose
    /// severity equals the maximum severity across those findings.  Edges
    /// are created between consecutive resource nodes (ordered by finding
    /// index) when different resources appear in sequence.
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut node_map: HashMap<String, AttackNode> = HashMap::new();
        let mut edges: Vec<AttackEdge> = Vec::new();

        // Build nodes – one per unique resource_id.
        for f in findings {
            node_map
                .entry(f.resource_id.clone())
                .and_modify(|n| {
                    if severity_rank(&f.severity) > severity_rank(&n.severity) {
                        n.severity = f.severity.clone();
                    }
                })
                .or_insert_with(|| AttackNode {
                    id: f.resource_id.clone(),
                    label: f
                        .resource_id
                        .rsplit('/')
                        .next()
                        .unwrap_or(&f.resource_id)
                        .to_string(),
                    resource_type: f.resource_type.clone(),
                    severity: f.severity.clone(),
                    metadata: HashMap::new(),
                });
        }

        // Build edges between consecutive distinct resources.
        let mut prev: Option<&Finding> = None;
        for f in findings {
            if let Some(p) = prev
                && p.resource_id != f.resource_id
                && !edges
                    .iter()
                    .any(|e| e.source == p.resource_id && e.target == f.resource_id)
            {
                edges.push(AttackEdge {
                    source: p.resource_id.clone(),
                    target: f.resource_id.clone(),
                    cwe_id: f.cwe_id.clone(),
                    label: format!("{}: {}", f.cwe_id, f.title),
                    severity: f.severity.clone(),
                });
            }
            prev = Some(f);
        }

        let nodes: Vec<AttackNode> = node_map.into_values().collect();

        Self {
            metadata: AttackGraphMeta {
                title: "Attack Path Graph".into(),
                generated_at: chrono::Utc::now().to_rfc3339(),
                finding_count: findings.len(),
            },
            nodes,
            edges,
        }
    }

    /// Serialize nodes and edges into Cytoscape.js JSON `elements` format.
    pub fn to_cytoscape_json(&self) -> String {
        let mut elements: Vec<serde_json::Value> = Vec::new();

        for n in &self.nodes {
            elements.push(serde_json::json!({
                "data": {
                    "id": n.id,
                    "label": n.label,
                    "resource_type": n.resource_type,
                    "severity": n.severity,
                    "color": severity_color(&n.severity),
                }
            }));
        }

        for e in &self.edges {
            elements.push(serde_json::json!({
                "data": {
                    "source": e.source,
                    "target": e.target,
                    "label": e.label,
                    "cwe_id": e.cwe_id,
                    "severity": e.severity,
                    "color": severity_color(&e.severity),
                }
            }));
        }

        serde_json::to_string_pretty(&elements).unwrap_or_default()
    }

    /// Render a self-contained HTML page with an embedded Cytoscape.js graph.
    pub fn to_html(&self) -> String {
        let elements_json = self.to_cytoscape_json();
        format!(
            r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>{title}</title>
<script src="https://unpkg.com/cytoscape@3/dist/cytoscape.min.js"></script>
<script src="https://unpkg.com/dagre@0.8/dist/dagre.min.js"></script>
<script src="https://unpkg.com/cytoscape-dagre@2/cytoscape-dagre.js"></script>
<style>
  body {{ margin:0; font-family:system-ui,sans-serif; background:#0f172a; color:#e2e8f0 }}
  #cy {{ width:100%; height:85vh }}
  #info {{ padding:12px 16px; font-size:14px }}
  .legend {{ display:flex; gap:16px; padding:8px 16px }}
  .legend span {{ display:flex; align-items:center; gap:4px }}
  .dot {{ width:12px; height:12px; border-radius:50%; display:inline-block }}
</style>
</head>
<body>
<div class="legend">
  <strong>Severity:</strong>
  <span><span class="dot" style="background:#dc2626"></span>Critical</span>
  <span><span class="dot" style="background:#ea580c"></span>High</span>
  <span><span class="dot" style="background:#d97706"></span>Medium</span>
  <span><span class="dot" style="background:#65a30d"></span>Low</span>
</div>
<div id="cy"></div>
<div id="info">Click a node or edge for details.</div>
<script>
var cy = cytoscape({{
  container: document.getElementById('cy'),
  elements: {elements},
  style: [
    {{ selector: 'node', style: {{
        'label': 'data(label)',
        'background-color': 'data(color)',
        'color': '#e2e8f0',
        'text-valign': 'bottom',
        'text-margin-y': 6,
        'font-size': 11,
        'width': 36, 'height': 36,
        'border-width': 2, 'border-color': '#334155'
    }} }},
    {{ selector: 'edge', style: {{
        'label': 'data(cwe_id)',
        'line-color': 'data(color)',
        'target-arrow-color': 'data(color)',
        'target-arrow-shape': 'triangle',
        'curve-style': 'bezier',
        'font-size': 10,
        'color': '#94a3b8',
        'text-rotation': 'autorotate'
    }} }}
  ],
  layout: {{ name: 'dagre', rankDir: 'LR', nodeSep: 60, rankSep: 120 }}
}});
cy.on('tap', 'node', function(e) {{
  var d = e.target.data();
  document.getElementById('info').innerHTML =
    '<b>' + d.label + '</b> &mdash; ' + d.resource_type + ' (severity: ' + d.severity + ')';
}});
cy.on('tap', 'edge', function(e) {{
  var d = e.target.data();
  document.getElementById('info').innerHTML =
    '<b>' + d.cwe_id + '</b>: ' + d.label;
}});
</script>
</body>
</html>"##,
            title = self.metadata.title,
            elements = elements_json,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_agent::context::Finding;
    use pf_types::Severity;

    fn make_finding(id: &str, cwe: &str, resource_id: &str, severity: Severity) -> Finding {
        Finding {
            id: id.into(),
            cwe_id: cwe.into(),
            title: format!("{cwe} finding"),
            description: "test description".into(),
            severity,
            resource_id: resource_id.into(),
            resource_type: "Microsoft.Storage/storageAccounts".into(),
            evidence: "none".into(),
            remediation: None,
            confidence: 0.9,
            agent_name: "test-agent".into(),
            attack_techniques: vec![],
            compliance: vec![],
        }
    }

    #[test]
    fn empty_findings_produce_empty_graph() {
        let g = AttackGraph::from_findings(&[]);
        assert!(g.nodes.is_empty());
        assert!(g.edges.is_empty());
        assert_eq!(g.metadata.finding_count, 0);
    }

    #[test]
    fn single_finding_creates_one_node_no_edges() {
        let findings = vec![make_finding("f1", "CWE-200", "/sub/rg/sa1", Severity::High)];
        let g = AttackGraph::from_findings(&findings);
        assert_eq!(g.nodes.len(), 1);
        assert!(g.edges.is_empty());
        assert_eq!(g.nodes[0].label, "sa1");
    }

    #[test]
    fn multiple_findings_same_resource_collapse_to_one_node() {
        let findings = vec![
            make_finding("f1", "CWE-200", "/sub/rg/sa1", Severity::Low),
            make_finding("f2", "CWE-311", "/sub/rg/sa1", Severity::Critical),
        ];
        let g = AttackGraph::from_findings(&findings);
        assert_eq!(g.nodes.len(), 1);
        assert_eq!(g.nodes[0].severity, Severity::Critical);
    }

    #[test]
    fn consecutive_distinct_resources_create_edges() {
        let findings = vec![
            make_finding("f1", "CWE-200", "/sub/rg/sa1", Severity::High),
            make_finding("f2", "CWE-522", "/sub/rg/kv1", Severity::Critical),
        ];
        let g = AttackGraph::from_findings(&findings);
        assert_eq!(g.nodes.len(), 2);
        assert_eq!(g.edges.len(), 1);
        assert_eq!(g.edges[0].source, "/sub/rg/sa1");
        assert_eq!(g.edges[0].target, "/sub/rg/kv1");
        assert_eq!(g.edges[0].cwe_id, "CWE-522");
    }

    #[test]
    fn duplicate_edges_are_not_created() {
        let findings = vec![
            make_finding("f1", "CWE-200", "/sub/rg/sa1", Severity::High),
            make_finding("f2", "CWE-522", "/sub/rg/kv1", Severity::High),
            make_finding("f3", "CWE-200", "/sub/rg/sa1", Severity::High),
            make_finding("f4", "CWE-311", "/sub/rg/kv1", Severity::High),
        ];
        let g = AttackGraph::from_findings(&findings);
        let sa_to_kv = g
            .edges
            .iter()
            .filter(|e| e.source == "/sub/rg/sa1" && e.target == "/sub/rg/kv1")
            .count();
        assert_eq!(sa_to_kv, 1);
    }

    #[test]
    fn cytoscape_json_contains_nodes_and_edges() {
        let findings = vec![
            make_finding("f1", "CWE-200", "/sub/rg/sa1", Severity::Medium),
            make_finding("f2", "CWE-522", "/sub/rg/kv1", Severity::High),
        ];
        let g = AttackGraph::from_findings(&findings);
        let json = g.to_cytoscape_json();
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.len(), 3); // 2 nodes + 1 edge
    }

    #[test]
    fn html_contains_required_elements() {
        let findings = vec![make_finding(
            "f1",
            "CWE-200",
            "/sub/rg/sa1",
            Severity::Critical,
        )];
        let g = AttackGraph::from_findings(&findings);
        let html = g.to_html();
        assert!(html.contains("cytoscape"));
        assert!(html.contains("dagre"));
        assert!(html.contains("#dc2626"));
        assert!(html.contains("#ea580c"));
        assert!(html.contains("#d97706"));
        assert!(html.contains("#65a30d"));
        assert!(html.contains("Attack Path Graph"));
    }

    #[test]
    fn severity_color_mapping() {
        assert_eq!(severity_color(&Severity::Critical), "#dc2626");
        assert_eq!(severity_color(&Severity::High), "#ea580c");
        assert_eq!(severity_color(&Severity::Medium), "#d97706");
        assert_eq!(severity_color(&Severity::Low), "#65a30d");
    }

    #[test]
    fn severity_rank_ordering() {
        assert!(severity_rank(&Severity::Critical) > severity_rank(&Severity::High));
        assert!(severity_rank(&Severity::High) > severity_rank(&Severity::Medium));
        assert!(severity_rank(&Severity::Medium) > severity_rank(&Severity::Low));
    }

    #[test]
    fn graph_serialization_roundtrip() {
        let findings = vec![
            make_finding("f1", "CWE-200", "/sub/rg/sa1", Severity::High),
            make_finding("f2", "CWE-522", "/sub/rg/kv1", Severity::Critical),
        ];
        let g = AttackGraph::from_findings(&findings);
        let json = serde_json::to_string(&g).unwrap();
        let parsed: AttackGraph = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.nodes.len(), g.nodes.len());
        assert_eq!(parsed.edges.len(), g.edges.len());
    }
}
