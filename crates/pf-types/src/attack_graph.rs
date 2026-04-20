use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::killchain::{Killchain, KillchainPhase};
use crate::weakness::Severity;

/// A node in the attack path graph — either a resource or a weakness/exploit step.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttackNode {
    pub id: String,
    pub label: String,
    pub node_type: AttackNodeType,
    pub cwe_id: Option<String>,
    pub severity: Severity,
    pub phase: KillchainPhase,
    pub exploitability_score: f64,
    pub internet_exposed: bool,
    pub high_value: bool,
}

/// Whether a node represents an exploit step or a resource target.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttackNodeType {
    EntryPoint,
    ExploitStep,
    Resource,
    HighValueTarget,
}

/// A directed edge in the attack path graph.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttackEdge {
    pub from: String,
    pub to: String,
    pub label: String,
    pub data_flow: String,
}

/// Complete attack path graph with scored nodes and edges.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttackGraph {
    pub id: String,
    pub name: String,
    pub nodes: Vec<AttackNode>,
    pub edges: Vec<AttackEdge>,
    pub total_risk_score: f64,
}

impl AttackGraph {
    /// Build an attack graph from a composed killchain.
    pub fn from_killchain(killchain: &Killchain) -> Self {
        let mut nodes = Vec::new();
        let mut edges = Vec::new();

        let steps = killchain.ordered_steps();
        let step_count = steps.len();

        for (idx, step) in steps.iter().enumerate() {
            let reachability = reachability_factor(idx, step_count);
            let severity_weight = severity_to_weight(&step.weakness.severity);
            let score = compute_exploitability(severity_weight, reachability);

            let is_entry = idx == 0
                || matches!(
                    step.phase,
                    KillchainPhase::InitialAccess | KillchainPhase::Reconnaissance
                );
            let is_high_value = matches!(
                step.phase,
                KillchainPhase::Exfiltration | KillchainPhase::Impact | KillchainPhase::Collection
            );

            let node_type = if is_entry {
                AttackNodeType::EntryPoint
            } else if is_high_value {
                AttackNodeType::HighValueTarget
            } else {
                AttackNodeType::ExploitStep
            };

            nodes.push(AttackNode {
                id: step.id.clone(),
                label: step.weakness.name.clone(),
                node_type,
                cwe_id: step.weakness.cwe_id.clone(),
                severity: step.weakness.severity.clone(),
                phase: step.phase.clone(),
                exploitability_score: score,
                internet_exposed: is_entry,
                high_value: is_high_value,
            });
        }

        for conn in &killchain.connections {
            edges.push(AttackEdge {
                from: conn.from_step.clone(),
                to: conn.to_step.clone(),
                label: conn.description.clone(),
                data_flow: conn.data_flow.clone(),
            });
        }

        let total_risk_score = if nodes.is_empty() {
            0.0
        } else {
            nodes.iter().map(|n| n.exploitability_score).sum::<f64>() / nodes.len() as f64
        };

        AttackGraph {
            id: killchain.id.clone(),
            name: killchain.name.clone(),
            nodes,
            edges,
            total_risk_score,
        }
    }

    /// Render the graph as a Mermaid diagram string.
    pub fn to_mermaid(&self) -> String {
        let mut out = String::from("graph LR\n");
        for node in &self.nodes {
            let shape = match node.node_type {
                AttackNodeType::EntryPoint => format!("(({}))", mermaid_escape(&node.label)),
                AttackNodeType::HighValueTarget => {
                    format!("[[{}]]", mermaid_escape(&node.label))
                }
                AttackNodeType::ExploitStep => format!("[{}]", mermaid_escape(&node.label)),
                AttackNodeType::Resource => format!("({})", mermaid_escape(&node.label)),
            };
            let cwe_tag = node.cwe_id.as_deref().unwrap_or("");
            let score_label = format!("{cwe_tag} score={:.1}", node.exploitability_score);
            let safe_id = mermaid_escape_id(&node.id);
            out.push_str(&format!(
                "    {id}{shape}\n    {id} -.- {id}_info[\"{score}\"]\n",
                id = safe_id,
                shape = shape,
                score = mermaid_escape(&score_label),
            ));
        }
        for edge in &self.edges {
            out.push_str(&format!(
                "    {} -->|{}| {}\n",
                mermaid_escape_id(&edge.from),
                mermaid_escape(&edge.label),
                mermaid_escape_id(&edge.to)
            ));
        }
        out
    }

    /// Render the graph as a DOT/GraphViz string.
    pub fn to_dot(&self) -> String {
        let mut out = format!("digraph \"{}\" {{\n", dot_escape(&self.name));
        out.push_str("    rankdir=LR;\n");
        out.push_str("    node [fontname=\"Helvetica\"];\n\n");

        for node in &self.nodes {
            let (shape, color) = match node.node_type {
                AttackNodeType::EntryPoint => ("oval", "red"),
                AttackNodeType::HighValueTarget => ("doubleoctagon", "gold"),
                AttackNodeType::ExploitStep => ("box", "orange"),
                AttackNodeType::Resource => ("ellipse", "lightblue"),
            };
            let cwe = node.cwe_id.as_deref().unwrap_or("");
            out.push_str(&format!(
                "    \"{}\" [label=\"{}\\n{}\\nscore={:.1}\" shape={} style=filled fillcolor={}];\n",
                dot_escape(&node.id),
                dot_escape(&node.label),
                dot_escape(cwe),
                node.exploitability_score,
                shape,
                color,
            ));
        }

        out.push('\n');
        for edge in &self.edges {
            out.push_str(&format!(
                "    \"{}\" -> \"{}\" [label=\"{}\"];\n",
                dot_escape(&edge.from),
                dot_escape(&edge.to),
                dot_escape(&edge.label),
            ));
        }

        out.push_str("}\n");
        out
    }

    /// Return nodes sorted by exploitability score (highest first).
    pub fn critical_path(&self) -> Vec<&AttackNode> {
        let mut sorted: Vec<&AttackNode> = self.nodes.iter().collect();
        sorted.sort_by(|a, b| {
            b.exploitability_score
                .partial_cmp(&a.exploitability_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        sorted
    }

    /// Look up a node by ID.
    pub fn find_node(&self, id: &str) -> Option<&AttackNode> {
        self.nodes.iter().find(|n| n.id == id)
    }

    /// Return a map of node_id → list of successor node IDs.
    pub fn adjacency(&self) -> HashMap<String, Vec<String>> {
        let mut adj: HashMap<String, Vec<String>> = HashMap::new();
        for edge in &self.edges {
            adj.entry(edge.from.clone())
                .or_default()
                .push(edge.to.clone());
        }
        adj
    }
}

fn severity_to_weight(severity: &Severity) -> f64 {
    match severity {
        Severity::Critical => 10.0,
        Severity::High => 8.0,
        Severity::Medium => 5.0,
        Severity::Low => 2.0,
    }
}

/// Nodes closer to the entry point (lower index) are more reachable.
fn reachability_factor(index: usize, total: usize) -> f64 {
    if total <= 1 {
        return 1.0;
    }
    1.0 - (index as f64 / total as f64) * 0.5
}

/// Score = severity_weight * reachability, normalized to 0..10.
fn compute_exploitability(severity_weight: f64, reachability: f64) -> f64 {
    (severity_weight * reachability).min(10.0)
}

fn mermaid_escape(s: &str) -> String {
    s.replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Escape node/edge IDs for Mermaid (only allow alphanumeric, dash, underscore).
fn mermaid_escape_id(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn dot_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
#[path = "attack_graph_tests.rs"]
mod tests;
