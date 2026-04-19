//! `powderfinger report attack-paths` — build and render attack path graphs.

use anyhow::Result;
use pf_composer::KillchainComposer;
use pf_cwe::embedded_catalog;
use pf_terraform::TerraformGenerator;
use pf_terrain::planner::TerrainPlanner;
use pf_types::attack_graph::AttackGraph;
use pf_types::killchain::Killchain;

/// Output format for the attack-path graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphFormat {
    Mermaid,
    Dot,
    Json,
}

impl GraphFormat {
    pub fn from_str_loose(s: &str) -> Result<Self> {
        match s.to_lowercase().as_str() {
            "mermaid" | "md" => Ok(Self::Mermaid),
            "dot" | "graphviz" => Ok(Self::Dot),
            "json" => Ok(Self::Json),
            other => anyhow::bail!("Unknown format '{other}'. Use mermaid, dot, or json"),
        }
    }
}

/// Entry point: build a killchain from CWE IDs, convert to attack graph, render.
pub fn attack_paths(cwe_ids: &[String], format: GraphFormat) -> Result<()> {
    if cwe_ids.is_empty() {
        anyhow::bail!("At least one CWE ID is required");
    }

    let killchain = build_killchain(cwe_ids)?;
    let graph = AttackGraph::from_killchain(&killchain);

    render(&graph, format);
    print_summary(&graph);
    Ok(())
}

fn build_killchain(cwe_ids: &[String]) -> Result<Killchain> {
    let catalog = embedded_catalog();
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();

    let mut weaknesses = Vec::new();
    for cwe_id in cwe_ids {
        let (weakness, phase, _identity) =
            crate::commands::build_weakness_from_cwe(cwe_id, catalog, &planner, &generator)?;
        weaknesses.push((weakness, phase));
    }

    let name = format!("attack-path-{}", cwe_ids.join("-"));
    let desc = format!("Attack path graph for {}", cwe_ids.join(", "));
    let kc = composer.compose(&name, &desc, weaknesses)?;
    Ok(kc)
}

fn render(graph: &AttackGraph, format: GraphFormat) {
    match format {
        GraphFormat::Mermaid => {
            println!("```mermaid");
            print!("{}", graph.to_mermaid());
            println!("```");
        }
        GraphFormat::Dot => {
            print!("{}", graph.to_dot());
        }
        GraphFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(graph).unwrap_or_else(|e| format!("Error: {e}"))
            );
        }
    }
}

fn print_summary(graph: &AttackGraph) {
    eprintln!();
    eprintln!(
        "Attack Graph: {} ({} nodes, {} edges)",
        graph.name,
        graph.nodes.len(),
        graph.edges.len()
    );
    eprintln!("Overall risk score: {:.1}/10.0", graph.total_risk_score);
    eprintln!();
    eprintln!("Critical path (by exploitability):");
    for (i, node) in graph.critical_path().iter().enumerate() {
        let cwe = node.cwe_id.as_deref().unwrap_or("N/A");
        eprintln!(
            "  {}. {} [{}] — score={:.1}, phase={:?}",
            i + 1,
            node.label,
            cwe,
            node.exploitability_score,
            node.phase,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_graph_format_parsing() {
        assert_eq!(
            GraphFormat::from_str_loose("mermaid").unwrap(),
            GraphFormat::Mermaid
        );
        assert_eq!(
            GraphFormat::from_str_loose("dot").unwrap(),
            GraphFormat::Dot
        );
        assert_eq!(
            GraphFormat::from_str_loose("json").unwrap(),
            GraphFormat::Json
        );
        assert_eq!(
            GraphFormat::from_str_loose("graphviz").unwrap(),
            GraphFormat::Dot
        );
        assert_eq!(
            GraphFormat::from_str_loose("md").unwrap(),
            GraphFormat::Mermaid
        );
        assert!(GraphFormat::from_str_loose("xml").is_err());
    }

    #[test]
    fn test_attack_paths_empty_cwe_ids() {
        let result = attack_paths(&[], GraphFormat::Json);
        assert!(result.is_err());
    }

    #[test]
    fn test_attack_paths_single_cwe() {
        let result = attack_paths(&["CWE-532".into()], GraphFormat::Json);
        assert!(result.is_ok());
    }

    #[test]
    fn test_attack_paths_multi_cwe_mermaid() {
        let result = attack_paths(&["CWE-532".into(), "CWE-522".into()], GraphFormat::Mermaid);
        assert!(result.is_ok());
    }

    #[test]
    fn test_attack_paths_multi_cwe_dot() {
        let result = attack_paths(
            &["CWE-532".into(), "CWE-522".into(), "CWE-269".into()],
            GraphFormat::Dot,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_attack_paths_unknown_cwe_errors() {
        let result = attack_paths(&["CWE-99999".into()], GraphFormat::Json);
        assert!(result.is_err());
    }

    #[test]
    fn test_build_killchain_produces_connections() {
        let kc = build_killchain(&["CWE-532".into(), "CWE-522".into()]).unwrap();
        assert_eq!(kc.step_count(), 2);
        assert_eq!(kc.connections.len(), 1);
    }
}
