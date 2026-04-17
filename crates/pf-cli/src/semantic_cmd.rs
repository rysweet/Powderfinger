//! Semantic CWE search command.

use anyhow::Result;
use pf_cwe::embedded_catalog;

/// Semantic CWE search: embeds `query` and returns the `top_k` nearest
/// CWEs by cosine similarity against the bundled catalog embeddings.
pub fn analyze_semantic(query: &str, top_k: usize, format: &str) -> Result<()> {
    let catalog = embedded_catalog();
    let hits = pf_cwe::semantic::search(query, top_k);

    match format {
        "json" => {
            let rows: Vec<serde_json::Value> = hits
                .iter()
                .map(|(id, score)| {
                    let entry = catalog.get(id);
                    serde_json::json!({
                        "id": id,
                        "score": score,
                        "name": entry.map(|e| e.name.clone()).unwrap_or_default(),
                        "severity": entry.and_then(|e| e.severity.clone()),
                    })
                })
                .collect();
            println!("{}", serde_json::to_string_pretty(&rows)?);
        }
        "table" => {
            println!("Semantic results for: {query}");
            println!("{:<12} {:>7}  name", "CWE", "score");
            for (id, score) in &hits {
                let name = catalog
                    .get(id)
                    .map(|e| e.name.as_str())
                    .unwrap_or("(unknown)");
                println!("{id:<12} {score:>7.3}  {name}");
            }
        }
        other => {
            anyhow::bail!("unknown --format: {other} (use 'table' or 'json')");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_analyze_semantic_table() {
        assert!(analyze_semantic("SQL injection", 3, "table").is_ok());
    }

    #[test]
    fn test_analyze_semantic_json() {
        assert!(analyze_semantic("SQL injection", 3, "json").is_ok());
    }

    #[test]
    fn test_analyze_semantic_bad_format() {
        assert!(analyze_semantic("SQL injection", 3, "csv").is_err());
    }
}
