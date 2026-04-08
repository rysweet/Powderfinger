//! CLI command for flashcard generation and catalog management.

use anyhow::Result;
use pf_catalog::TemplateCatalog;
use pf_catalog::flashcard_gen;
use pf_terrain::rules;
use std::path::Path;

/// Generate flashcard catalog and write to data/flashcards/
pub fn generate_flashcards(output_dir: &str) -> Result<()> {
    let out = Path::new(output_dir);
    std::fs::create_dir_all(out)?;

    println!("Generating flashcard templates for all supported CWEs...");

    let cards = flashcard_gen::generate_all_flashcards();
    println!("Generated {} flashcard templates", cards.len());

    // Build catalog and export
    let mut catalog = TemplateCatalog::new();
    for card in &cards {
        catalog.insert(card.clone());
    }

    // Write catalog index
    let json = catalog.to_json()?;
    let catalog_path = out.join("catalog.json");
    std::fs::write(&catalog_path, &json)?;
    println!("Wrote catalog index: {}", catalog_path.display());

    // Write individual flashcard files
    let cards_dir = out.join("cards");
    std::fs::create_dir_all(&cards_dir)?;

    for card in &cards {
        let cwe = card
            .cwe_ids
            .first()
            .map(|s| s.as_str())
            .unwrap_or("unknown");
        let filename = format!("{}.json", cwe.to_lowercase().replace('-', "_"));
        let card_json = serde_json::to_string_pretty(card)?;
        std::fs::write(cards_dir.join(&filename), card_json)?;
    }
    println!(
        "Wrote {} individual flashcard files to {}/cards/",
        cards.len(),
        output_dir
    );

    // Print summary by category
    print_category_summary(&cards);

    Ok(())
}

/// List flashcard stats
pub fn flashcard_stats() -> Result<()> {
    let supported = rules::supported_cwes();
    let cards = flashcard_gen::generate_all_flashcards();

    println!("Flashcard Template Statistics");
    println!("============================");
    println!("Supported CWEs (terrain rules): {}", supported.len());
    println!("Generated flashcards:           {}", cards.len());
    println!();
    print_category_summary(&cards);
    Ok(())
}

fn print_category_summary(cards: &[pf_catalog::CatalogEntry]) {
    use std::collections::BTreeMap;
    let mut by_cat: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut by_diff: BTreeMap<String, usize> = BTreeMap::new();

    for card in cards {
        if let Some(ref meta) = card.flashcard {
            by_cat
                .entry(meta.category.clone())
                .or_default()
                .push(card.cwe_ids.first().cloned().unwrap_or_default());
            let d = format!("{:?}", meta.difficulty);
            *by_diff.entry(d).or_insert(0) += 1;
        }
    }

    println!("By category:");
    for (cat, cwes) in &by_cat {
        println!("  {cat:<20} {}", cwes.len());
    }
    println!();
    println!("By difficulty:");
    for (diff, count) in &by_diff {
        println!("  {diff:<20} {count}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_flashcard_stats_runs() {
        // Just make sure it doesn't panic
        flashcard_stats().unwrap();
    }

    #[test]
    fn test_generate_to_tempdir() {
        let tmp = tempfile::tempdir().unwrap();
        generate_flashcards(tmp.path().to_str().unwrap()).unwrap();

        // catalog.json should exist
        assert!(tmp.path().join("catalog.json").exists());
        // cards directory should exist with files
        let cards_dir = tmp.path().join("cards");
        assert!(cards_dir.exists());
        let count = std::fs::read_dir(&cards_dir).unwrap().count();
        assert!(count >= 35, "got {count} card files");
    }
}
