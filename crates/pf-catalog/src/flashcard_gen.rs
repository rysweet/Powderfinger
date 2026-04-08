//! Flashcard generator — builds pre-generated flashcard catalog entries
//! from terrain rules and CWE data.

use crate::catalog::{CatalogEntry, CatalogEntryKind, Difficulty, FlashcardMetadata};
use pf_terraform::TerraformGenerator;
use pf_terrain::rules;
use pf_types::resource::{AzureResourceType, ResourcePlan};

/// Generate a flashcard CatalogEntry for a single CWE ID.
/// Returns None if the CWE has no terrain rule.
pub fn generate_flashcard(cwe_id: &str) -> Option<CatalogEntry> {
    let rule = rules::rule_for_cwe(cwe_id)?;

    let mut plan = ResourcePlan::new(cwe_id);
    plan.resources = rule.resources.clone();

    let tf_gen = TerraformGenerator::new();
    let template = tf_gen.generate(&plan);

    let azure_services: Vec<String> = rule
        .resources
        .iter()
        .map(|r| format!("{}", r.resource_type))
        .collect();

    let category = categorize_cwe(cwe_id);
    let difficulty = estimate_difficulty(&rule.resources);

    let meta = FlashcardMetadata {
        difficulty,
        attack_surface: derive_attack_surface(&rule.resources),
        validation_hints: rule.misconfig_descriptions.clone(),
        mitre_attack_ids: map_cwe_to_attack(cwe_id),
        azure_services: azure_services.clone(),
        category: category.clone(),
    };

    let entry = CatalogEntry::new(
        CatalogEntryKind::Weakness,
        format!("flashcard-{}", cwe_id.to_lowercase()),
        rule.description.clone(),
        template,
    )
    .with_cwes(vec![cwe_id.into()])
    .with_tags(build_tags(cwe_id, &category, &azure_services))
    .with_flashcard(meta);

    Some(entry)
}

/// Generate flashcards for all supported CWEs.
pub fn generate_all_flashcards() -> Vec<CatalogEntry> {
    rules::supported_cwes()
        .into_iter()
        .filter_map(generate_flashcard)
        .collect()
}

fn categorize_cwe(cwe_id: &str) -> String {
    let id: u32 = cwe_id
        .strip_prefix("CWE-")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    match id {
        74 | 77 | 78 | 79 | 80 | 89 | 94 | 117 | 943 => "injection",
        256 | 259 | 261 | 287 | 294 | 306 | 307 | 308 | 330 | 384 | 521 | 522 | 539 | 565 | 602
        | 613 | 620 | 640 | 798 | 916 | 1188 | 1270 => "authentication",
        250 | 266 | 269 | 271 | 272 | 276 | 284 | 285 | 425 | 639 | 732 | 862 | 863 | 1220 => {
            "access-control"
        }
        295 | 297 | 311 | 319 | 321 | 326 | 327 | 328 | 523 | 614 | 757 => "crypto-transport",
        200 | 201 | 209 | 215 | 312 | 489 | 532 | 538 | 552 | 668 | 779 => "info-exposure",
        16 | 20 | 346 | 352 | 400 | 434 | 441 | 470 | 494 | 501 | 601 | 610 | 653 | 671 | 693
        | 770 | 799 | 829 | 915 | 918 | 937 | 942 | 1004 | 1021 | 1236 | 1275 => "web-config",
        290 | 345 | 347 | 502 | 611 | 706 | 778 => "data-integrity",
        _ => "other",
    }
    .into()
}

fn estimate_difficulty(resources: &[pf_types::resource::Resource]) -> Difficulty {
    let count = resources.len();
    let has_identity = resources.iter().any(|r| {
        matches!(
            r.resource_type,
            AzureResourceType::ManagedIdentity
                | AzureResourceType::AppRegistration
                | AzureResourceType::EntraIdUser
                | AzureResourceType::RoleAssignment
        )
    });
    if count <= 2 {
        Difficulty::Basic
    } else if count <= 4 || !has_identity {
        Difficulty::Intermediate
    } else {
        Difficulty::Advanced
    }
}

fn derive_attack_surface(resources: &[pf_types::resource::Resource]) -> Vec<String> {
    let mut surfaces = Vec::new();
    for r in resources {
        match r.resource_type {
            AzureResourceType::WebApp | AzureResourceType::FunctionApp => {
                surfaces.push("web-application".into());
            }
            AzureResourceType::KeyVault => surfaces.push("secrets-management".into()),
            AzureResourceType::StorageAccount | AzureResourceType::BlobContainer => {
                surfaces.push("data-storage".into());
            }
            AzureResourceType::SqlDatabase | AzureResourceType::CosmosDb => {
                surfaces.push("database".into());
            }
            AzureResourceType::VirtualNetwork
            | AzureResourceType::Subnet
            | AzureResourceType::NetworkSecurityGroup => {
                surfaces.push("network".into());
            }
            AzureResourceType::ManagedIdentity
            | AzureResourceType::AppRegistration
            | AzureResourceType::EntraIdUser
            | AzureResourceType::RoleAssignment => {
                surfaces.push("identity".into());
            }
            AzureResourceType::ApiManagement => surfaces.push("api-gateway".into()),
            AzureResourceType::LogAnalytics => surfaces.push("logging".into()),
            _ => {}
        }
    }
    surfaces.sort();
    surfaces.dedup();
    surfaces
}

fn map_cwe_to_attack(cwe_id: &str) -> Vec<String> {
    let id: u32 = cwe_id
        .strip_prefix("CWE-")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    match id {
        79 | 80 => vec!["T1189".into()],
        89 | 943 => vec!["T1190".into()],
        94 | 77 | 78 => vec!["T1059".into()],
        200 | 209 | 532 | 538 | 552 => vec!["T1005".into()],
        250 | 266 | 269 | 284 | 285 | 732 | 862 | 863 => vec!["T1078".into()],
        287 | 306 | 522 | 798 => vec!["T1078".into(), "T1110".into()],
        311 | 319 | 326 | 327 => vec!["T1040".into()],
        434 | 502 => vec!["T1105".into()],
        918 => vec!["T1090".into()],
        _ => vec![],
    }
}

fn build_tags(cwe_id: &str, category: &str, services: &[String]) -> Vec<String> {
    let mut tags = vec![
        "flashcard".into(),
        "azure".into(),
        category.into(),
        cwe_id.to_lowercase(),
    ];
    for svc in services {
        let tag = svc.to_lowercase().replace(' ', "-");
        if !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    tags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_flashcard_known_cwe() {
        let entry = generate_flashcard("CWE-532").unwrap();
        assert_eq!(entry.cwe_ids, vec!["CWE-532"]);
        assert!(entry.flashcard.is_some());
        let meta = entry.flashcard.unwrap();
        assert!(!meta.validation_hints.is_empty());
        assert!(!meta.azure_services.is_empty());
    }

    #[test]
    fn test_generate_flashcard_unknown_cwe() {
        assert!(generate_flashcard("CWE-999999").is_none());
    }

    #[test]
    fn test_generate_all_flashcards() {
        let cards = generate_all_flashcards();
        assert!(cards.len() >= 35, "got {} cards", cards.len());
        for card in &cards {
            assert!(card.flashcard.is_some());
            assert!(!card.cwe_ids.is_empty());
            assert!(card.tags.contains(&"flashcard".to_string()));
        }
    }

    #[test]
    fn test_flashcard_has_valid_template() {
        let entry = generate_flashcard("CWE-79").unwrap();
        assert!(!entry.template.main_tf.is_empty());
    }

    #[test]
    fn test_difficulty_estimation() {
        let entry = generate_flashcard("CWE-532").unwrap();
        let meta = entry.flashcard.unwrap();
        // CWE-532 has 4 resources (RG, LogAnalytics, KV, WebApp) = Intermediate
        assert!(matches!(
            meta.difficulty,
            Difficulty::Intermediate | Difficulty::Advanced
        ));
    }

    #[test]
    fn test_flashcard_tags_include_category() {
        let entry = generate_flashcard("CWE-89").unwrap();
        assert!(entry.tags.contains(&"injection".to_string()));
    }
}
