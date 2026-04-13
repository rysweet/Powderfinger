use pf_types::terraform::TerraformTemplate;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// What kind of template this entry represents
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum CatalogEntryKind {
    Weakness,
    Killchain,
}

/// Metadata for a flashcard template
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FlashcardMetadata {
    pub difficulty: Difficulty,
    pub attack_surface: Vec<String>,
    pub validation_hints: Vec<String>,
    pub mitre_attack_ids: Vec<String>,
    pub azure_services: Vec<String>,
    pub category: String,
}

/// Template difficulty level
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Difficulty {
    Basic,
    Intermediate,
    Advanced,
}

/// A single entry in the template catalog
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CatalogEntry {
    pub content_hash: String,
    pub kind: CatalogEntryKind,
    pub name: String,
    pub description: String,
    pub cwe_ids: Vec<String>,
    pub tags: Vec<String>,
    pub template: TerraformTemplate,
    pub version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flashcard: Option<FlashcardMetadata>,
}

impl CatalogEntry {
    pub fn new(
        kind: CatalogEntryKind,
        name: impl Into<String>,
        description: impl Into<String>,
        template: TerraformTemplate,
    ) -> Self {
        let name = name.into();
        let description = description.into();
        let hash = Self::compute_hash(&template);
        Self {
            content_hash: hash,
            kind,
            name,
            description,
            cwe_ids: Vec::new(),
            tags: Vec::new(),
            template,
            version: 1,
            flashcard: None,
        }
    }

    pub fn with_cwes(mut self, cwes: Vec<String>) -> Self {
        self.cwe_ids = cwes;
        self
    }

    pub fn with_tags(mut self, tags: Vec<String>) -> Self {
        self.tags = tags;
        self
    }

    pub fn with_flashcard(mut self, meta: FlashcardMetadata) -> Self {
        self.flashcard = Some(meta);
        self
    }

    fn compute_hash(template: &TerraformTemplate) -> String {
        let input = template.content_hash_input();
        let mut hasher = Sha256::new();
        hasher.update(input.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Export this catalog entry as a KillchainStep for detection evaluation.
    /// The step includes the template, CWE mapping, and resource plan if available.
    pub fn to_killchain_step(
        &self,
        step_id: impl Into<String>,
        phase: pf_types::killchain::KillchainPhase,
        order: u32,
    ) -> pf_types::killchain::KillchainStep {
        let cwe_id = self.cwe_ids.first().cloned();
        let mut weakness = pf_types::weakness::Weakness::new(&self.name, &self.description);
        if let Some(ref cwe) = cwe_id {
            weakness = weakness.with_cwe(cwe);
        }
        weakness.terraform_template = Some(self.template.clone());

        pf_types::killchain::KillchainStep {
            id: step_id.into(),
            weakness,
            phase,
            prerequisites: vec![],
            outputs: vec![],
            order,
            expected_resources: vec![],
        }
    }
}

/// Content-addressed template catalog
pub struct TemplateCatalog {
    entries: HashMap<String, CatalogEntry>,
    cwe_index: HashMap<String, Vec<String>>,
    tag_index: HashMap<String, Vec<String>>,
}

impl TemplateCatalog {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            cwe_index: HashMap::new(),
            tag_index: HashMap::new(),
        }
    }

    /// Insert or update an entry. Returns the content hash.
    pub fn insert(&mut self, entry: CatalogEntry) -> String {
        let hash = entry.content_hash.clone();

        // If overwriting, remove old index entries first
        if let Some(old) = self.entries.get(&hash) {
            for cwe in &old.cwe_ids {
                if let Some(list) = self.cwe_index.get_mut(cwe) {
                    list.retain(|h| h != &hash);
                }
            }
            for tag in &old.tags {
                if let Some(list) = self.tag_index.get_mut(tag) {
                    list.retain(|h| h != &hash);
                }
            }
        }

        // Update CWE index
        for cwe in &entry.cwe_ids {
            self.cwe_index
                .entry(cwe.clone())
                .or_default()
                .push(hash.clone());
        }

        // Update tag index
        for tag in &entry.tags {
            self.tag_index
                .entry(tag.clone())
                .or_default()
                .push(hash.clone());
        }

        self.entries.insert(hash.clone(), entry);
        hash
    }

    /// Get entry by content hash
    pub fn get(&self, hash: &str) -> Option<&CatalogEntry> {
        self.entries.get(hash)
    }

    /// Find entries by CWE ID
    pub fn find_by_cwe(&self, cwe_id: &str) -> Vec<&CatalogEntry> {
        self.cwe_index
            .get(cwe_id)
            .map(|hashes| hashes.iter().filter_map(|h| self.entries.get(h)).collect())
            .unwrap_or_default()
    }

    /// Find entries by tag
    pub fn find_by_tag(&self, tag: &str) -> Vec<&CatalogEntry> {
        self.tag_index
            .get(tag)
            .map(|hashes| hashes.iter().filter_map(|h| self.entries.get(h)).collect())
            .unwrap_or_default()
    }

    /// Find entries by kind
    pub fn find_by_kind(&self, kind: &CatalogEntryKind) -> Vec<&CatalogEntry> {
        self.entries.values().filter(|e| &e.kind == kind).collect()
    }

    /// Check if a template with this content already exists (dedup)
    pub fn has_template(&self, template: &TerraformTemplate) -> bool {
        let hash = CatalogEntry::compute_hash(template);
        self.entries.contains_key(&hash)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterate over all catalog entries.
    pub fn entries(&self) -> impl Iterator<Item = &CatalogEntry> {
        self.entries.values()
    }

    /// Export catalog as JSON
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        let entries: Vec<&CatalogEntry> = self.entries.values().collect();
        serde_json::to_string_pretty(&entries)
    }

    /// Import catalog from JSON
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        let entries: Vec<CatalogEntry> = serde_json::from_str(json)?;
        let mut catalog = Self::new();
        for entry in entries {
            catalog.insert(entry);
        }
        Ok(catalog)
    }
}

impl Default for TemplateCatalog {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_entry(name: &str, main_tf: &str) -> CatalogEntry {
        let template = TerraformTemplate::new(main_tf);
        CatalogEntry::new(CatalogEntryKind::Weakness, name, "test", template)
    }

    #[test]
    fn test_content_hash_deterministic() {
        let e1 = test_entry("a", "resource {}");
        let e2 = test_entry("b", "resource {}");
        assert_eq!(e1.content_hash, e2.content_hash);
    }

    #[test]
    fn test_different_content_different_hash() {
        let e1 = test_entry("a", "resource a {}");
        let e2 = test_entry("a", "resource b {}");
        assert_ne!(e1.content_hash, e2.content_hash);
    }

    #[test]
    fn test_catalog_insert_and_get() {
        let mut catalog = TemplateCatalog::new();
        let entry = test_entry("vuln1", "resource {}");
        let hash = catalog.insert(entry.clone());
        assert_eq!(catalog.len(), 1);
        assert_eq!(catalog.get(&hash).unwrap().name, "vuln1");
    }

    #[test]
    fn test_catalog_cwe_index() {
        let mut catalog = TemplateCatalog::new();
        let entry =
            test_entry("vuln1", "resource {}").with_cwes(vec!["CWE-532".into(), "CWE-200".into()]);
        catalog.insert(entry);

        assert_eq!(catalog.find_by_cwe("CWE-532").len(), 1);
        assert_eq!(catalog.find_by_cwe("CWE-200").len(), 1);
        assert_eq!(catalog.find_by_cwe("CWE-999").len(), 0);
    }

    #[test]
    fn test_catalog_dedup() {
        let catalog = TemplateCatalog::new();
        let t = TerraformTemplate::new("resource {}");
        assert!(!catalog.has_template(&t));
    }

    #[test]
    fn test_catalog_json_roundtrip() {
        let mut catalog = TemplateCatalog::new();
        let entry =
            test_entry("vuln1", "resource {}").with_tags(vec!["azure".into(), "keyvault".into()]);
        catalog.insert(entry);

        let json = catalog.to_json().unwrap();
        let restored = TemplateCatalog::from_json(&json).unwrap();
        assert_eq!(restored.len(), 1);
    }

    #[test]
    fn test_find_by_kind() {
        let mut catalog = TemplateCatalog::new();
        catalog.insert(test_entry("w1", "weakness"));
        let kc_entry = CatalogEntry::new(
            CatalogEntryKind::Killchain,
            "kc1",
            "test",
            TerraformTemplate::new("killchain"),
        );
        catalog.insert(kc_entry);

        assert_eq!(catalog.find_by_kind(&CatalogEntryKind::Weakness).len(), 1);
        assert_eq!(catalog.find_by_kind(&CatalogEntryKind::Killchain).len(), 1);
    }
}
