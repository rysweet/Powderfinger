use crate::catalog::{CatalogEntry, CatalogEntryKind, TemplateCatalog};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum StorageError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// File-system backed storage for the template catalog
#[derive(Debug, Clone)]
pub struct FileStorage {
    root: PathBuf,
}

impl FileStorage {
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
        }
    }

    /// Ensure directory structure exists
    pub fn init(&self) -> Result<(), StorageError> {
        fs::create_dir_all(self.root.join("weaknesses"))?;
        fs::create_dir_all(self.root.join("killchains"))?;
        Ok(())
    }

    /// Save a catalog entry to disk
    pub fn save_entry(&self, entry: &CatalogEntry) -> Result<PathBuf, StorageError> {
        // Validate hash: must be at least 12 hex chars, no path separators
        let hash = &entry.content_hash;
        if hash.len() < 12 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Invalid content hash: {}", &hash[..hash.len().min(20)]),
            )));
        }
        let subdir = match entry.kind {
            CatalogEntryKind::Weakness => "weaknesses",
            CatalogEntryKind::Killchain => "killchains",
        };
        let dir = self.root.join(subdir).join(&entry.content_hash);
        fs::create_dir_all(&dir)?;

        // Save metadata
        let meta_path = dir.join("metadata.json");
        let meta_json = serde_json::to_string_pretty(entry)?;
        fs::write(&meta_path, meta_json)?;

        // Save individual terraform files
        fs::write(dir.join("main.tf"), &entry.template.main_tf)?;
        if !entry.template.variables_tf.is_empty() {
            fs::write(dir.join("variables.tf"), &entry.template.variables_tf)?;
        }
        if !entry.template.outputs_tf.is_empty() {
            fs::write(dir.join("outputs.tf"), &entry.template.outputs_tf)?;
        }

        Ok(dir)
    }

    /// Load all entries from disk into a catalog
    pub fn load_catalog(&self) -> Result<TemplateCatalog, StorageError> {
        let mut catalog = TemplateCatalog::new();
        for subdir in &["weaknesses", "killchains"] {
            let path = self.root.join(subdir);
            if !path.exists() {
                continue;
            }
            for dir_entry in fs::read_dir(path)? {
                let dir_entry = dir_entry?;
                let meta_path = dir_entry.path().join("metadata.json");
                if meta_path.exists() {
                    let json = fs::read_to_string(&meta_path)?;
                    let entry: CatalogEntry = serde_json::from_str(&json)?;
                    catalog.insert(entry);
                }
            }
        }
        Ok(catalog)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_types::terraform::TerraformTemplate;

    #[test]
    fn test_file_storage_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let storage = FileStorage::new(dir.path());
        storage.init().unwrap();

        let entry = CatalogEntry::new(
            CatalogEntryKind::Weakness,
            "test-vuln",
            "A test vulnerability",
            TerraformTemplate::new("resource \"azurerm_resource_group\" \"rg\" {}")
                .with_variables("variable \"location\" {}"),
        )
        .with_cwes(vec!["CWE-532".into()]);

        let path = storage.save_entry(&entry).unwrap();
        assert!(path.join("main.tf").exists());
        assert!(path.join("variables.tf").exists());
        assert!(path.join("metadata.json").exists());

        let catalog = storage.load_catalog().unwrap();
        assert_eq!(catalog.len(), 1);
        assert_eq!(catalog.find_by_cwe("CWE-532").len(), 1);
    }
}
