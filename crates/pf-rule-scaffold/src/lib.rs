//! Scaffold new terrain + scanner rules for a CWE.
//!
//! `ScaffoldPlan` describes exactly what the scaffolder will do; `apply` writes
//! to disk, while `ScaffoldPlan::dry_run` computes the plan without side
//! effects. The CLI uses this crate from `powderfinger rule new`.

use std::fs;
use std::path::{Path, PathBuf};

mod resource;
mod snippet;

pub use resource::{ResourceSpec, resolve_resource};

/// Max per-file line budget when picking where to append a new rule.
pub const MAX_FILE_LOC: usize = 380;

/// Minimal info needed to scaffold a rule.
#[derive(Debug, Clone)]
pub struct ScaffoldRequest {
    pub cwe_id: String,
    pub resource: String,
    pub description: Option<String>,
    pub severity: Severity,
    /// Repository root — the directory containing `crates/`.
    pub repo_root: PathBuf,
    /// Skip catalog lookup (used only for unit tests).
    pub skip_catalog_check: bool,
    /// If false, allow scaffolding a CWE that already has terrain/scanner rules.
    pub force: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn parse(s: &str) -> Result<Self, ScaffoldError> {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Ok(Self::Critical),
            "high" => Ok(Self::High),
            "medium" | "med" => Ok(Self::Medium),
            "low" => Ok(Self::Low),
            other => Err(ScaffoldError::BadSeverity(other.into())),
        }
    }
    pub fn as_rust(&self) -> &'static str {
        match self {
            Self::Critical => "Critical",
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ScaffoldError {
    #[error("unknown CWE id: {0} (not in embedded catalog)")]
    UnknownCwe(String),
    #[error("unknown resource type: {0}")]
    UnknownResource(String),
    #[error("invalid severity: {0} (expected critical|high|medium|low)")]
    BadSeverity(String),
    #[error("invalid CWE id format: {0} (expected CWE-NNN)")]
    BadCweId(String),
    #[error("terrain rule already exists for {0} (pass --force to override)")]
    DuplicateTerrain(String),
    #[error("scanner rule already exists for {0} (pass --force to override)")]
    DuplicateScanner(String),
    #[error("io error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// A single file mutation planned by the scaffolder.
#[derive(Debug, Clone)]
pub struct FileEdit {
    pub path: PathBuf,
    /// Final contents after applying the edit.
    pub new_contents: String,
    /// Human-readable summary ("append terrain rule fn cwe_94").
    pub summary: String,
}

/// A file to be created fresh (scaffold fixtures).
#[derive(Debug, Clone)]
pub struct FileCreate {
    pub path: PathBuf,
    pub contents: String,
}

#[derive(Debug, Clone)]
pub struct ScaffoldPlan {
    pub cwe_id: String,
    pub resource: ResourceSpec,
    pub severity: Severity,
    pub description: String,
    pub edits: Vec<FileEdit>,
    pub creates: Vec<FileCreate>,
    pub checklist: Vec<String>,
}

impl ScaffoldPlan {
    /// Compute the plan without writing anything.
    pub fn dry_run(req: &ScaffoldRequest) -> Result<Self, ScaffoldError> {
        let cwe_id = normalize_cwe(&req.cwe_id)?;
        let resource = resolve_resource(&req.resource)?;

        if !req.skip_catalog_check {
            let catalog = pf_cwe::embedded_catalog();
            if catalog.get(&cwe_id).is_none() {
                return Err(ScaffoldError::UnknownCwe(cwe_id));
            }
        }

        let description = req.description.clone().unwrap_or_else(|| {
            if req.skip_catalog_check {
                format!("{cwe_id}: TODO describe weakness")
            } else {
                pf_cwe::embedded_catalog()
                    .get(&cwe_id)
                    .map(|e| e.name.clone())
                    .unwrap_or_else(|| format!("{cwe_id}: TODO describe weakness"))
            }
        });

        let mut edits = Vec::new();

        // Terrain rule.
        let terrain_dir = req.repo_root.join("crates/pf-terrain/src/rules/catalog");
        let terrain_file = pick_target_file(&terrain_dir, &["ext"])?;
        let terrain_current = read_to_string(&terrain_file)?;
        if !req.force && terrain_current.contains(&format!("\"{cwe_id}\"")) {
            return Err(ScaffoldError::DuplicateTerrain(cwe_id));
        }
        let new_terrain =
            snippet::insert_terrain_rule(&terrain_current, &cwe_id, &resource, &description);
        edits.push(FileEdit {
            path: terrain_file.clone(),
            new_contents: new_terrain,
            summary: format!(
                "append terrain rule for {cwe_id} to {}",
                terrain_file
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("?")
            ),
        });

        // supported_cwes list.
        let rules_mod_path = req.repo_root.join("crates/pf-terrain/src/rules/mod.rs");
        let rules_mod = read_to_string(&rules_mod_path)?;
        let new_rules_mod = snippet::insert_supported_cwe(&rules_mod, &cwe_id);
        edits.push(FileEdit {
            path: rules_mod_path,
            new_contents: new_rules_mod,
            summary: format!("register {cwe_id} in supported_cwes()"),
        });

        // Scanner rule.
        let scanner_dir = req.repo_root.join("crates/pf-investigate/src");
        let scanner_file = pick_target_file(&scanner_dir, &["scanner_rules_gap"])?;
        let scanner_current = read_to_string(&scanner_file)?;
        if !req.force && scanner_current.contains(&format!("\"{cwe_id}\"")) {
            return Err(ScaffoldError::DuplicateScanner(cwe_id));
        }
        let new_scanner = snippet::insert_scanner_rule(
            &scanner_current,
            &cwe_id,
            &resource,
            req.severity,
            &description,
        );
        edits.push(FileEdit {
            path: scanner_file.clone(),
            new_contents: new_scanner,
            summary: format!(
                "append scanner rule for {cwe_id} to {}",
                scanner_file
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("?")
            ),
        });

        // Fixture stubs.
        let fixture_dir = req
            .repo_root
            .join("crates/pf-investigate/tests/fixtures")
            .join(&cwe_id);
        let positive = snippet::fixture_stub(&cwe_id, &resource, true);
        let negative = snippet::fixture_stub(&cwe_id, &resource, false);
        let creates = vec![
            FileCreate {
                path: fixture_dir.join("positive.json"),
                contents: positive,
            },
            FileCreate {
                path: fixture_dir.join("negative.json"),
                contents: negative,
            },
            FileCreate {
                path: fixture_dir.join("README.md"),
                contents: format!(
                    "# Fixtures for {cwe_id}\n\n\
                    * `positive.json` — scan input that SHOULD trigger the rule (vulnerable).\n\
                    * `negative.json` — scan input that SHOULD NOT trigger the rule (hardened).\n\n\
                    Fill in the real property values referenced by the scanner rule, then\n\
                    reference these fixtures from a test in\n\
                    `crates/pf-investigate/src/scanner_rules_tests.rs`.\n"
                ),
            },
        ];

        let checklist = build_checklist(&cwe_id, &resource);

        Ok(ScaffoldPlan {
            cwe_id,
            resource,
            severity: req.severity,
            description,
            edits,
            creates,
            checklist,
        })
    }

    /// Execute the plan — writes files to disk.
    pub fn apply(&self) -> Result<(), ScaffoldError> {
        for edit in &self.edits {
            fs::write(&edit.path, &edit.new_contents).map_err(|e| ScaffoldError::Io {
                path: edit.path.clone(),
                source: e,
            })?;
        }
        for create in &self.creates {
            if let Some(parent) = create.path.parent() {
                fs::create_dir_all(parent).map_err(|e| ScaffoldError::Io {
                    path: parent.to_path_buf(),
                    source: e,
                })?;
            }
            fs::write(&create.path, &create.contents).map_err(|e| ScaffoldError::Io {
                path: create.path.clone(),
                source: e,
            })?;
        }
        Ok(())
    }
}

fn normalize_cwe(raw: &str) -> Result<String, ScaffoldError> {
    let trimmed = raw.trim();
    let id = if let Some(rest) = trimmed.strip_prefix("CWE-") {
        if rest.chars().all(|c| c.is_ascii_digit()) && !rest.is_empty() {
            trimmed.to_string()
        } else {
            return Err(ScaffoldError::BadCweId(raw.into()));
        }
    } else if trimmed.chars().all(|c| c.is_ascii_digit()) && !trimmed.is_empty() {
        format!("CWE-{trimmed}")
    } else {
        return Err(ScaffoldError::BadCweId(raw.into()));
    };
    Ok(id)
}

fn read_to_string(path: &Path) -> Result<String, ScaffoldError> {
    fs::read_to_string(path).map_err(|e| ScaffoldError::Io {
        path: path.to_path_buf(),
        source: e,
    })
}

/// Pick the smallest file matching any of `prefixes*.rs` with room to append.
fn pick_target_file(dir: &Path, prefixes: &[&str]) -> Result<PathBuf, ScaffoldError> {
    let mut candidates: Vec<(PathBuf, usize)> = Vec::new();
    let iter = fs::read_dir(dir).map_err(|e| ScaffoldError::Io {
        path: dir.to_path_buf(),
        source: e,
    })?;
    for entry in iter.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.ends_with(".rs") {
            continue;
        }
        if !prefixes.iter().any(|p| name.starts_with(p)) {
            continue;
        }
        if name == "scanner_rules_ext.rs" {
            // Not a gap file.
            continue;
        }
        let contents = fs::read_to_string(&path).map_err(|e| ScaffoldError::Io {
            path: path.clone(),
            source: e,
        })?;
        let loc = contents.lines().count();
        if loc <= MAX_FILE_LOC {
            candidates.push((path, loc));
        }
    }
    candidates.sort_by_key(|(_, loc)| *loc);
    if let Some((p, _)) = candidates.into_iter().next() {
        return Ok(p);
    }
    // Fall back: create a new file (callers expect path to exist; return error and
    // let higher layer create). For now, we do not implement new-file creation —
    // signal an error with actionable message.
    Err(ScaffoldError::Io {
        path: dir.to_path_buf(),
        source: std::io::Error::other(format!(
            "all files prefix={prefixes:?} exceed {MAX_FILE_LOC} LOC; create a new ext file manually"
        )),
    })
}

fn build_checklist(cwe_id: &str, resource: &ResourceSpec) -> Vec<String> {
    vec![
        format!(
            "Edit the scaffolded terrain rule for {cwe_id}: replace TODO_property, TODO_weak_value, TODO_secure_value with real Azure property semantics for {}.",
            resource.rust_variant
        ),
        format!(
            "Edit the scaffolded scanner rule for {cwe_id}: the PropertyCheck must match the secure value that the terrain rule hardens to."
        ),
        format!(
            "Fill in fixtures: tests/fixtures/{cwe_id}/positive.json (triggers rule) and negative.json (hardened)."
        ),
        format!(
            "Add a unit test in crates/pf-investigate/src/scanner_rules_tests.rs that scans both fixtures and asserts positive-yes / negative-no."
        ),
        format!("Run: cargo test -p pf-terrain -p pf-investigate"),
        format!(
            "Run: cargo run -p pf-cli -- cwe-coverage | grep {cwe_id} to verify the coverage report picks up the new rule."
        ),
        format!("Run: cargo fmt && cargo clippy -- -D warnings"),
    ]
}

pub mod list;
