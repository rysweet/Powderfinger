//! External scenario pack loader.
//!
//! Third-party packs are plain YAML files placed in
//! `~/.powderfinger/packs/`. See `docs/reference/scenario-pack-schema.md`.

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::scenario_packs::ScenarioPack;

/// On-disk pack representation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalPack {
    pub name: String,
    pub version: String,
    pub description: String,
    pub author: String,
    pub cwes: Vec<String>,
    #[serde(default)]
    pub setup_notes: Option<String>,
    #[serde(default)]
    pub post_deploy_checks: Vec<String>,
    #[serde(default)]
    pub signature: Option<String>,
}

impl ExternalPack {
    /// Parse + validate YAML text. Returns a descriptive error on any
    /// schema violation.
    pub fn parse(yaml: &str) -> Result<Self> {
        let pack: ExternalPack =
            serde_yaml::from_str(yaml).context("parsing scenario pack YAML")?;
        pack.validate()?;
        Ok(pack)
    }

    /// Convert to a runtime `ScenarioPack` (built-ins + externals share a type).
    pub fn into_scenario_pack(self) -> ScenarioPack {
        ScenarioPack {
            name: self.name,
            version: Some(self.version),
            description: self.description,
            author: Some(self.author),
            cwe_ids: self.cwes,
            setup_notes: self.setup_notes,
            post_deploy_checks: self.post_deploy_checks,
            source: crate::scenario_packs::PackSource::External,
        }
    }

    fn validate(&self) -> Result<()> {
        if self.name.is_empty() {
            bail!("pack.name is required");
        }
        if !is_kebab_case(&self.name) {
            bail!("pack.name must be kebab-case (lowercase, hyphen-separated)");
        }
        if !is_semver(&self.version) {
            bail!(
                "pack.version '{}' is not valid semver (expected MAJOR.MINOR.PATCH)",
                self.version
            );
        }
        if self.description.trim().is_empty() {
            bail!("pack.description is required");
        }
        if self.author.trim().is_empty() {
            bail!("pack.author is required");
        }
        if self.cwes.is_empty() {
            bail!("pack.cwes must contain at least one CWE-ID");
        }
        for cwe in &self.cwes {
            if !is_cwe_id(cwe) {
                bail!("invalid CWE identifier '{cwe}' (expected format CWE-<digits>)");
            }
        }
        Ok(())
    }
}

fn is_kebab_case(s: &str) -> bool {
    !s.is_empty()
        && s.split('-').all(|seg| {
            !seg.is_empty()
                && seg
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
}

fn is_semver(s: &str) -> bool {
    // MAJOR.MINOR.PATCH with optional -prerelease or +build.
    let core = s.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

fn is_cwe_id(s: &str) -> bool {
    s.strip_prefix("CWE-")
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
}

/// Default install directory: `~/.powderfinger/packs/`.
pub fn packs_dir() -> Result<PathBuf> {
    if let Ok(override_dir) = std::env::var("POWDERFINGER_PACKS_DIR") {
        return Ok(PathBuf::from(override_dir));
    }
    let home = std::env::var("HOME").context("HOME env var not set")?;
    Ok(PathBuf::from(home).join(".powderfinger").join("packs"))
}

/// Load and validate every YAML file under the packs directory. Bad packs
/// are logged and skipped rather than failing the whole startup.
pub fn load_external_packs() -> Vec<ScenarioPack> {
    let Ok(dir) = packs_dir() else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut packs: Vec<ScenarioPack> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "yaml" && ext != "yml" {
            continue;
        }
        match std::fs::read_to_string(&path)
            .map_err(anyhow::Error::from)
            .and_then(|s| ExternalPack::parse(&s))
        {
            Ok(pack) => {
                if !seen.insert(pack.name.clone()) {
                    tracing::warn!(path = %path.display(), name = %pack.name, "duplicate pack name — skipping");
                    continue;
                }
                packs.push(pack.into_scenario_pack());
            }
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "skipping malformed scenario pack");
            }
        }
    }
    packs.sort_by(|a, b| a.name.cmp(&b.name));
    packs
}

/// Install a pack from an `https://` URL or local path. Plain `http://` is
/// rejected unless `POWDERFINGER_ALLOW_INSECURE_PACKS=1` is set, because pack
/// content is executed indirectly (CWE list drives scenario generation) and a
/// MitM-injected pack would be accepted into the user's registry.
pub async fn install(source: &str) -> Result<PathBuf> {
    let raw = if let Some(rest) = source.strip_prefix("http://") {
        if std::env::var("POWDERFINGER_ALLOW_INSECURE_PACKS").as_deref() != Ok("1") {
            bail!(
                "refusing to install pack over plain http://{rest} \
                 — use https:// or set POWDERFINGER_ALLOW_INSECURE_PACKS=1 to override"
            );
        }
        tracing::warn!(
            url = source,
            "installing scenario pack over plain HTTP (insecure override)"
        );
        crate::scenario_pack_fetch::fetch_url(source).await?
    } else if source.starts_with("https://") {
        crate::scenario_pack_fetch::fetch_url(source).await?
    } else {
        std::fs::read_to_string(source)
            .with_context(|| format!("reading pack from path '{source}'"))?
    };
    let pack = ExternalPack::parse(&raw)?;
    if pack.signature.is_none() {
        tracing::warn!(
            name = %pack.name,
            "scenario pack has no `signature:` field — content authenticity is not verified"
        );
    }
    if crate::scenario_packs::builtin_names().contains(&pack.name.as_str()) {
        bail!("pack name '{}' collides with a built-in pack", pack.name);
    }
    let dir = packs_dir()?;
    std::fs::create_dir_all(&dir).with_context(|| format!("creating packs dir {dir:?}"))?;
    let dest = dir.join(format!("{}.yaml", pack.name));
    if dest.exists() {
        bail!(
            "pack '{}' already installed at {} — uninstall first",
            pack.name,
            dest.display()
        );
    }
    std::fs::write(&dest, &raw).with_context(|| format!("writing pack to {dest:?}"))?;
    println!(
        "✓ installed pack '{}' v{} → {}",
        pack.name,
        pack.version,
        dest.display()
    );
    println!("  author: {}\n  CWEs:   {}", pack.author, pack.cwes.len());
    Ok(dest)
}

/// Remove an installed pack by name.
pub fn uninstall(name: &str) -> Result<()> {
    let dir = packs_dir()?;
    let path = find_pack_file(&dir, name)?;
    std::fs::remove_file(&path).with_context(|| format!("removing {path:?}"))?;
    println!("✓ uninstalled '{name}' ({})", path.display());
    Ok(())
}

/// Print full metadata for an installed or built-in pack.
pub fn info(name: &str) -> Result<()> {
    if let Some(b) = crate::scenario_packs::all_packs()
        .into_iter()
        .find(|p| p.name == name)
    {
        crate::scenario_pack_format::print_pack(&b);
        return Ok(());
    }
    bail!("pack '{name}' not found — use `scenario list` to see installed packs");
}

fn find_pack_file(dir: &Path, name: &str) -> Result<PathBuf> {
    // Reject path separators and parent-directory traversal to prevent escaping packs_dir.
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        bail!("invalid pack name '{name}': must not contain path separators or '..'");
    }
    for ext in ["yaml", "yml"] {
        let p = dir.join(format!("{name}.{ext}"));
        if p.exists() {
            return Ok(p);
        }
    }
    // Fallback: scan for a pack whose internal name matches.
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let ext = p.extension().and_then(|e| e.to_str());
            if ext != Some("yaml") && ext != Some("yml") {
                continue;
            }
            if let Ok(s) = std::fs::read_to_string(&p)
                && let Ok(pack) = ExternalPack::parse(&s)
                && pack.name == name
            {
                return Ok(p);
            }
        }
    }
    Err(anyhow!(
        "pack '{name}' is not installed in {}",
        dir.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // Serializes tests that mutate the POWDERFINGER_PACKS_DIR env var.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    const VALID: &str = r#"
name: demo-pack
version: 0.1.0
description: a demo
author: tester
cwes:
  - CWE-79
  - CWE-89
setup_notes: run this first
post_deploy_checks:
  - "echo ok"
"#;

    #[test]
    fn test_parse_valid() {
        let p = ExternalPack::parse(VALID).unwrap();
        assert_eq!(p.name, "demo-pack");
        assert_eq!(p.cwes.len(), 2);
        assert_eq!(p.post_deploy_checks.len(), 1);
    }

    #[test]
    fn test_malformed_yaml() {
        let err = ExternalPack::parse("::: not : yaml :::").unwrap_err();
        assert!(format!("{err}").contains("parsing scenario pack"));
    }

    #[test]
    fn test_missing_required_field() {
        let yaml = "name: x\nversion: 1.0.0\ndescription: d\nauthor: a\n";
        let err = ExternalPack::parse(yaml).unwrap_err();
        assert!(format!("{err:#}").contains("cwes") || format!("{err:#}").contains("missing"));
    }

    #[test]
    fn test_bad_name_not_kebab() {
        let yaml = VALID.replace("demo-pack", "Demo_Pack");
        let err = ExternalPack::parse(&yaml).unwrap_err();
        assert!(format!("{err}").contains("kebab-case"));
    }

    #[test]
    fn test_bad_semver() {
        let yaml = VALID.replace("0.1.0", "v1");
        let err = ExternalPack::parse(&yaml).unwrap_err();
        assert!(format!("{err}").contains("semver"));
    }

    #[test]
    fn test_bad_cwe() {
        let yaml = VALID.replace("CWE-79", "CVE-9999");
        let err = ExternalPack::parse(&yaml).unwrap_err();
        assert!(format!("{err}").contains("invalid CWE"));
    }

    #[test]
    fn test_empty_cwes() {
        let yaml = "name: x\nversion: 1.0.0\ndescription: d\nauthor: a\ncwes: []\n";
        let err = ExternalPack::parse(yaml).unwrap_err();
        assert!(format!("{err}").contains("at least one"));
    }

    fn set_packs_dir<P: AsRef<std::path::Path>>(p: P) {
        unsafe { std::env::set_var("POWDERFINGER_PACKS_DIR", p.as_ref()) }
    }
    fn clear_packs_dir() {
        unsafe { std::env::remove_var("POWDERFINGER_PACKS_DIR") }
    }

    #[test]
    fn test_load_and_duplicate_detection() {
        let _g = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("a.yaml"), VALID).unwrap();
        std::fs::write(tmp.path().join("b.yaml"), VALID).unwrap();
        set_packs_dir(tmp.path());
        let packs = load_external_packs();
        clear_packs_dir();
        assert_eq!(packs.len(), 1, "duplicate name must be deduped");
        assert_eq!(packs[0].name, "demo-pack");
    }

    #[test]
    fn test_install_and_uninstall_roundtrip() {
        let _g = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("source.yaml");
        std::fs::write(&src, VALID).unwrap();
        set_packs_dir(tmp.path().join("install"));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let dest = rt.block_on(install(src.to_str().unwrap())).unwrap();
        assert!(dest.exists());
        uninstall("demo-pack").unwrap();
        assert!(!dest.exists());
        clear_packs_dir();
    }

    #[test]
    fn test_install_rejects_builtin_name_collision() {
        let _g = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("source.yaml");
        std::fs::write(&src, VALID.replace("demo-pack", "owasp-top10")).unwrap();
        set_packs_dir(tmp.path().join("install"));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let err = rt.block_on(install(src.to_str().unwrap())).unwrap_err();
        clear_packs_dir();
        assert!(format!("{err}").contains("built-in"));
    }
}
