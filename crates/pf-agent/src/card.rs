//! AgentCard — agent definition loaded from markdown files in agents/.

use serde::{Deserialize, Serialize};
use std::path::Path;

/// An agent's definition, parsed from its markdown card.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentCard {
    pub name: String,
    pub role: String,
    pub system_prompt: String,
    pub model: String,
    pub tools: Vec<String>,
    pub team: Option<String>,
    pub max_tokens: u32,
    pub temperature: f32,
}

impl AgentCard {
    /// Load an agent card from a markdown file.
    ///
    /// Parses YAML frontmatter (between `---` delimiters) for structured fields,
    /// and uses the remaining content as the system prompt.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
        Self::parse(&content, path)
    }

    /// Parse agent card from markdown content.
    pub fn parse(content: &str, source: &Path) -> Result<Self, String> {
        let name = source
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();

        // Try to extract YAML frontmatter
        let (frontmatter, body) = extract_frontmatter(content);

        let mut card = if let Some(fm) = frontmatter {
            serde_yaml::from_str::<PartialCard>(&fm)
                .map_err(|e| format!("Bad frontmatter in {}: {e}", source.display()))?
                .into_card(name.clone())
        } else {
            AgentCard {
                name: name.clone(),
                role: extract_heading(content).unwrap_or_else(|| name.clone()),
                system_prompt: String::new(),
                model: "claude-sonnet-4".into(),
                tools: vec![],
                team: None,
                max_tokens: 4096,
                temperature: 0.3,
            }
        };

        card.system_prompt = body.trim().to_string();
        if card.system_prompt.is_empty() {
            card.system_prompt = content.trim().to_string();
        }

        Ok(card)
    }

    /// Load an agent card for a given CWE, falling back to the auto-generated
    /// cards under `agents/generated/` when no handcrafted specialist exists.
    ///
    /// `agents_dir` is the root of the agents tree (typically `"agents"`).
    /// `handcrafted_names` is the set of specialist agent names already
    /// provided by the caller — if any of those cards mention the CWE in
    /// their system prompt, that handcrafted card wins and this function
    /// returns `None` so the caller keeps using it.
    ///
    /// Returns `Some(card)` loaded from `<agents_dir>/generated/<cwe>.md`
    /// when a generated fallback is available; `Ok(None)` when neither a
    /// handcrafted nor a generated card covers the CWE.
    pub fn for_cwe_with_fallback(
        agents_dir: &Path,
        cwe_id: &str,
        handcrafted: &[AgentCard],
    ) -> Result<Option<Self>, String> {
        if handcrafted
            .iter()
            .any(|c| c.system_prompt.contains(cwe_id) || c.role.contains(cwe_id))
        {
            return Ok(None);
        }
        let file = format!("{}.md", cwe_id.to_lowercase());
        let path = agents_dir.join("generated").join(&file);
        if !path.exists() {
            return Ok(None);
        }
        Self::from_file(&path).map(Some)
    }
    pub fn load_all(agents_dir: &Path) -> Result<Vec<Self>, String> {
        let mut cards = Vec::new();
        let entries = std::fs::read_dir(agents_dir)
            .map_err(|e| format!("Cannot read {}: {e}", agents_dir.display()))?;
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    tracing::warn!(
                        "Skipping unreadable dir entry in {}: {e}",
                        agents_dir.display()
                    );
                    continue;
                }
            };
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "md") {
                match Self::from_file(&path) {
                    Ok(card) => cards.push(card),
                    Err(e) => tracing::warn!("Skipping {}: {e}", path.display()),
                }
            }
        }
        cards.sort_by_key(|c| c.name.clone());
        Ok(cards)
    }
}

/// Partial card from YAML frontmatter.
#[derive(Deserialize)]
struct PartialCard {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    tools: Vec<String>,
    #[serde(default)]
    team: Option<String>,
    #[serde(default)]
    max_tokens: Option<u32>,
    #[serde(default)]
    temperature: Option<f32>,
}

impl PartialCard {
    fn into_card(self, name: String) -> AgentCard {
        AgentCard {
            role: self.role.unwrap_or_else(|| name.clone()),
            name,
            system_prompt: String::new(),
            model: self.model.unwrap_or_else(|| "claude-sonnet-4".into()),
            tools: self.tools,
            team: self.team,
            max_tokens: self.max_tokens.unwrap_or(4096),
            temperature: self.temperature.unwrap_or(0.3),
        }
    }
}

fn extract_frontmatter(content: &str) -> (Option<String>, String) {
    if !content.starts_with("---") {
        return (None, content.to_string());
    }
    if let Some(end) = content[3..].find("---") {
        let fm = content[3..3 + end].trim().to_string();
        let body = content[3 + end + 3..].to_string();
        (Some(fm), body)
    } else {
        (None, content.to_string())
    }
}

fn extract_heading(content: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(heading) = trimmed.strip_prefix("# ") {
            return Some(heading.trim().to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_without_frontmatter() {
        let md = "# Vulnerability Hunter\n\nYou are a vuln hunter agent.";
        let card = AgentCard::parse(md, Path::new("vuln-hunter.md")).unwrap();
        assert_eq!(card.name, "vuln-hunter");
        assert_eq!(card.role, "Vulnerability Hunter");
        assert!(card.system_prompt.contains("vuln hunter agent"));
        assert_eq!(card.model, "claude-sonnet-4");
    }

    #[test]
    fn test_parse_with_frontmatter() {
        let md = "---\nrole: Scanner\nmodel: gpt-4o-mini\ntools:\n  - azure\n  - terraform\ntemperature: 0.1\n---\n# Tenant Scanner\n\nScan Azure tenants.";
        let card = AgentCard::parse(md, Path::new("tenant-scanner.md")).unwrap();
        assert_eq!(card.name, "tenant-scanner");
        assert_eq!(card.role, "Scanner");
        assert_eq!(card.model, "gpt-4o-mini");
        assert_eq!(card.tools, vec!["azure", "terraform"]);
        assert!((card.temperature - 0.1).abs() < 0.01);
        assert!(card.system_prompt.contains("Scan Azure"));
    }

    #[test]
    fn test_extract_frontmatter() {
        let (fm, body) = extract_frontmatter("---\nkey: val\n---\nbody text");
        assert_eq!(fm.unwrap(), "key: val");
        assert!(body.contains("body text"));
    }

    #[test]
    fn test_extract_frontmatter_none() {
        let (fm, body) = extract_frontmatter("no frontmatter here");
        assert!(fm.is_none());
        assert_eq!(body, "no frontmatter here");
    }

    #[test]
    fn test_extract_heading() {
        assert_eq!(
            extract_heading("# My Agent\nstuff"),
            Some("My Agent".into())
        );
        assert_eq!(extract_heading("no heading"), None);
    }

    #[test]
    fn test_agent_card_serde_roundtrip() {
        let card = AgentCard {
            name: "test-agent".into(),
            role: "Tester".into(),
            system_prompt: "You test things.".into(),
            model: "gpt-4o".into(),
            tools: vec!["azure".into(), "terraform".into()],
            team: Some("red-team".into()),
            max_tokens: 2048,
            temperature: 0.5,
        };
        let json = serde_json::to_string(&card).unwrap();
        let deser: AgentCard = serde_json::from_str(&json).unwrap();
        assert_eq!(deser.name, card.name);
        assert_eq!(deser.role, card.role);
        assert_eq!(deser.tools, card.tools);
        assert_eq!(deser.team, card.team);
        assert_eq!(deser.max_tokens, card.max_tokens);
    }

    #[test]
    fn test_load_all_with_temp_dir() {
        let dir = tempfile::tempdir().unwrap();
        let md1 = "---\nrole: Alpha\n---\nAlpha prompt";
        let md2 = "# Beta Agent\n\nBeta prompt";
        std::fs::write(dir.path().join("alpha.md"), md1).unwrap();
        std::fs::write(dir.path().join("beta.md"), md2).unwrap();
        std::fs::write(dir.path().join("ignore.txt"), "not an agent").unwrap();

        let cards = AgentCard::load_all(dir.path()).unwrap();
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0].name, "alpha");
        assert_eq!(cards[1].name, "beta");
    }

    #[test]
    fn test_load_all_empty_dir() {
        let dir = tempfile::tempdir().unwrap();
        let cards = AgentCard::load_all(dir.path()).unwrap();
        assert!(cards.is_empty());
    }

    #[test]
    fn test_parse_frontmatter_defaults() {
        let md = "---\nrole: Minimal\n---\nMinimal prompt";
        let card = AgentCard::parse(md, Path::new("minimal.md")).unwrap();
        assert_eq!(card.model, "claude-sonnet-4");
        assert!(card.tools.is_empty());
        assert!(card.team.is_none());
        assert_eq!(card.max_tokens, 4096);
        assert!((card.temperature - 0.3).abs() < 0.01);
    }
}
