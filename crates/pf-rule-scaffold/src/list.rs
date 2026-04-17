//! Data model for `powderfinger rule list`. Keeps CLI-independent so the
//! scaffolder crate stays pure.

use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    None,
    Scanner,
    Terrain,
    Both,
    BothPlusAgent,
}

impl Tier {
    pub fn compute(terrain: bool, scanner: bool, agent: bool) -> Self {
        match (terrain, scanner, agent) {
            (true, true, true) => Self::BothPlusAgent,
            (true, true, false) => Self::Both,
            (true, false, _) => Self::Terrain,
            (false, true, _) => Self::Scanner,
            _ => Self::None,
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            Self::BothPlusAgent => "terrain+scanner+agent",
            Self::Both => "terrain+scanner",
            Self::Terrain => "terrain only",
            Self::Scanner => "scanner only",
            Self::None => "catalog only",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RuleRow {
    pub cwe_id: String,
    pub terrain: bool,
    pub scanner: bool,
    pub agent: bool,
    pub tier: Tier,
}

pub fn build_rows(
    catalog: &BTreeSet<String>,
    terrain: &BTreeSet<String>,
    scanner: &BTreeSet<String>,
    agent: &BTreeSet<String>,
) -> Vec<RuleRow> {
    let mut all: BTreeSet<&String> = catalog.iter().collect();
    all.extend(terrain.iter());
    all.extend(scanner.iter());
    all.extend(agent.iter());
    let mut rows: Vec<RuleRow> = all
        .iter()
        .map(|id| {
            let t = terrain.contains(*id);
            let s = scanner.contains(*id);
            let a = agent.contains(*id);
            RuleRow {
                cwe_id: (*id).clone(),
                terrain: t,
                scanner: s,
                agent: a,
                tier: Tier::compute(t, s, a),
            }
        })
        .collect();
    rows.sort_by(|a, b| cwe_numeric(&a.cwe_id).cmp(&cwe_numeric(&b.cwe_id)));
    rows
}

fn cwe_numeric(id: &str) -> u32 {
    id.strip_prefix("CWE-")
        .and_then(|n| n.parse::<u32>().ok())
        .unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn tier_classification() {
        assert_eq!(Tier::compute(true, true, true), Tier::BothPlusAgent);
        assert_eq!(Tier::compute(true, true, false), Tier::Both);
        assert_eq!(Tier::compute(true, false, false), Tier::Terrain);
        assert_eq!(Tier::compute(false, true, false), Tier::Scanner);
        assert_eq!(Tier::compute(false, false, false), Tier::None);
    }

    #[test]
    fn rows_sorted_by_numeric_cwe() {
        let rows = build_rows(
            &s(&["CWE-100", "CWE-9", "CWE-22"]),
            &s(&[]),
            &s(&[]),
            &s(&[]),
        );
        let ids: Vec<_> = rows.iter().map(|r| r.cwe_id.as_str()).collect();
        assert_eq!(ids, vec!["CWE-9", "CWE-22", "CWE-100"]);
    }
}
