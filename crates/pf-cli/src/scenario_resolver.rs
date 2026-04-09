//! Narrative scenario resolver — converts natural language attack
//! descriptions into ordered CWE killchains.
//!
//! Handles three input styles:
//! 1. OWASP category names ("broken access control + injection")
//! 2. Attack narratives ("attacker steals credentials then exfiltrates via SQL injection")
//! 3. Vulnerability keywords ("weak crypto, SSRF, path traversal")

use pf_cwe::{CweSearch, embedded_catalog};
use pf_eval::owasp_top10::OwaspTop10;
use pf_terrain::rules::supported_cwes;
use pf_types::killchain::KillchainPhase;

/// A resolved scenario: ordered CWE steps with phase assignments.
#[derive(Debug, Clone)]
pub struct ResolvedScenario {
    pub name: String,
    pub description: String,
    pub steps: Vec<ScenarioStep>,
}

#[derive(Debug, Clone)]
pub struct ScenarioStep {
    pub cwe_id: String,
    pub cwe_name: String,
    pub phase: KillchainPhase,
    pub reason: String,
}

impl ResolvedScenario {
    pub fn cwe_ids(&self) -> Vec<String> {
        self.steps.iter().map(|s| s.cwe_id.clone()).collect()
    }
}

/// Keyword-to-CWE mapping for common attack concepts.
const CONCEPT_MAP: &[(&str, &[&str])] = &[
    ("sql injection", &["CWE-89"]),
    ("sqli", &["CWE-89"]),
    ("xss", &["CWE-79"]),
    ("cross-site scripting", &["CWE-79"]),
    ("command injection", &["CWE-78"]),
    ("os command", &["CWE-78"]),
    ("code injection", &["CWE-94"]),
    ("remote code execution", &["CWE-94"]),
    ("rce", &["CWE-94"]),
    ("path traversal", &["CWE-22"]),
    ("directory traversal", &["CWE-22"]),
    ("lfi", &["CWE-22"]),
    ("ssrf", &["CWE-918"]),
    ("server-side request", &["CWE-918"]),
    ("xxe", &["CWE-611"]),
    ("xml external entity", &["CWE-611"]),
    ("deserialization", &["CWE-502"]),
    ("insecure deseriali", &["CWE-502"]),
    ("csrf", &["CWE-352"]),
    ("cross-site request", &["CWE-352"]),
    ("file upload", &["CWE-434"]),
    ("unrestricted upload", &["CWE-434"]),
    ("idor", &["CWE-639"]),
    ("insecure direct object", &["CWE-639"]),
    ("open redirect", &["CWE-601"]),
    ("credential", &["CWE-522", "CWE-798"]),
    ("hardcoded password", &["CWE-798"]),
    ("hardcoded secret", &["CWE-798"]),
    ("weak password", &["CWE-522"]),
    ("brute force", &["CWE-307"]),
    ("authentication bypass", &["CWE-287"]),
    ("broken auth", &["CWE-287"]),
    ("missing auth", &["CWE-287"]),
    ("weak auth", &["CWE-287"]),
    ("privilege escalation", &["CWE-269"]),
    ("privesc", &["CWE-269"]),
    ("authorization", &["CWE-862"]),
    ("missing authz", &["CWE-862"]),
    ("access control", &["CWE-284"]),
    ("encryption", &["CWE-311"]),
    ("missing encryption", &["CWE-311"]),
    ("weak crypto", &["CWE-327"]),
    ("broken crypto", &["CWE-327"]),
    ("weak hash", &["CWE-328"]),
    ("md5", &["CWE-328"]),
    ("sha1", &["CWE-328"]),
    ("weak random", &["CWE-330"]),
    ("predictable", &["CWE-330"]),
    ("log exposure", &["CWE-532"]),
    ("sensitive log", &["CWE-532"]),
    ("information disclosure", &["CWE-200"]),
    ("info leak", &["CWE-200"]),
    ("error message", &["CWE-209"]),
    ("stack trace", &["CWE-209"]),
    ("session fixation", &["CWE-384"]),
    ("insecure cookie", &["CWE-614"]),
    ("race condition", &["CWE-362"]),
    ("toctou", &["CWE-362"]),
    ("denial of service", &["CWE-400"]),
    ("dos", &["CWE-400"]),
    ("resource exhaustion", &["CWE-400"]),
    ("ldap injection", &["CWE-90"]),
    ("xpath injection", &["CWE-643"]),
    ("data exfiltration", &["CWE-200", "CWE-311"]),
    ("lateral movement", &["CWE-918", "CWE-269"]),
    ("initial access", &["CWE-287", "CWE-79"]),
    ("persistence", &["CWE-94", "CWE-434"]),
    ("supply chain", &["CWE-829", "CWE-426"]),
    ("misconfiguration", &["CWE-16"]),
    ("security misconfig", &["CWE-16"]),
    ("insufficient logging", &["CWE-778"]),
    ("no audit", &["CWE-778"]),
    ("buffer overflow", &["CWE-120"]),
    ("heap overflow", &["CWE-122"]),
    ("stack overflow", &["CWE-121"]),
    ("integer overflow", &["CWE-190"]),
    ("format string", &["CWE-134"]),
    ("null pointer", &["CWE-476"]),
    ("use after free", &["CWE-416"]),
    ("memory corruption", &["CWE-119"]),
    ("double free", &["CWE-415"]),
    ("prototype pollution", &["CWE-1321"]),
    ("mass assignment", &["CWE-915"]),
    ("clickjacking", &["CWE-1021"]),
    ("man in the middle", &["CWE-300"]),
    ("mitm", &["CWE-300"]),
    ("certificate", &["CWE-295"]),
    ("cert pinning", &["CWE-295"]),
    ("template injection", &["CWE-1336"]),
    ("ssti", &["CWE-1336"]),
    ("regex dos", &["CWE-1333"]),
    ("redos", &["CWE-1333"]),
    ("insecure default", &["CWE-1188"]),
    ("crlf injection", &["CWE-93"]),
    ("header injection", &["CWE-113"]),
    ("http response splitting", &["CWE-113"]),
    ("token theft", &["CWE-384", "CWE-522"]),
    ("api key", &["CWE-798"]),
];

/// Resolve a narrative description into an ordered killchain.
pub fn resolve_scenario(narrative: &str) -> ResolvedScenario {
    let lower = narrative.to_lowercase();
    let deployable: Vec<&str> = supported_cwes();
    let catalog = embedded_catalog();

    let mut resolved_cwes: Vec<(String, String, String)> = Vec::new();
    let mut seen = std::collections::HashSet::new();

    // Pass 1: direct CWE IDs in the text (e.g., "CWE-89")
    for word in narrative.split_whitespace() {
        let clean = word.trim_matches(|c: char| !c.is_alphanumeric() && c != '-');
        if clean.starts_with("CWE-")
            && deployable.contains(&clean)
            && seen.insert(clean.to_string())
        {
            let name = catalog
                .get(clean)
                .map(|e| e.name.clone())
                .unwrap_or_default();
            resolved_cwes.push((clean.to_string(), name, "Direct CWE reference".into()));
        }
    }

    // Pass 2: OWASP Top 10 category references (explicit codes like "A01" or full names)
    for cat in OwaspTop10::all() {
        let code_lower = cat.code().to_lowercase();
        let name_lower = cat.name().to_lowercase();
        let code_match = lower.contains(&code_lower);
        // Only match multi-word category names to avoid false positives
        // (e.g., "injection" alone matching A05 when user said "SQL injection")
        let name_match = name_lower.contains(' ') && word_boundary_match(&lower, &name_lower);
        if code_match || name_match {
            let cat_cwes = cat.cwe_ids();
            for cwe in cat_cwes.iter().take(3) {
                if deployable.contains(cwe) && seen.insert(cwe.to_string()) {
                    let name = catalog.get(cwe).map(|e| e.name.clone()).unwrap_or_default();
                    resolved_cwes.push((
                        cwe.to_string(),
                        name,
                        format!("OWASP {} representative", cat.code()),
                    ));
                }
            }
        }
    }

    // Pass 3: concept keyword matching
    for (concept, cwes) in CONCEPT_MAP {
        if lower.contains(concept) {
            for cwe in *cwes {
                if deployable.contains(cwe) && seen.insert(cwe.to_string()) {
                    let name = catalog.get(cwe).map(|e| e.name.clone()).unwrap_or_default();
                    resolved_cwes.push((
                        cwe.to_string(),
                        name,
                        format!("Matched concept: {concept}"),
                    ));
                }
            }
        }
    }

    // Pass 4: fuzzy keyword fallback via CWE catalog search
    if resolved_cwes.is_empty() {
        let search = CweSearch::new(catalog);
        let tokens: Vec<&str> = lower.split_whitespace().collect();
        for window in tokens.windows(2) {
            let bigram = format!("{} {}", window[0], window[1]);
            let results = search.by_keyword(&bigram);
            for entry in results.iter().take(2) {
                if deployable.contains(&entry.id.as_str()) && seen.insert(entry.id.clone()) {
                    resolved_cwes.push((
                        entry.id.clone(),
                        entry.name.clone(),
                        format!("Keyword match: {bigram}"),
                    ));
                }
            }
            if resolved_cwes.len() >= 5 {
                break;
            }
        }
    }

    // Order steps by attack phase
    let steps: Vec<ScenarioStep> = resolved_cwes
        .into_iter()
        .map(|(cwe_id, name, reason)| {
            let phase = infer_phase(&cwe_id);
            ScenarioStep {
                cwe_id,
                cwe_name: name,
                phase,
                reason,
            }
        })
        .collect();

    let mut sorted = steps;
    sorted.sort_by_key(|s| phase_order(&s.phase));

    let scenario_name = if sorted.len() <= 3 {
        sorted
            .iter()
            .map(|s| s.cwe_id.clone())
            .collect::<Vec<_>>()
            .join("-")
    } else {
        format!("scenario-{}-steps", sorted.len())
    };

    ResolvedScenario {
        name: scenario_name,
        description: narrative.to_string(),
        steps: sorted,
    }
}

/// Check if `needle` appears in `haystack` as a whole phrase (not mid-word).
fn word_boundary_match(haystack: &str, needle: &str) -> bool {
    if let Some(pos) = haystack.find(needle) {
        let before_ok = pos == 0 || !haystack.as_bytes()[pos - 1].is_ascii_alphanumeric();
        let after = pos + needle.len();
        let after_ok =
            after >= haystack.len() || !haystack.as_bytes()[after].is_ascii_alphanumeric();
        before_ok && after_ok
    } else {
        false
    }
}

fn infer_phase(cwe_id: &str) -> KillchainPhase {
    match cwe_id {
        "CWE-79" | "CWE-89" | "CWE-78" | "CWE-94" | "CWE-90" | "CWE-643" => {
            KillchainPhase::Execution
        }
        "CWE-287" | "CWE-307" | "CWE-384" | "CWE-613" => KillchainPhase::InitialAccess,
        "CWE-522" | "CWE-798" | "CWE-328" | "CWE-327" | "CWE-330" => {
            KillchainPhase::CredentialAccess
        }
        "CWE-269" | "CWE-284" | "CWE-862" | "CWE-639" => KillchainPhase::PrivilegeEscalation,
        "CWE-918" | "CWE-352" => KillchainPhase::LateralMovement,
        "CWE-200" | "CWE-209" | "CWE-532" | "CWE-311" => KillchainPhase::Collection,
        "CWE-434" | "CWE-502" | "CWE-829" => KillchainPhase::Persistence,
        _ => KillchainPhase::Custom(cwe_id.to_string()),
    }
}

fn phase_order(phase: &KillchainPhase) -> u8 {
    match phase {
        KillchainPhase::Reconnaissance => 0,
        KillchainPhase::InitialAccess => 1,
        KillchainPhase::Execution => 2,
        KillchainPhase::Persistence => 3,
        KillchainPhase::PrivilegeEscalation => 4,
        KillchainPhase::DefenseEvasion => 5,
        KillchainPhase::CredentialAccess => 6,
        KillchainPhase::Discovery => 7,
        KillchainPhase::LateralMovement => 8,
        KillchainPhase::Collection => 9,
        KillchainPhase::Exfiltration => 10,
        KillchainPhase::Impact => 11,
        KillchainPhase::Custom(_) => 12,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_direct_cwes() {
        let r = resolve_scenario("Deploy CWE-89 and CWE-79");
        assert!(r.steps.iter().any(|s| s.cwe_id == "CWE-89"));
        assert!(r.steps.iter().any(|s| s.cwe_id == "CWE-79"));
    }

    #[test]
    fn test_resolve_concepts() {
        let r = resolve_scenario("SQL injection leading to data exfiltration");
        assert!(r.steps.iter().any(|s| s.cwe_id == "CWE-89"));
    }

    #[test]
    fn test_resolve_owasp_category() {
        let r = resolve_scenario("broken access control");
        assert!(!r.steps.is_empty());
    }

    #[test]
    fn test_resolve_attack_narrative() {
        let r = resolve_scenario(
            "attacker exploits weak authentication, uses SSRF for lateral movement, \
             then steals data via SQL injection",
        );
        let cwes: Vec<&str> = r.steps.iter().map(|s| s.cwe_id.as_str()).collect();
        assert!(cwes.contains(&"CWE-287") || cwes.contains(&"CWE-307"));
        assert!(cwes.contains(&"CWE-918"));
        assert!(cwes.contains(&"CWE-89"));
    }

    #[test]
    fn test_resolve_deduplicates() {
        let r = resolve_scenario("SQL injection sqli SQL injection");
        let sql_count = r.steps.iter().filter(|s| s.cwe_id == "CWE-89").count();
        assert_eq!(sql_count, 1);
    }

    #[test]
    fn test_resolve_orders_by_phase() {
        let r = resolve_scenario("credential theft, code injection, SSRF");
        if r.steps.len() >= 2 {
            let orders: Vec<u8> = r.steps.iter().map(|s| phase_order(&s.phase)).collect();
            for w in orders.windows(2) {
                assert!(w[0] <= w[1], "Steps should be ordered by phase");
            }
        }
    }

    #[test]
    fn test_resolve_empty_input() {
        let r = resolve_scenario("");
        assert!(r.steps.is_empty());
    }

    #[test]
    fn test_only_deployable_cwes() {
        let deployable = supported_cwes();
        let r = resolve_scenario("every possible attack");
        for step in &r.steps {
            assert!(
                deployable.contains(&step.cwe_id.as_str()),
                "{} is not deployable",
                step.cwe_id
            );
        }
    }
}
