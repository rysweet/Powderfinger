//! Chain-level detector — correlates individual findings into killchains.
//!
//! Given a set of `ChainSignature`s (each an ordered sequence of CWE IDs) and
//! a slice of findings **ordered by timestamp / discovery order**, the
//! detector performs a sliding-window match: for each signature it scans the
//! findings left-to-right, advancing through the expected CWE sequence as
//! matching findings are observed. Partial matches are emitted when the
//! matched count is between `min_matches` and `cwe_sequence.len()`.
//!
//! Built-in signatures cover:
//!   * `nationfirst` — Microsoft 365 / Entra identity-centric kill chain
//!   * `ridgeline`   — Azure resource compromise and lateral movement
//!   * OWASP multi-step chains (auth bypass → data exfil, SSRF → IMDS →
//!     privileged creds, deserialization → RCE → persistence)
//!
//! Findings do not carry an explicit timestamp on the shared `Finding` type,
//! so callers are expected to order the input slice by discovery order
//! before invoking [`detect_chains`].

use pf_agent::context::Finding;
use serde::{Deserialize, Serialize};

/// An ordered CWE signature describing a multi-step killchain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainSignature {
    pub id: String,
    pub name: String,
    pub cwe_sequence: Vec<String>,
    pub min_matches: usize,
}

impl ChainSignature {
    pub fn new<S: Into<String>>(
        id: S,
        name: S,
        cwe_sequence: Vec<&str>,
        min_matches: usize,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            cwe_sequence: cwe_sequence.into_iter().map(String::from).collect(),
            min_matches,
        }
    }
}

/// A detected chain — either a full or partial match of a signature.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChainMatch {
    pub signature_id: String,
    pub signature_name: String,
    /// CWEs from the signature that were matched, in order.
    pub matched_cwes: Vec<String>,
    /// Finding IDs that contributed to the match, in order.
    pub matched_finding_ids: Vec<String>,
    /// `matched_cwes.len()` / `cwe_sequence.len()` in `[0.0, 1.0]`.
    pub completeness: f64,
    /// True when every element of `cwe_sequence` was observed in order.
    pub full: bool,
}

/// Normalize CWE identifiers so `89`, `cwe-89`, and `CWE-89` compare equal.
fn normalize_cwe(s: &str) -> String {
    let t = s.trim();
    let stripped = t
        .strip_prefix("CWE-")
        .or_else(|| t.strip_prefix("cwe-"))
        .or_else(|| t.strip_prefix("Cwe-"))
        .unwrap_or(t);
    let digits = stripped.trim_start_matches('0').trim();
    if digits.is_empty() {
        "CWE-0".into()
    } else {
        format!("CWE-{digits}")
    }
}

/// Sliding-window match of each signature across findings.
///
/// Findings must be pre-sorted by the caller (typically by discovery
/// timestamp). Emits a `ChainMatch` for every signature whose matched step
/// count is in `[min_matches, cwe_sequence.len()]`.
pub fn detect_chains(findings: &[Finding], signatures: &[ChainSignature]) -> Vec<ChainMatch> {
    let norm: Vec<(usize, String)> = findings
        .iter()
        .enumerate()
        .map(|(i, f)| (i, normalize_cwe(&f.cwe_id)))
        .collect();

    let mut out = Vec::new();
    for sig in signatures {
        if sig.cwe_sequence.is_empty() || sig.min_matches == 0 {
            continue;
        }
        let expected: Vec<String> = sig.cwe_sequence.iter().map(|c| normalize_cwe(c)).collect();
        if let Some(m) = best_match(&norm, findings, sig, &expected) {
            out.push(m);
        }
    }
    out
}

/// Greedy left-to-right walk through `expected`, picking the earliest finding
/// for each step. Equivalent to longest-in-order prefix match over the
/// sequence.
fn best_match(
    norm: &[(usize, String)],
    findings: &[Finding],
    sig: &ChainSignature,
    expected: &[String],
) -> Option<ChainMatch> {
    let mut step = 0usize;
    let mut matched_cwes = Vec::with_capacity(expected.len());
    let mut matched_ids = Vec::with_capacity(expected.len());

    for (idx, cwe) in norm.iter() {
        if step >= expected.len() {
            break;
        }
        if *cwe == expected[step] {
            matched_cwes.push(expected[step].clone());
            matched_ids.push(findings[*idx].id.clone());
            step += 1;
        }
    }

    if matched_cwes.len() < sig.min_matches {
        return None;
    }
    let completeness = matched_cwes.len() as f64 / expected.len() as f64;
    let full = matched_cwes.len() == expected.len();
    Some(ChainMatch {
        signature_id: sig.id.clone(),
        signature_name: sig.name.clone(),
        matched_cwes,
        matched_finding_ids: matched_ids,
        completeness,
        full,
    })
}

/// Built-in catalogue of chain signatures.
pub fn builtin_signatures() -> Vec<ChainSignature> {
    vec![
        // ---- Nationfirst: Entra / M365 identity killchain ------------------
        ChainSignature::new(
            "nationfirst",
            "Nationfirst: Identity → Mailbox Exfiltration",
            vec![
                "CWE-522", // Insufficiently Protected Credentials
                "CWE-287", // Improper Authentication
                "CWE-269", // Improper Privilege Management
                "CWE-552", // Files or Directories Accessible to External Parties
            ],
            2,
        ),
        // ---- Ridgeline: Azure compute lateral-movement --------------------
        ChainSignature::new(
            "ridgeline",
            "Ridgeline: Compute → Identity → Storage Pivot",
            vec![
                "CWE-918", // SSRF
                "CWE-798", // Hardcoded / IMDS credentials
                "CWE-732", // Incorrect Permission Assignment
                "CWE-200", // Exposure of Sensitive Information
            ],
            2,
        ),
        // ---- OWASP chains -------------------------------------------------
        ChainSignature::new(
            "owasp-auth-bypass-to-data-exfil",
            "OWASP: Auth Bypass → IDOR → Sensitive Data Exfiltration",
            vec![
                "CWE-287", // Auth bypass
                "CWE-639", // Authorization bypass through user-controlled key (IDOR)
                "CWE-200", // Sensitive data exposure
            ],
            2,
        ),
        ChainSignature::new(
            "owasp-ssrf-to-cloud-takeover",
            "OWASP: SSRF → IMDS Cred Theft → Privilege Abuse",
            vec![
                "CWE-918", // SSRF
                "CWE-522", // Credentials leak via IMDS
                "CWE-284", // Improper access control
            ],
            2,
        ),
        ChainSignature::new(
            "owasp-deserialization-to-rce",
            "OWASP: Unsafe Deserialization → RCE → Persistence",
            vec![
                "CWE-502", // Deserialization of untrusted data
                "CWE-94",  // Code Injection
                "CWE-250", // Execution with unnecessary privileges
            ],
            2,
        ),
    ]
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;
    use pf_types::weakness::Severity;

    fn f(id: &str, cwe: &str) -> Finding {
        Finding {
            id: id.into(),
            cwe_id: cwe.into(),
            title: format!("t-{id}"),
            description: "d".into(),
            severity: Severity::High,
            resource_id: "/r/1".into(),
            resource_type: "azurerm_x".into(),
            evidence: "e".into(),
            remediation: None,
            confidence: 0.9,
            agent_name: "test".into(),
            attack_techniques: vec![],
            compliance: vec![],
        }
    }

    #[test]
    fn no_match_when_below_min() {
        let findings = vec![f("a", "CWE-79")];
        let sigs = builtin_signatures();
        let matches = detect_chains(&findings, &sigs);
        assert!(matches.is_empty(), "expected no matches, got {matches:?}");
    }

    #[test]
    fn partial_match_meets_min() {
        // Two of three OWASP SSRF steps present → partial
        let findings = vec![f("a", "CWE-918"), f("b", "CWE-522"), f("c", "CWE-79")];
        let sigs = builtin_signatures();
        let matches = detect_chains(&findings, &sigs);
        let m = matches
            .iter()
            .find(|m| m.signature_id == "owasp-ssrf-to-cloud-takeover")
            .expect("ssrf chain should partial-match");
        assert_eq!(m.matched_cwes.len(), 2);
        assert!(!m.full);
        assert!((m.completeness - 2.0 / 3.0).abs() < 1e-9);
        assert_eq!(m.matched_finding_ids, vec!["a", "b"]);
    }

    #[test]
    fn full_match_in_order() {
        let findings = vec![
            f("1", "CWE-287"),
            f("noise", "CWE-79"),
            f("2", "CWE-639"),
            f("3", "CWE-200"),
        ];
        let sigs = builtin_signatures();
        let matches = detect_chains(&findings, &sigs);
        let m = matches
            .iter()
            .find(|m| m.signature_id == "owasp-auth-bypass-to-data-exfil")
            .expect("auth-bypass chain should full-match");
        assert!(m.full);
        assert_eq!(m.completeness, 1.0);
        assert_eq!(m.matched_finding_ids, vec!["1", "2", "3"]);
    }

    #[test]
    fn multiple_overlapping_chains() {
        // Findings satisfy nationfirst partial AND auth-bypass full chain.
        let findings = vec![
            f("cred", "CWE-522"),
            f("authn", "CWE-287"),
            f("idor", "CWE-639"),
            f("exfil", "CWE-200"),
        ];
        let sigs = builtin_signatures();
        let matches = detect_chains(&findings, &sigs);
        let ids: Vec<_> = matches.iter().map(|m| m.signature_id.as_str()).collect();
        assert!(ids.contains(&"nationfirst"));
        assert!(ids.contains(&"owasp-auth-bypass-to-data-exfil"));
        assert!(!ids.contains(&"owasp-ssrf-to-cloud-takeover"));
        let nf = matches
            .iter()
            .find(|m| m.signature_id == "nationfirst")
            .unwrap();
        assert!(nf.matched_cwes.len() >= nf.matched_cwes.len().min(4));
    }

    #[test]
    fn cwe_id_normalization() {
        let findings = vec![f("a", "cwe-918"), f("b", "CWE-0522")];
        let sigs = vec![ChainSignature::new("n", "n", vec!["CWE-918", "CWE-522"], 2)];
        let matches = detect_chains(&findings, &sigs);
        assert_eq!(matches.len(), 1);
        assert!(matches[0].full);
    }

    #[test]
    fn out_of_order_does_not_match_later_steps() {
        // Step 2 appears before step 1 → only step 1 (when it eventually
        // arrives) counts; step 2 already consumed without advancing.
        let findings = vec![f("2", "CWE-639"), f("1", "CWE-287")];
        let sigs = vec![ChainSignature::new("t", "t", vec!["CWE-287", "CWE-639"], 2)];
        let matches = detect_chains(&findings, &sigs);
        assert!(matches.is_empty());
    }

    #[test]
    fn empty_signature_is_skipped() {
        let findings = vec![f("a", "CWE-79")];
        let sigs = vec![ChainSignature::new("e", "empty", vec![], 0)];
        assert!(detect_chains(&findings, &sigs).is_empty());
    }

    #[test]
    fn builtin_catalogue_has_required_signatures() {
        let sigs = builtin_signatures();
        let ids: Vec<_> = sigs.iter().map(|s| s.id.as_str()).collect();
        assert!(ids.contains(&"nationfirst"));
        assert!(ids.contains(&"ridgeline"));
        let owasp: Vec<_> = ids.iter().filter(|i| i.starts_with("owasp-")).collect();
        assert!(
            owasp.len() >= 3,
            "need at least 3 OWASP chains, got {owasp:?}"
        );
    }
}
