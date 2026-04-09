//! OWASP Benchmark v1.2 integration for Powderfinger.
//!
//! Maps 11 OWASP CWE categories (2,740 test cases) to Powderfinger terrain rules,
//! enabling deployment of intentionally vulnerable infrastructure for OWASP+CWE combos.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// OWASP Benchmark v1.2 CWE categories.
/// Each maps to a vulnerability class with known test cases.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum OwaspCategory {
    PathTraversal,
    CommandInjection,
    CrossSiteScripting,
    SqlInjection,
    LdapInjection,
    WeakCrypto,
    WeakHash,
    WeakRandom,
    TrustBoundary,
    SecureCookie,
    XPathInjection,
}

impl OwaspCategory {
    /// CWE ID associated with this OWASP category.
    pub fn cwe_id(&self) -> &'static str {
        match self {
            Self::PathTraversal => "CWE-22",
            Self::CommandInjection => "CWE-78",
            Self::CrossSiteScripting => "CWE-79",
            Self::SqlInjection => "CWE-89",
            Self::LdapInjection => "CWE-90",
            Self::WeakCrypto => "CWE-327",
            Self::WeakHash => "CWE-328",
            Self::WeakRandom => "CWE-330",
            Self::TrustBoundary => "CWE-501",
            Self::SecureCookie => "CWE-614",
            Self::XPathInjection => "CWE-643",
        }
    }

    /// Human-readable name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::PathTraversal => "Path Traversal",
            Self::CommandInjection => "Command Injection",
            Self::CrossSiteScripting => "Cross-Site Scripting",
            Self::SqlInjection => "SQL Injection",
            Self::LdapInjection => "LDAP Injection",
            Self::WeakCrypto => "Weak Cryptography",
            Self::WeakHash => "Weak Hashing",
            Self::WeakRandom => "Weak Randomness",
            Self::TrustBoundary => "Trust Boundary Violation",
            Self::SecureCookie => "Insecure Cookie",
            Self::XPathInjection => "XPath Injection",
        }
    }

    /// All OWASP Benchmark categories.
    pub fn all() -> Vec<Self> {
        vec![
            Self::PathTraversal,
            Self::CommandInjection,
            Self::CrossSiteScripting,
            Self::SqlInjection,
            Self::LdapInjection,
            Self::WeakCrypto,
            Self::WeakHash,
            Self::WeakRandom,
            Self::TrustBoundary,
            Self::SecureCookie,
            Self::XPathInjection,
        ]
    }

    /// Parse from CWE ID string.
    pub fn from_cwe(cwe_id: &str) -> Option<Self> {
        match cwe_id {
            "CWE-22" => Some(Self::PathTraversal),
            "CWE-78" => Some(Self::CommandInjection),
            "CWE-79" => Some(Self::CrossSiteScripting),
            "CWE-89" => Some(Self::SqlInjection),
            "CWE-90" => Some(Self::LdapInjection),
            "CWE-327" => Some(Self::WeakCrypto),
            "CWE-328" => Some(Self::WeakHash),
            "CWE-330" => Some(Self::WeakRandom),
            "CWE-501" => Some(Self::TrustBoundary),
            "CWE-614" => Some(Self::SecureCookie),
            "CWE-643" => Some(Self::XPathInjection),
            _ => None,
        }
    }

    /// Parse from OWASP category name (case-insensitive).
    pub fn from_name(name: &str) -> Option<Self> {
        let lower = name.to_lowercase();
        if lower.contains("path") && lower.contains("travers") {
            Some(Self::PathTraversal)
        } else if lower.contains("command") && lower.contains("inject") {
            Some(Self::CommandInjection)
        } else if lower.contains("xss") || lower.contains("cross-site scripting") {
            Some(Self::CrossSiteScripting)
        } else if lower.contains("sql") && lower.contains("inject") {
            Some(Self::SqlInjection)
        } else if lower.contains("ldap") {
            Some(Self::LdapInjection)
        } else if lower.contains("xpath") {
            Some(Self::XPathInjection)
        } else if lower.contains("weak") && lower.contains("crypto") {
            Some(Self::WeakCrypto)
        } else if lower.contains("weak") && lower.contains("hash") {
            Some(Self::WeakHash)
        } else if lower.contains("weak") && lower.contains("random") {
            Some(Self::WeakRandom)
        } else if lower.contains("trust") && lower.contains("bound") {
            Some(Self::TrustBoundary)
        } else if lower.contains("cookie") {
            Some(Self::SecureCookie)
        } else {
            None
        }
    }
}

/// A single OWASP Benchmark test case (from expected results CSV).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwaspTestCase {
    pub test_number: u32,
    pub test_name: String,
    pub category: OwaspCategory,
    pub cwe_id: String,
    pub is_vulnerable: bool,
}

/// Ground truth for the OWASP Benchmark v1.2.
/// Embedded as summary statistics; full CSV can be loaded at runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwaspGroundTruth {
    pub version: String,
    pub total_cases: u32,
    pub category_counts: HashMap<String, CategoryStats>,
}

/// Per-category statistics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryStats {
    pub total: u32,
    pub true_positive: u32,
    pub false_positive: u32,
}

/// Coverage report: which OWASP CWEs Powderfinger can deploy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwaspCoverage {
    pub total_categories: usize,
    pub covered_categories: usize,
    pub coverage_pct: f64,
    pub details: Vec<CategoryCoverage>,
}

/// Per-category coverage detail.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryCoverage {
    pub category: String,
    pub cwe_id: String,
    pub has_terrain_rule: bool,
    pub has_exploit_probe: bool,
    pub has_cwe_entry: bool,
    pub deployable: bool,
}

/// Build the embedded ground truth summary for OWASP Benchmark v1.2.
pub fn ground_truth() -> OwaspGroundTruth {
    let mut counts = HashMap::new();
    // OWASP Benchmark v1.2 category distributions (from expectedresults-1.2.csv)
    let data = [
        ("pathtravel", 268, 133, 135),
        ("cmdi", 251, 126, 125),
        ("xss", 455, 228, 227),
        ("sqli", 504, 252, 252),
        ("ldapi", 59, 27, 32),
        ("weakrand", 493, 218, 275),
        ("securecookie", 67, 36, 31),
        ("trustbound", 126, 55, 71),
        ("weakHash", 236, 130, 106),
        ("crypto", 246, 130, 116),
        ("xpathi", 35, 15, 20),
    ];

    let mut total = 0u32;
    for (name, t, tp, fp) in &data {
        total += t;
        counts.insert(
            (*name).to_string(),
            CategoryStats {
                total: *t,
                true_positive: *tp,
                false_positive: *fp,
            },
        );
    }

    OwaspGroundTruth {
        version: "1.2".into(),
        total_cases: total,
        category_counts: counts,
    }
}

/// Analyze Powderfinger's coverage of OWASP Benchmark categories.
pub fn analyze_coverage() -> OwaspCoverage {
    let terrain_cwes = pf_terrain::rules::supported_cwes();
    let catalog = pf_cwe::embedded_catalog();
    let cwe_ids: Vec<String> = catalog.all_ids().iter().map(|s| s.to_string()).collect();

    let exploit_cwes = pf_validator::exploit_probes::all_exploit_probes()
        .iter()
        .map(|p| p.cwe_id.clone())
        .collect::<Vec<_>>();

    let mut details = Vec::new();
    let mut covered = 0;

    for cat in OwaspCategory::all() {
        let cwe = cat.cwe_id();
        let has_terrain = terrain_cwes.contains(&cwe);
        let has_cwe = cwe_ids.iter().any(|c| c == cwe);
        let has_probe = exploit_cwes.iter().any(|c| c == cwe);
        let deployable = has_terrain && has_cwe;

        if deployable {
            covered += 1;
        }

        details.push(CategoryCoverage {
            category: cat.name().to_string(),
            cwe_id: cwe.to_string(),
            has_terrain_rule: has_terrain,
            has_exploit_probe: has_probe,
            has_cwe_entry: has_cwe,
            deployable,
        });
    }

    let total = details.len();
    OwaspCoverage {
        total_categories: total,
        covered_categories: covered,
        coverage_pct: if total > 0 {
            (covered as f64 / total as f64) * 100.0
        } else {
            0.0
        },
        details,
    }
}

/// Generate a deployable template for an OWASP+CWE combination.
/// Returns the CWE ID and generated catalog entry, or an error message.
pub fn generate_owasp_template(
    category: &OwaspCategory,
) -> Result<pf_catalog::CatalogEntry, String> {
    let cwe_id = category.cwe_id();

    // Verify terrain rule exists
    if pf_terrain::rules::rule_for_cwe(cwe_id).is_none() {
        return Err(format!(
            "No terrain rule for {cwe_id} ({name})",
            name = category.name()
        ));
    }

    // Generate flashcard (full pipeline: CWE → terrain → terraform)
    pf_catalog::flashcard_gen::generate_flashcard(cwe_id)
        .ok_or_else(|| format!("Failed to generate template for {cwe_id}"))
}

/// Resolve an OWASP query (category name or CWE ID) to a category.
pub fn resolve_query(query: &str) -> Option<OwaspCategory> {
    // Try CWE ID first
    if let Some(cat) = OwaspCategory::from_cwe(query) {
        return Some(cat);
    }
    // Try with CWE- prefix
    if !query.starts_with("CWE-") && query.parse::<u32>().is_ok() {
        let cwe_str = format!("CWE-{query}");
        if let Some(cat) = OwaspCategory::from_cwe(&cwe_str) {
            return Some(cat);
        }
    }
    // Try category name
    OwaspCategory::from_name(query)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_categories_have_cwe() {
        for cat in OwaspCategory::all() {
            assert!(
                cat.cwe_id().starts_with("CWE-"),
                "category {:?} missing CWE",
                cat
            );
        }
    }

    #[test]
    fn test_ground_truth_totals() {
        let gt = ground_truth();
        assert_eq!(gt.version, "1.2");
        assert_eq!(gt.total_cases, 2740);
        assert_eq!(gt.category_counts.len(), 11);
    }

    #[test]
    fn test_coverage_analysis() {
        let cov = analyze_coverage();
        assert_eq!(cov.total_categories, 11);
        // All 11 should now be covered after adding CWE-22, CWE-90, CWE-643
        assert_eq!(
            cov.covered_categories,
            11,
            "Expected full OWASP coverage. Missing: {:?}",
            cov.details
                .iter()
                .filter(|d| !d.deployable)
                .map(|d| &d.cwe_id)
                .collect::<Vec<_>>()
        );
        assert!((cov.coverage_pct - 100.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_resolve_query_cwe_id() {
        assert_eq!(resolve_query("CWE-89").unwrap().cwe_id(), "CWE-89");
    }

    #[test]
    fn test_resolve_query_number() {
        assert_eq!(resolve_query("89").unwrap().cwe_id(), "CWE-89");
    }

    #[test]
    fn test_resolve_query_name() {
        assert_eq!(resolve_query("SQL injection").unwrap().cwe_id(), "CWE-89");
        assert_eq!(resolve_query("path traversal").unwrap().cwe_id(), "CWE-22");
    }

    #[test]
    fn test_resolve_query_unknown() {
        assert!(resolve_query("CWE-999").is_none());
        assert!(resolve_query("foobar").is_none());
    }

    #[test]
    fn test_from_cwe_roundtrip() {
        for cat in OwaspCategory::all() {
            let cwe = cat.cwe_id();
            let roundtrip = OwaspCategory::from_cwe(cwe).unwrap();
            assert_eq!(roundtrip.cwe_id(), cwe);
        }
    }

    #[test]
    fn test_category_stats_serialization() {
        let gt = ground_truth();
        let json = serde_json::to_string(&gt).unwrap();
        let parsed: OwaspGroundTruth = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.total_cases, gt.total_cases);
    }

    #[test]
    fn test_generate_template_sql_injection() {
        let cat = OwaspCategory::SqlInjection;
        let entry = generate_owasp_template(&cat).unwrap();
        assert!(entry.cwe_ids.contains(&"CWE-89".to_string()));
        assert!(!entry.template.main_tf.is_empty());
    }

    #[test]
    fn test_generate_template_all_categories() {
        for cat in OwaspCategory::all() {
            let result = generate_owasp_template(&cat);
            assert!(
                result.is_ok(),
                "Failed to generate template for {:?} ({}): {}",
                cat,
                cat.cwe_id(),
                result.unwrap_err()
            );
        }
    }
}
