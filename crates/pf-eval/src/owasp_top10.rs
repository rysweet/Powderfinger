//! OWASP Top 10:2025 full coverage model.
//!
//! Maps all 10 OWASP Top 10 categories to their constituent CWE families,
//! providing comprehensive coverage analysis across the full OWASP spectrum.

use serde::{Deserialize, Serialize};

/// OWASP Top 10:2025 categories.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum OwaspTop10 {
    A01BrokenAccessControl,
    A02SecurityMisconfiguration,
    A03SupplyChainFailures,
    A04CryptographicFailures,
    A05Injection,
    A06InsecureDesign,
    A07AuthenticationFailures,
    A08IntegrityFailures,
    A09LoggingFailures,
    A10ExceptionalConditions,
}

impl OwaspTop10 {
    pub fn all() -> &'static [Self] {
        &[
            Self::A01BrokenAccessControl,
            Self::A02SecurityMisconfiguration,
            Self::A03SupplyChainFailures,
            Self::A04CryptographicFailures,
            Self::A05Injection,
            Self::A06InsecureDesign,
            Self::A07AuthenticationFailures,
            Self::A08IntegrityFailures,
            Self::A09LoggingFailures,
            Self::A10ExceptionalConditions,
        ]
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::A01BrokenAccessControl => "A01",
            Self::A02SecurityMisconfiguration => "A02",
            Self::A03SupplyChainFailures => "A03",
            Self::A04CryptographicFailures => "A04",
            Self::A05Injection => "A05",
            Self::A06InsecureDesign => "A06",
            Self::A07AuthenticationFailures => "A07",
            Self::A08IntegrityFailures => "A08",
            Self::A09LoggingFailures => "A09",
            Self::A10ExceptionalConditions => "A10",
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::A01BrokenAccessControl => "Broken Access Control",
            Self::A02SecurityMisconfiguration => "Security Misconfiguration",
            Self::A03SupplyChainFailures => "Software Supply Chain Failures",
            Self::A04CryptographicFailures => "Cryptographic Failures",
            Self::A05Injection => "Injection",
            Self::A06InsecureDesign => "Insecure Design",
            Self::A07AuthenticationFailures => "Authentication Failures",
            Self::A08IntegrityFailures => "Software & Data Integrity Failures",
            Self::A09LoggingFailures => "Security Logging & Alerting Failures",
            Self::A10ExceptionalConditions => "Mishandling of Exceptional Conditions",
        }
    }

    /// All CWE IDs mapped to this Top 10 category.
    pub fn cwe_ids(&self) -> &'static [&'static str] {
        match self {
            Self::A01BrokenAccessControl => &[
                "CWE-22", "CWE-23", "CWE-35", "CWE-59", "CWE-200", "CWE-201", "CWE-219", "CWE-264",
                "CWE-275", "CWE-276", "CWE-284", "CWE-285", "CWE-352", "CWE-359", "CWE-377",
                "CWE-402", "CWE-425", "CWE-441", "CWE-497", "CWE-538", "CWE-540", "CWE-548",
                "CWE-552", "CWE-566", "CWE-601", "CWE-639", "CWE-651", "CWE-668", "CWE-706",
                "CWE-862", "CWE-863", "CWE-913", "CWE-922", "CWE-1275",
            ],
            Self::A02SecurityMisconfiguration => &[
                "CWE-2", "CWE-11", "CWE-13", "CWE-15", "CWE-16", "CWE-260", "CWE-315", "CWE-520",
                "CWE-526", "CWE-537", "CWE-541", "CWE-547", "CWE-611", "CWE-614", "CWE-756",
                "CWE-776", "CWE-942", "CWE-1004", "CWE-1032", "CWE-1174",
            ],
            Self::A03SupplyChainFailures => &[
                "CWE-426", "CWE-494", "CWE-829", "CWE-830", "CWE-937", "CWE-1035", "CWE-1104",
            ],
            Self::A04CryptographicFailures => &[
                "CWE-261", "CWE-296", "CWE-310", "CWE-311", "CWE-312", "CWE-319", "CWE-321",
                "CWE-322", "CWE-323", "CWE-324", "CWE-325", "CWE-326", "CWE-327", "CWE-328",
                "CWE-329", "CWE-330", "CWE-331", "CWE-335", "CWE-336", "CWE-337", "CWE-338",
                "CWE-339", "CWE-340", "CWE-347", "CWE-523", "CWE-720", "CWE-757", "CWE-759",
                "CWE-760", "CWE-780", "CWE-818", "CWE-916",
            ],
            Self::A05Injection => &[
                "CWE-20", "CWE-74", "CWE-75", "CWE-77", "CWE-78", "CWE-79", "CWE-80", "CWE-83",
                "CWE-87", "CWE-88", "CWE-89", "CWE-90", "CWE-91", "CWE-93", "CWE-94", "CWE-95",
                "CWE-96", "CWE-97", "CWE-98", "CWE-99", "CWE-100", "CWE-113", "CWE-116", "CWE-138",
                "CWE-184", "CWE-470", "CWE-471", "CWE-564", "CWE-610", "CWE-643", "CWE-644",
                "CWE-652", "CWE-917",
            ],
            Self::A06InsecureDesign => &[
                "CWE-73", "CWE-183", "CWE-209", "CWE-213", "CWE-235", "CWE-256", "CWE-257",
                "CWE-266", "CWE-269", "CWE-280", "CWE-311", "CWE-312", "CWE-313", "CWE-316",
                "CWE-419", "CWE-430", "CWE-434", "CWE-444", "CWE-451", "CWE-472", "CWE-501",
                "CWE-522", "CWE-525", "CWE-539", "CWE-579", "CWE-598", "CWE-602", "CWE-642",
                "CWE-646", "CWE-650", "CWE-653", "CWE-656", "CWE-657", "CWE-799", "CWE-807",
                "CWE-840", "CWE-841", "CWE-927", "CWE-1021", "CWE-1173",
            ],
            Self::A07AuthenticationFailures => &[
                "CWE-255", "CWE-259", "CWE-287", "CWE-288", "CWE-290", "CWE-294", "CWE-295",
                "CWE-297", "CWE-300", "CWE-302", "CWE-304", "CWE-306", "CWE-307", "CWE-308",
                "CWE-346", "CWE-384", "CWE-521", "CWE-613", "CWE-620", "CWE-640", "CWE-798",
                "CWE-940", "CWE-1216",
            ],
            Self::A08IntegrityFailures => &[
                "CWE-345", "CWE-353", "CWE-426", "CWE-494", "CWE-502", "CWE-565", "CWE-784",
                "CWE-829", "CWE-830", "CWE-915",
            ],
            Self::A09LoggingFailures => &["CWE-117", "CWE-223", "CWE-532", "CWE-778"],
            Self::A10ExceptionalConditions => &[
                "CWE-248", "CWE-252", "CWE-391", "CWE-395", "CWE-396", "CWE-397", "CWE-400",
                "CWE-754", "CWE-755", "CWE-756", "CWE-770", "CWE-789",
            ],
        }
    }

    /// Parse from code like "A01" or name like "Broken Access Control".
    pub fn from_query(query: &str) -> Option<Self> {
        let q = query.to_uppercase();
        for cat in Self::all() {
            if q == cat.code() || q.starts_with(cat.code()) {
                return Some(*cat);
            }
        }
        let lower = query.to_lowercase();
        for cat in Self::all() {
            if cat.name().to_lowercase().contains(&lower) {
                return Some(*cat);
            }
        }
        None
    }

    /// Find which Top 10 category a CWE belongs to (first match).
    pub fn for_cwe(cwe_id: &str) -> Option<Self> {
        for cat in Self::all() {
            if cat.cwe_ids().contains(&cwe_id) {
                return Some(*cat);
            }
        }
        None
    }
}

/// Full OWASP Top 10 coverage analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Top10Coverage {
    pub total_cwes: usize,
    pub deployable_cwes: usize,
    pub coverage_pct: f64,
    pub categories: Vec<Top10CategoryCoverage>,
}

/// Per-category coverage in the OWASP Top 10.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Top10CategoryCoverage {
    pub code: String,
    pub name: String,
    pub total_cwes: usize,
    pub deployable_cwes: usize,
    pub coverage_pct: f64,
    pub deployable_list: Vec<String>,
    pub missing_list: Vec<String>,
}

/// Analyze coverage across all OWASP Top 10 categories.
pub fn analyze_top10_coverage() -> Top10Coverage {
    let terrain_cwes = pf_terrain::rules::supported_cwes();
    let catalog = pf_cwe::embedded_catalog();
    let catalog_ids: Vec<String> = catalog.all_ids().iter().map(|s| s.to_string()).collect();

    let mut categories = Vec::new();
    let mut total_cwes = 0usize;
    let mut total_deployable = 0usize;

    for cat in OwaspTop10::all() {
        let cwes = cat.cwe_ids();
        let mut deployable = Vec::new();
        let mut missing = Vec::new();

        for cwe in cwes {
            let has_terrain = terrain_cwes.contains(cwe);
            let has_catalog = catalog_ids.iter().any(|c| c == cwe);
            if has_terrain && has_catalog {
                deployable.push(cwe.to_string());
            } else {
                missing.push(cwe.to_string());
            }
        }

        let total = cwes.len();
        let dep_count = deployable.len();
        total_cwes += total;
        total_deployable += dep_count;

        categories.push(Top10CategoryCoverage {
            code: cat.code().to_string(),
            name: cat.name().to_string(),
            total_cwes: total,
            deployable_cwes: dep_count,
            coverage_pct: if total > 0 {
                (dep_count as f64 / total as f64) * 100.0
            } else {
                0.0
            },
            deployable_list: deployable,
            missing_list: missing,
        });
    }

    Top10Coverage {
        total_cwes,
        deployable_cwes: total_deployable,
        coverage_pct: if total_cwes > 0 {
            (total_deployable as f64 / total_cwes as f64) * 100.0
        } else {
            0.0
        },
        categories,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_categories_present() {
        assert_eq!(OwaspTop10::all().len(), 10);
    }

    #[test]
    fn test_cwe_mappings_nonempty() {
        for cat in OwaspTop10::all() {
            assert!(!cat.cwe_ids().is_empty(), "{} has no CWEs", cat.code());
        }
    }

    #[test]
    fn test_total_unique_cwes() {
        let mut all: Vec<&str> = Vec::new();
        for cat in OwaspTop10::all() {
            all.extend_from_slice(cat.cwe_ids());
        }
        // Some CWEs appear in multiple categories (e.g. CWE-311 in A04 + A06)
        assert!(
            all.len() > 150,
            "Expected 150+ CWE mappings, got {}",
            all.len()
        );
    }

    #[test]
    fn test_for_cwe_lookup() {
        assert_eq!(OwaspTop10::for_cwe("CWE-89").unwrap().code(), "A05");
        assert_eq!(OwaspTop10::for_cwe("CWE-287").unwrap().code(), "A07");
        assert_eq!(OwaspTop10::for_cwe("CWE-532").unwrap().code(), "A09");
        assert!(OwaspTop10::for_cwe("CWE-99999").is_none());
    }

    #[test]
    fn test_from_query() {
        assert_eq!(OwaspTop10::from_query("A01").unwrap().code(), "A01");
        assert_eq!(OwaspTop10::from_query("injection").unwrap().code(), "A05");
        assert_eq!(OwaspTop10::from_query("logging").unwrap().code(), "A09");
    }

    #[test]
    fn test_coverage_analysis_runs() {
        let cov = analyze_top10_coverage();
        assert_eq!(cov.categories.len(), 10);
        assert!(cov.total_cwes > 150);
        assert!(cov.deployable_cwes > 0);
    }

    #[test]
    fn test_a05_injection_has_good_coverage() {
        let cov = analyze_top10_coverage();
        let a05 = cov.categories.iter().find(|c| c.code == "A05").unwrap();
        assert!(
            a05.deployable_cwes >= 15,
            "A05 should have 15+ deployable CWEs"
        );
    }

    #[test]
    fn test_a09_logging_fully_covered() {
        let cov = analyze_top10_coverage();
        let a09 = cov.categories.iter().find(|c| c.code == "A09").unwrap();
        assert_eq!(
            a09.deployable_cwes, a09.total_cwes,
            "A09 Logging should be fully covered"
        );
    }
}
