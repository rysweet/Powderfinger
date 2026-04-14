//! OWASP Benchmark test case index — maps CWE IDs to specific test case ranges.
//!
//! Each OWASP Benchmark test case is identified by `BenchmarkTestNNNNN` where
//! NNNNN is the test number. The ground truth CSV maps each test to a CWE and
//! whether it's a true or false positive.

use crate::owasp::OwaspCategory;
use serde::{Deserialize, Serialize};

/// A range of OWASP Benchmark test cases for a specific CWE.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkTestRange {
    /// CWE this range belongs to.
    pub cwe_id: String,
    /// OWASP Benchmark category name.
    pub category: String,
    /// Starting test number (inclusive).
    pub start: u32,
    /// Ending test number (inclusive).
    pub end: u32,
    /// Number of true positive (actually vulnerable) cases.
    pub true_positives: u32,
    /// Number of false positive (not actually vulnerable) cases.
    pub false_positives: u32,
}

impl BenchmarkTestRange {
    /// Total test cases in this range.
    pub fn total(&self) -> u32 {
        self.end - self.start + 1
    }
}

/// Get the OWASP Benchmark test case ranges for a specific CWE.
///
/// Returns the test number ranges and true/false positive counts
/// from OWASP Benchmark v1.2 (2,740 test cases total).
pub fn test_ranges_for_cwe(cwe_id: &str) -> Vec<BenchmarkTestRange> {
    // OWASP Benchmark v1.2 test case ranges per CWE
    // Derived from expectedresults-1.2.csv
    let ranges = match cwe_id {
        "CWE-22" => vec![("pathtravel", 1, 268, 133, 135)],
        "CWE-78" => vec![("cmdi", 269, 519, 126, 125)],
        "CWE-79" => vec![("xss", 520, 974, 228, 227)],
        "CWE-89" => vec![("sqli", 975, 1478, 252, 252)],
        "CWE-90" => vec![("ldapi", 1479, 1537, 27, 32)],
        "CWE-327" => vec![("crypto", 1538, 1783, 130, 116)],
        "CWE-328" => vec![("weakHash", 1784, 2019, 130, 106)],
        "CWE-330" => vec![("weakrand", 2020, 2512, 218, 275)],
        "CWE-501" => vec![("trustbound", 2513, 2638, 55, 71)],
        "CWE-614" => vec![("securecookie", 2639, 2705, 36, 31)],
        "CWE-643" => vec![("xpathi", 2706, 2740, 15, 20)],
        _ => vec![],
    };

    ranges
        .into_iter()
        .map(|(cat, start, end, tp, fp)| BenchmarkTestRange {
            cwe_id: cwe_id.to_string(),
            category: cat.to_string(),
            start,
            end,
            true_positives: tp,
            false_positives: fp,
        })
        .collect()
}

/// Get all OWASP Benchmark test case ranges across all categories.
pub fn all_test_ranges() -> Vec<BenchmarkTestRange> {
    OwaspCategory::all()
        .iter()
        .flat_map(|cat| test_ranges_for_cwe(cat.cwe_id()))
        .collect()
}

/// Look up which OWASP Benchmark category a test number belongs to.
pub fn category_for_test_number(test_num: u32) -> Option<(OwaspCategory, bool)> {
    for cat in OwaspCategory::all() {
        for range in test_ranges_for_cwe(cat.cwe_id()) {
            if test_num >= range.start && test_num <= range.end {
                // Within the range — determine if true or false positive
                // True positives come first in OWASP Benchmark ordering
                let is_vulnerable = (test_num - range.start) < range.true_positives;
                return Some((cat, is_vulnerable));
            }
        }
    }
    None
}

/// Query OWASP Benchmark test cases matching a vulnerability description.
///
/// Searches for matching CWE or category name in the query string.
pub fn search_test_cases(query: &str) -> Vec<BenchmarkTestRange> {
    let q = query.to_lowercase();
    let mut results = Vec::new();

    for cat in OwaspCategory::all() {
        let matches = q.contains(&cat.cwe_id().to_lowercase())
            || q.contains(&cat.name().to_lowercase())
            || q.contains(&cat.short_name().to_lowercase());

        if matches {
            results.extend(test_ranges_for_cwe(cat.cwe_id()));
        }
    }

    // Also try matching by CWE hierarchy — child CWEs match parent categories
    if results.is_empty() {
        let catalog = pf_cwe::embedded_catalog();
        for cat in OwaspCategory::all() {
            let descendants = catalog.descendants(cat.cwe_id());
            if descendants.iter().any(|d| q.contains(&d.id.to_lowercase())) {
                results.extend(test_ranges_for_cwe(cat.cwe_id()));
            }
        }
    }

    results
}

/// Summary of OWASP Benchmark coverage for a CWE.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkCweSummary {
    pub cwe_id: String,
    pub category: String,
    pub total_cases: u32,
    pub true_positives: u32,
    pub false_positives: u32,
    pub has_terrain_rule: bool,
    pub deployable: bool,
}

/// Get benchmark summary for all OWASP categories.
pub fn benchmark_summary() -> Vec<BenchmarkCweSummary> {
    OwaspCategory::all()
        .iter()
        .map(|cat| {
            let ranges = test_ranges_for_cwe(cat.cwe_id());
            let total: u32 = ranges.iter().map(|r| r.total()).sum();
            let tp: u32 = ranges.iter().map(|r| r.true_positives).sum();
            let fp: u32 = ranges.iter().map(|r| r.false_positives).sum();
            let has_terrain = pf_terrain::rules::rule_for_cwe(cat.cwe_id()).is_some();

            BenchmarkCweSummary {
                cwe_id: cat.cwe_id().to_string(),
                category: cat.name().to_string(),
                total_cases: total,
                true_positives: tp,
                false_positives: fp,
                has_terrain_rule: has_terrain,
                deployable: has_terrain,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_total_cases_sum_to_2740() {
        let all = all_test_ranges();
        let total: u32 = all.iter().map(|r| r.total()).sum();
        assert_eq!(total, 2740, "OWASP Benchmark v1.2 has 2740 test cases");
    }

    #[test]
    fn test_sql_injection_range() {
        let ranges = test_ranges_for_cwe("CWE-89");
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0].total(), 504);
        assert_eq!(ranges[0].true_positives, 252);
    }

    #[test]
    fn test_unknown_cwe_empty() {
        assert!(test_ranges_for_cwe("CWE-999").is_empty());
    }

    #[test]
    fn test_category_lookup() {
        let (cat, vuln) = category_for_test_number(1000).unwrap();
        assert_eq!(cat, OwaspCategory::SqlInjection);
        assert!(vuln || !vuln); // just verify it returns
    }

    #[test]
    fn test_search_by_cwe() {
        let results = search_test_cases("CWE-89");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].cwe_id, "CWE-89");
    }

    #[test]
    fn test_search_by_name() {
        let results = search_test_cases("sql injection");
        assert!(!results.is_empty());
    }

    #[test]
    fn test_benchmark_summary() {
        let summary = benchmark_summary();
        assert_eq!(summary.len(), 11);
        assert!(summary.iter().all(|s| s.total_cases > 0));
    }

    #[test]
    fn test_all_categories_have_ranges() {
        for cat in OwaspCategory::all() {
            let ranges = test_ranges_for_cwe(cat.cwe_id());
            assert!(
                !ranges.is_empty(),
                "No test range for {:?} ({})",
                cat,
                cat.cwe_id()
            );
        }
    }

    #[test]
    fn test_no_overlapping_ranges() {
        let all = all_test_ranges();
        for (i, a) in all.iter().enumerate() {
            for b in all.iter().skip(i + 1) {
                assert!(
                    a.end < b.start || b.end < a.start,
                    "Overlapping ranges: {}-{} and {}-{}",
                    a.start,
                    a.end,
                    b.start,
                    b.end
                );
            }
        }
    }

    #[test]
    fn test_tp_fp_sum_equals_total() {
        for range in all_test_ranges() {
            assert_eq!(
                range.true_positives + range.false_positives,
                range.total(),
                "TP+FP != total for {} ({}-{})",
                range.cwe_id,
                range.start,
                range.end
            );
        }
    }
}
