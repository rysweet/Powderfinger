//! Golden-fixture integration tests for `scanner_rules_gap{1..6}`.
//!
//! For every gap rule there is a fixtures directory keyed by CWE ID:
//!
//! * `tests/fixtures/<CWE-ID>/positive.json`  — resource the rule must flag.
//! * `tests/fixtures/<CWE-ID>/negative.json`  — resource the rule must NOT flag.
//!
//! The test loads each fixture, runs the real [`StaticScanner`], and asserts
//! that the CWE is (resp. is not) present in the set of flagged CWEs.
//!
//! ### Regenerating fixtures
//!
//! Set `PF_WRITE_FIXTURES=1` to materialise any missing fixture files from
//! the template generator in `pf_investigate::fixture_gen` before validation.
//! Existing files are never overwritten — hand-curated fixtures are safe.

use pf_agent::context::AzureResource;
use pf_investigate::fixture_gen::{FixturePair, gap_rules, template_fixtures};
use pf_investigate::scanner::StaticScanner;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

fn write_if_missing(path: &Path, resource: &AzureResource) {
    if path.exists() {
        return;
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create fixture dir");
    }
    let json = serde_json::to_string_pretty(resource).expect("serialize fixture");
    fs::write(path, json).expect("write fixture");
}

fn load_resource(path: &Path) -> AzureResource {
    let raw =
        fs::read_to_string(path).unwrap_or_else(|e| panic!("read fixture {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse fixture {}: {e}", path.display()))
}

fn flagged_cwes(resource: &AzureResource) -> BTreeSet<String> {
    let scanner = StaticScanner::new();
    scanner
        .scan(std::slice::from_ref(resource))
        .into_iter()
        .map(|f| f.cwe_id)
        .collect()
}

#[test]
fn every_gap_rule_has_working_golden_pair() {
    let root = fixtures_root();
    let write_mode = std::env::var("PF_WRITE_FIXTURES").as_deref() == Ok("1");
    let mut missing: Vec<String> = Vec::new();
    let mut pos_failures: Vec<String> = Vec::new();
    let mut neg_failures: Vec<String> = Vec::new();
    let mut todo: Vec<String> = Vec::new();

    for rule in gap_rules() {
        let cwe = rule.cwe_id.to_string();
        let dir = root.join(&cwe);
        let pos_path = dir.join("positive.json");
        let neg_path = dir.join("negative.json");

        if write_mode && let Some(FixturePair { positive, negative }) = template_fixtures(&rule) {
            write_if_missing(&pos_path, &positive);
            write_if_missing(&neg_path, &negative);
        }

        if !pos_path.exists() || !neg_path.exists() {
            if template_fixtures(&rule).is_none() {
                todo.push(cwe.clone());
            } else {
                missing.push(cwe.clone());
            }
            continue;
        }

        let positive = load_resource(&pos_path);
        let negative = load_resource(&neg_path);

        let pos_flags = flagged_cwes(&positive);
        if !pos_flags.contains(&cwe) {
            pos_failures.push(format!(
                "{cwe}: positive fixture did not flag (flagged: {:?})",
                pos_flags
            ));
        }

        let neg_flags = flagged_cwes(&negative);
        if neg_flags.contains(&cwe) {
            neg_failures.push(format!(
                "{cwe}: negative fixture wrongly flagged (all flags: {:?})",
                neg_flags
            ));
        }
    }

    if !missing.is_empty() || !pos_failures.is_empty() || !neg_failures.is_empty() {
        let mut msg = String::new();
        if !missing.is_empty() {
            msg.push_str(&format!(
                "\nMISSING FIXTURES ({}): run `PF_WRITE_FIXTURES=1 cargo test -p pf-investigate --test scanner_fixtures` to emit templates.\n  {}\n",
                missing.len(),
                missing.join(", ")
            ));
        }
        if !pos_failures.is_empty() {
            msg.push_str("\nPOSITIVE FAILURES:\n");
            for f in &pos_failures {
                msg.push_str(&format!("  {f}\n"));
            }
        }
        if !neg_failures.is_empty() {
            msg.push_str("\nNEGATIVE FAILURES:\n");
            for f in &neg_failures {
                msg.push_str(&format!("  {f}\n"));
            }
        }
        panic!("{msg}");
    }

    if !todo.is_empty() {
        eprintln!(
            "scanner_fixtures: {} rule(s) skipped (no template generator): {:?}",
            todo.len(),
            todo
        );
    }
}
