//! Golden fixture generator for scanner rules.
//!
//! Given a [`ScanRule`], produce a pair of `AzureResource` JSON fixtures
//! exercising the rule:
//!
//! * **positive** — a resource that the rule MUST flag.
//! * **negative** — a resource that the rule MUST NOT flag.
//!
//! Humans may hand-refine the emitted JSON later; this helper only
//! produces the minimal template.
//!
//! Currently supports `PropertyCheck::Equals` rules (which covers every
//! rule in `scanner_rules_gap{1..6}.rs`). Other check variants return
//! `None` so callers can skip or fall back to manual authoring.

use crate::scanner::{PropertyCheck, ScanRule};
use crate::{
    scanner_rules_gap1, scanner_rules_gap2, scanner_rules_gap3, scanner_rules_gap4,
    scanner_rules_gap5, scanner_rules_gap6,
};
use pf_agent::context::AzureResource;
use serde_json::Value;
use std::collections::HashMap;

/// A sentinel value used when we need something clearly "wrong" for a
/// string-valued expected check.
pub const INVALID_SENTINEL: &str = "__pf_fixture_invalid__";

/// Union of every rule in `scanner_rules_gap{1..6}`.
pub fn gap_rules() -> Vec<ScanRule> {
    let mut rules = scanner_rules_gap1::gap1_rules();
    rules.extend(scanner_rules_gap2::gap2_rules());
    rules.extend(scanner_rules_gap3::gap3_rules());
    rules.extend(scanner_rules_gap4::gap4_rules());
    rules.extend(scanner_rules_gap5::gap5_rules());
    rules.extend(scanner_rules_gap6::gap6_rules());
    rules
}

/// A pair of generated fixtures for one rule.
#[derive(Debug, Clone)]
pub struct FixturePair {
    pub positive: AzureResource,
    pub negative: AzureResource,
}

/// Produce a template fixture pair for a rule.
///
/// Returns `None` if the rule uses a check variant the generator does
/// not know how to synthesise (currently anything other than `Equals`).
pub fn template_fixtures(rule: &ScanRule) -> Option<FixturePair> {
    let resource_type = rule.resource_type_patterns.first()?.to_string();
    let (key, expected) = match &rule.check {
        PropertyCheck::Equals { key, expected } => (key.clone(), expected.clone()),
        _ => return None,
    };

    let wrong = wrong_value_for(&expected);

    let mut neg_props: HashMap<String, Value> = HashMap::new();
    neg_props.insert(key.clone(), expected);

    let mut pos_props: HashMap<String, Value> = HashMap::new();
    pos_props.insert(key, wrong);

    let cwe = rule.cwe_id;
    Some(FixturePair {
        positive: AzureResource {
            resource_id: format!("/fixtures/{cwe}/positive"),
            resource_type: resource_type.clone(),
            name: format!("fixture-{}-positive", cwe.to_lowercase()),
            resource_group: "pf-fixtures".into(),
            location: "eastus".into(),
            properties: pos_props,
        },
        negative: AzureResource {
            resource_id: format!("/fixtures/{cwe}/negative"),
            resource_type,
            name: format!("fixture-{}-negative", cwe.to_lowercase()),
            resource_group: "pf-fixtures".into(),
            location: "eastus".into(),
            properties: neg_props,
        },
    })
}

/// Choose a value that is guaranteed to differ from `expected`.
fn wrong_value_for(expected: &Value) -> Value {
    match expected {
        Value::Bool(b) => Value::Bool(!b),
        Value::String(s) => {
            if s == INVALID_SENTINEL {
                Value::String("__pf_fixture_alt__".into())
            } else {
                Value::String(INVALID_SENTINEL.into())
            }
        }
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Number((i.wrapping_add(1) ^ 0x5555_5555_5555_5555_u64 as i64).into())
            } else if let Some(f) = n.as_f64() {
                serde_json::Number::from_f64(f + 1.0 + 1e9)
                    .map(Value::Number)
                    .unwrap_or(Value::Null)
            } else {
                Value::Null
            }
        }
        Value::Null => Value::Bool(true),
        Value::Array(_) | Value::Object(_) => Value::String(INVALID_SENTINEL.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gap_rules_count() {
        assert_eq!(gap_rules().len(), 134);
    }

    #[test]
    fn template_produces_pair_for_every_gap_rule() {
        for rule in gap_rules() {
            assert!(
                template_fixtures(&rule).is_some(),
                "template missing for {}",
                rule.cwe_id
            );
        }
    }

    #[test]
    fn wrong_value_differs() {
        let cases = [
            Value::Bool(true),
            Value::Bool(false),
            Value::String("release".into()),
            Value::String(INVALID_SENTINEL.into()),
        ];
        for v in cases {
            assert_ne!(wrong_value_for(&v), v);
        }
    }
}
