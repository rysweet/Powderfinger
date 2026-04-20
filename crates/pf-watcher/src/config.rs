//! Configuration types for the watcher.

use std::fs;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A single trigger rule.
///
/// `activity_log_query` is an Azure Resource Graph / `--query` style filter
/// understood by `az monitor activity-log list`. When the watcher observes
/// an event matching the filter it spawns `powderfinger investigate run`
/// with `--pattern = investigation_pattern`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TriggerPattern {
    pub name: String,
    pub activity_log_query: String,
    pub investigation_pattern: String,
}

/// Top-level watch configuration, usually loaded from YAML.
///
/// ```yaml
/// subscription: 00000000-0000-0000-0000-000000000000
/// tenant: 11111111-1111-1111-1111-111111111111
/// poll_interval_seconds: 30
/// patterns:
///   - name: key-vault-access-anomaly
///     activity_log_query: >-
///       OperationName eq
///       'Microsoft.KeyVault/vaults/secrets/getSecret/action'
///     investigation_pattern: kv-exfil-debate
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchConfig {
    pub subscription: String,
    pub tenant: String,
    pub patterns: Vec<TriggerPattern>,

    #[serde(
        default = "default_poll_interval",
        rename = "poll_interval_seconds",
        with = "duration_seconds"
    )]
    pub poll_interval: Duration,

    /// Maximum number of correlation IDs to track for deduplication.
    #[serde(default = "default_dedup_cap")]
    pub dedup_cap: usize,
}

fn default_poll_interval() -> Duration {
    Duration::from_secs(30)
}

fn default_dedup_cap() -> usize {
    1024
}

mod duration_seconds {
    use super::Duration;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(d.as_secs())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
        let secs = u64::deserialize(d)?;
        Ok(Duration::from_secs(secs))
    }
}

#[derive(Debug, Error)]
pub enum WatchConfigError {
    #[error("failed to read {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse YAML at {path}: {source}")]
    Yaml {
        path: String,
        #[source]
        source: serde_yaml::Error,
    },

    #[error("watch config has no trigger patterns")]
    Empty,

    #[error("trigger pattern #{idx} has empty {field}")]
    InvalidPattern { idx: usize, field: &'static str },
}

impl WatchConfig {
    /// Load a config from a YAML file on disk.
    pub fn from_yaml_file<P: AsRef<Path>>(path: P) -> Result<Self, WatchConfigError> {
        let p = path.as_ref();
        let bytes = fs::read(p).map_err(|e| WatchConfigError::Io {
            path: p.display().to_string(),
            source: e,
        })?;
        Self::from_yaml_slice(&bytes).map_err(|e| match e {
            WatchConfigError::Yaml { source, .. } => WatchConfigError::Yaml {
                path: p.display().to_string(),
                source,
            },
            other => other,
        })
    }

    /// Load a config from an in-memory YAML byte slice.
    pub fn from_yaml_slice(bytes: &[u8]) -> Result<Self, WatchConfigError> {
        let cfg: WatchConfig =
            serde_yaml::from_slice(bytes).map_err(|e| WatchConfigError::Yaml {
                path: "<memory>".into(),
                source: e,
            })?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<(), WatchConfigError> {
        if self.patterns.is_empty() {
            return Err(WatchConfigError::Empty);
        }
        for (idx, p) in self.patterns.iter().enumerate() {
            if p.name.trim().is_empty() {
                return Err(WatchConfigError::InvalidPattern { idx, field: "name" });
            }
            if p.activity_log_query.trim().is_empty() {
                return Err(WatchConfigError::InvalidPattern {
                    idx,
                    field: "activity_log_query",
                });
            }
            if p.investigation_pattern.trim().is_empty() {
                return Err(WatchConfigError::InvalidPattern {
                    idx,
                    field: "investigation_pattern",
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
subscription: sub-123
tenant: tenant-abc
poll_interval_seconds: 5
patterns:
  - name: kv-secret-get
    activity_log_query: "OperationName eq 'Microsoft.KeyVault/vaults/secrets/getSecret/action'"
    investigation_pattern: kv-exfil-debate
"#;

    #[test]
    fn parses_yaml() {
        let cfg = WatchConfig::from_yaml_slice(SAMPLE.as_bytes()).expect("parse");
        assert_eq!(cfg.subscription, "sub-123");
        assert_eq!(cfg.tenant, "tenant-abc");
        assert_eq!(cfg.poll_interval, Duration::from_secs(5));
        assert_eq!(cfg.patterns.len(), 1);
        assert_eq!(cfg.patterns[0].name, "kv-secret-get");
    }

    #[test]
    fn default_poll_interval() {
        let yaml = r#"
subscription: s
tenant: t
patterns:
  - name: n
    activity_log_query: q
    investigation_pattern: p
"#;
        let cfg = WatchConfig::from_yaml_slice(yaml.as_bytes()).unwrap();
        assert_eq!(cfg.poll_interval, Duration::from_secs(30));
    }

    #[test]
    fn rejects_empty_patterns() {
        let yaml = "subscription: s\ntenant: t\npatterns: []\n";
        let err = WatchConfig::from_yaml_slice(yaml.as_bytes()).unwrap_err();
        assert!(matches!(err, WatchConfigError::Empty));
    }

    #[test]
    fn rejects_blank_field() {
        let yaml = r#"
subscription: s
tenant: t
patterns:
  - name: ""
    activity_log_query: q
    investigation_pattern: p
"#;
        let err = WatchConfig::from_yaml_slice(yaml.as_bytes()).unwrap_err();
        assert!(matches!(
            err,
            WatchConfigError::InvalidPattern { field: "name", .. }
        ));
    }
}
