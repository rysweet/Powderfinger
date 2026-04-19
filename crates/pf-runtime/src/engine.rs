use pf_types::Severity;
use tracing::info;

use crate::client::LogSource;
use crate::error::RuntimeResult;
use crate::rules::{self, DetectionRule};
use crate::types::{Finding, LogEntry, TimeRange};

/// Detection engine that applies rules to log entries.
pub struct DetectionEngine {
    rules: Vec<Box<dyn DetectionRule>>,
}

impl DetectionEngine {
    /// Create an engine with all built-in rules.
    pub fn new() -> Self {
        Self {
            rules: rules::all_rules(),
        }
    }

    /// Create an engine with a custom set of rules.
    pub fn with_rules(rules: Vec<Box<dyn DetectionRule>>) -> Self {
        Self { rules }
    }

    /// Number of loaded rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Evaluate all rules against provided log entries.
    pub fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        let mut findings = Vec::new();
        for rule in &self.rules {
            let rule_findings = rule.evaluate(logs);
            if !rule_findings.is_empty() {
                info!(
                    rule_id = rule.id(),
                    count = rule_findings.len(),
                    "rule fired"
                );
            }
            findings.extend(rule_findings);
        }
        findings.sort_by(|a, b| b.severity.cmp(&a.severity));
        findings
    }

    /// Fetch logs from a source and evaluate all rules.
    pub async fn scan(
        &self,
        source: &dyn LogSource,
        time_range: &TimeRange,
    ) -> RuntimeResult<Vec<Finding>> {
        let activity = source.fetch_activity_logs(time_range).await?;
        let signins = source.fetch_signin_logs(time_range).await?;

        let mut logs: Vec<LogEntry> = Vec::with_capacity(activity.len() + signins.len());
        logs.extend(activity.into_iter().map(LogEntry::Activity));
        logs.extend(signins.into_iter().map(LogEntry::SignIn));

        info!(
            log_count = logs.len(),
            rule_count = self.rules.len(),
            "starting detection scan"
        );

        Ok(self.evaluate(&logs))
    }

    /// Filter findings by minimum severity.
    pub fn filter_by_severity(findings: &[Finding], min: Severity) -> Vec<&Finding> {
        findings.iter().filter(|f| f.severity >= min).collect()
    }
}

impl Default for DetectionEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ActivityLogEntry, GeoLocation, SignInLogEntry, SignInStatus};
    use async_trait::async_trait;
    use chrono::{Duration, Utc};

    struct MockLogSource {
        activity: Vec<ActivityLogEntry>,
        signins: Vec<SignInLogEntry>,
    }

    #[async_trait]
    impl LogSource for MockLogSource {
        async fn fetch_activity_logs(
            &self,
            _range: &TimeRange,
        ) -> RuntimeResult<Vec<ActivityLogEntry>> {
            Ok(self.activity.clone())
        }
        async fn fetch_signin_logs(
            &self,
            _range: &TimeRange,
        ) -> RuntimeResult<Vec<SignInLogEntry>> {
            Ok(self.signins.clone())
        }
    }

    #[test]
    fn test_engine_has_rules() {
        let engine = DetectionEngine::new();
        assert!(engine.rule_count() >= 22, "got {}", engine.rule_count());
    }

    #[test]
    fn test_engine_empty_logs() {
        let engine = DetectionEngine::new();
        let findings = engine.evaluate(&[]);
        assert!(findings.is_empty());
    }

    #[test]
    fn test_engine_mixed_logs() {
        let engine = DetectionEngine::new();
        let logs = vec![
            // Impossible travel pair
            LogEntry::SignIn(SignInLogEntry {
                timestamp: Utc::now() - Duration::hours(2),
                user_principal_name: "alice@co.com".into(),
                ip_address: "1.1.1.1".into(),
                location: Some(GeoLocation {
                    city: None,
                    country: None,
                    latitude: Some(47.6),
                    longitude: Some(-122.3),
                }),
                status: SignInStatus::success(),
                app_display_name: None,
                resource_display_name: None,
                risk_level: None,
                conditional_access_status: None,
            }),
            LogEntry::SignIn(SignInLogEntry {
                timestamp: Utc::now() - Duration::hours(1),
                user_principal_name: "alice@co.com".into(),
                ip_address: "2.2.2.2".into(),
                location: Some(GeoLocation {
                    city: None,
                    country: None,
                    latitude: Some(51.5),
                    longitude: Some(-0.1),
                }),
                status: SignInStatus::success(),
                app_display_name: None,
                resource_display_name: None,
                risk_level: None,
                conditional_access_status: None,
            }),
            // Diagnostic settings deleted
            LogEntry::Activity(ActivityLogEntry {
                timestamp: Utc::now(),
                operation_name: "Microsoft.Insights/diagnosticSettings/delete".into(),
                resource_id: "/sub/rg/diag".into(),
                caller: "evil@co.com".into(),
                status: "Succeeded".into(),
                subscription_id: "sub-1".into(),
                correlation_id: None,
                properties: serde_json::Value::Null,
            }),
        ];
        let findings = engine.evaluate(&logs);
        assert!(findings.len() >= 2);
        // Critical findings should come first
        assert!(findings[0].severity >= findings.last().unwrap().severity);
    }

    #[test]
    fn test_filter_by_severity() {
        let findings = vec![
            Finding::new("r1", "Low", Severity::Low),
            Finding::new("r2", "Critical", Severity::Critical),
            Finding::new("r3", "Medium", Severity::Medium),
        ];
        let high_plus = DetectionEngine::filter_by_severity(&findings, Severity::High);
        assert_eq!(high_plus.len(), 1);
        assert_eq!(high_plus[0].rule_id, "r2");
    }

    #[tokio::test]
    async fn test_scan_with_mock() {
        let source = MockLogSource {
            activity: vec![ActivityLogEntry {
                timestamp: Utc::now(),
                operation_name: "Microsoft.Insights/diagnosticSettings/delete".into(),
                resource_id: "/sub/rg/res".into(),
                caller: "attacker@co.com".into(),
                status: "Succeeded".into(),
                subscription_id: "sub-1".into(),
                correlation_id: None,
                properties: serde_json::Value::Null,
            }],
            signins: vec![],
        };
        let range = TimeRange {
            start: Utc::now() - Duration::hours(1),
            end: Utc::now(),
        };
        let engine = DetectionEngine::new();
        let findings = engine.scan(&source, &range).await.unwrap();
        assert!(!findings.is_empty());
    }

    #[test]
    fn test_custom_rules_engine() {
        let engine = DetectionEngine::with_rules(vec![]);
        assert_eq!(engine.rule_count(), 0);
        assert!(engine.evaluate(&[]).is_empty());
    }

    #[test]
    fn test_default_trait() {
        let engine = DetectionEngine::default();
        assert!(engine.rule_count() >= 22);
    }
}
