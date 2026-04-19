use chrono::{DateTime, Utc};
use pf_types::Severity;
use serde::{Deserialize, Serialize};

/// Geographic location from sign-in logs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GeoLocation {
    pub city: Option<String>,
    pub country: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

/// Sign-in status from Entra ID.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignInStatus {
    pub error_code: i32,
    pub failure_reason: Option<String>,
}

impl SignInStatus {
    pub fn success() -> Self {
        Self {
            error_code: 0,
            failure_reason: None,
        }
    }

    pub fn is_success(&self) -> bool {
        self.error_code == 0
    }
}

/// Azure Activity Log entry from Azure Monitor.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ActivityLogEntry {
    pub timestamp: DateTime<Utc>,
    pub operation_name: String,
    pub resource_id: String,
    pub caller: String,
    pub status: String,
    pub subscription_id: String,
    pub correlation_id: Option<String>,
    pub properties: serde_json::Value,
}

/// Entra ID Sign-in Log entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SignInLogEntry {
    pub timestamp: DateTime<Utc>,
    pub user_principal_name: String,
    pub ip_address: String,
    pub location: Option<GeoLocation>,
    pub status: SignInStatus,
    pub app_display_name: Option<String>,
    pub resource_display_name: Option<String>,
    pub risk_level: Option<String>,
    pub conditional_access_status: Option<String>,
}

/// A unified log entry from either source.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type")]
pub enum LogEntry {
    Activity(ActivityLogEntry),
    SignIn(SignInLogEntry),
}

impl LogEntry {
    pub fn timestamp(&self) -> DateTime<Utc> {
        match self {
            LogEntry::Activity(a) => a.timestamp,
            LogEntry::SignIn(s) => s.timestamp,
        }
    }
}

/// A security finding emitted by a detection rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub mitre_techniques: Vec<String>,
    pub evidence: Vec<LogEntry>,
    pub timestamp: DateTime<Utc>,
    pub principal_id: Option<String>,
    pub resource_id: Option<String>,
}

impl Finding {
    pub fn new(rule_id: impl Into<String>, title: impl Into<String>, severity: Severity) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            rule_id: rule_id.into(),
            title: title.into(),
            description: String::new(),
            severity,
            mitre_techniques: Vec::new(),
            evidence: Vec::new(),
            timestamp: Utc::now(),
            principal_id: None,
            resource_id: None,
        }
    }

    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.description = desc.into();
        self
    }

    pub fn with_mitre(mut self, techniques: Vec<String>) -> Self {
        self.mitre_techniques = techniques;
        self
    }

    pub fn with_evidence(mut self, evidence: Vec<LogEntry>) -> Self {
        self.evidence = evidence;
        self
    }

    pub fn with_principal(mut self, principal: impl Into<String>) -> Self {
        self.principal_id = Some(principal.into());
        self
    }

    pub fn with_resource(mut self, resource: impl Into<String>) -> Self {
        self.resource_id = Some(resource.into());
        self
    }
}

/// Time range for querying logs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TimeRange {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_finding_builder() {
        let f = Finding::new("RT-001", "Test Finding", Severity::High)
            .with_description("A test")
            .with_mitre(vec!["T1078".into()])
            .with_principal("user@example.com")
            .with_resource("/subscriptions/abc/resourceGroups/rg1");

        assert_eq!(f.rule_id, "RT-001");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.mitre_techniques, vec!["T1078"]);
        assert_eq!(f.principal_id.as_deref(), Some("user@example.com"));
        assert!(!f.id.is_empty());
    }

    #[test]
    fn test_finding_serialization() {
        let f = Finding::new("RT-002", "Serialize Test", Severity::Low);
        let json = serde_json::to_string(&f).unwrap();
        let parsed: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.rule_id, f.rule_id);
        assert_eq!(parsed.title, f.title);
    }

    #[test]
    fn test_log_entry_timestamp() {
        let ts = Utc::now();
        let entry = LogEntry::Activity(ActivityLogEntry {
            timestamp: ts,
            operation_name: "op".into(),
            resource_id: "/sub/rg/res".into(),
            caller: "user@test.com".into(),
            status: "Succeeded".into(),
            subscription_id: "sub-1".into(),
            correlation_id: None,
            properties: serde_json::Value::Null,
        });
        assert_eq!(entry.timestamp(), ts);
    }

    #[test]
    fn test_signin_status() {
        let s = SignInStatus::success();
        assert!(s.is_success());
        let f = SignInStatus {
            error_code: 50126,
            failure_reason: Some("bad pwd".into()),
        };
        assert!(!f.is_success());
    }

    #[test]
    fn test_log_entry_serialization() {
        let entry = LogEntry::SignIn(SignInLogEntry {
            timestamp: Utc::now(),
            user_principal_name: "user@test.com".into(),
            ip_address: "1.2.3.4".into(),
            location: Some(GeoLocation {
                city: Some("Seattle".into()),
                country: Some("US".into()),
                latitude: Some(47.6),
                longitude: Some(-122.3),
            }),
            status: SignInStatus::success(),
            app_display_name: None,
            resource_display_name: None,
            risk_level: None,
            conditional_access_status: None,
        });
        let json = serde_json::to_string(&entry).unwrap();
        let parsed: LogEntry = serde_json::from_str(&json).unwrap();
        assert!(matches!(parsed, LogEntry::SignIn(_)));
    }

    #[test]
    fn test_geo_location_partial() {
        let geo = GeoLocation {
            city: None,
            country: Some("US".into()),
            latitude: None,
            longitude: None,
        };
        let json = serde_json::to_string(&geo).unwrap();
        let parsed: GeoLocation = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.country.as_deref(), Some("US"));
    }
}
