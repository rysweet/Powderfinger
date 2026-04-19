use std::collections::HashMap;

use chrono::Duration;
use pf_types::Severity;

use crate::rules::DetectionRule;
use crate::types::{Finding, LogEntry};

/// Helper: extract sign-in entries from mixed logs.
fn signin_entries(logs: &[LogEntry]) -> Vec<&crate::types::SignInLogEntry> {
    logs.iter()
        .filter_map(|e| match e {
            LogEntry::SignIn(s) => Some(s),
            _ => None,
        })
        .collect()
}

// ── RT-ID-001: Impossible Travel ────────────────────────────────────

pub struct ImpossibleTravel;

impl ImpossibleTravel {
    const MAX_SPEED_KPH: f64 = 900.0; // fastest commercial flight

    fn distance_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
        let r = 6371.0;
        let dlat = (lat2 - lat1).to_radians();
        let dlon = (lon2 - lon1).to_radians();
        let a = (dlat / 2.0).sin().powi(2)
            + lat1.to_radians().cos() * lat2.to_radians().cos() * (dlon / 2.0).sin().powi(2);
        r * 2.0 * a.sqrt().asin()
    }
}

impl DetectionRule for ImpossibleTravel {
    fn id(&self) -> &str {
        "RT-ID-001"
    }
    fn title(&self) -> &str {
        "Impossible travel detected"
    }
    fn description(&self) -> &str {
        "Sign-ins from geographically distant locations within an impossible timeframe"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1078".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        let mut findings = Vec::new();
        let signins = signin_entries(logs);

        let mut by_user: HashMap<&str, Vec<&crate::types::SignInLogEntry>> = HashMap::new();
        for s in &signins {
            by_user
                .entry(s.user_principal_name.as_str())
                .or_default()
                .push(s);
        }

        for (user, mut entries) in by_user {
            entries.sort_by_key(|e| e.timestamp);
            for pair in entries.windows(2) {
                let (a, b) = (pair[0], pair[1]);
                let (Some(loc_a), Some(loc_b)) = (&a.location, &b.location) else {
                    continue;
                };
                let (Some(lat1), Some(lon1)) = (loc_a.latitude, loc_a.longitude) else {
                    continue;
                };
                let (Some(lat2), Some(lon2)) = (loc_b.latitude, loc_b.longitude) else {
                    continue;
                };

                let dist = Self::distance_km(lat1, lon1, lat2, lon2);
                let hours = (b.timestamp - a.timestamp).num_seconds() as f64 / 3600.0;
                if hours > 0.0 && dist / hours > Self::MAX_SPEED_KPH {
                    findings.push(
                        Finding::new(self.id(), self.title(), self.severity())
                            .with_description(format!(
                                "{} signed in from {:.0}km apart in {:.1}h",
                                user, dist, hours
                            ))
                            .with_mitre(self.mitre_techniques())
                            .with_principal(user)
                            .with_evidence(vec![
                                LogEntry::SignIn(a.clone()),
                                LogEntry::SignIn(b.clone()),
                            ]),
                    );
                }
            }
        }
        findings
    }
}

// ── RT-ID-002: Brute Force Sign-In ──────────────────────────────────

pub struct BruteForceSignIn {
    pub threshold: usize,
    pub window_minutes: i64,
}
impl Default for BruteForceSignIn {
    fn default() -> Self {
        Self {
            threshold: 10,
            window_minutes: 15,
        }
    }
}

impl DetectionRule for BruteForceSignIn {
    fn id(&self) -> &str {
        "RT-ID-002"
    }
    fn title(&self) -> &str {
        "Brute force sign-in attempt"
    }
    fn description(&self) -> &str {
        "Multiple failed sign-ins from same IP in short window"
    }
    fn severity(&self) -> Severity {
        Severity::Medium
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1110".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        let signins = signin_entries(logs);
        let mut by_ip: HashMap<&str, Vec<&crate::types::SignInLogEntry>> = HashMap::new();
        for s in &signins {
            if !s.status.is_success() {
                by_ip.entry(s.ip_address.as_str()).or_default().push(s);
            }
        }
        let mut findings = Vec::new();
        let window = Duration::minutes(self.window_minutes);
        for (ip, mut entries) in by_ip {
            entries.sort_by_key(|e| e.timestamp);
            let mut i = 0;
            while i < entries.len() {
                let start = entries[i].timestamp;
                let count = entries[i..]
                    .iter()
                    .take_while(|e| e.timestamp - start <= window)
                    .count();
                if count >= self.threshold {
                    findings.push(
                        Finding::new(self.id(), self.title(), self.severity())
                            .with_description(format!("{count} failed sign-ins from {ip}"))
                            .with_mitre(self.mitre_techniques()),
                    );
                    break; // one finding per IP
                }
                i += 1;
            }
        }
        findings
    }
}

// ── RT-ID-003: MFA Fatigue ──────────────────────────────────────────

pub struct MfaFatigue {
    pub threshold: usize,
    pub window_minutes: i64,
}
impl Default for MfaFatigue {
    fn default() -> Self {
        Self {
            threshold: 5,
            window_minutes: 10,
        }
    }
}

impl DetectionRule for MfaFatigue {
    fn id(&self) -> &str {
        "RT-ID-003"
    }
    fn title(&self) -> &str {
        "MFA fatigue / prompt bombing"
    }
    fn description(&self) -> &str {
        "Rapid repeated MFA prompts suggesting push-notification abuse"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1621".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        let signins = signin_entries(logs);
        // MFA failures have specific error codes (50074, 50076, 500121)
        let mfa_codes = [50074, 50076, 500121];
        let mfa_failures: Vec<_> = signins
            .into_iter()
            .filter(|s| mfa_codes.contains(&s.status.error_code))
            .collect();

        let mut by_user: HashMap<&str, Vec<&crate::types::SignInLogEntry>> = HashMap::new();
        for s in &mfa_failures {
            by_user
                .entry(s.user_principal_name.as_str())
                .or_default()
                .push(s);
        }

        let window = Duration::minutes(self.window_minutes);
        let mut findings = Vec::new();
        for (user, mut entries) in by_user {
            entries.sort_by_key(|e| e.timestamp);
            if entries.len() >= self.threshold {
                let span = entries.last().unwrap().timestamp - entries.first().unwrap().timestamp;
                if span <= window {
                    findings.push(
                        Finding::new(self.id(), self.title(), self.severity())
                            .with_description(format!(
                                "{} MFA failures for {} in {}min",
                                entries.len(),
                                user,
                                span.num_minutes()
                            ))
                            .with_mitre(self.mitre_techniques())
                            .with_principal(user),
                    );
                }
            }
        }
        findings
    }
}

// ── RT-ID-004: Sign-In From Risky Location ──────────────────────────

pub struct RiskyLocationSignIn;

impl DetectionRule for RiskyLocationSignIn {
    fn id(&self) -> &str {
        "RT-ID-004"
    }
    fn title(&self) -> &str {
        "Sign-in from high-risk location"
    }
    fn description(&self) -> &str {
        "Sign-in flagged as risky by Entra ID risk engine"
    }
    fn severity(&self) -> Severity {
        Severity::Medium
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1078".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        signin_entries(logs)
            .into_iter()
            .filter(|s| matches!(s.risk_level.as_deref(), Some("high") | Some("medium")))
            .map(|s| {
                Finding::new(self.id(), self.title(), self.severity())
                    .with_description(format!(
                        "Risky sign-in for {} (risk={})",
                        s.user_principal_name,
                        s.risk_level.as_deref().unwrap_or("unknown")
                    ))
                    .with_mitre(self.mitre_techniques())
                    .with_principal(&s.user_principal_name)
                    .with_evidence(vec![LogEntry::SignIn(s.clone())])
            })
            .collect()
    }
}

// ── RT-ID-005: Dormant Account Activation ───────────────────────────

pub struct DormantAccountActivation {
    pub dormancy_days: i64,
}
impl Default for DormantAccountActivation {
    fn default() -> Self {
        Self { dormancy_days: 90 }
    }
}

impl DetectionRule for DormantAccountActivation {
    fn id(&self) -> &str {
        "RT-ID-005"
    }
    fn title(&self) -> &str {
        "Dormant account sign-in"
    }
    fn description(&self) -> &str {
        "Account with no recent activity suddenly signs in"
    }
    fn severity(&self) -> Severity {
        Severity::Medium
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1078.004".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        let signins = signin_entries(logs);
        let mut by_user: HashMap<&str, Vec<&crate::types::SignInLogEntry>> = HashMap::new();
        for s in &signins {
            if s.status.is_success() {
                by_user
                    .entry(s.user_principal_name.as_str())
                    .or_default()
                    .push(s);
            }
        }
        let mut findings = Vec::new();
        let threshold = Duration::days(self.dormancy_days);
        for (user, mut entries) in by_user {
            entries.sort_by_key(|e| e.timestamp);
            if entries.len() >= 2 {
                let gap = entries.last().unwrap().timestamp - entries[entries.len() - 2].timestamp;
                if gap >= threshold {
                    findings.push(
                        Finding::new(self.id(), self.title(), self.severity())
                            .with_description(format!(
                                "{} signed in after {} days of inactivity",
                                user,
                                gap.num_days()
                            ))
                            .with_mitre(self.mitre_techniques())
                            .with_principal(user),
                    );
                }
            }
        }
        findings
    }
}

/// Returns all identity detection rules.
pub fn rules() -> Vec<Box<dyn DetectionRule>> {
    vec![
        Box::new(ImpossibleTravel),
        Box::new(BruteForceSignIn::default()),
        Box::new(MfaFatigue::default()),
        Box::new(RiskyLocationSignIn),
        Box::new(DormantAccountActivation::default()),
    ]
}

#[cfg(test)]
#[path = "identity_tests.rs"]
mod tests;
