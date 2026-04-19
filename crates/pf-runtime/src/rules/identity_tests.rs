use super::*;
use crate::types::{GeoLocation, SignInLogEntry, SignInStatus};
use chrono::Utc;

fn make_signin(user: &str, ip: &str, lat: f64, lon: f64, hours_ago: i64) -> LogEntry {
    LogEntry::SignIn(SignInLogEntry {
        timestamp: Utc::now() - Duration::hours(hours_ago),
        user_principal_name: user.into(),
        ip_address: ip.into(),
        location: Some(GeoLocation {
            city: None,
            country: None,
            latitude: Some(lat),
            longitude: Some(lon),
        }),
        status: SignInStatus::success(),
        app_display_name: None,
        resource_display_name: None,
        risk_level: None,
        conditional_access_status: None,
    })
}

#[test]
fn test_impossible_travel_fires() {
    let logs = vec![
        make_signin("alice@co.com", "1.1.1.1", 47.6, -122.3, 2),
        make_signin("alice@co.com", "2.2.2.2", 51.5, -0.1, 1),
    ];
    let findings = ImpossibleTravel.evaluate(&logs);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "RT-ID-001");
}

#[test]
fn test_impossible_travel_normal() {
    let logs = vec![
        make_signin("bob@co.com", "1.1.1.1", 47.6, -122.3, 2),
        make_signin("bob@co.com", "1.1.1.2", 47.7, -122.2, 1),
    ];
    assert!(ImpossibleTravel.evaluate(&logs).is_empty());
}

#[test]
fn test_brute_force_fires() {
    let logs: Vec<LogEntry> = (0..12)
        .map(|i| {
            LogEntry::SignIn(SignInLogEntry {
                timestamp: Utc::now() - Duration::minutes(i),
                user_principal_name: "vic@co.com".into(),
                ip_address: "10.0.0.1".into(),
                location: None,
                status: SignInStatus {
                    error_code: 50126,
                    failure_reason: Some("bad pwd".into()),
                },
                app_display_name: None,
                resource_display_name: None,
                risk_level: None,
                conditional_access_status: None,
            })
        })
        .collect();
    let findings = BruteForceSignIn::default().evaluate(&logs);
    assert_eq!(findings.len(), 1);
}

#[test]
fn test_mfa_fatigue_fires() {
    let logs: Vec<LogEntry> = (0..6)
        .map(|i| {
            LogEntry::SignIn(SignInLogEntry {
                timestamp: Utc::now() - Duration::minutes(i),
                user_principal_name: "target@co.com".into(),
                ip_address: "5.5.5.5".into(),
                location: None,
                status: SignInStatus {
                    error_code: 50074,
                    failure_reason: None,
                },
                app_display_name: None,
                resource_display_name: None,
                risk_level: None,
                conditional_access_status: None,
            })
        })
        .collect();
    let findings = MfaFatigue::default().evaluate(&logs);
    assert_eq!(findings.len(), 1);
}

#[test]
fn test_risky_location() {
    let logs = vec![LogEntry::SignIn(SignInLogEntry {
        timestamp: Utc::now(),
        user_principal_name: "user@co.com".into(),
        ip_address: "9.9.9.9".into(),
        location: None,
        status: SignInStatus::success(),
        app_display_name: None,
        resource_display_name: None,
        risk_level: Some("high".into()),
        conditional_access_status: None,
    })];
    assert_eq!(RiskyLocationSignIn.evaluate(&logs).len(), 1);
}

#[test]
fn test_dormant_account() {
    let logs = vec![
        make_signin("old@co.com", "1.1.1.1", 0.0, 0.0, 24 * 100),
        make_signin("old@co.com", "1.1.1.1", 0.0, 0.0, 0),
    ];
    let findings = DormantAccountActivation::default().evaluate(&logs);
    assert_eq!(findings.len(), 1);
}
