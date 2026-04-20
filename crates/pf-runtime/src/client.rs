use std::time::Duration;

use async_trait::async_trait;

use crate::error::RuntimeResult;
use crate::types::{ActivityLogEntry, SignInLogEntry, TimeRange};

/// Default timeout for Azure Monitor HTTP requests.
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Abstraction over Azure Monitor REST API for log retrieval.
#[async_trait]
pub trait LogSource: Send + Sync {
    async fn fetch_activity_logs(
        &self,
        time_range: &TimeRange,
    ) -> RuntimeResult<Vec<ActivityLogEntry>>;

    async fn fetch_signin_logs(&self, time_range: &TimeRange)
    -> RuntimeResult<Vec<SignInLogEntry>>;
}

/// Azure Monitor REST API client.
pub struct AzureMonitorClient {
    http: reqwest::Client,
    subscription_id: String,
    bearer_token: String,
}

impl AzureMonitorClient {
    pub fn new(subscription_id: impl Into<String>, bearer_token: impl Into<String>) -> Self {
        Self {
            http: reqwest::Client::builder()
                .timeout(HTTP_TIMEOUT)
                .connect_timeout(HTTP_CONNECT_TIMEOUT)
                .build()
                .expect("failed to build HTTP client"),
            subscription_id: subscription_id.into(),
            bearer_token: bearer_token.into(),
        }
    }

    fn activity_log_url(&self, time_range: &TimeRange) -> String {
        format!(
            "https://management.azure.com/subscriptions/{}/providers/\
             Microsoft.Insights/eventtypes/management/values\
             ?api-version=2015-04-01&$filter=eventTimestamp ge '{}' \
             and eventTimestamp le '{}'",
            self.subscription_id,
            time_range.start.to_rfc3339(),
            time_range.end.to_rfc3339(),
        )
    }

    fn signin_log_url(&self, time_range: &TimeRange) -> String {
        format!(
            "https://graph.microsoft.com/v1.0/auditLogs/signIns\
             ?$filter=createdDateTime ge {} and createdDateTime le {}",
            time_range.start.to_rfc3339(),
            time_range.end.to_rfc3339(),
        )
    }
}

#[async_trait]
impl LogSource for AzureMonitorClient {
    async fn fetch_activity_logs(
        &self,
        time_range: &TimeRange,
    ) -> RuntimeResult<Vec<ActivityLogEntry>> {
        let url = self.activity_log_url(time_range);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.bearer_token)
            .send()
            .await?;

        let body: serde_json::Value = resp.json().await?;
        let entries: Vec<ActivityLogEntry> = match body.get("value") {
            Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
                crate::error::RuntimeError::ParseError(format!(
                    "failed to parse activity log entries: {e}"
                ))
            })?,
            None => {
                return Err(crate::error::RuntimeError::ParseError(
                    "activity log response missing 'value' field".into(),
                ));
            }
        };
        Ok(entries)
    }

    async fn fetch_signin_logs(
        &self,
        time_range: &TimeRange,
    ) -> RuntimeResult<Vec<SignInLogEntry>> {
        let url = self.signin_log_url(time_range);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.bearer_token)
            .send()
            .await?;

        let body: serde_json::Value = resp.json().await?;
        let entries: Vec<SignInLogEntry> = match body.get("value") {
            Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
                crate::error::RuntimeError::ParseError(format!(
                    "failed to parse sign-in log entries: {e}"
                ))
            })?,
            None => {
                return Err(crate::error::RuntimeError::ParseError(
                    "sign-in log response missing 'value' field".into(),
                ));
            }
        };
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_activity_log_url() {
        let client = AzureMonitorClient::new("sub-123", "tok");
        let range = TimeRange {
            start: chrono::DateTime::parse_from_rfc3339("2025-01-01T00:00:00Z")
                .unwrap()
                .into(),
            end: chrono::DateTime::parse_from_rfc3339("2025-01-02T00:00:00Z")
                .unwrap()
                .into(),
        };
        let url = client.activity_log_url(&range);
        assert!(url.contains("sub-123"));
        assert!(url.contains("management.azure.com"));
    }

    #[test]
    fn test_signin_log_url() {
        let client = AzureMonitorClient::new("sub-456", "tok");
        let range = TimeRange {
            start: chrono::DateTime::parse_from_rfc3339("2025-01-01T00:00:00Z")
                .unwrap()
                .into(),
            end: chrono::DateTime::parse_from_rfc3339("2025-01-02T00:00:00Z")
                .unwrap()
                .into(),
        };
        let url = client.signin_log_url(&range);
        assert!(url.contains("graph.microsoft.com"));
        assert!(url.contains("signIns"));
    }
}
