//! ARM resource fetcher — minimal reqwest-based GET.

use crate::ShiftLeftError;

#[derive(Debug, Clone)]
pub struct ArmClient {
    pub endpoint: String,
    pub http: reqwest::Client,
}

impl ArmClient {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            http: reqwest::Client::new(),
        }
    }

    /// Default api-version per resource provider (best-effort).
    pub fn api_version_for(provider: &str) -> &'static str {
        match provider {
            "Microsoft.Storage" => "2023-01-01",
            "Microsoft.Sql" => "2022-05-01-preview",
            "Microsoft.KeyVault" => "2023-02-01",
            _ => "2021-04-01",
        }
    }

    pub async fn get_resource(
        &self,
        bearer: &str,
        resource_uri: &str,
        api_version: &str,
    ) -> Result<serde_json::Value, ShiftLeftError> {
        let url = format!(
            "{}{}?api-version={}",
            self.endpoint.trim_end_matches('/'),
            resource_uri,
            api_version
        );
        let resp = self
            .http
            .get(&url)
            .bearer_auth(bearer)
            .send()
            .await
            .map_err(|e| ShiftLeftError::Arm(format!("GET {url}: {e}")))?;
        if !resp.status().is_success() {
            return Err(ShiftLeftError::Arm(format!(
                "GET {url} -> {}",
                resp.status()
            )));
        }
        resp.json::<serde_json::Value>()
            .await
            .map_err(|e| ShiftLeftError::Arm(format!("decode body: {e}")))
    }
}
