//! Token provider: IMDS → az CLI fallback with TTL cache.

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, SystemTime};

use crate::ShiftLeftError;

#[derive(Debug, Clone)]
pub struct CachedToken {
    pub access_token: String,
    pub expires_at: SystemTime,
}

#[derive(Debug, Default)]
pub struct TokenProvider {
    cache: RwLock<HashMap<String, CachedToken>>,
}

impl TokenProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cached(&self, resource: &str) -> Option<CachedToken> {
        let map = self.cache.read().ok()?;
        let t = map.get(resource)?.clone();
        if t.expires_at > SystemTime::now() + Duration::from_secs(60) {
            Some(t)
        } else {
            None
        }
    }

    pub fn put(&self, resource: &str, token: CachedToken) {
        if let Ok(mut map) = self.cache.write() {
            map.insert(resource.into(), token);
        }
    }

    pub async fn get_token(&self, resource: &str) -> Result<String, ShiftLeftError> {
        if let Some(t) = self.cached(resource) {
            return Ok(t.access_token);
        }
        // Try IMDS first.
        match imds_token(resource).await {
            Ok(tok) => {
                self.put(resource, tok.clone());
                return Ok(tok.access_token);
            }
            Err(e) => tracing::debug!("IMDS token failed: {e}; falling back to az CLI"),
        }
        // Fallback to az cli.
        let tok = az_cli_token(resource).await?;
        self.put(resource, tok.clone());
        Ok(tok.access_token)
    }
}

#[derive(serde::Deserialize)]
struct ImdsResponse {
    access_token: String,
    expires_on: Option<String>,
    expires_in: Option<String>,
}

async fn imds_token(resource: &str) -> Result<CachedToken, ShiftLeftError> {
    let url = format!(
        "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource={}",
        urlencode(resource)
    );
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .map_err(|e| ShiftLeftError::Auth(format!("client: {e}")))?;
    let resp = client
        .get(&url)
        .header("Metadata", "true")
        .send()
        .await
        .map_err(|e| ShiftLeftError::Auth(format!("imds: {e}")))?;
    if !resp.status().is_success() {
        return Err(ShiftLeftError::Auth(format!(
            "imds status {}",
            resp.status()
        )));
    }
    let body: ImdsResponse = resp
        .json()
        .await
        .map_err(|e| ShiftLeftError::Auth(format!("imds decode: {e}")))?;
    let expires_at = parse_imds_expiry(&body);
    Ok(CachedToken {
        access_token: body.access_token,
        expires_at,
    })
}

fn parse_imds_expiry(body: &ImdsResponse) -> SystemTime {
    if let Some(s) = &body.expires_on
        && let Ok(secs) = s.parse::<u64>()
    {
        return SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
    }
    if let Some(s) = &body.expires_in
        && let Ok(secs) = s.parse::<u64>()
    {
        return SystemTime::now() + Duration::from_secs(secs);
    }
    SystemTime::now() + Duration::from_secs(3600)
}

#[derive(serde::Deserialize)]
struct AzCliToken {
    #[serde(rename = "accessToken")]
    access_token: String,
}

async fn az_cli_token(resource: &str) -> Result<CachedToken, ShiftLeftError> {
    let resource_owned = resource.to_string();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new("az")
            .args([
                "account",
                "get-access-token",
                "--resource",
                &resource_owned,
                "-o",
                "json",
            ])
            .output()
    })
    .await
    .map_err(|e| ShiftLeftError::Auth(format!("az join: {e}")))?
    .map_err(|e| ShiftLeftError::Auth(format!("az spawn: {e}")))?;
    if !output.status.success() {
        return Err(ShiftLeftError::Auth(format!(
            "az exit {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    let parsed: AzCliToken = serde_json::from_slice(&output.stdout)
        .map_err(|e| ShiftLeftError::Auth(format!("az decode: {e}")))?;
    Ok(CachedToken {
        access_token: parsed.access_token,
        expires_at: SystemTime::now() + Duration::from_secs(3000),
    })
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{:02X}", b),
        })
        .collect()
}
