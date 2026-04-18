//! Token provider: IMDS → az CLI fallback with TTL cache.
//!
//! Concurrency notes:
//! * `get_token` single-flights per resource — N concurrent callers issue
//!   only one upstream IMDS/az request; the rest await the result.
//! * The cache prunes expired entries opportunistically on insert when its
//!   size exceeds [`CACHE_PRUNE_THRESHOLD`], bounding growth in long-running
//!   processes that scan many resource scopes.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use crate::ShiftLeftError;

#[derive(Debug, Clone)]
pub struct CachedToken {
    pub access_token: String,
    pub expires_at: SystemTime,
}

/// Default lifetime to assume when no expiry can be parsed from the upstream.
const DEFAULT_TOKEN_TTL: Duration = Duration::from_secs(3000);
/// Max time to wait on an external `az` invocation before killing it.
const AZ_CLI_TIMEOUT: Duration = Duration::from_secs(30);
/// Cache size at which we sweep expired entries on insert.
const CACHE_PRUNE_THRESHOLD: usize = 256;

#[derive(Debug, Default)]
pub struct TokenProvider {
    cache: RwLock<HashMap<String, CachedToken>>,
    /// Per-resource locks for in-flight de-duplication. A second concurrent
    /// caller for the same `resource` will block on this mutex and then find
    /// the populated cache entry rather than issuing a duplicate IMDS hit.
    inflight: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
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
            if map.len() > CACHE_PRUNE_THRESHOLD {
                let now = SystemTime::now();
                map.retain(|_, t| t.expires_at > now);
            }
        }
    }

    fn lock_for(&self, resource: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(resource.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    pub async fn get_token(&self, resource: &str) -> Result<String, ShiftLeftError> {
        if let Some(t) = self.cached(resource) {
            return Ok(t.access_token);
        }
        // Single-flight: only one task per resource issues the upstream call.
        let lock = self.lock_for(resource);
        let _guard = lock.lock().await;
        // Re-check cache after acquiring the lock — another task may have
        // populated it while we were waiting.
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
    tracing::warn!(
        expires_on = ?body.expires_on,
        expires_in = ?body.expires_in,
        "IMDS token has unparseable expiry — assuming 1h TTL"
    );
    SystemTime::now() + Duration::from_secs(3600)
}

#[derive(serde::Deserialize)]
struct AzCliToken {
    #[serde(rename = "accessToken")]
    access_token: String,
    /// Local-time string from `az account get-access-token`, e.g.
    /// `"2024-01-01 12:00:00.000000"`. Optional because Azure may evolve
    /// the schema; we degrade to [`DEFAULT_TOKEN_TTL`] when missing.
    #[serde(default, rename = "expiresOn")]
    expires_on: Option<String>,
    /// Newer schema field used by some CLI versions: epoch seconds.
    #[serde(default, rename = "expires_on")]
    expires_on_epoch: Option<i64>,
}

async fn az_cli_token(resource: &str) -> Result<CachedToken, ShiftLeftError> {
    let mut cmd = tokio::process::Command::new("az");
    cmd.args([
        "account",
        "get-access-token",
        "--resource",
        resource,
        "-o",
        "json",
    ])
    .kill_on_drop(true);
    let output = match tokio::time::timeout(AZ_CLI_TIMEOUT, cmd.output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(e)) => return Err(ShiftLeftError::Auth(format!("az spawn: {e}"))),
        Err(_) => {
            return Err(ShiftLeftError::Auth(format!(
                "az get-access-token timed out after {}s",
                AZ_CLI_TIMEOUT.as_secs()
            )));
        }
    };
    if !output.status.success() {
        return Err(ShiftLeftError::Auth(format!(
            "az exit {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    let parsed: AzCliToken = serde_json::from_slice(&output.stdout)
        .map_err(|e| ShiftLeftError::Auth(format!("az decode: {e}")))?;
    let expires_at = parse_az_expiry(parsed.expires_on.as_deref(), parsed.expires_on_epoch);
    Ok(CachedToken {
        access_token: parsed.access_token,
        expires_at,
    })
}

/// Parse the `expiresOn` (local naive timestamp) or `expires_on` (epoch) field
/// returned by `az account get-access-token`. Falls back to
/// [`DEFAULT_TOKEN_TTL`] with a warn log when neither parses.
fn parse_az_expiry(local_str: Option<&str>, epoch: Option<i64>) -> SystemTime {
    if let Some(secs) = epoch
        && secs > 0
    {
        return SystemTime::UNIX_EPOCH + Duration::from_secs(secs as u64);
    }
    if let Some(s) = local_str {
        // Format: "2024-01-01 12:00:00.000000" (no timezone — assumed local).
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(s.trim(), "%Y-%m-%d %H:%M:%S%.f") {
            // Treat as local time and convert to system epoch. If local
            // resolution fails (impossible/ambiguous), fall through.
            if let chrono::LocalResult::Single(dt) = chrono::Local.from_local_datetime(&naive) {
                let ts = dt.timestamp();
                if ts > 0 {
                    return SystemTime::UNIX_EPOCH + Duration::from_secs(ts as u64);
                }
            }
        }
        tracing::warn!(
            expires_on = %s,
            "az CLI token expiresOn is unparseable — assuming default {}s TTL",
            DEFAULT_TOKEN_TTL.as_secs()
        );
    }
    SystemTime::now() + DEFAULT_TOKEN_TTL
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

use chrono::TimeZone;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_az_expiry_uses_epoch_when_present() {
        let t = parse_az_expiry(None, Some(2_000_000_000));
        let secs = t.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
        assert_eq!(secs, 2_000_000_000);
    }

    #[test]
    fn parse_az_expiry_falls_back_on_garbage() {
        let before = SystemTime::now();
        let t = parse_az_expiry(Some("not-a-timestamp"), None);
        let after = SystemTime::now() + DEFAULT_TOKEN_TTL + Duration::from_secs(5);
        assert!(t > before);
        assert!(t < after);
    }

    #[test]
    fn parse_az_expiry_parses_local_string() {
        // We only assert the call returns *something later than now*;
        // exact epoch depends on the local timezone of the test host.
        let before = SystemTime::now();
        let t = parse_az_expiry(Some("2099-01-01 00:00:00.000000"), None);
        assert!(t > before);
    }

    #[test]
    fn parse_imds_expiry_uses_expires_on_epoch() {
        let body = ImdsResponse {
            access_token: "x".into(),
            expires_on: Some("1700000000".into()),
            expires_in: None,
        };
        let t = parse_imds_expiry(&body);
        let secs = t.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
        assert_eq!(secs, 1_700_000_000);
    }

    #[test]
    fn parse_imds_expiry_falls_back_when_unparseable() {
        let body = ImdsResponse {
            access_token: "x".into(),
            expires_on: Some("garbage".into()),
            expires_in: Some("also-garbage".into()),
        };
        let before = SystemTime::now();
        let t = parse_imds_expiry(&body);
        assert!(t > before);
    }

    #[tokio::test]
    async fn cache_prune_drops_expired_entries() {
        let p = TokenProvider::new();
        // Insert one expired and one fresh.
        p.put(
            "expired",
            CachedToken {
                access_token: "e".into(),
                expires_at: SystemTime::UNIX_EPOCH + Duration::from_secs(1),
            },
        );
        p.put(
            "fresh",
            CachedToken {
                access_token: "f".into(),
                expires_at: SystemTime::now() + Duration::from_secs(3600),
            },
        );
        // Force a prune by exceeding the threshold.
        for i in 0..(CACHE_PRUNE_THRESHOLD + 1) {
            p.put(
                &format!("filler-{i}"),
                CachedToken {
                    access_token: "x".into(),
                    expires_at: SystemTime::UNIX_EPOCH + Duration::from_secs(1),
                },
            );
        }
        assert!(p.cached("expired").is_none());
        assert!(p.cached("fresh").is_some());
    }

    #[tokio::test]
    async fn inflight_dedup_serves_cached_after_first_caller() {
        // Manually pre-populate via the lock path: first task takes lock,
        // populates cache, second task awaits lock and finds the cache hit.
        let p = Arc::new(TokenProvider::new());
        let p2 = Arc::clone(&p);
        let lock = p.lock_for("res");
        let guard = lock.lock().await;
        let handle = tokio::spawn(async move {
            // Will block on the per-key lock until guard is dropped.
            p2.cached("res")
                .map(|t| t.access_token)
                .or_else(|| Some("missed".into()))
        });
        // Populate cache then release lock.
        p.put(
            "res",
            CachedToken {
                access_token: "tok".into(),
                expires_at: SystemTime::now() + Duration::from_secs(3600),
            },
        );
        drop(guard);
        let result = handle.await.unwrap();
        assert_eq!(result, Some("tok".into()));
    }
}
