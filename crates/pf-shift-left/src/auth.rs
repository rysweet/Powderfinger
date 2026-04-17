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

    pub async fn get_token(&self, _resource: &str) -> Result<String, ShiftLeftError> {
        unimplemented!("auth::get_token")
    }
}
