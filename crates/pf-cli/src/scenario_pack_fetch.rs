//! HTTP fetch for scenario packs with redirect/size guards.
//!
//! Split out of `scenario_pack_loader` to keep that module under the
//! 400-line workspace limit.

use anyhow::{Context, Result, bail};

/// Maximum size of a fetched scenario pack body. Packs are short YAML files;
/// 5 MiB is far above any legitimate pack and bounds memory on hostile
/// servers that 302 to a multi-GB target.
pub(crate) const MAX_PACK_BYTES: u64 = 5 * 1024 * 1024;

pub(crate) async fn fetch_url(url: &str) -> Result<String> {
    // Redirect policy: cap depth at 5 and refuse https→http downgrades, so a
    // hostile https:// URL cannot bypass our http:// check via a 302.
    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects (max 5)");
        }
        if let Some(prev) = attempt.previous().last()
            && prev.scheme() == "https"
            && attempt.url().scheme() == "http"
        {
            return attempt.error("refusing https→http downgrade redirect");
        }
        attempt.follow()
    });

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .connect_timeout(std::time::Duration::from_secs(10))
        .redirect(redirect_policy)
        .build()
        .with_context(|| "building HTTP client")?;
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error for {url}"))?;

    // If Content-Length is advertised and exceeds the cap, reject before
    // streaming any bytes.
    if let Some(len) = resp.content_length()
        && len > MAX_PACK_BYTES
    {
        bail!("pack at {url} advertises {len} bytes, exceeds {MAX_PACK_BYTES}-byte limit");
    }

    // Stream and enforce the cap even when Content-Length is missing or lies.
    let mut resp = resp;
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("reading body from {url}"))?
    {
        if buf.len() as u64 + chunk.len() as u64 > MAX_PACK_BYTES {
            bail!("pack body from {url} exceeds {MAX_PACK_BYTES}-byte limit");
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).with_context(|| format!("response from {url} is not valid UTF-8"))
}
