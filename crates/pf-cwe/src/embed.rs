//! Embedding pipelines for CWE semantic search.
//!
//! Implements a three-tier strategy, used by both the offline
//! `build_embeddings` tool and the runtime `semantic::search` path:
//!
//! 1. **OpenAI / Azure OpenAI** — preferred when `OPENAI_API_KEY` or
//!    `AZURE_OPENAI_API_KEY` is set. Currently surfaced as an env-detected
//!    path; the actual HTTP call is delegated to callers that opt in with
//!    the `openai` feature. Without that feature, detection logs a warning
//!    and the pipeline falls through to the next tier.
//! 2. **Bundled sentence-transformer** (via `candle` / `fastembed-rs`) —
//!    placeholder hook; not compiled by default so tests never require
//!    network access or multi-hundred-MB model downloads.
//! 3. **TF-IDF hashing trick** — deterministic, zero-dependency fallback
//!    that produces a fixed-dimension dense vector. This is the method
//!    used for the checked-in `data/embeddings.bin`, so unit tests and
//!    offline builds always work.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::catalog::CweCatalog;

/// Sidecar index written next to `embeddings.bin`. Lives here (rather than
/// in `semantic`) so the offline builder can construct it without pulling
/// in the `include_bytes!` path that semantic search uses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddingsIndex {
    /// Pipeline that produced the vectors (e.g. "tfidf-hash-384").
    pub method: String,
    /// Vector dimensionality.
    pub dim: usize,
    /// CWE IDs, in the same row order as `embeddings.bin`.
    pub ids: Vec<String>,
}

/// Embedding dimensionality used by the TF-IDF hashing tier.
/// 384 keeps the bundled binary at ~959 * 384 * 4 ≈ 1.47 MB.
pub const EMBED_DIM: usize = 384;

/// Identifier recorded in the sidecar index so runtime queries can confirm
/// they are using the same pipeline that produced the bundled vectors.
pub const TFIDF_METHOD: &str = "tfidf-hash-384";

/// A deterministic TF-IDF-over-hashed-vocabulary embedder.
///
/// The IDF table is derived from the CWE corpus (descriptions + names).
/// Query embeddings use the same IDF + hash function, so cosine similarity
/// against the bundled matrix is meaningful.
#[derive(Debug, Clone)]
pub struct TfIdfHashEmbedder {
    idf: HashMap<String, f32>,
    dim: usize,
}

impl TfIdfHashEmbedder {
    /// Build an embedder by computing IDF over a corpus of documents.
    pub fn from_corpus<I, S>(docs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut doc_freq: HashMap<String, usize> = HashMap::new();
        let mut n_docs: usize = 0;
        for d in docs {
            n_docs += 1;
            let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
            for tok in tokenize(d.as_ref()) {
                seen.insert(tok);
            }
            for t in seen {
                *doc_freq.entry(t).or_insert(0) += 1;
            }
        }

        let n = n_docs.max(1) as f32;
        let idf = doc_freq
            .into_iter()
            .map(|(term, df)| {
                // Smoothed IDF: log((N + 1) / (df + 1)) + 1, matches sklearn default
                let v = ((n + 1.0) / (df as f32 + 1.0)).ln() + 1.0;
                (term, v)
            })
            .collect();

        Self {
            idf,
            dim: EMBED_DIM,
        }
    }

    /// Dimensionality of produced vectors.
    pub fn dim(&self) -> usize {
        self.dim
    }

    /// Encode a text into an L2-normalized dense vector.
    pub fn embed(&self, text: &str) -> Vec<f32> {
        let mut v = vec![0.0f32; self.dim];
        let mut tf: HashMap<String, u32> = HashMap::new();
        for tok in tokenize(text) {
            *tf.entry(tok).or_insert(0) += 1;
        }
        for (term, count) in tf {
            // Terms unseen in training get IDF=1.0 (treat as rare).
            let idf = self.idf.get(&term).copied().unwrap_or(1.0);
            let weight = (count as f32) * idf;
            let (bucket, sign) = hash_bucket(&term, self.dim);
            v[bucket] += sign * weight;
        }
        l2_normalize(&mut v);
        v
    }
}

/// Build a default TF-IDF embedder from the embedded CWE catalog.
/// Used by the runtime semantic search path.
pub fn default_embedder(catalog: &CweCatalog) -> TfIdfHashEmbedder {
    let docs: Vec<String> = catalog
        .all_entries()
        .map(|e| format!("{} {}", e.name, e.description))
        .collect();
    TfIdfHashEmbedder::from_corpus(docs)
}

/// Describe which tier the pipeline would pick up based on environment.
/// Returned so CLI tools can log provenance.
pub fn detect_provider() -> &'static str {
    if std::env::var_os("OPENAI_API_KEY").is_some()
        || std::env::var_os("AZURE_OPENAI_API_KEY").is_some()
    {
        "openai (env detected — enable `openai` feature for live calls)"
    } else {
        "tfidf-hash"
    }
}

/// Lowercase alphanumeric tokenizer. Splits on non-alphanumeric boundaries,
/// drops tokens shorter than 2 chars to kill noise.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            if cur.len() >= 2 {
                out.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if cur.len() >= 2 {
        out.push(cur);
    }
    out
}

/// FNV-1a hash -> (bucket, sign). Sign trick reduces collision bias.
fn hash_bucket(term: &str, dim: usize) -> (usize, f32) {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in term.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    let bucket = (h as usize) % dim;
    let sign = if (h >> 63) & 1 == 1 { -1.0 } else { 1.0 };
    (bucket, sign)
}

fn l2_normalize(v: &mut [f32]) {
    let norm: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 0.0 {
        for x in v.iter_mut() {
            *x /= norm;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenize_basic() {
        let t = tokenize("SQL-injection: bad; user_input!");
        assert!(t.contains(&"sql".to_string()));
        assert!(t.contains(&"injection".to_string()));
        assert!(t.contains(&"user".to_string()));
    }

    #[test]
    fn embedder_is_normalized() {
        let e = TfIdfHashEmbedder::from_corpus(["hello world", "foo bar"]);
        let v = e.embed("hello world");
        let norm: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!((norm - 1.0).abs() < 1e-5 || norm == 0.0);
        assert_eq!(v.len(), EMBED_DIM);
    }

    #[test]
    fn similar_texts_score_higher() {
        let corpus = [
            "SQL injection via unsanitized user input to database query",
            "Cross-site scripting in HTML output rendering",
            "Buffer overflow in C memory copy routine",
        ];
        let e = TfIdfHashEmbedder::from_corpus(corpus);
        let q = e.embed("SQL injection attack");
        let a = e.embed(corpus[0]);
        let b = e.embed(corpus[1]);
        let sim_a: f32 = q.iter().zip(&a).map(|(x, y)| x * y).sum();
        let sim_b: f32 = q.iter().zip(&b).map(|(x, y)| x * y).sum();
        assert!(sim_a > sim_b, "sim_a={sim_a} sim_b={sim_b}");
    }
}
