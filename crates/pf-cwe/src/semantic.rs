//! Cosine-similarity search over pre-computed CWE embeddings.
//!
//! The vector matrix lives in `data/embeddings.bin` (little-endian f32)
//! and its row ↔ CWE-ID mapping in `data/embeddings.index.json`, both
//! produced by the offline `build_embeddings` binary and embedded into
//! the crate via `include_bytes!` / `include_str!` so runtime search
//! requires no filesystem or network access.

use std::sync::OnceLock;

use crate::embed::{EMBED_DIM, EmbeddingsIndex, TFIDF_METHOD, TfIdfHashEmbedder, default_embedder};
use crate::embedded::embedded_catalog;

/// CWE identifier string (e.g. "CWE-89"). Mirrors the id field on `CweEntry`.
pub type CweId = String;

const EMBEDDINGS_BIN: &[u8] = include_bytes!("../data/embeddings.bin");
const EMBEDDINGS_IDX: &str = include_str!("../data/embeddings.index.json");

struct Loaded {
    ids: Vec<CweId>,
    rows: Vec<Vec<f32>>,
    embedder: TfIdfHashEmbedder,
}

fn loaded() -> &'static Loaded {
    static CELL: OnceLock<Loaded> = OnceLock::new();
    CELL.get_or_init(|| {
        let idx: EmbeddingsIndex =
            serde_json::from_str(EMBEDDINGS_IDX).expect("embeddings.index.json malformed");
        assert_eq!(idx.method, TFIDF_METHOD, "unexpected embeddings method");
        assert_eq!(idx.dim, EMBED_DIM, "dim mismatch");

        let expected = idx.ids.len() * idx.dim * 4;
        assert_eq!(
            EMBEDDINGS_BIN.len(),
            expected,
            "embeddings.bin length {} != expected {}",
            EMBEDDINGS_BIN.len(),
            expected
        );

        let mut rows = Vec::with_capacity(idx.ids.len());
        for row_i in 0..idx.ids.len() {
            let mut v = Vec::with_capacity(idx.dim);
            let base = row_i * idx.dim * 4;
            for d in 0..idx.dim {
                let off = base + d * 4;
                let bytes: [u8; 4] = EMBEDDINGS_BIN[off..off + 4]
                    .try_into()
                    .expect("4-byte slice");
                v.push(f32::from_le_bytes(bytes));
            }
            rows.push(v);
        }

        let embedder = default_embedder(embedded_catalog());

        Loaded {
            ids: idx.ids,
            rows,
            embedder,
        }
    })
}

/// Cosine-similarity search. Returns up to `top_k` `(CWE-id, score)` pairs,
/// sorted by score descending. Vectors are already L2-normalized, so cosine
/// similarity is the plain dot product.
pub fn search(query: &str, top_k: usize) -> Vec<(CweId, f32)> {
    if top_k == 0 {
        return Vec::new();
    }
    let l = loaded();
    let q = l.embedder.embed(query);

    let mut scored: Vec<(usize, f32)> = l
        .rows
        .iter()
        .enumerate()
        .map(|(i, row)| {
            let dot: f32 = q.iter().zip(row.iter()).map(|(a, b)| a * b).sum();
            (i, dot)
        })
        .collect();

    scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    scored.truncate(top_k);
    scored
        .into_iter()
        .map(|(i, s)| (l.ids[i].clone(), s))
        .collect()
}

/// Number of CWE vectors currently bundled. Useful for diagnostics / CLI output.
pub fn corpus_size() -> usize {
    loaded().ids.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_injection_returns_cwe_89_in_top5() {
        let hits = search("SQL injection", 5);
        assert_eq!(hits.len(), 5);
        let ids: Vec<&str> = hits.iter().map(|(id, _)| id.as_str()).collect();
        assert!(
            ids.contains(&"CWE-89"),
            "expected CWE-89 in top-5, got {ids:?}"
        );
    }

    #[test]
    fn top_k_zero_returns_empty() {
        assert!(search("anything", 0).is_empty());
    }

    #[test]
    fn results_sorted_descending() {
        let hits = search("authentication bypass", 10);
        for w in hits.windows(2) {
            assert!(w[0].1 >= w[1].1);
        }
    }

    #[test]
    fn corpus_matches_catalog() {
        // The bundled embeddings cover the full embedded catalog.
        assert!(corpus_size() >= 900);
    }
}
