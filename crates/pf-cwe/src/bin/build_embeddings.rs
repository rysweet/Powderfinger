//! Offline tool: build `data/embeddings.bin` + `data/embeddings.index.json`
//! from the 959-CWE catalog.
//!
//! Tier selection (matches `pf_cwe::embed::detect_provider`):
//!   1. OpenAI / Azure OpenAI if API key env vars are set (logged only —
//!      live calls require the `openai` feature and live network).
//!   2. Bundled sentence-transformer (candle / fastembed-rs) — future work.
//!   3. TF-IDF hashing fallback — deterministic, always available, used
//!      to produce the checked-in bundled vectors.
//!
//! Usage:
//!   cargo run -p pf-cwe --bin build_embeddings
//!   cargo run -p pf-cwe --bin build_embeddings -- --catalog path/to/catalog.json

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use pf_cwe::embed::{EMBED_DIM, EmbeddingsIndex, TFIDF_METHOD, TfIdfHashEmbedder, detect_provider};
use pf_cwe::types::CweEntry;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let mut catalog_path: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--catalog" => {
                catalog_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--out-dir" => {
                out_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-h" | "--help" => {
                eprintln!("build_embeddings [--catalog FILE] [--out-dir DIR]");
                return Ok(());
            }
            other => {
                return Err(format!("unknown arg: {other}").into());
            }
        }
    }

    let catalog_path = catalog_path.unwrap_or_else(default_catalog_path);
    let out_dir = out_dir.unwrap_or_else(default_out_dir);

    eprintln!("provider tier: {}", detect_provider());
    eprintln!("reading catalog: {}", catalog_path.display());

    let raw = fs::read_to_string(&catalog_path)?;
    let entries: Vec<CweEntry> = serde_json::from_str(&raw)?;
    eprintln!("loaded {} CWE entries", entries.len());

    let docs: Vec<String> = entries
        .iter()
        .map(|e| format!("{} {}", e.name, e.description))
        .collect();
    let embedder = TfIdfHashEmbedder::from_corpus(&docs);
    eprintln!(
        "built TF-IDF embedder (method={TFIDF_METHOD}, dim={})",
        embedder.dim()
    );

    fs::create_dir_all(&out_dir)?;
    let bin_path = out_dir.join("embeddings.bin");
    let idx_path = out_dir.join("embeddings.index.json");

    let mut bin = fs::File::create(&bin_path)?;
    let mut ids = Vec::with_capacity(entries.len());
    for (e, doc) in entries.iter().zip(docs.iter()) {
        let v = embedder.embed(doc);
        assert_eq!(v.len(), EMBED_DIM);
        for f in v {
            bin.write_all(&f.to_le_bytes())?;
        }
        ids.push(e.id.clone());
    }
    bin.flush()?;

    let idx = EmbeddingsIndex {
        method: TFIDF_METHOD.to_string(),
        dim: EMBED_DIM,
        ids,
    };
    fs::write(&idx_path, serde_json::to_string_pretty(&idx)?)?;

    let bin_bytes = fs::metadata(&bin_path)?.len();
    eprintln!(
        "wrote {} ({} bytes) and {}",
        bin_path.display(),
        bin_bytes,
        idx_path.display()
    );
    Ok(())
}

fn default_catalog_path() -> PathBuf {
    // Walk up from the pf-cwe crate dir to find data/cwe-catalog.json.
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let ws_root = crate_dir
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or(crate_dir);
    ws_root.join("data").join("cwe-catalog.json")
}

fn default_out_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("data")
}
