# How-to: Semantic search over the 959-CWE catalog

Powderfinger ships with pre-computed embeddings for every entry in the bundled
959-CWE catalog so you can find weaknesses by intent rather than by exact
keyword. This page covers:

- running semantic search from the CLI
- calling `pf_cwe::semantic::search` from Rust
- rebuilding the bundled embeddings with the offline tool
- swapping the embedding backend

## Quickstart — CLI

```sh
cargo run -p pf-cli -- analyze --semantic "SQL injection" --top-k 5
```

Sample output:

```
Semantic results for: SQL injection
CWE            score  name
CWE-89         0.574  SQL Injection
CWE-564        0.422  SQL Injection: Hibernate
CWE-94         0.349  Code Injection
...
```

Use `--format json` for machine-readable output:

```sh
powderfinger analyze --semantic "privilege escalation via misconfigured IAM" \
    --top-k 3 --format json
```

## Library usage

```rust
use pf_cwe::semantic::search;

let hits = search("cross-site scripting in template rendering", 5);
for (cwe_id, score) in hits {
    println!("{cwe_id} {score:.3}");
}
```

`search` returns up to `top_k` `(CweId, f32)` tuples sorted by cosine
similarity descending. The function is safe to call from any thread — the
vector matrix is loaded once via `OnceLock` and shared.

## How it works

1. At build time, `crates/pf-cwe/src/bin/build_embeddings.rs` walks every
   entry in `data/cwe-catalog.json`, computes a fixed-dimension vector for
   `name + description`, and writes two files:
   - `crates/pf-cwe/data/embeddings.bin` — 959 × 384 little-endian f32
     vectors (~1.47 MB).
   - `crates/pf-cwe/data/embeddings.index.json` — row ↔ CWE-ID mapping plus
     a `method` tag identifying the pipeline used.
2. Both files are embedded into the library via `include_bytes!` /
   `include_str!`, so runtime search has no filesystem or network
   dependency.
3. At query time, the same embedding pipeline converts your query to a
   vector; cosine similarity (plain dot-product, since vectors are L2-
   normalized) ranks all 959 CWEs. Top-k is returned.

## Rebuilding embeddings

```sh
cargo run -p pf-cwe --bin build_embeddings
# with custom inputs:
cargo run -p pf-cwe --bin build_embeddings -- \
    --catalog data/cwe-catalog.json \
    --out-dir crates/pf-cwe/data
```

Commit the regenerated `embeddings.bin` + `embeddings.index.json` alongside
any catalog change so downstream users pick up the new vectors.

## Embedding backend tiers

The embedding pipeline is three-tiered, chosen at build time:

| Tier | Trigger                                                | Dimensions | Network |
|------|--------------------------------------------------------|-----------:|:-------:|
| 1    | `OPENAI_API_KEY` or `AZURE_OPENAI_API_KEY` set         |       1536 |   Yes   |
| 2    | Bundled sentence-transformer (candle / fastembed-rs)   |        384 |  Model  |
| 3    | TF-IDF hashing (default, always available)             |        384 |   No    |

The checked-in bundle is produced with **Tier 3** so the repository is
hermetic and `cargo test -p pf-cwe` never touches the network. Tiers 1 & 2
are hooks: Tier 1 logs a warning unless the `openai` feature is enabled
(which is where the rustyclawd-core / reqwest call lives), and Tier 2 is
reserved for future work. Replace `data/embeddings.bin` at deploy time if
you want higher-quality vectors — the `method` field in the sidecar index
must match the runtime pipeline, so updating the bundle also requires
updating `pf_cwe::embed::TFIDF_METHOD` or adding a new method branch in
`pf_cwe::semantic`.

## Tests

`cargo test -p pf-cwe` asserts, among other invariants, that:

- `search("SQL injection", 5)` contains `CWE-89` (top-5, TF-IDF tier).
- Results are sorted by score descending.
- The bundled corpus covers the full embedded catalog.

These tests run in < 1 s and require no network, because they use the
deterministic TF-IDF fallback.
