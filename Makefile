# Powderfinger — developer shortcuts.

.PHONY: promote-rules test fmt clippy

promote-rules:
	cargo run --quiet -p promote-rules -- --out agents/generated

test:
	cargo test --workspace

fmt:
	cargo fmt --all

clippy:
	cargo clippy --workspace --all-targets -- -D warnings
