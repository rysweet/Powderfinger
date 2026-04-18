#!/usr/bin/env bash
# Enforce the project's hard cap of 400 lines per Rust module.
# Used by the `module-size-check` pre-commit hook and CI.
set -euo pipefail

MAX_LINES=400
violations=0

while IFS= read -r -d '' f; do
    lines=$(wc -l < "$f")
    if [ "$lines" -gt "$MAX_LINES" ]; then
        echo "FAIL: $f has $lines lines (max $MAX_LINES)"
        violations=$((violations + 1))
    fi
done < <(find crates tools -name "*.rs" -not -path "*/target/*" -print0)

if [ "$violations" -gt 0 ]; then
    echo ""
    echo "Found $violations module(s) exceeding the $MAX_LINES-line cap."
    echo "Split oversized modules into smaller, single-purpose files."
    exit 1
fi
