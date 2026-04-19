#!/usr/bin/env bash
# Documentation accuracy tests for issue #256
# Verifies README.md, CLAUDE.md, and examples/README.md match codebase reality.
# TDD: These tests define the contract; docs must satisfy all checks.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

PASS=0
FAIL=0

pass() { echo "  ✅ PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  ❌ FAIL: $1"; FAIL=$((FAIL + 1)); }

# Cache crate list and count once (avoids repeated ls/wc -l calls)
CRATE_LIST=$(ls crates/)
CRATE_COUNT=$(echo "$CRATE_LIST" | wc -l)

echo "=== Documentation Accuracy Tests ==="
echo ""

# --- README.md Tests ---
echo "📄 README.md"

# T1: All crates listed in README
missing=""
for c in $CRATE_LIST; do
  grep -q "$c" README.md || missing="$missing $c"
done
if [ -z "$missing" ]; then
  pass "All $CRATE_COUNT crates listed in README.md"
else
  fail "Crates missing from README.md:$missing"
fi

# T2: --require-agentic documented
if grep -q '\-\-require-agentic' README.md; then
  pass "--require-agentic flag documented"
else
  fail "--require-agentic flag not in README.md"
fi

# T3: --require-agentic exists in CLI code
if grep -q 'require.agentic' crates/pf-cli/src/investigate_cmd.rs 2>/dev/null; then
  pass "--require-agentic exists in CLI code"
else
  fail "--require-agentic not found in investigate_cmd.rs"
fi

# T4: Visualization commands documented
if grep -q 'report attack-paths' README.md && grep -q 'report dashboard' README.md; then
  pass "Visualization commands documented (attack-paths, dashboard)"
else
  fail "Visualization commands missing from README.md"
fi

# T5: report subcommands exist in CLI
if grep -q 'attack.path' crates/pf-cli/src/main.rs && grep -q 'dashboard' crates/pf-cli/src/main.rs; then
  pass "report subcommands exist in main.rs"
else
  fail "report subcommands missing from main.rs"
fi

# T6: No stale test count
if grep -q '910+' README.md; then
  fail "Stale test count '910+' still in README.md"
else
  pass "No stale '910+' test count"
fi

# T7: Updated test count present (must mention a number with +)
if grep -qP '\d{3,}\+ tests' README.md; then
  pass "Test count present in README.md"
else
  fail "No test count (e.g. '1600+ tests') found in README.md"
fi

# T8: Crate half assignments
if grep -q 'Investigation' README.md && grep -q 'Shift-Left' README.md; then
  pass "Crate half assignments (Investigation/Shift-Left) documented"
else
  fail "Crate half assignments missing"
fi

# T9: Visualization tech referenced
if grep -q 'Cytoscape' README.md && grep -q 'Chart.js' README.md; then
  pass "Visualization tech (Cytoscape.js, Chart.js) documented"
else
  fail "Visualization tech references missing"
fi

# T10: Crate count in README matches reality
if grep -q "$CRATE_COUNT" README.md; then
  pass "Crate count $CRATE_COUNT appears in README.md"
else
  fail "Actual crate count $CRATE_COUNT not in README.md"
fi

echo ""

# --- CLAUDE.md Tests ---
echo "📄 CLAUDE.md"

# T11: Correct crate count
claude_count=$(grep -oP '\d+ Rust crates' CLAUDE.md | grep -oP '\d+' || echo "0")
if [ "$CRATE_COUNT" = "$claude_count" ]; then
  pass "CLAUDE.md says '$CRATE_COUNT Rust crates' (matches reality)"
else
  fail "CLAUDE.md says '$claude_count Rust crates' but actual is $CRATE_COUNT"
fi

# T12: Dependency DAG has substantial pf- references
pf_refs=$(grep -o 'pf-[a-z-]*' CLAUDE.md | sort -u | wc -l)
if [ "$pf_refs" -ge 15 ]; then
  pass "CLAUDE.md DAG references $pf_refs unique pf- crates (≥15)"
else
  fail "CLAUDE.md DAG only references $pf_refs unique pf- crates (need ≥15)"
fi

# T13: Key crates in DAG
t13_ok=true
for c in pf-types pf-cwe pf-agent pf-cli pf-investigate pf-aws pf-shift-left pf-runtime; do
  if ! grep -q "$c" CLAUDE.md; then
    fail "CLAUDE.md DAG missing $c"
    t13_ok=false
  fi
done
if $t13_ok; then
  pass "Key crates present in CLAUDE.md DAG"
fi

echo ""

# --- examples/README.md Tests ---
echo "📄 examples/README.md"

# T14: File exists
if [ -f examples/README.md ]; then
  pass "examples/README.md exists"
else
  fail "examples/README.md missing"
fi

# T15: References actual example files
if [ -f examples/README.md ]; then
  if grep -q 'watch.yaml' examples/README.md && grep -q 'shift-left' examples/README.md && grep -q 'packs' examples/README.md; then
    pass "examples/README.md references watch.yaml, shift-left/, packs/"
  else
    fail "examples/README.md missing references to example files"
  fi
fi

# T16: Referenced files actually exist
if [ -f examples/watch.yaml ] && [ -d examples/shift-left ] && [ -d examples/packs ]; then
  pass "All referenced example files/dirs exist"
else
  fail "Some referenced example files/dirs missing"
fi

echo ""

# --- Cross-file consistency ---
echo "🔗 Cross-file Consistency"

# T17: README and CLAUDE.md agree on crate count
readme_has_count=$(grep -c "$CRATE_COUNT crates" README.md || true)
claude_has_count=$(grep -c "$CRATE_COUNT Rust crates" CLAUDE.md || true)
if [ "$readme_has_count" -gt 0 ] && [ "$claude_has_count" -gt 0 ]; then
  pass "README.md and CLAUDE.md both reference $CRATE_COUNT crates"
else
  fail "Crate count inconsistency: README has $(grep -c "$CRATE_COUNT crates" README.md || echo 0) refs, CLAUDE has $(grep -c "$CRATE_COUNT Rust crates" CLAUDE.md || echo 0) refs (expected $CRATE_COUNT)"
fi

# T18: No stale '16 crates' reference anywhere
if grep -q '16 crates' README.md CLAUDE.md 2>/dev/null; then
  fail "Stale '16 crates' reference found"
else
  pass "No stale '16 crates' references"
fi

# T19: No stale '10 Rust crates' reference
if grep -q '10 Rust crates' CLAUDE.md 2>/dev/null; then
  fail "Stale '10 Rust crates' in CLAUDE.md"
else
  pass "No stale '10 Rust crates' in CLAUDE.md"
fi

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="

if [ "$FAIL" -gt 0 ]; then
  exit 1
fi
exit 0
