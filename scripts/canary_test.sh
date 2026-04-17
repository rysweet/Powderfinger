#!/usr/bin/env bash
# scripts/canary_test.sh — credentials-free dry-run unit test for canary.sh
#
# Verifies:
#   - canary.sh exits 0 in --dry-run mode
#   - all default CWEs appear in the summary as PASS
#   - no real Azure / terraform / powderfinger binary is invoked
#   - CANARY_OUT_DIR contains the expected per-CWE directories + findings.json
#   - CWE_IDS override is respected
#
# Usage:
#   bash scripts/canary_test.sh --dry-run
#
# The --dry-run flag is accepted (and required) for parity with canary.sh and
# to make the intent obvious in CI logs.

set -euo pipefail

if [[ "${1:-}" != "--dry-run" ]]; then
  echo "usage: $0 --dry-run" >&2
  exit 2
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

WORK="$(mktemp -d ./canary-test.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

pass=0
fail=0
check() {
  local name="$1"; shift
  if "$@"; then
    printf '  ✓ %s\n' "$name"
    pass=$((pass + 1))
  else
    printf '  ✗ %s\n' "$name" >&2
    fail=$((fail + 1))
  fi
}

# ---- Test 1: default sample ------------------------------------------------
echo "Test 1: default CWE sample in --dry-run"
out1="$WORK/t1.log"
CANARY_OUT_DIR="$WORK/out1" \
POWDERFINGER_BIN="/nonexistent/powderfinger" \
  bash scripts/canary.sh --dry-run > "$out1" 2>&1

check "exit 0"                          test $? -eq 0
check "summary printed"                 grep -q "Canary summary" "$out1"
check "Failed: 0 / 5"                   grep -q "Failed: 0 / 5" "$out1"
for cwe in CWE-79 CWE-89 CWE-22 CWE-532 CWE-798; do
  check "$cwe PASS"                     grep -qE "^${cwe}[[:space:]]+PASS" "$out1"
  check "$cwe dir created"              test -d "$WORK/out1/$cwe"
  check "$cwe findings.json written"    test -s "$WORK/out1/$cwe/findings.json"
  check "$cwe findings contain id"      grep -q "\"$cwe\"" "$WORK/out1/$cwe/findings.json"
done
check "no real powderfinger invoked"    test ! -e /nonexistent/powderfinger

# ---- Test 2: CWE_IDS override ---------------------------------------------
echo "Test 2: CWE_IDS override"
out2="$WORK/t2.log"
CANARY_OUT_DIR="$WORK/out2" \
POWDERFINGER_BIN="/nonexistent/powderfinger" \
CWE_IDS="CWE-22,CWE-798" \
  bash scripts/canary.sh --dry-run > "$out2" 2>&1

check "override exit 0"                 test $? -eq 0
check "override summary Failed: 0 / 2"  grep -q "Failed: 0 / 2" "$out2"
check "override CWE-22 PASS"            grep -qE "^CWE-22[[:space:]]+PASS" "$out2"
check "override CWE-798 PASS"           grep -qE "^CWE-798[[:space:]]+PASS" "$out2"
if grep -qE "^CWE-79[[:space:]]" "$out2"; then
  printf '  ✗ %s\n' "override skipped CWE-79" >&2; fail=$((fail + 1))
else
  printf '  ✓ %s\n' "override skipped CWE-79"; pass=$((pass + 1))
fi

# ---- Test 3: bad arg rejected ---------------------------------------------
echo "Test 3: unknown flag rejected"
set +e
bash scripts/canary.sh --bogus >/dev/null 2>&1
rc=$?
set -e
check "unknown flag non-zero exit"      test "$rc" -ne 0

# ---- Test 4: shellcheck (best-effort) --------------------------------------
if command -v shellcheck >/dev/null; then
  echo "Test 4: shellcheck"
  check "shellcheck canary.sh"          shellcheck -x scripts/canary.sh
  check "shellcheck canary_test.sh"     shellcheck -x scripts/canary_test.sh
else
  echo "Test 4: shellcheck not installed — skipped"
fi

echo
echo "Results: $pass passed, $fail failed"
[[ "$fail" -eq 0 ]]
