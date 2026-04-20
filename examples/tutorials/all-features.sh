#!/usr/bin/env bash
# all-features.sh — Run every Powderfinger CLI feature end-to-end (offline).
#
# This script exercises the full surface area of the CLI without requiring
# Azure credentials.  It is the executable companion to
# docs/tutorials/all-features-end-to-end.md.
#
# Usage:
#   ./examples/tutorials/all-features.sh [--binary PATH]
#
# Environment:
#   PF          Path to the powderfinger binary (default: target/release/powderfinger)
#   WORK_DIR    Scratch directory for outputs (default: /tmp/pf-all-features)

set -euo pipefail

###############################################################################
# Configuration
###############################################################################
PF="${PF:-target/release/powderfinger}"
WORK_DIR="${WORK_DIR:-/tmp/pf-all-features}"

while [[ $# -gt 0 ]]; do
  case $1 in
    --binary) PF="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

if [[ ! -x "$PF" ]]; then
  echo "ERROR: Binary not found at $PF — build with: cargo build --release --bin powderfinger" >&2
  exit 1
fi

mkdir -p "$WORK_DIR"
echo "=== Powderfinger all-features tour ==="
echo "Binary:   $PF"
echo "Work dir: $WORK_DIR"
echo ""

PASS=0
FAIL=0

run_step() {
  local label="$1"; shift
  echo "--- $label ---"
  if "$@" > "$WORK_DIR/step.log" 2>&1; then
    echo "  PASS"
    PASS=$((PASS + 1))
  else
    echo "  FAIL (exit $?)"
    tail -5 "$WORK_DIR/step.log" | sed 's/^/  | /'
    FAIL=$((FAIL + 1))
  fi
}

###############################################################################
# 1. Catalog inspection
###############################################################################
run_step "cwe-coverage" "$PF" cwe-coverage --format json

###############################################################################
# 2. Analyze a single CWE
###############################################################################
run_step "analyze CWE-79" "$PF" analyze CWE-79
run_step "analyze --semantic" "$PF" analyze --semantic "sql injection" --top-k 5

###############################################################################
# 3. Compose a killchain
###############################################################################
run_step "compose" "$PF" compose CWE-79 CWE-89 CWE-269

###############################################################################
# 4. Explore (non-interactive, just verify it starts)
###############################################################################
run_step "explore --help" "$PF" explore --help

###############################################################################
# 5. Scenario packs
###############################################################################
run_step "scenario list" "$PF" scenario list
run_step "scenario run owasp-top10" "$PF" scenario run owasp-top10 --output-dir "$WORK_DIR/owasp"

###############################################################################
# 6. Pipeline generation
###############################################################################
run_step "pipeline all" "$PF" pipeline all --output-dir "$WORK_DIR/pipelines"
run_step "pipeline nationfirst" "$PF" pipeline nationfirst --output-dir "$WORK_DIR/pipelines-nf"

###############################################################################
# 7. Deploy-pipeline (plan only, no Azure)
###############################################################################
run_step "deploy-pipeline --help" "$PF" deploy-pipeline --help

###############################################################################
# 8. Serve (just check --help, needs network)
###############################################################################
run_step "serve --help" "$PF" serve --help

###############################################################################
# 9. Shift-left scan-plan
###############################################################################
if command -v terraform &>/dev/null; then
  PLAN_DIR="$WORK_DIR/owasp/owasp-top10/cwe-287"
  if [[ -d "$PLAN_DIR" ]]; then
    run_step "scan-plan (terraform init)" terraform -chdir="$PLAN_DIR" init -backend=false -input=false
    run_step "scan-plan (terraform plan)" terraform -chdir="$PLAN_DIR" plan -out "$PLAN_DIR/plan.out" -input=false
    run_step "scan-plan (show json)" terraform -chdir="$PLAN_DIR" show -json "$PLAN_DIR/plan.out" > "$PLAN_DIR/plan.json"
    run_step "scan-plan" "$PF" scan-plan "$PLAN_DIR/plan.json" --format text
  fi
fi

###############################################################################
# 10. Rule scaffolding
###############################################################################
run_step "rule new --dry-run" "$PF" rule new CWE-94 --resource web_app --dry-run

###############################################################################
# 11. Scanner metrics
###############################################################################
run_step "scanner metrics" "$PF" scanner metrics --format json

###############################################################################
# 12. Flashcard generation
###############################################################################
run_step "flashcard generate" "$PF" flashcard generate --output "$WORK_DIR/flashcards"

###############################################################################
# 13. Library list
###############################################################################
run_step "library list" "$PF" library list

###############################################################################
# 14. Feedback
###############################################################################
run_step "feedback" "$PF" feedback
run_step "feedback CWE-79" "$PF" feedback CWE-79

###############################################################################
# 15. Attack-path graphs
###############################################################################
run_step "report attack-paths" "$PF" report attack-paths CWE-522 CWE-287 CWE-269 CWE-552 -f json

###############################################################################
# 16. Detection gym (D1 only for speed)
###############################################################################
run_step "gym level 1" "$PF" gym level 1

###############################################################################
# 17. Remediation stats
###############################################################################
run_step "remediate stats" "$PF" remediate stats

###############################################################################
# 18. OTel dashboard help
###############################################################################
run_step "dashboard --help" "$PF" dashboard --help

###############################################################################
# Summary
###############################################################################
echo ""
echo "=== Summary ==="
echo "Passed: $PASS"
echo "Failed: $FAIL"
echo "Work dir: $WORK_DIR"

if [[ $FAIL -gt 0 ]]; then
  echo "Some steps failed — check $WORK_DIR/step.log" >&2
  exit 1
fi
