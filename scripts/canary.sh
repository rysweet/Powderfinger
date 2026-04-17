#!/usr/bin/env bash
# scripts/canary.sh — nightly closed-loop canary
#
# For a deterministic sample of CWE IDs:
#   1. Generate Terraform via powderfinger deploy-cwe
#   2. terraform init + apply into canary-out/<cwe>/
#   3. Run powderfinger investigate run against rg-canary-<cwe>
#   4. Assert the CWE appears in findings.json
#   5. terraform destroy (always — via trap)
#
# Fails on the first missed detection, emits a summary.
#
# Flags:
#   --dry-run    Skip Azure + terraform + powderfinger calls; only exercise
#                script logic. Used by scripts/canary_test.sh.
#
# Env:
#   POWDERFINGER_BIN     Path to powderfinger binary (default: powderfinger on PATH)
#   ARM_SUBSCRIPTION_ID  Required in live mode
#   CWE_IDS              Optional comma-separated override (e.g. "CWE-79,CWE-89")
#   CANARY_OUT_DIR       Output directory (default: ./canary-out)
#   CANARY_LOCATION      Azure region (default: eastus)
#   TENANT_ID            Azure tenant id for `investigate run` (default: "canary")

set -euo pipefail

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    -h|--help)
      sed -n '1,30p' "$0"; exit 0 ;;
    *) echo "unknown arg: $arg" >&2; exit 2 ;;
  esac
done

POWDERFINGER_BIN="${POWDERFINGER_BIN:-powderfinger}"
CANARY_OUT_DIR="${CANARY_OUT_DIR:-./canary-out}"
CANARY_LOCATION="${CANARY_LOCATION:-eastus}"
TENANT_ID="${TENANT_ID:-canary}"

# Default deterministic sample (intersects terrain rules; see docs/howto/canary-ci.md)
DEFAULT_CWES=("CWE-79" "CWE-89" "CWE-22" "CWE-532" "CWE-798")

if [[ -n "${CWE_IDS:-}" ]]; then
  IFS=',' read -r -a CWES <<< "$CWE_IDS"
else
  CWES=("${DEFAULT_CWES[@]}")
fi

mkdir -p "$CANARY_OUT_DIR"

declare -a RESULTS=()   # "cwe:PASS" | "cwe:FAIL:reason"
FAILED=0

log()  { printf '[canary] %s\n' "$*"; }
warn() { printf '[canary][warn] %s\n' "$*" >&2; }
err()  { printf '[canary][err] %s\n'  "$*" >&2; }

# ---------------------------------------------------------------------------
# Teardown: always runs. Destroys any terraform state under canary-out/<cwe>/.
# Idempotent: terraform destroy is a no-op if nothing was applied.
# ---------------------------------------------------------------------------
teardown() {
  local ec=$?
  log "teardown: destroying any live canary resources"
  for cwe in "${CWES[@]}"; do
    local dir="$CANARY_OUT_DIR/$cwe"
    if [[ -d "$dir" && -f "$dir/terraform.tfstate" ]] || [[ -d "$dir/.terraform" ]]; then
      if (( DRY_RUN )); then
        log "  [dry-run] would: terraform -chdir=$dir destroy -auto-approve"
      else
        log "  destroying $dir"
        terraform -chdir="$dir" destroy -auto-approve -no-color -input=false \
          -var "resource_group_name=rg-canary-${cwe,,}" \
          -var "location=${CANARY_LOCATION}" \
          >> "$CANARY_OUT_DIR/teardown.log" 2>&1 || warn "destroy failed for $cwe (see teardown.log)"
      fi
    fi
  done
  print_summary
  exit "$ec"
}

print_summary() {
  echo
  echo "================ Canary summary ================"
  printf '%-12s %s\n' "CWE" "RESULT"
  for r in "${RESULTS[@]}"; do
    local cwe="${r%%:*}"
    local rest="${r#*:}"
    printf '%-12s %s\n' "$cwe" "$rest"
  done
  echo "Failed: $FAILED / ${#CWES[@]}"
  echo "================================================"
}

trap teardown EXIT

# ---------------------------------------------------------------------------
# Per-CWE pipeline
# ---------------------------------------------------------------------------
run_one() {
  local cwe="$1"
  local dir="$CANARY_OUT_DIR/$cwe"
  local rg="rg-canary-${cwe,,}"
  local findings="$dir/findings.json"

  mkdir -p "$dir"

  log "[$cwe] generate → $dir"
  if (( DRY_RUN )); then
    : > "$dir/.dry-run.generated"
  else
    "$POWDERFINGER_BIN" deploy-cwe "$cwe" --output-dir "$dir"
  fi

  log "[$cwe] terraform init + apply (idempotent)"
  if (( DRY_RUN )); then
    : > "$dir/.dry-run.applied"
  else
    terraform -chdir="$dir" init -no-color -input=false -upgrade
    terraform -chdir="$dir" apply -auto-approve -no-color -input=false \
      -var "resource_group_name=${rg}" \
      -var "location=${CANARY_LOCATION}"
  fi

  log "[$cwe] investigate run on $rg"
  if (( DRY_RUN )); then
    cat > "$findings" <<EOF
{"findings":[{"cwe_id":"$cwe","severity":"high","resource":"mock"}]}
EOF
  else
    "$POWDERFINGER_BIN" investigate run "$TENANT_ID" \
      --subscription "${ARM_SUBSCRIPTION_ID:-}" \
      --resource-group "$rg" \
      --format json \
      -O "$findings"
  fi

  log "[$cwe] asserting detection"
  if grep -q "\"$cwe\"" "$findings" 2>/dev/null; then
    RESULTS+=("$cwe:PASS")
    log "[$cwe] ✓ detected"
  else
    RESULTS+=("$cwe:FAIL:cwe not present in findings.json")
    FAILED=$((FAILED + 1))
    err "[$cwe] ✗ MISSED DETECTION — aborting (fail-fast)"
    return 1
  fi
}

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------
if (( DRY_RUN )); then
  log "DRY RUN — no Azure/terraform/powderfinger calls will be made"
else
  : "${ARM_SUBSCRIPTION_ID:?ARM_SUBSCRIPTION_ID must be set in live mode}"
  command -v terraform >/dev/null || { err "terraform not on PATH"; exit 3; }
  command -v "$POWDERFINGER_BIN" >/dev/null || {
    [[ -x "$POWDERFINGER_BIN" ]] || { err "powderfinger binary not found: $POWDERFINGER_BIN"; exit 3; }
  }
fi

log "canary CWE sample: ${CWES[*]}"
for cwe in "${CWES[@]}"; do
  run_one "$cwe"   # fail-fast: set -e aborts on first failure, trap runs teardown
done

log "all canary CWEs detected successfully"
