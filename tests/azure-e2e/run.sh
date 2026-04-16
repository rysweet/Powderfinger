#!/usr/bin/env bash
#
# Real Azure end-to-end harness for Powderfinger.
#
# Deploys a CWE template, scans the tenant, verifies the finding appears,
# and tears everything down. Requires `az login` session, terraform CLI,
# and a built `powderfinger` binary (cargo build --bin powderfinger).
#
# Usage:
#   tests/azure-e2e/run.sh                # default: CWE-532
#   tests/azure-e2e/run.sh CWE-798        # try another CWE
#   LOCATION=westus2 tests/azure-e2e/run.sh
#
# Exit codes:
#   0 = deploy + scan + finding verified + teardown OK
#   1 = harness prerequisites missing
#   2 = deploy failed
#   3 = finding not detected
#   4 = teardown failed (resources may remain — check the RG echoed below)

set -euo pipefail

CWE_ID="${1:-CWE-532}"
LOCATION="${LOCATION:-eastus}"
TIMESTAMP="$(date +%s)"
SUFFIX="$(printf '%x' "$TIMESTAMP" | tail -c 8)"
RG="rg-pftest-${TIMESTAMP}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_ROOT="${REPO_ROOT}/tests/azure-e2e/out"
TF_DIR="${OUT_ROOT}/${CWE_ID,,}-${TIMESTAMP}/tf"
FINDINGS_DIR="${OUT_ROOT}/${CWE_ID,,}-${TIMESTAMP}/findings"
PF_BIN="${PF_BIN:-${REPO_ROOT}/target/debug/powderfinger}"

log()  { printf '[%(%H:%M:%S)T] %s\n' -1 "$*"; }
fail() { log "FAIL: $*"; exit "${2:-1}"; }

# ---------------------------------------------------------------------------
# Cleanup trap — runs on any exit path
# ---------------------------------------------------------------------------
CLEANUP_EXIT=0
cleanup() {
    local rc=$?
    log "── teardown ──"
    if az group show --name "$RG" >/dev/null 2>&1; then
        # Async group delete is fast (seconds) and reliably removes all
        # contents including the Key Vault (which takes ~5-10 min to destroy
        # synchronously via terraform). We intentionally skip `terraform
        # destroy` here because it blocks on KV deletion.
        log "az group delete --name $RG --yes --no-wait"
        az group delete --name "$RG" --yes --no-wait >/dev/null 2>&1 || CLEANUP_EXIT=4
    fi
    if [[ $rc -eq 0 && $CLEANUP_EXIT -ne 0 ]]; then
        exit $CLEANUP_EXIT
    fi
    exit $rc
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# Prerequisites
# ---------------------------------------------------------------------------
command -v az >/dev/null          || fail "az CLI not found in PATH" 1
command -v terraform >/dev/null   || fail "terraform CLI not found in PATH" 1
command -v jq >/dev/null          || fail "jq not found in PATH" 1
[[ -x "$PF_BIN" ]]                || fail "powderfinger binary not found at $PF_BIN — run: cargo build --bin powderfinger" 1

az account show >/dev/null 2>&1 || fail "az CLI not authenticated — run 'az login'" 1
SUB_ID="$(az account show --query id -o tsv)"
TENANT_ID="$(az account show --query tenantId -o tsv)"
log "subscription: $SUB_ID"
log "tenant:       $TENANT_ID"
log "region:       $LOCATION"
log "resource grp: $RG"
log "cwe:          $CWE_ID"

mkdir -p "$TF_DIR" "$FINDINGS_DIR"

# ---------------------------------------------------------------------------
# Step 1: Generate Terraform
# ---------------------------------------------------------------------------
log "── generate terraform ──"
"$PF_BIN" deploy-cwe "$CWE_ID" --output-dir "$TF_DIR" 2>&1 | tee "${OUT_ROOT}/generate.log" | tail -5

# ---------------------------------------------------------------------------
# Step 2: Post-process main.tf — unique names, point at our RG
# ---------------------------------------------------------------------------
log "── post-process main.tf (suffix=$SUFFIX, rg=$RG) ──"
python3 - "$TF_DIR/main.tf" "$RG" "$LOCATION" "$SUFFIX" <<'PY'
import re, sys
path, rg, location, suffix = sys.argv[1:5]
text = open(path).read()

# Replace the hardcoded "rg-XX" name on the killchain resource group.
text = re.sub(
    r'(resource\s+"azurerm_resource_group"\s+"killchain"\s*\{[^}]*?name\s*=\s*)"[^"]+"',
    rf'\1"{rg}"',
    text,
    count=1,
    flags=re.DOTALL,
)

# Force our location everywhere a literal "eastus"/"westus" appears on the RG.
text = re.sub(
    r'(resource\s+"azurerm_resource_group"\s+"killchain"\s*\{[^}]*?location\s*=\s*)"[^"]+"',
    rf'\1"{location}"',
    text,
    count=1,
    flags=re.DOTALL,
)

# Suffix globally-unique resource names. Azure rejects duplicates for
# key vaults, log analytics workspaces, storage accounts, web apps, etc.
GLOBAL_UNIQUE_PREFIXES = (
    "log-", "kv-", "app-", "func-", "sa", "st", "cosmos-", "sql-",
    "acr", "aks-", "plan-", "apim-", "search-", "redis-",
)
def suffix_name(m):
    v = m.group(1)
    if any(v.startswith(p) for p in GLOBAL_UNIQUE_PREFIXES):
        # Already suffixed? skip.
        if v.endswith(f"-{suffix}") or v.endswith(suffix):
            return m.group(0)
        # Key vault max 24 chars — trim if needed.
        candidate = f"{v}-{suffix}"
        if len(candidate) > 24 and v.startswith("kv-"):
            candidate = f"kv-{suffix}"[:24]
        return m.group(0).replace(f'"{v}"', f'"{candidate}"', 1)
    return m.group(0)

text = re.sub(r'(?<![a-zA-Z0-9_])name\s*=\s*"([^"]+)"', suffix_name, text)
open(path, "w").write(text)
print("post-processed main.tf")
PY

grep -E 'name\s*=\s*"' "$TF_DIR/main.tf" | head -10

# ---------------------------------------------------------------------------
# Step 3: Apply Terraform
# ---------------------------------------------------------------------------
log "── terraform init ──"
terraform -chdir="$TF_DIR" init -input=false -no-color >"${OUT_ROOT}/init.log" 2>&1 || {
    tail -30 "${OUT_ROOT}/init.log"; fail "terraform init failed" 2
}

log "── terraform apply ──"
if ! terraform -chdir="$TF_DIR" apply -auto-approve -no-color \
        >"${OUT_ROOT}/apply.log" 2>&1; then
    tail -60 "${OUT_ROOT}/apply.log"
    fail "terraform apply failed" 2
fi
log "apply complete"
terraform -chdir="$TF_DIR" output -json >"${FINDINGS_DIR}/tf-outputs.json" 2>/dev/null || true

# Brief settle time for ARM consistency
sleep 20

# ---------------------------------------------------------------------------
# Step 4: Run investigate (scoped to our subscription)
# ---------------------------------------------------------------------------
log "── powderfinger investigate ──"
INVESTIGATE_START=$(date +%s)
"$PF_BIN" investigate run "$TENANT_ID" \
    --subscription "$SUB_ID" \
    --resource-group "$RG" \
    --pattern pipeline \
    --output-dir "$FINDINGS_DIR" \
    2>&1 | tee "${OUT_ROOT}/investigate.log" | tail -20 || true
INVESTIGATE_END=$(date +%s)
log "investigation duration: $((INVESTIGATE_END - INVESTIGATE_START))s"

REPORT="${FINDINGS_DIR}/investigation-report.json"
[[ -f "$REPORT" ]] || fail "investigation report not produced: $REPORT" 3

# ---------------------------------------------------------------------------
# Step 5: Verify CWE finding is present for our resources
#
# Note: the investigation pipeline applies fuzzy dedup that collapses related
# CWEs into a family (CWE-532 and CWE-200 both fold into the info-disclosure
# family and may be re-labeled during merge). We therefore look for the
# underlying *rule evidence* in addition to the cwe_id, so the E2E reliably
# verifies "the scanner fired on our resource" regardless of the label the
# merge layer ultimately picked.
# ---------------------------------------------------------------------------

# Expected evidence marker per CWE (substring match on the `evidence` field).
case "$CWE_ID" in
    CWE-532)  EVIDENCE_MARKER="retentionInDays" ;;
    CWE-798)  EVIDENCE_MARKER="hardcoded"        ;;
    *)        EVIDENCE_MARKER="$CWE_ID"          ;;
esac

log "── verify finding ──"
TOTAL=$(jq '.findings | length' "$REPORT")
CWE_HITS=$(jq --arg c "$CWE_ID" '[.findings[] | select(.cwe_id == $c)] | length' "$REPORT")
RG_TOTAL=$(jq --arg rg "$RG" '[.findings[] | select(.resource_id | contains($rg))] | length' "$REPORT")
RG_HITS=$(jq --arg c "$CWE_ID" --arg rg "$RG" \
    '[.findings[] | select(.cwe_id == $c) | select(.resource_id | contains($rg))] | length' \
    "$REPORT")
EVIDENCE_HITS=$(jq --arg m "$EVIDENCE_MARKER" --arg rg "$RG" \
    '[.findings[]
        | select(.resource_id | contains($rg))
        | select(.evidence | test($m; "i"))] | length' \
    "$REPORT")

log "findings total:                  $TOTAL"
log "findings for $CWE_ID (any RG):    $CWE_HITS"
log "findings in $RG:                   $RG_TOTAL"
log "findings in $RG with cwe_id==$CWE_ID: $RG_HITS"
log "findings in $RG with evidence ~ \"$EVIDENCE_MARKER\": $EVIDENCE_HITS"

if [[ "$RG_HITS" -gt 0 ]] || [[ "$EVIDENCE_HITS" -gt 0 ]]; then
    log "✓ $CWE_ID rule fired on deployed resources in $RG"
    jq --arg c "$CWE_ID" --arg m "$EVIDENCE_MARKER" --arg rg "$RG" \
        '.findings[]
            | select(.resource_id | contains($rg))
            | select((.cwe_id == $c) or (.evidence | test($m; "i")))
            | {cwe_id, title, resource_id, evidence}' \
        "$REPORT"
else
    log "✗ No $CWE_ID finding detected on deployed resources"
    log "  Findings in RG (first 10):"
    jq --arg rg "$RG" '[.findings[] | select(.resource_id | contains($rg)) | {cwe_id, title}] | .[0:10]' \
        "$REPORT"
    fail "$CWE_ID finding not produced by scanner" 3
fi

log "✓ e2e harness succeeded for $CWE_ID"
# trap runs cleanup
