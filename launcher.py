#!/usr/bin/env python3
"""Workstream launcher - Rust recipe runner execution."""
import sys
import json
import logging
from pathlib import Path

repo_root = Path(__file__).resolve().parent
src_path = repo_root / "src"
if src_path.exists():
    sys.path.insert(0, str(src_path))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

try:
    from amplihack.recipes import run_recipe_by_name
except ImportError:
    print("ERROR: amplihack package not importable. Falling back to classic mode.")
    sys.exit(2)

user_context = json.loads("{\"task_description\": \"Investigate test count drop from 910+ to 841. Run cargo test --workspace -- --list and compare against known inventory. Determine which tests were lost and why. Check for dead gym D-level evaluate functions. Find test files that exist but aren't compiled. Fix broken or missing tests. Ensure gym levels D1-D15 all have exercisable evaluate functions. Restore count to at least 900. Create PR if fixes needed.\", \"repo_path\": \".\", \"issue_number\": 92, \"workstream_state_file\": \"/tmp/amplihack-workstreams/state/ws-92.json\", \"workstream_progress_file\": \"/tmp/amplihack-workstreams/state/ws-92.progress.json\"}")
result = run_recipe_by_name(
    "default-workflow",
    user_context=user_context,
    progress=True,
)

print()
print("=" * 60)
print("RECIPE EXECUTION RESULTS")
print("=" * 60)
for sr in result.step_results:
    print(f"  [{sr.status.value:>9}] {sr.step_id}")
print(f"\nOverall: {'SUCCESS' if result.success else 'FAILED'}")
sys.exit(0 if result.success else 1)
