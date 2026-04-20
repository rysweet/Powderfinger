#!/usr/bin/env bash
# all-features-teardown.sh — Clean up artifacts created by all-features.sh.
#
# Usage:
#   ./examples/tutorials/all-features-teardown.sh [--work-dir DIR]
#
# Environment:
#   WORK_DIR  Scratch directory to remove (default: /tmp/pf-all-features)

set -euo pipefail

WORK_DIR="${WORK_DIR:-/tmp/pf-all-features}"

while [[ $# -gt 0 ]]; do
  case $1 in
    --work-dir) WORK_DIR="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

if [[ ! -d "$WORK_DIR" ]]; then
  echo "Nothing to clean — $WORK_DIR does not exist."
  exit 0
fi

echo "Removing tutorial artifacts in $WORK_DIR ..."
rm -rf "$WORK_DIR"
echo "Done."
