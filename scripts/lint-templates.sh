#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

echo "[LINT] Checking YAML templates under ./templates..."
count=0
fail=0

while IFS= read -r -d '' f; do
  count=$((count + 1))
  if ! grep -qE '^id:\s*\S+' "$f"; then
    echo "[FAIL] missing id: $f"
    fail=1
  fi
  if ! grep -qE '^severity:\s*(info|low|medium|high|critical)\b' "$f"; then
    echo "[FAIL] invalid/missing severity: $f"
    fail=1
  fi
  if ! grep -qE '^requests:' "$f"; then
    echo "[FAIL] missing requests block: $f"
    fail=1
  fi
done < <(find templates -type f \( -name "*.yaml" -o -name "*.yml" \) -print0 | sort -z)

if [[ "$fail" -ne 0 ]]; then
  echo "[RESULT] Template lint FAILED ($count files scanned)"
  exit 1
fi

echo "[OK] Template lint passed ($count files scanned)"
