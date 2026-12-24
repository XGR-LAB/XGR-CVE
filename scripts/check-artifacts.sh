#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

echo "[CHECK] Scanning for untracked/stray scan artifacts..."
matches=$(find . -maxdepth 3 -type f \
  \( -name "*.sarif" -o -name "result*.json" -o -name "*-all-templates.*" -o -name "challenges*.json" \) \
  ! -path "./reports/runs/*" \
  ! -path "./.git/*" || true)

if [[ -n "$matches" ]]; then
  echo "[FAIL] Found stray artifacts outside reports/runs/:"
  echo "$matches"
  exit 1
fi

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  tracked_runs=$(git ls-files reports/runs 2>/dev/null || true)
  if [[ -n "$tracked_runs" ]]; then
    echo "[FAIL] reports/runs is tracked in git:"
    echo "$tracked_runs"
    exit 1
  fi
fi

echo "[OK] Workspace clean of stray scan artifacts."
