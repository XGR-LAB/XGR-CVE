#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

python3 - <<'PY'
from pathlib import Path
import re, sys

root = Path("templates")
if not root.exists():
    print("[SKIP] templates/ not found")
    sys.exit(0)

files = sorted(list(root.rglob("*.yaml")) + list(root.rglob("*.yml")))
seen_ids = {}
issues = []

for f in files:
    txt = f.read_text(encoding="utf-8", errors="replace")
    if not txt.strip():
        issues.append(f"EMPTY: {f}")
        continue
    m_id = re.search(r"^id:\s*([^\s#]+)", txt, re.M)
    if not m_id:
        issues.append(f"MISSING_ID: {f}")
    else:
        tid = m_id.group(1).strip("\"'")
        if tid in seen_ids:
            issues.append(f"DUP_ID ({tid}): {f} vs {seen_ids[tid]}")
        seen_ids[tid] = str(f)

    if not re.search(r"^severity:\s*(info|low|medium|high|critical)\b", txt, re.M):
        issues.append(f"BAD_SEVERITY: {f}")

    if not re.search(r"^requests:\s*$", txt, re.M):
        issues.append(f"MISSING_REQUESTS: {f}")

    if "safe" in f.parts and re.search(r'^\s*-\s*["\']?(\.\*|\.\+)["\']?\s*$', txt, re.M):
        issues.append(f"BROAD_SAFE_REGEX: {f}")

print(f"[SEMANTIC-LINT] scanned={len(files)} unique_ids={len(seen_ids)} issues={len(issues)}")
for it in issues:
    print(" -", it)

sys.exit(1 if issues else 0)
PY
