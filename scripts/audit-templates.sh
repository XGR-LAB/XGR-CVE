#!/usr/bin/env bash
set -euo pipefail

TPL_DIR="${1:-templates}"

echo "[AUDIT] Lint via xgr-cve..."
go run ./cmd/xgr-cve -lint -t "$TPL_DIR"

echo "[AUDIT] Checking YAML manifest, duplicate IDs, and matcher coverage..."
python3 - "$TPL_DIR" << 'PY'
import glob, os, re, sys

tpl_dir = sys.argv[1]
files = sorted(
    p for p in glob.glob(os.path.join(tpl_dir, "**", "*"), recursive=True)
    if os.path.isfile(p) and p.lower().endswith((".yaml", ".yml"))
)
if not files:
    print(f"[AUDIT][ERR] no templates found under {tpl_dir}")
    sys.exit(1)

ids = {}
counts = {}
warnings = []

for f in files:
    rel = os.path.relpath(f, tpl_dir)
    folder = rel.split(os.sep)[0] if os.sep in rel else "root"
    counts[folder] = counts.get(folder, 0) + 1
    txt = open(f, "r", encoding="utf-8", errors="replace").read()
    m_id = re.search(r"^id:\s*[\"']?([^\"'\r\n]+)", txt, re.M)
    tpl_id = m_id.group(1).strip() if m_id else ""
    if not tpl_id:
        warnings.append(f"{rel}: missing id")
    else:
        ids.setdefault(tpl_id, []).append(rel)
    if "mode: active_check" in txt:
        warnings.append(f"{rel}: uses active_check (verify guard policy)")
    for mt in re.findall(r"type:\s*[\"']?([a-zA-Z0-9_-]+)", txt):
        if mt not in {"status", "word", "word-all", "contains-any", "regex", "regex-all", "header", "dsl"}:
            warnings.append(f"{rel}: non-standard matcher type '{mt}'")

dups = {k: v for k, v in ids.items() if len(v) > 1}
print(f"[AUDIT] total_files={len(files)} unique_ids={len(ids)} by_folder={counts}")
if dups:
    for k, v in dups.items():
        print(f"[AUDIT][ERR] duplicate id {k}: {v}")
    sys.exit(1)
for w in warnings:
    print(f"[AUDIT][WARN] {w}")
print("[AUDIT] manifest check OK")
PY
