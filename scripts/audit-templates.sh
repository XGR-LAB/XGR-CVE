#!/usr/bin/env bash
set -euo pipefail

TPL_DIR="${1:-templates}"
MANIFEST_OUT="${2:-reports/templates-manifest.json}"

echo "[AUDIT] Lint via xgr-cve..."
go run ./cmd/xgr-cve -lint -t "$TPL_DIR"

echo "[AUDIT] Checking YAML manifest, duplicate IDs, and exporting JSON..."
python3 - "$TPL_DIR" "$MANIFEST_OUT" << 'PY'
import glob, json, os, re, sys
from datetime import datetime, timezone

tpl_dir, out_path = sys.argv[1], sys.argv[2]
files = sorted(
    p for p in glob.glob(os.path.join(tpl_dir, "**", "*"), recursive=True)
    if os.path.isfile(p) and p.lower().endswith((".yaml", ".yml"))
)
if not files:
    print(f"[AUDIT][ERR] no templates found under {tpl_dir}")
    sys.exit(1)

ids, counts, warnings, items = {}, {}, [], []
for f in files:
    rel = os.path.relpath(f, tpl_dir)
    folder = rel.split(os.sep)[0] if os.sep in rel else "root"
    counts[folder] = counts.get(folder, 0) + 1
    txt = open(f, "r", encoding="utf-8", errors="replace").read()
    m_id = re.search(r"^id:\s*[\"']?([^\"'\r\n]+)", txt, re.M)
    m_name = re.search(r"^name:\s*[\"']?([^\"'\r\n]+)", txt, re.M)
    m_sev = re.search(r"^severity:\s*[\"']?([^\"'\r\n]+)", txt, re.M)
    m_mode = re.search(r"^mode:\s*[\"']?([^\"'\r\n]+)", txt, re.M)
    tpl_id = m_id.group(1).strip() if m_id else ""
    if not tpl_id:
        warnings.append(f"{rel}: missing id")
    else:
        ids.setdefault(tpl_id, []).append(rel)
    if "mode: active_check" in txt:
        warnings.append(f"{rel}: uses active_check (verify guard policy)")
    for mt in re.findall(r"type:\s*[\"']?([a-zA-Z0-9_-]+)", txt):
        if mt not in {"status", "word", "word-all", "contains-any", "regex", "regex-all", "header", "dsl", "status_range", "header_contains", "body_hash", "json_field"}:
            warnings.append(f"{rel}: non-standard matcher type '{mt}'")
    items.append({
        "file": rel,
        "id": tpl_id,
        "name": m_name.group(1).strip() if m_name else "",
        "severity": m_sev.group(1).strip() if m_sev else "",
        "mode": m_mode.group(1).strip() if m_mode else "safe_check",
    })

dups = {k: v for k, v in ids.items() if len(v) > 1}
print(f"[AUDIT] total_files={len(files)} unique_ids={len(ids)} by_folder={counts}")
if dups:
    for k, v in dups.items():
        print(f"[AUDIT][ERR] duplicate id {k}: {v}")
    sys.exit(1)
for w in warnings:
    print(f"[AUDIT][WARN] {w}")

os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump({
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_files": len(files),
        "unique_ids": len(ids),
        "by_folder": counts,
        "warnings": warnings,
        "templates": items,
    }, fh, indent=2)
    fh.write("\n")
print(f"[AUDIT] manifest exported -> {out_path}")
PY
