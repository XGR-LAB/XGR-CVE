#!/usr/bin/env python3
import argparse
import re
import sys
from pathlib import Path
import yaml

BLOCKED_TAGS = {"fuzz", "dos", "intrusive", "rce", "sqli", "xss-payload"}
BLOCKED_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

def slug_id(raw_id: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_-]+", "-", raw_id.strip().upper()).strip("-")
    return f"XGR-NUC-{clean[:40] or 'TEMPLATE'}"

def convert_template(src_path: Path) -> dict | None:
    data = yaml.safe_load(src_path.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(data, dict):
        return None

    info = data.get("info") or {}
    tags = [str(t).strip().lower() for t in str(info.get("tags", "")).split(",") if t.strip()]
    if any(t in BLOCKED_TAGS for t in tags):
        return None

    http_blocks = data.get("http") or data.get("requests") or []
    if not isinstance(http_blocks, list) or not http_blocks:
        return None

    converted_reqs = []
    for blk in http_blocks:
        if not isinstance(blk, dict):
            continue
        method = str(blk.get("method", "GET")).upper().strip()
        if method in BLOCKED_METHODS:
            continue

        paths = blk.get("path") or []
        if isinstance(paths, str):
            paths = [paths]
        if not paths:
            continue

        matchers = []
        for m in blk.get("matchers") or []:
            if not isinstance(m, dict):
                continue
            mtype = str(m.get("type", "")).lower().strip()
            if mtype == "status":
                vals = [str(v) for v in (m.get("status") or m.get("values") or [])]
                if vals:
                    matchers.append({"type": "status", "values": vals})
            elif mtype == "regex":
                part = str(m.get("part", "body")).lower().strip()
                vals = [str(v) for v in (m.get("regex") or m.get("values") or [])]
                if vals:
                    matchers.append({"type": "regex", "part": part, "values": vals})
            elif mtype == "word":
                part = str(m.get("part", "body")).lower().strip()
                words = [re.escape(str(w)) for w in (m.get("words") or []) if str(w)]
                if words:
                    matchers.append({"type": "regex", "part": part, "values": ["|".join(words)]})

        if not matchers:
            matchers.append({"type": "status", "values": ["200"]})

        headers = {}
        raw_hdrs = blk.get("headers") or {}
        if isinstance(raw_hdrs, dict):
            for k, v in raw_hdrs.items():
                headers[str(k)] = str(v)

        for p in paths[:3]:
            rel_path = str(p).replace("{{BaseURL}}", "").strip()
            if not rel_path.startswith("/"):
                rel_path = "/" + rel_path
            req_obj = {"method": method, "path": rel_path, "matchers": matchers}
            if headers:
                req_obj["headers"] = headers
            converted_reqs.append(req_obj)

    if not converted_reqs:
        return None

    sev = str(info.get("severity", "info")).lower().strip()
    if sev not in {"info", "low", "medium", "high", "critical"}:
        sev = "info"

    return {
        "id": slug_id(str(data.get("id") or src_path.stem)),
        "name": str(info.get("name") or src_path.stem),
        "severity": sev,
        "mode": "safe_check",
        "tags": sorted(set(tags + ["nuclei-import", "safe"])),
        "description": str(info.get("description") or f"Converted from Nuclei template {src_path.name}."),
        "requests": converted_reqs,
    }

def main() -> int:
    ap = argparse.ArgumentParser(description="Selective Nuclei HTTP template to xgr-cve YAML converter")
    ap.add_argument("inputs", nargs="+", help="Nuclei YAML files or directories")
    ap.add_argument("-o", "--out-dir", default="templates/drafts", help="Output directory")
    ap.add_argument("--limit", type=int, default=20, help="Max templates to convert")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    files = []
    for item in args.inputs:
        p = Path(item)
        if p.is_file() and p.suffix in {".yaml", ".yml"}:
            files.append(p)
        elif p.is_dir():
            files.extend(sorted(p.rglob("*.yaml")) + sorted(p.rglob("*.yml")))

    converted = 0
    for f in files:
        if converted >= args.limit:
            break
        try:
            tpl = convert_template(f)
        except Exception as exc:
            print(f"[SKIP] {f}: {exc}", file=sys.stderr)
            continue
        if not tpl:
            continue
        dest = out_dir / f"{tpl['id'].lower()}.yaml"
        dest.write_text(yaml.safe_dump(tpl, sort_keys=False, allow_unicode=True), encoding="utf-8")
        print(f"[OK] {f} -> {dest}")
        converted += 1

    print(f"[DONE] converted={converted}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
