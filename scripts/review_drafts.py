#!/usr/bin/env python3
import argparse
import hashlib
import json
import re
from pathlib import Path
import yaml

GENERIC_PATHS = {"/", "/api", "/health", "/status", "/version", "/info", "/robots.txt", "/sitemap.xml"}
WEAK_REGEXES = {".*", ".+", ".*?", ".+?", "^.*$", "^.+$"}

def audit_template(path: Path) -> dict:
    raw = path.read_text(encoding="utf-8", errors="replace")
    data = yaml.safe_load(raw) or {}
    reasons = []
    score = 0

    reqs = data.get("requests") or []
    if not isinstance(reqs, list) or not reqs:
        return {"file": path.name, "status": "HOLD", "score": 100, "reasons": ["no_requests"]}

    has_strong_matcher = False
    for r in reqs:
        if not isinstance(r, dict):
            continue
        method = str(r.get("method", "GET")).upper()
        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            reasons.append(f"write_method:{method}")
            score += 60

        req_path = str(r.get("path", "")).strip()
        if req_path in GENERIC_PATHS:
            reasons.append(f"generic_path:{req_path}")
            score += 20

        matchers = r.get("matchers") or []
        for m in matchers:
            if not isinstance(m, dict):
                continue
            mtype = str(m.get("type", "")).lower()
            vals = [str(v).strip() for v in (m.get("values") or [])]
            if mtype == "status" and vals == ["200"]:
                reasons.append("status_200_only")
                score += 25
            if mtype == "regex":
                if not vals or any(v in WEAK_REGEXES for v in vals):
                    reasons.append("weak_regex")
                    score += 35
                else:
                    has_strong_matcher = True

    if not has_strong_matcher:
        reasons.append("missing_regex_signal")
        score += 25

    sev = str(data.get("severity", "info")).lower()
    if sev in {"high", "critical"} and not has_strong_matcher:
        reasons.append(f"high_sev_without_regex:{sev}")
        score += 30

    status = "HOLD" if score >= 45 else "READY"
    return {
        "file": path.name,
        "id": data.get("id", ""),
        "severity": sev,
        "status": status,
        "score": score,
        "reasons": sorted(set(reasons)),
        "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12],
    }

def rebuild_manifest(root: Path) -> dict:
    entries = []
    for sub in ("tech", "safe", "chains", "verified", "drafts"):
        d = root / "templates" / sub
        if not d.exists():
            continue
        for f in sorted(d.glob("*.yaml")):
            entries.append({"category": sub, "file": f.name})
    manifest = {"total": len(entries), "templates": entries}
    (root / "templates-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest

def main() -> int:
    ap = argparse.ArgumentParser(description="Auto-review converted xgr-cve draft templates")
    ap.add_argument("--drafts-dir", default="templates/drafts")
    ap.add_argument("--promote-dir", default="templates/safe")
    ap.add_argument("--quarantine-dir", default="templates/drafts/quarantine")
    ap.add_argument("--apply", action="store_true", help="Move READY->safe and HOLD->quarantine")
    ap.add_argument("--json-out", default="reports/draft-review.json")
    args = ap.parse_args()

    root = Path(".")
    drafts = Path(args.drafts_dir)
    files = sorted(drafts.glob("*.yaml"))
    results = [audit_template(f) for f in files]

    if args.apply:
        promo = Path(args.promote_dir)
        quar = Path(args.quarantine_dir)
        promo.mkdir(parents=True, exist_ok=True)
        quar.mkdir(parents=True, exist_ok=True)
        for item in results:
            src = drafts / item["file"]
            if not src.exists():
                continue
            dst = (promo if item["status"] == "READY" else quar) / item["file"]
            src.replace(dst)
        rebuild_manifest(root)

    out_path = Path(args.json_out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "total_reviewed": len(results),
        "ready": sum(1 for r in results if r["status"] == "READY"),
        "hold": sum(1 for r in results if r["status"] == "HOLD"),
        "items": results,
    }
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"[REVIEW] total={payload['total_reviewed']} ready={payload['ready']} hold={payload['hold']} -> {out_path}")
    for r in results:
        tag = "PASS" if r["status"] == "READY" else "WARN"
        print(f"  [{tag}] {r['file']} score={r['score']} reasons={",".join(r['reasons']) or "-"}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
