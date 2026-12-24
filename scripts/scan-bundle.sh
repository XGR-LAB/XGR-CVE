#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:?Usage: $0 <https://target.example> [allow_host]}"
ALLOW_HOST="${2:-${TARGET#https://}}"
ALLOW_HOST="${ALLOW_HOST#http://}"
ALLOW_HOST="${ALLOW_HOST%%/*}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${XGR_OUT_DIR:-${REPO_ROOT}/reports/runs/${STAMP}}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

RATE="${XGR_RATE:-1}"
CONCURRENCY="${XGR_CONCURRENCY:-1}"
COOLDOWN_SEC="${XGR_COOLDOWN_SEC:-5}"
JITTER_MAX_SEC="${XGR_JITTER_MAX_SEC:-3}"

mkdir -p "$OUT_DIR"

sleep_with_jitter() {
  local base="$1"
  local max_j="$2"
  local jitter=0
  if [[ "$max_j" -gt 0 ]]; then
    jitter=$((RANDOM % (max_j + 1)))
  fi
  local total=$((base + jitter))
  if [[ "$total" -gt 0 ]]; then
    sleep "$total"
  fi
}

run_phase() {
  local d="$1"
  local tpl_dir="${REPO_ROOT}/templates/${d}"
  if [[ ! -d "$tpl_dir" ]]; then
    return 0
  fi
  xgr-cve \
    -u "$TARGET" \
    -allow "$ALLOW_HOST" \
    -safe-only \
    -t "$tpl_dir" \
    -c "$CONCURRENCY" \
    -rate "$RATE" \
    -max-body-bytes 2097152 \
    -oast-provider noop \
    -oast-base-url "$ALLOW_HOST" \
    -oast-tag "xgr-${d}" \
    -o-json "${TMP_DIR}/${d}.json" \
    -o-md "${TMP_DIR}/${d}.md" || true
}

run_phase "tech"
sleep_with_jitter "$COOLDOWN_SEC" "$JITTER_MAX_SEC"
run_phase "safe"
sleep_with_jitter "$COOLDOWN_SEC" "$JITTER_MAX_SEC"
run_phase "chains"
run_phase "drafts"

python3 - "$TMP_DIR" "$OUT_DIR" "$TARGET" "$REPO_ROOT" <<'PY'
import glob, json, re, sys
from datetime import datetime, timezone
from pathlib import Path

tmp_dir, out_dir, target, repo_root = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], Path(sys.argv[4])
tpl_meta = {}
REM_OVERRIDES = {
    "XGR-LARAVEL-003": "Blokir akses publik ke `storage/logs/laravel.log` (via `.htaccess` / aturan server LiteSpeed/Nginx) dan pastikan document root mengarah ke `/public`, bukan root proyek.",
    "XGR-SAFE-XSS-001": "Terapkan context-aware output encoding serta tambahkan header `X-Content-Type-Options: nosniff` dan kebijakan `Content-Security-Policy` secara bertahap.",
}

for yp in (repo_root / "templates").rglob("*.yaml"):
    txt = yp.read_text(encoding="utf-8", errors="ignore")
    m_id = re.search(r"^id:\s*(.+)$", txt, re.M)
    if not m_id:
        continue
    tid = m_id.group(1).strip().strip('"').strip("'")
    m_name = re.search(r"^name:\s*(.+)$", txt, re.M)
    m_desc = re.search(r"^(?:description|summary):\s*[>|]?\s*(.+)$", txt, re.M)
    m_rem = re.search(r"^(?:remediation|fix):\s*[>|]?\s*(.+)$", txt, re.M)
    def clean_val(m, fallback):
        if not m:
            return fallback
        v = m.group(1).strip()
        v = re.sub(r"^(?:description|summary|remediation|fix):\s*", "", v)
        return v.strip('"').strip("'")
    tpl_meta[tid] = {
        "name": m_name.group(1).strip().strip('"').strip("'") if m_name else tid,
        "desc": clean_val(m_desc, "Temuan hasil pemindaian non-destruktif."),
        "rem": clean_val(m_rem, "Tinjau eksposur endpoint dan batasi akses publik sesuai kebijakan server."),
    }

rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
counts = {k: 0 for k in rank}
seen, merged = set(), []
challenges = []

for p in sorted(glob.glob(str(tmp_dir / "*.json"))):
    raw = json.loads(Path(p).read_text(encoding="utf-8"))
    items = raw.get("findings", raw) if isinstance(raw, dict) else raw
    if isinstance(raw, dict) and isinstance(raw.get("challenges"), list):
        challenges.extend(raw["challenges"])
    for it in items:
        sev = (it.get("severity") or "unknown").lower()
        if sev not in counts:
            sev = "unknown"
        it["severity"] = sev
        key = (it.get("evidence_hash") or f"{it.get('template_id')}|{it.get('url')}|{sev}").lower()
        if key in seen:
            continue
        seen.add(key)
        merged.append(it)
        counts[sev] += 1

merged.sort(key=lambda x: (rank[x["severity"]], x.get("template_id", ""), x.get("url", "")))
gen_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
status = "INCONCLUSIVE_CHALLENGED" if challenges else "COMPLETE"

bundle = {
    "target": target,
    "generated_at": gen_at,
    "status": status,
    "challenged_targets": len(challenges),
    "challenges": challenges,
    "total": len(merged),
    "by_severity": counts,
    "findings": merged,
}
(out_dir / "report.json").write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")

md = [
    "# XGR-CVE Security Triage Report", "", "## Ringkasan Eksekutif", "",
    f"- **Waktu Laporan (UTC):** `{gen_at}`", f"- **Target:** `{target}`",
    f"- **Status Verifikasi:** `{status}`",
    f"- **Total Temuan:** **{len(merged)}** (Critical: {counts['critical']}, High: {counts['high']}, Medium: {counts['medium']}, Low: {counts['low']}, Info: {counts['info']}, Unknown: {counts['unknown']})",
    "- **Metode:** Phase-paced non-destructive triage (`tech` -> cooldown -> `safe` -> cooldown -> `chains` -> `drafts`).", "",
]
if challenges:
    md += [
        "## Status Verifikasi (Edge Challenge)", "",
        "- **Catatan:** Sebagian endpoint terdeteksi challenge/soft-200; hasil tidak boleh dibaca sebagai bebas celah HIGH.", "",
    ]

md += [
    "## Ringkasan Severity", "",
    "| Critical | High | Medium | Low | Info | Unknown | Total |",
    "| :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    f"| {counts['critical']} | {counts['high']} | {counts['medium']} | {counts['low']} | {counts['info']} | {counts['unknown']} | **{len(merged)}** |", "",
    "## Daftar Temuan", "",
    "| No | Severity | Template | Kategori | Status | URL | Hash |",
    "| :---: | :--- | :--- | :--- | :---: | :--- | :--- |",
]
for i, f in enumerate(merged, 1):
    meta = tpl_meta.get(f.get("template_id", ""), {"name": f.get("template_id", "N/A")})
    h = (f.get("evidence_hash") or "")[:12]
    md.append(f"| {i} | **{f['severity'].upper()}** | `{f.get('template_id','')}` | {meta['name']} | {f.get('status_code','N/A')} | {f.get('url','')} | `{h}` |")

md += ["", "## Detail Temuan & Referensi Perbaikan", ""]
for i, f in enumerate(merged, 1):
    tid = f.get("template_id", "N/A")
    meta = tpl_meta.get(tid, {"name": tid, "desc": "Temuan hasil pemindaian non-destruktif.", "rem": "Batasi akses publik dan verifikasi konfigurasi server."})
    sig = json.dumps(f.get("proxy_signals") or {}, separators=(",", ":"))
    md += [
        f"### {i}. `{tid}` — {f.get('url','')} *({meta['name']})*", "",
        f"- **Kategori:** `{meta['name']}` | **Severity:** `{f['severity'].upper()}` | **Confidence:** `{f.get('confidence','n/a')}` | **HTTP Status:** `{f.get('status_code','N/A')}` | **Waktu:** `{f.get('timestamp', gen_at)}`",
        f"- **Ringkasan:** {meta['desc']}",
        f"- **Bukti (Matcher):** `{f.get('evidence','')}`",
        f"- **Proxy / CDN Signals:** `{sig}`",
        f"- **SHA-256 Evidence:** `{f.get('evidence_hash','')}`", "",
        "**Langkah Perbaikan:**", f"- {REM_OVERRIDES.get(tid) or meta['rem']}", "",
    ]
(out_dir / "report.md").write_text("\n".join(md) + "\n", encoding="utf-8")
print(f"[OK] Saved detailed bundle to {out_dir} (status={status}, unique={len(merged)})")
PY
