#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:-}"
ALLOW="${2:-}"
PROFILE="${3:-stealth}"

if [[ -z "$TARGET" || -z "$ALLOW" ]]; then
  echo "Usage: $0 <https://target.tld> <allowlist> [fast|stealth|full-audit]"
  exit 1
fi

BIN="${XGR_BIN:-./xgr-cve}"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="reports/runs/audit-${TS}"
mkdir -p "$OUT"

case "$PROFILE" in
  fast)       CONC=8; JITTER="50ms";  COOLDOWN="100ms" ;;
  stealth)    CONC=3; JITTER="250ms"; COOLDOWN="250ms" ;;
  full-audit) CONC=5; JITTER="150ms"; COOLDOWN="200ms" ;;
  *) echo "Unknown profile: $PROFILE"; exit 1 ;;
esac

for phase in tech safe chains drafts; do
  mkdir -p "$OUT/$phase"
  "$BIN" -u "$TARGET" -allow "$ALLOW" -t "templates/$phase" \
    -c "$CONC" -jitter-max "$JITTER" -challenge-cooldown "$COOLDOWN" -cookie-jar \
    -o-json "$OUT/$phase/report.json" \
    -o-md "$OUT/$phase/report.md" \
    -o-sarif "$OUT/$phase/report.sarif" || true
done

echo "[OK] Audit selesai -> $OUT"
echo "[TIP] Buka dashboard: $BIN serve -reports reports"
