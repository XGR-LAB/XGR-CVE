#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-v0.1.0}"
DIST_DIR="/data/xgr-cve/dist/${VERSION}"
mkdir -p "$DIST_DIR"

cd /data/xgr-cve

if [ -f templates-manifest.json ]; then
  python3 - <<'PY'
import json
with open("templates-manifest.json", "r", encoding="utf-8") as f:
    data = json.load(f)
print(f"[OK] templates-manifest.json valid ({len(data) if isinstance(data, (list, dict)) else 1} entries)")
PY
fi

GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "${DIST_DIR}/xgr-cve-linux-amd64" ./cmd/xgr-cve
GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "${DIST_DIR}/xgr-cve-linux-arm64" ./cmd/xgr-cve

tar -czf "${DIST_DIR}/xgr-cve-templates-${VERSION}.tar.gz" templates templates-manifest.json

(
  cd "$DIST_DIR"
  sha256sum xgr-cve-linux-amd64 xgr-cve-linux-arm64 "xgr-cve-templates-${VERSION}.tar.gz" > SHA256SUMS
  sha256sum -c SHA256SUMS
)

echo "[DONE] Release artifacts siap di: $DIST_DIR"
