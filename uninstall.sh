#!/usr/bin/env bash
set -euo pipefail

PREFIX="${PREFIX:-/usr/local}"
APP_DIR="${APP_DIR:-/opt/xgr-cve}"

rm -f "$PREFIX/bin/xgr-cve"
rm -rf "$APP_DIR"

echo "[OK] xgr-cve dihapus dari $PREFIX/bin/xgr-cve dan $APP_DIR"
echo "[INFO] Laporan user di \${XDG_STATE_HOME:-\$HOME/.local/state}/xgr-cve/reports dipertahankan."
