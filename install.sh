#!/usr/bin/env bash
set -euo pipefail

PREFIX="${PREFIX:-/usr/local}"
APP_DIR="${APP_DIR:-/opt/xgr-cve}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "[ERR] Command wajib tidak ditemukan: $1" >&2
    exit 1
  }
}

need_cmd python3

detect_arch_bin() {
  case "$(uname -m)" in
    x86_64|amd64) echo "$SRC_DIR/dist/v0.1.0/xgr-cve-linux-amd64" ;;
    aarch64|arm64) echo "$SRC_DIR/dist/v0.1.0/xgr-cve-linux-arm64" ;;
    *) echo "" ;;
  esac
}

if [ ! -f "$SRC_DIR/xgr-cve" ]; then
  ARCH_BIN="$(detect_arch_bin)"
  if [ -n "$ARCH_BIN" ] && [ -f "$ARCH_BIN" ]; then
    echo "[INFO] Memakai binary rilis: $ARCH_BIN"
    cp -f "$ARCH_BIN" "$SRC_DIR/xgr-cve"
  elif command -v go >/dev/null 2>&1 && [ -f "$SRC_DIR/go.mod" ]; then
    echo "[INFO] Binary xgr-cve belum ada, build otomatis..."
    (cd "$SRC_DIR" && go build -trimpath -ldflags="-s -w" -o ./xgr-cve ./cmd/xgr-cve)
  else
    echo "[ERR] Binary $SRC_DIR/xgr-cve tidak ditemukan." >&2
    exit 1
  fi
fi

echo "[INFO] Memasang aset & binary ke $APP_DIR ..."
mkdir -p "$APP_DIR/bin" "$PREFIX/bin"
cp -f "$SRC_DIR/xgr-cve" "$APP_DIR/bin/xgr-cve"
chmod 0755 "$APP_DIR/bin/xgr-cve"

rm -rf "$APP_DIR/scripts" "$APP_DIR/templates"
cp -r "$SRC_DIR/scripts" "$APP_DIR/scripts"
cp -r "$SRC_DIR/templates" "$APP_DIR/templates"
[ -f "$SRC_DIR/templates-manifest.json" ] && cp -f "$SRC_DIR/templates-manifest.json" "$APP_DIR/templates-manifest.json"
[ -f "$SRC_DIR/uninstall.sh" ] && cp -f "$SRC_DIR/uninstall.sh" "$APP_DIR/uninstall.sh" && chmod 0755 "$APP_DIR/uninstall.sh"

if [ ! -x "$APP_DIR/.venv/bin/python3" ]; then
  echo "[INFO] Membuat Python venv terisolasi di $APP_DIR/.venv ..."
  python3 -m venv "$APP_DIR/.venv"
fi
"$APP_DIR/.venv/bin/pip" install --quiet --upgrade pip pyyaml
chmod -R a+rX "$APP_DIR"

WRAPPER="$PREFIX/bin/xgr-cve"
cat > "$WRAPPER" <<EOF
#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR}"
RUN_USER="\${SUDO_USER:-\$USER}"
RUN_HOME="\$(getent passwd "\$RUN_USER" 2>/dev/null | cut -d: -f6 || true)"
RUN_HOME="\${RUN_HOME:-\$HOME}"

STATE_BASE="\${XDG_STATE_HOME:-\$RUN_HOME/.local/state}"
DEFAULT_REPORTS="\${STATE_BASE}/xgr-cve/reports"

export XGR_CVE_HOME="\${XGR_CVE_HOME:-\$APP_DIR}"
export XGR_CVE_TEMPLATES="\${XGR_CVE_TEMPLATES:-\$APP_DIR/templates}"
export XGR_CVE_SCRIPTS="\${XGR_CVE_SCRIPTS:-\$APP_DIR/scripts}"
export XGR_CVE_PYTHON="\${XGR_CVE_PYTHON:-\$APP_DIR/.venv/bin/python3}"

if [ -z "\${XGR_CVE_REPORTS:-}" ]; then
  if [ -d "\$PWD/reports" ] && [ -w "\$PWD/reports" ]; then
    export XGR_CVE_REPORTS="\$PWD/reports"
  else
    mkdir -p "\$DEFAULT_REPORTS" 2>/dev/null || true
    export XGR_CVE_REPORTS="\$DEFAULT_REPORTS"
  fi
fi

if [ "\$#" -eq 0 ]; then
  exec "\$APP_DIR/bin/xgr-cve" -t "\$XGR_CVE_TEMPLATES"
fi

if [ "\$1" = "serve" ]; then
  has_reports=0
  for arg in "\$@"; do
    case "\$arg" in
      -reports|--reports|-reports=*|--reports=*) has_reports=1 ;;
    esac
  done
  if [ "\$has_reports" -eq 0 ]; then
    shift
    exec "\$APP_DIR/bin/xgr-cve" serve -reports "\$XGR_CVE_REPORTS" "\$@"
  fi
fi

exec "\$APP_DIR/bin/xgr-cve" "\$@"
EOF
chmod 0755 "$WRAPPER"

echo "[INFO] Smoke test lint dari luar direktori repo..."
(cd /tmp && "$WRAPPER" -lint -t "$APP_DIR/templates" >/dev/null)

echo "[OK] Instalasi selesai: $WRAPPER -> $APP_DIR/bin/xgr-cve"
