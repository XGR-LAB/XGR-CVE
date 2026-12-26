#!/usr/bin/env bash
set -euo pipefail
cd /data/xgr-cve

SRC_DIR="${1:-/tmp/nuclei-templates/http/exposures}"
LIMIT="${2:-15}"
APPLY_FLAG="${3:-}"

python3 scripts/nuclei_to_xgr.py "$SRC_DIR" -o templates/drafts --limit "$LIMIT"
if [[ "$APPLY_FLAG" == "--apply" ]]; then
  python3 scripts/review_drafts.py --apply
else
  python3 scripts/review_drafts.py
fi
./xgr-cve -lint -t templates
