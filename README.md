# XGR-CVE — Vulnerability & exploitation Scanner

**Product:** XGR-CVE by **XGR-LAB**
**Author:** **GHIFFARY AR RASYID** (Creator & Owner)
**GitHub:** https://github.com/XGR-LAB
**Policy / Version:** `v6-policy-20261226`

Platform *security triage*, *template governance*, dan pelaporan berbasis Go dengan TUI interaktif, *local web dashboard* (`127.0.0.1:8080`), serta pipeline impor & *auto-review* Nuclei.

## Instalasi
```bash
go build -o ./xgr-cve ./cmd/xgr-cve
sudo ./install.sh
```

## Penggunaan Lengkap
- Dashboard: `xgr-cve`
- Lint: `xgr-cve -lint -t /opt/xgr-cve/templates`
- Scan: `xgr-cve -u https://target.tld -allow target.tld,*.target.tld -t /opt/xgr-cve/templates/safe`
- Dashboard: `xgr-cve serve -addr 127.0.0.1:8080`
