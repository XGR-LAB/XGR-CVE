
# XGR-CVE — Vulnerability & Exploitation Scanner

**Product:** XGR-CVE by **XGR-LAB**  

**Author:** GHIFFARY AR RASYID (Creator & Owner)  

**GitHub:** https://github.com/XGR-LAB  

**Repository:** https://github.com/XGR-LAB/XGR-CVE  

**Policy / Version:** `v6-policy-20261226` (`v0.1.1`)

Platform *security triage*, *template governance*, dan pelaporan berbasis Go dengan Terminal interaktif, *local web dashboard* (`127.0.0.1:8080`), serta *pipeline* impor & *auto-review* Nuclei.

---
<img width="761" height="733" alt="xgr" src="https://github.com/user-attachments/assets/9701ddd0-604e-482b-ad3f-4bdf41269a0e" />



<img width="764" height="734" alt="xgr1" src="https://github.com/user-attachments/assets/0513a061-b6d1-45a9-846c-442dc9bb5c35" />



<img width="764" height="731" alt="xgr3" src="https://github.com/user-attachments/assets/3b286dd9-2c67-4e41-99e4-e49479d7651a" />

## Fitur Utama

- **Terminal Interaktif (`xgr-cve`)**: *Wizard* pemindaian, inspeksi & *lint* template, akses cepat *dashboard*, bantuan CLI, serta impor & *auto-review* Nuclei.
- **Local Web Dashboard (`127.0.0.1:8080`)**: Antarmuka web lokal untuk meninjau hasil audit dan laporan (`reports/runs` atau direktori yang dikonfigurasi).
- **Template Governance & Lint**: Validasi struktur template (`chains/`, `drafts/`, `safe/`, `tech/`, `verified/`) serta manifest `templates-manifest.json`.
- **Resolusi Path Portabel (`paths.go`)**: Rantai *fallback* otomatis untuk aset & direktori kerja agar aman dijalankan dari luar repositori.
- **Manajemen Riwayat Laporan (`clear-history`)**: Pembersihan riwayat *report* dengan pengecekan keamanan path dan konfirmasi pengguna.
- **Instalasi Multi-User Terisolasi**: Pemasangan aset ke `/opt/xgr-cve`, *wrapper* ke `/usr/local/bin/xgr-cve`, izin baca `a+rX`, resolusi *home* via `SUDO_USER`, dan Python `venv` internal di `/opt/xgr-cve/.venv`.

---

## Instalasi

### 1. Unduh Binary Rilis (`v0.1.1`) + Verifikasi `SHA256SUMS` (Direkomendasikan)
```bash
mkdir -p /tmp/xgr-cve-release && cd /tmp/xgr-cve-release
for f in SHA256SUMS xgr-cve-linux-amd64 xgr-cve-linux-arm64 xgr-cve-templates-v0.1.1.tar.gz; do
  curl -fL "[https://github.com/XGR-LAB/XGR-CVE/releases/download/v0.1.1/$](https://github.com/XGR-LAB/XGR-CVE/releases/download/v0.1.1/$){f}" -o "$f"
done
sha256sum -c SHA256SUMS
```

### 2. Build dari Source & Install Sistem
```bash
git clone --branch v0.1.1 --depth 1 [https://github.com/XGR-LAB/XGR-CVE.git](https://github.com/XGR-LAB/XGR-CVE.git)
cd XGR-CVE
go test ./...
go build -trimpath -ldflags="-s -w" -o ./xgr-cve ./cmd/xgr-cve
./xgr-cve -lint -t ./templates
sudo ./install.sh
```

### 3. Uninstall Bersih
```bash
cd /data/xgr-cve   # atau direktori clone repo
sudo ./uninstall.sh
```

### Penggunaan Lengkap

```bash
xgr-cve
```


<img width="868" height="736" alt="12" src="https://github.com/user-attachments/assets/c3d5e1df-a8a8-48b5-8332-3dde6054a7f4" />


### Perintah CLI


# Lint template
```bash
xgr-cve -lint -t /opt/xgr-cve/templates
```

# Scan terarah dengan allowlist scope

```bash
xgr-cve -u [https://target.tld](https://target.tld) -allow target.tld,*.target.tld -t /opt/xgr-cve/templates/safe
```

# Jalankan local web dashboard
```bash
xgr-cve serve -addr 127.0.0.1:8080
```

<img width="757" height="731" alt="cve5" src="https://github.com/user-attachments/assets/ed70b618-e567-4dbd-9412-55fe810c930d" />




<img width="1366" height="768" alt="xgr4" src="https://github.com/user-attachments/assets/7b4204da-79cf-4569-b195-bc742084ea6a" />




<img width="1366" height="768" alt="xgr5" src="https://github.com/user-attachments/assets/a2b4505b-d8ad-43e0-83a3-538a7cae9fda" />



# Bersihkan history report (dengan konfirmasi)

```bash
xgr-cve clear-history
```

### Contoh pembersihan riwayat pada folder laporan tertentu:

```bash
XGR_CVE_REPORTS=/home/xgr-system/reports/runs xgr-cve clear-history
```

### Struktur Repositori

```text
├── cmd/xgr-cve/        # Entrypoint CLI/TUI, paths.go, ui_commands.go
├── internal/           # Engine, diff, fuzz, guard, loader, model, oast, ratelimit, report, session, tui, web
├── scripts/            # Skrip packaging & rilis (release-xgr-cve.sh)
├── templates/          # chains/, drafts/, safe/, tech/, verified/
├── install.sh          # Installer multi-user + venv
├── uninstall.sh        # Uninstaller (mempertahankan laporan user)
└── templates-manifest.json
```



<img width="862" height="731" alt="cve7" src="https://github.com/user-attachments/assets/5e00310b-78e4-4080-924e-07f60e2f968c" />






<img width="763" height="732" alt="cve4" src="https://github.com/user-attachments/assets/3c6cbbce-f4d3-409a-b429-c0cabed9724f" />




### Rilis & Packaging (`v0.1.1`)

```bash
./scripts/release-xgr-cve.sh v0.1.1
ls -lh dist/v0.1.1/
cat dist/v0.1.1/SHA256SUMS
```

## Catatan Keamanan & Etika

Gunakan XGR-CVE hanya pada target yang memiliki izin tertulis atau berada dalam cakupan program resmi (authorized security assessment / bug bounty).


## Lisensi

Dirilis di bawah lisensi **MIT** (lihat [LICENSE](LICENSE)).
