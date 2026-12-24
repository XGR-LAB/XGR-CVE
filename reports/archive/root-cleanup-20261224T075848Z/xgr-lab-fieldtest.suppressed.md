# XGR-CVE Security Triage Report

## Ringkasan Eksekutif

- **Waktu Laporan (UTC):** `2026-12-23T03:26:32Z`
- **Target:** `https://xgr-lab.id`
- **Total Temuan:** **3** (High: 0, Medium: 2, Low: 0, Info: 1)
- **Metode:** Non-destructive triage (fokus deteksi eksposur, konfigurasi, dan fingerprinting aman untuk kebutuhan bug hunting / audit internal).

## Ringkasan Severity

| Critical | High | Medium | Low | Info | Unknown | Total |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 0 | 0 | 2 | 0 | 1 | 0 | **3** |

## Daftar Temuan

| No | Severity | Template | Kategori | Status | URL | Hash |
| :---: | :--- | :--- | :--- | :---: | :--- | :--- |
| 1 | **MEDIUM** | `XGR-LARAVEL-001` | Framework Exposure / Debug Signal | 200 | https://xgr-lab.id/_ignition/health-check | `3edbe412825c` |
| 2 | **MEDIUM** | `XGR-LARAVEL-004` | Framework Exposure / Debug Signal | 200 | https://xgr-lab.id/horizon | `c767a62ffe3d` |
| 3 | **INFO** | `XGR-EX-001` | Baseline Reachability Check (Sample) | 200 | https://xgr-lab.id/ | `f47ee3d5d71f` |

## Detail Temuan & Referensi Perbaikan

### 1. `XGR-LARAVEL-001` — https://xgr-lab.id/_ignition/health-check *(Framework Exposure / Debug Signal)*

- **Kategori:** `Framework Exposure / Debug Signal` | **Severity:** `MEDIUM` | **HTTP Status:** `200` | **Waktu:** `2026-12-23T03:26:32Z`
- **Ringkasan:** Endpoint debug, dashboard internal, atau artefak Laravel terdeteksi berpotensi terbuka.
- **Dampak Potensial:** Dapat membuka informasi konfigurasi, antrean kerja, atau permukaan diagnosis ke pengguna tidak berwenang.
- **Bukti (Matcher):** `step=1 | matched (and) 2 rule condition(s)`
- **Proxy / CDN Signals:** `{"server":"nginx/1.31.9"}`
- **Cara Verifikasi Aman:** Pastikan APP_DEBUG=false di production dan akses /telescope atau /horizon dilindungi autentikasi/IP allowlist.
- **SHA-256 Evidence:** `3edbe412825c42ca1bded233f79e782cc58b83d28e00fd9e5ce43bdd196a71d7`

**Langkah Perbaikan:**
- Set APP_DEBUG=false dan APP_ENV=production pada .env.
- Batasi rute Horizon/Telescope menggunakan Gate/middleware khusus atau jaringan internal.

```ini
APP_ENV=production
APP_DEBUG=false
```

### 2. `XGR-LARAVEL-004` — https://xgr-lab.id/horizon *(Framework Exposure / Debug Signal)*

- **Kategori:** `Framework Exposure / Debug Signal` | **Severity:** `MEDIUM` | **HTTP Status:** `200` | **Waktu:** `2026-12-23T03:26:32Z`
- **Ringkasan:** Endpoint debug, dashboard internal, atau artefak Laravel terdeteksi berpotensi terbuka.
- **Dampak Potensial:** Dapat membuka informasi konfigurasi, antrean kerja, atau permukaan diagnosis ke pengguna tidak berwenang.
- **Bukti (Matcher):** `step=1 | matched (and) 3 rule condition(s)`
- **Proxy / CDN Signals:** `{"server":"nginx/1.31.9"}`
- **Cara Verifikasi Aman:** Pastikan APP_DEBUG=false di production dan akses /telescope atau /horizon dilindungi autentikasi/IP allowlist.
- **SHA-256 Evidence:** `c767a62ffe3d227d38d944530cf0dad9a40f5e6ec1d63e750f2a0e74107fd2e6`

**Langkah Perbaikan:**
- Set APP_DEBUG=false dan APP_ENV=production pada .env.
- Batasi rute Horizon/Telescope menggunakan Gate/middleware khusus atau jaringan internal.

```ini
APP_ENV=production
APP_DEBUG=false
```

### 3. `XGR-EX-001` — https://xgr-lab.id/ *(Baseline Reachability Check (Sample))*

- **Kategori:** `Baseline Reachability Check (Sample)` | **Severity:** `INFO` | **HTTP Status:** `200` | **Waktu:** `2026-12-23T03:26:32Z`
- **Ringkasan:** Template sampel untuk memverifikasi konektivitas, loader, dan matcher pipeline—bukan temuan kerentanan.
- **Dampak Potensial:** Tidak ada dampak keamanan langsung; hanya menandakan endpoint merespons status HTTP yang diharapkan.
- **Bukti (Matcher):** `step=1 | matched (and) 1 rule condition(s)`
- **Proxy / CDN Signals:** `{"server":"nginx/1.31.9"}`
- **Cara Verifikasi Aman:** Tidak perlu tindakan khusus; abaikan saat triase kerentanan atau pisahkan ke folder sampel jika tidak ingin ikut ter-scan.
- **SHA-256 Evidence:** `f47ee3d5d71fada2bbaeb725dfd4bfe6d4f3d8b007c0e41690427fd6294474d3`

**Langkah Perbaikan:**
- Tandai item ini sebagai non-vulnerability saat review bug bounty/audit.
- Pindahkan file contoh ke luar direktori scan produksi bila ingin laporan murni berisi temuan.

```text
# Sample reachability check only; no server hardening required.
```

