# XGR-CVE Security Triage Report

## Ringkasan Eksekutif

- **Waktu Laporan (UTC):** `2026-12-23T03:19:05Z`
- **Target:** `https://xgr-lab.id`
- **Total Temuan:** **3** (High: 1, Medium: 0, Low: 0, Info: 2)
- **Metode:** Non-destructive triage (fokus deteksi eksposur, konfigurasi, dan fingerprinting aman untuk kebutuhan bug hunting / audit internal).

## Ringkasan Severity

| Critical | High | Medium | Low | Info | Unknown | Total |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 0 | 1 | 0 | 0 | 2 | 0 | **3** |

## Daftar Temuan

| No | Severity | Template | Kategori | Status | URL | Hash |
| :---: | :--- | :--- | :--- | :---: | :--- | :--- |
| 1 | **HIGH** | `XGR-LARAVEL-003` | Exposed Application Log | 200 | https://xgr-lab.id/storage/logs/laravel.log | `a1a86f05be96` |
| 2 | **INFO** | `XGR-EX-001` | Baseline Reachability Check (Sample) | 200 | https://xgr-lab.id/ | `f47ee3d5d71f` |
| 3 | **INFO** | `XGR-SAFE-XSS-001` | XSS / CSP Signal | 200 | https://xgr-lab.id/?xgr_probe=1 | `e51ee0b2d927` |

## Detail Temuan & Referensi Perbaikan

### 1. `XGR-LARAVEL-003` — https://xgr-lab.id/storage/logs/laravel.log *(Exposed Application Log)*

- **Kategori:** `Exposed Application Log` | **Severity:** `HIGH` | **HTTP Status:** `200` | **Waktu:** `2026-12-23T03:19:05Z`
- **Ringkasan:** File log aplikasi Laravel terindikasi dapat diakses secara publik tanpa autentikasi.
- **Dampak Potensial:** Stack trace, path direktori internal, query/error konteks, hingga potensi token/kredensial sensitif bisa terbaca pihak luar.
- **Bukti (Matcher):** `step=1 | matched (and) 3 rule condition(s)`
- **Proxy / CDN Signals:** `{"server":"LiteSpeed"}`
- **Cara Verifikasi Aman:** Cek dari sisi server/hosting apakah /storage/logs/laravel.log mengembalikan 403/404 untuk publik, lalu pastikan tidak ter-rewrite ke index.php.
- **SHA-256 Evidence:** `a1a86f05be964e83726ea1a3258034d61ff64243828c3ec4e9cad34e717e977d`

**Langkah Perbaikan:**
- Blokir akses langsung ke folder storage, vendor, dan .env di web server (Nginx/Apache).
- Pastikan document root mengarah ke /public, bukan root project.
- Rotasi/bersihkan file log lama jika sempat berisi data sensitif, lalu atur log rotation.

```nginx
location ~* ^/(storage|vendor|\.env|\.git) {
    deny all;
    return 404;
}
```

### 2. `XGR-EX-001` — https://xgr-lab.id/ *(Baseline Reachability Check (Sample))*

- **Kategori:** `Baseline Reachability Check (Sample)` | **Severity:** `INFO` | **HTTP Status:** `200` | **Waktu:** `2026-12-23T03:19:05Z`
- **Ringkasan:** Template sampel untuk memverifikasi konektivitas, loader, dan matcher pipeline—bukan temuan kerentanan.
- **Dampak Potensial:** Tidak ada dampak keamanan langsung; hanya menandakan endpoint merespons status HTTP yang diharapkan.
- **Bukti (Matcher):** `step=1 | matched (and) 1 rule condition(s)`
- **Proxy / CDN Signals:** `{"server":"LiteSpeed","x_powered_by":"PHP/8.4.28"}`
- **Cara Verifikasi Aman:** Tidak perlu tindakan khusus; abaikan saat triase kerentanan atau pisahkan ke folder sampel jika tidak ingin ikut ter-scan.
- **SHA-256 Evidence:** `f47ee3d5d71fada2bbaeb725dfd4bfe6d4f3d8b007c0e41690427fd6294474d3`

**Langkah Perbaikan:**
- Tandai item ini sebagai non-vulnerability saat review bug bounty/audit.
- Pindahkan file contoh ke luar direktori scan produksi bila ingin laporan murni berisi temuan.

```text
# Sample reachability check only; no server hardening required.
```

### 3. `XGR-SAFE-XSS-001` — https://xgr-lab.id/?xgr_probe=1 *(XSS / CSP Signal)*

- **Kategori:** `XSS / CSP Signal` | **Severity:** `INFO` | **HTTP Status:** `200` | **Waktu:** `2026-12-23T03:19:05Z`
- **Ringkasan:** Terdeteksi indikasi refleksi parameter/query atau belum terlihat header Content-Security-Policy.
- **Dampak Potensial:** Jika output tidak di-encode sesuai konteks, celah ini dapat meningkatkan risiko eksekusi skrip di browser.
- **Bukti (Matcher):** `step=1 | matched (and) 2 rule condition(s)`
- **Proxy / CDN Signals:** `{"server":"LiteSpeed","x_powered_by":"PHP/8.4.28"}`
- **Cara Verifikasi Aman:** Cek apakah nilai parameter di-encode/di-escape di HTML, atribut, maupun JS, serta audit kebijakan CSP.
- **SHA-256 Evidence:** `e51ee0b2d927186abe36cf3179d7ffa804b1a4143df30aa331dc0948a10bb71e`

**Langkah Perbaikan:**
- Terapkan context-aware output encoding di template engine.
- Tambahkan Content-Security-Policy bertahap (mulai Report-Only sebelum enforce).

```nginx
add_header X-Content-Type-Options "nosniff" always;
add_header Content-Security-Policy "default-src 'self'; base-uri 'self'; frame-ancestors 'self';" always;
```

