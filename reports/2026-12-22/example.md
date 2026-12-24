# XGR-CVE Scan Report

- Total Findings: **4**

| Severity | Template | CVE | Status | URL | Evidence Hash |
| :--- | :--- | :--- | :--- | :--- | :--- |
| info | XGR-EX-001 | - | 200 | https://example.com/ | `c8bf7dd20c17` |
| info | XGR-TECH-001 | - | 200 | https://example.com/ | `38c1f26fcc50` |
| info | XGR-EX-002 | - | 200 | https://example.com/ | `e8da6fcee891` |
| info | XGR-EX-002 | - | 200 | https://example.com/ | `ad6e71d3694d` |

## Details

### XGR-EX-001 — https://example.com/
- Severity: `info` | Status: `200` | Time: `2026-12-22T06:38:11Z`
- Evidence: step=1 | matched 1 rule condition(s)
- SHA-256: `c8bf7dd20c17d5430a3011cbb97a67cd94a6f8179be0972309a718249124e3ba`

### XGR-TECH-001 — https://example.com/
- Severity: `info` | Status: `200` | Time: `2026-12-22T06:38:11Z`
- Evidence: step=1 | matched 1 rule condition(s)
- Extracted: `{"server_banner":"cloudflare"}`
- SHA-256: `38c1f26fcc5045d4d3221aebffcee6c5471b25ef168e9533d79e5a8ec948b3da`

### XGR-EX-002 — https://example.com/
- Severity: `info` | Status: `200` | Time: `2026-12-22T06:38:11Z`
- Evidence: step=1 | matched 1 rule condition(s)
- Extracted: `{"server_hdr":"cloudflare"}`
- SHA-256: `e8da6fcee891c9318657d9d8cdfd2d55909a67efbb0508c6d9e1b34764403c9b`

### XGR-EX-002 — https://example.com/
- Severity: `info` | Status: `200` | Time: `2026-12-22T06:38:11Z`
- Evidence: step=2 | matched 1 rule condition(s)
- Extracted: `{"server_hdr":"cloudflare"}`
- SHA-256: `ad6e71d3694d2241b2fbbc2a6178a41e509b412c457209bcba804450fa982894`

