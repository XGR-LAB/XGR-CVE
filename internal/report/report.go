package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/XGR-LAB/xgr-cve/internal/model"
)

type NormalizedFinding struct {
	Timestamp         string            `json:"timestamp"`
	TemplateID        string            `json:"template_id"`
	CVE               string            `json:"cve,omitempty"`
	Severity          string            `json:"severity"`
	Confidence        string            `json:"confidence,omitempty"`
	Target            string            `json:"target"`
	URL               string            `json:"url"`
	StatusCode        int               `json:"status_code"`
	Evidence          string            `json:"evidence"`
	Extracted         map[string]string `json:"extracted,omitempty"`
	EvidenceHash      string            `json:"evidence_hash"`
	ProxySignals      map[string]string `json:"proxy_signals,omitempty"`
	PriorChallenge    string            `json:"prior_challenge,omitempty"`
	PhaseStatus       string            `json:"phase_status,omitempty"`
	EffectiveSeverity string            `json:"effective_severity,omitempty"`
	ConfidenceScore   float64           `json:"confidence_score,omitempty"`
	Verified          bool              `json:"verified,omitempty"`
	PolicyReason      string            `json:"policy_reason,omitempty"`
}

type SeveritySummary struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	Unknown  int `json:"unknown"`
}

type ReportEnvelope struct {
	GeneratedAt string              `json:"generated_at"`
	Summary     SeveritySummary     `json:"summary"`
	Findings    []NormalizedFinding `json:"findings"`
}

type remediationGuide struct {
	Label        string
	Summary      string
	Impact       string
	Verify       string
	Steps        []string
	ConfigLang   string
	ConfigSample string
}

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*`),
	regexp.MustCompile(`(?i)(basic\s+)[A-Za-z0-9+/=]{12,}`),
	regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
	regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b`),
	regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
	regexp.MustCompile(`\b[0-9]{8,10}:[A-Za-z0-9_-]{35}\b`),
	regexp.MustCompile(`(?i)(api[_-]?key|token|secret|password|cookie|app_key)\s*[:=]\s*["']?[^\s"';]+["']?`),
}

func Redact(s string) string {
	out := s
	for _, re := range secretPatterns {
		out = re.ReplaceAllString(out, "[REDACTED]")
	}
	if len(out) > 600 {
		out = out[:600] + "...(truncated)"
	}
	return out
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info":
		return 4
	default:
		return 5
	}
}

func Summarize(items []NormalizedFinding) SeveritySummary {
	var sum SeveritySummary
	sum.Total = len(items)
	for _, it := range items {
		switch strings.ToLower(strings.TrimSpace(it.Severity)) {
		case "critical":
			sum.Critical++
		case "high":
			sum.High++
		case "medium":
			sum.Medium++
		case "low":
			sum.Low++
		case "info":
			sum.Info++
		default:
			sum.Unknown++
		}
	}
	return sum
}

func Normalize(findings []model.Finding) []NormalizedFinding {
	now := time.Now().Format("2006-01-02 15:04:05 MST")
	out := make([]NormalizedFinding, 0, len(findings))
	for _, f := range findings {
		ev := Redact(strings.TrimSpace(f.Evidence))
		var redactedExt map[string]string
		if len(f.Extracted) > 0 {
			redactedExt = make(map[string]string, len(f.Extracted))
			for k, v := range f.Extracted {
				lk := strings.ToLower(k)
				if strings.Contains(lk, "token") || strings.Contains(lk, "cookie") || strings.Contains(lk, "secret") {
					redactedExt[k] = "[REDACTED]"
				} else {
					redactedExt[k] = Redact(v)
				}
			}
		}
		sum := sha256.Sum256([]byte(f.TemplateID + "|" + f.URL + "|" + ev))
		sev := strings.ToLower(strings.TrimSpace(f.Severity))
		if sev == "" {
			sev = "unknown"
		}
		proxySig := mergeProxySignals(f.ProxySignals, f.Extracted)
		oastiConfirmed := false
		if proxySig != nil && strings.EqualFold(strings.TrimSpace(proxySig["oast_status"]), "CONFIRMED") {
			oastiConfirmed = true
		}
		policyMode := "safe_check"
		if strings.Contains(strings.ToUpper(f.TemplateID), "VER-") {
			policyMode = "verified"
		}
		decision := EvaluateScoringPolicy(PolicyInput{
			Mode:             policyMode,
			RawSeverity:      sev,
			OASTConfirmed:    oastiConfirmed,
			HasNegativeMatch: false,
			HasDiffBaseline:  false,
		})
		out = append(out, NormalizedFinding{
			Timestamp:  now,
			TemplateID: f.TemplateID,
			CVE:        f.CVE,
			Severity:   sev,
			Confidence: func() string {
				c := strings.ToLower(strings.TrimSpace(f.Confidence))
				if c != "" {
					return c
				}
				switch sev {
				case "critical", "high":
					return "medium"
				case "medium", "low":
					return "low"
				default:
					return "baseline"
				}
			}(),
			Target:            f.Target,
			URL:               f.URL,
			StatusCode:        f.StatusCode,
			Evidence:          ev,
			Extracted:         redactedExt,
			EvidenceHash:      hex.EncodeToString(sum[:]),
			ProxySignals:      proxySig,
			EffectiveSeverity: decision.EffectiveSeverity,
			ConfidenceScore:   decision.Confidence,
			Verified:          decision.Verified,
			PolicyReason:      decision.Reason,
		})
	}

	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := severityRank(out[i].Severity), severityRank(out[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if out[i].TemplateID != out[j].TemplateID {
			return out[i].TemplateID < out[j].TemplateID
		}
		return out[i].URL < out[j].URL
	})
	return out
}

func FormatCLISummary(items []NormalizedFinding) string {
	s := Summarize(items)
	return fmt.Sprintf(
		"Findings: %d (critical=%d, high=%d, medium=%d, low=%d, info=%d, unknown=%d)",
		s.Total, s.Critical, s.High, s.Medium, s.Low, s.Info, s.Unknown,
	)
}

func WriteJSON(path string, items []NormalizedFinding) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func WriteJSONWithSummary(path string, items []NormalizedFinding) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	env := ReportEnvelope{
		GeneratedAt: time.Now().Format("2006-01-02 15:04:05 MST"),
		Summary:     Summarize(items),
		Findings:    items,
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func escapeMDCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.ReplaceAll(s, "|", `\|`)
}

func escapeMDInlineCode(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.ReplaceAll(s, "`", "'")
}

func isSampleFinding(it NormalizedFinding) bool {
	return strings.EqualFold(strings.TrimSpace(it.TemplateID), "XGR-EX-001")
}

func splitSampleFindings(items []NormalizedFinding) (actionable []NormalizedFinding, samples []NormalizedFinding) {
	for _, it := range items {
		if isSampleFinding(it) {
			samples = append(samples, it)
		} else {
			actionable = append(actionable, it)
		}
	}
	return actionable, samples
}

func severityBadge(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "CRITICAL"
	case "high":
		return "HIGH"
	case "medium":
		return "MEDIUM"
	case "low":
		return "LOW"
	case "info":
		return "INFO"
	default:
		return "UNKNOWN"
	}
}

func buildRemediationGuide(it NormalizedFinding) remediationGuide {
	id := strings.ToUpper(strings.TrimSpace(it.TemplateID))
	urlLower := strings.ToLower(it.URL)

	switch {
	case id == "XGR-EX-001":
		return remediationGuide{
			Label:   "Baseline Reachability Check (Sample)",
			Summary: "Template sampel untuk memverifikasi konektivitas, loader, dan matcher pipeline—bukan temuan kerentanan.",
			Impact:  "Tidak ada dampak keamanan langsung; hanya menandakan endpoint merespons status HTTP yang diharapkan.",
			Verify:  "Tidak perlu tindakan khusus; abaikan saat triase kerentanan atau pisahkan ke folder sampel jika tidak ingin ikut ter-scan.",
			Steps: []string{
				"Tandai item ini sebagai non-vulnerability saat review bug bounty/audit.",
				"Pindahkan file contoh ke luar direktori scan produksi bila ingin laporan murni berisi temuan.",
			},
			ConfigLang:   "text",
			ConfigSample: `# Sample reachability check only; no server hardening required.`,
		}
	case strings.Contains(id, "LARAVEL") && strings.Contains(urlLower, "laravel.log"):
		return remediationGuide{
			Label:   "Exposed Application Log",
			Summary: "File log aplikasi Laravel terindikasi dapat diakses secara publik tanpa autentikasi.",
			Impact:  "Stack trace, path direktori internal, query/error konteks, hingga potensi token/kredensial sensitif bisa terbaca pihak luar.",
			Verify:  "Cek dari sisi server/hosting apakah /storage/logs/laravel.log mengembalikan 403/404 untuk publik, lalu pastikan tidak ter-rewrite ke index.php.",
			Steps: []string{
				"Blokir akses langsung ke folder storage, vendor, dan .env di web server (Nginx/Apache).",
				"Pastikan document root mengarah ke /public, bukan root project.",
				"Rotasi/bersihkan file log lama jika sempat berisi data sensitif, lalu atur log rotation.",
			},
			ConfigLang: "nginx",
			ConfigSample: `location ~* ^/(storage|vendor|\.env|\.git) {
    deny all;
    return 404;
}`,
		}
	case strings.Contains(id, "LARAVEL"):
		return remediationGuide{
			Label:   "Framework Exposure / Debug Signal",
			Summary: "Endpoint debug, dashboard internal, atau artefak Laravel terdeteksi berpotensi terbuka.",
			Impact:  "Dapat membuka informasi konfigurasi, antrean kerja, atau permukaan diagnosis ke pengguna tidak berwenang.",
			Verify:  "Pastikan APP_DEBUG=false di production dan akses /telescope atau /horizon dilindungi autentikasi/IP allowlist.",
			Steps: []string{
				"Set APP_DEBUG=false dan APP_ENV=production pada .env.",
				"Batasi rute Horizon/Telescope menggunakan Gate/middleware khusus atau jaringan internal.",
			},
			ConfigLang: "ini",
			ConfigSample: `APP_ENV=production
APP_DEBUG=false`,
		}
	case strings.Contains(id, "CI"):
		return remediationGuide{
			Label:   "Config / Manifest Exposure",
			Summary: "Halaman error CodeIgniter menampilkan detail internal/stacktrace.",
			Impact:  "Membantu penyerang memetakan struktur kode, versi framework, dan jalur file server.",
			Verify:  "Uji rute tidak valid di production dan pastikan hanya halaman error generik yang tampil.",
			Steps: []string{
				"Set CI_ENVIRONMENT=production.",
				"Matikan tampilan debug/error detail pada konfigurasi Exception Handling.",
			},
			ConfigLang:   "ini",
			ConfigSample: `CI_ENVIRONMENT = production`,
		}
	case strings.Contains(id, "NGINX") || strings.Contains(id, "TECH-001"):
		return remediationGuide{
			Label:   "Server Fingerprint",
			Summary: "Header server mengekspos informasi perangkat lunak/versi web server.",
			Impact:  "Memudahkan enumerasi versi spesifik saat fase reconnaissance (umumnya tergolong informasi/low).",
			Verify:  "Periksa response header HTTP dengan curl -I dan pastikan tidak ada kebocoran versi berlebih.",
			Steps: []string{
				"Aktifkan server_tokens off di blok http/server Nginx.",
				"Pastikan patch keamanan OS dan Nginx tetap rutin diperbarui (jangan hanya mengandalkan sembunyi banner).",
				"Catatan: di balik reverse proxy, WAF, atau CDN (misalnya Cloudflare/LiteSpeed), nilai header Server dapat berubah tergantung routing/edge.",
			},
			ConfigLang: "nginx",
			ConfigSample: `http {
    server_tokens off;
}`,
		}
	case strings.Contains(id, "APACHE"):
		return remediationGuide{
			Label:   "Server Fingerprint",
			Summary: "Header atau konfigurasi Apache mengekspos versi/fitur server.",
			Impact:  "Mempermudah fingerprinting stack dan potensi directory listing bila Options -Indexes tidak aktif.",
			Verify:  "Periksa header Server dan uji akses direktori tanpa index.html.",
			Steps: []string{
				"Set ServerTokens Prod dan ServerSignature Off.",
				"Nonaktifkan auto-indexing pada direktori publik.",
			},
			ConfigLang: "apache",
			ConfigSample: `ServerTokens Prod
ServerSignature Off
Options -Indexes`,
		}
	case strings.Contains(id, "CSRF"):
		return remediationGuide{
			Label:   "CSRF Defense Signal",
			Summary: "Sinyal proteksi anti-CSRF atau atribut cookie tidak terdeteksi pada respons awal.",
			Impact:  "Request lintas situs berpotensi memicu aksi atas nama sesi pengguna jika endpoint state-changing tidak memvalidasi token.",
			Verify:  "Periksa form sensitif dan cookie sesi (SameSite, HttpOnly, Secure) serta validasi Origin/Referer.",
			Steps: []string{
				"Wajibkan anti-CSRF token unik per sesi/request pada endpoint POST/PUT/PATCH/DELETE.",
				"Gunakan SameSite=Lax atau Strict pada cookie sesi.",
			},
			ConfigLang:   "http",
			ConfigSample: `Set-Cookie: session_id=...; Path=/; HttpOnly; Secure; SameSite=Lax`,
		}
	case strings.Contains(id, "XSS"):
		return remediationGuide{
			Label:   "XSS / CSP Signal",
			Summary: "Terdeteksi indikasi refleksi parameter/query atau belum terlihat header Content-Security-Policy.",
			Impact:  "Jika output tidak di-encode sesuai konteks, celah ini dapat meningkatkan risiko eksekusi skrip di browser.",
			Verify:  "Cek apakah nilai parameter di-encode/di-escape di HTML, atribut, maupun JS, serta audit kebijakan CSP.",
			Steps: []string{
				"Terapkan context-aware output encoding di template engine.",
				"Tambahkan Content-Security-Policy bertahap (mulai Report-Only sebelum enforce).",
			},
			ConfigLang: "nginx",
			ConfigSample: `add_header X-Content-Type-Options "nosniff" always;
add_header Content-Security-Policy "default-src 'self'; base-uri 'self'; frame-ancestors 'self';" always;`,
		}
	case strings.Contains(id, "RCE"):
		return remediationGuide{
			Label:   "High-Risk Surface Signal",
			Summary: "Permukaan manajemen/debug berisiko tinggi terdeteksi merespons.",
			Impact:  "Dapat mengekspos variabel lingkungan, konfigurasi runtime, atau jalur eksekusi perintah.",
			Verify:  "Pastikan endpoint actuator/debug tidak dapat diakses dari internet publik.",
			Steps: []string{
				"Tutup akses publik ke endpoint manajemen/debug.",
				"Pindahkan ke port/jaringan internal atau VPN.",
			},
			ConfigLang: "nginx",
			ConfigSample: `location /actuator {
    deny all;
    return 403;
}`,
		}
	case strings.Contains(id, "API") || strings.Contains(urlLower, "graphql") || strings.Contains(urlLower, "openapi") || strings.Contains(urlLower, "swagger"):
		return remediationGuide{
			Label:   "API Schema / Introspection Exposure",
			Summary: "Endpoint skema API (OpenAPI/Swagger) atau GraphQL terdeteksi merespons secara publik.",
			Impact:  "Memudahkan enumerasi struktur endpoint, parameter, dan tipe data internal jika tidak dimaksudkan untuk publik.",
			Verify:  "Pastikan apakah dokumentasi API/introspection memang sengaja dibuka; jika tidak, batasi akses dengan autentikasi atau IP allowlist.",
			Steps: []string{
				"Nonaktifkan GraphQL introspection di lingkungan produksi bila tidak diperlukan.",
				"Lindungi file OpenAPI/Swagger di balik autentikasi atau jaringan internal.",
			},
			ConfigLang: "nginx",
			ConfigSample: `location ~* ^/(openapi\.json|swagger|graphql) {
    allow 10.0.0.0/8;
    deny all;
}`,
		}
	case it.StatusCode == 405:
		return remediationGuide{
			Label:   "HTTP Method Not Allowed (ACL Check)",
			Summary: "Endpoint merespons 405 Method Not Allowed terhadap metode HTTP yang diuji.",
			Impact:  "Umumnya menandakan rute ada namun metode dibatasi; tetap pastikan kontrol akses (ACL) aktif pada metode yang diizinkan.",
			Verify:  "Uji akses menggunakan metode yang diizinkan (GET/POST) dari akun tanpa hak akses dan pastikan mengembalikan 401/403.",
			Steps: []string{
				"Batasi metode HTTP hanya pada yang dibutuhkan di reverse proxy/router.",
				"Pastikan middleware autentikasi dan otorisasi berjalan sebelum handler rute admin.",
			},
			ConfigLang:   "nginx",
			ConfigSample: `limit_except GET HEAD { deny all; }`,
		}
	default:
		return remediationGuide{
			Label:   "Triage / Artifact Signal",
			Summary: "Temuan baseline/informasional terdeteksi oleh template triage.",
			Impact:  "Perlu validasi konteks apakah endpoint/header tersebut memang dimaksudkan untuk publik.",
			Verify:  "Cocokkan dengan scope audit dan pastikan tidak ada kebocoran data sensitif.",
			Steps: []string{
				"Konfirmasi kepemilikan dan batas scope target.",
				"Terapkan prinsip least privilege serta header keamanan dasar.",
			},
			ConfigLang:   "",
			ConfigSample: ``,
		}
	}
}

func WriteMarkdown(path string, items []NormalizedFinding, scanMode ...string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	actionable, samples := splitSampleFindings(items)
	sum := Summarize(actionable)
	generatedAt := time.Now().Format("2006-01-02 15:04:05 MST")

	var targets []string
	seenTarget := map[string]bool{}
	for _, it := range items {
		t := strings.TrimSpace(it.Target)
		if t != "" && !seenTarget[t] {
			seenTarget[t] = true
			targets = append(targets, t)
		}
	}
	sort.Strings(targets)
	targetLabel := strings.Join(targets, ", ")
	if targetLabel == "" {
		targetLabel = "-"
	}

	var b strings.Builder
	b.WriteString("# XGR-CVE Security Triage Report\n\n")
	b.WriteString("## Ringkasan Eksekutif\n\n")
	b.WriteString(fmt.Sprintf("- **Waktu Laporan (Lokal):** `%s`\n", generatedAt))
	b.WriteString(fmt.Sprintf("- **Target:** `%s`\n", escapeMDInlineCode(targetLabel)))
	b.WriteString(fmt.Sprintf("- **Total Temuan:** **%d** (High: %d, Medium: %d, Low: %d, Info: %d)\n",
		sum.Total, sum.High, sum.Medium, sum.Low, sum.Info))
	if len(samples) > 0 {
		b.WriteString(fmt.Sprintf("- **Sample / Reachability Checks:** %d (excluded from finding count)\n", len(samples)))
	}
	modeLabel := "SAFE MODE (safe_check/version_only, non-destructive triage)."
	if len(scanMode) > 0 {
		switch strings.ToUpper(strings.TrimSpace(scanMode[0])) {
		case "AGGRESSIVE", "ACTIVE", "ACTIVE_CHECK":
			modeLabel = "AGGRESSIVE MODE (allows active_check templates — target berizin saja)."
		case "SAFE", "SAFE_CHECK":
			modeLabel = "SAFE MODE (safe_check/version_only, non-destructive triage)."
		}
	}
	b.WriteString(fmt.Sprintf("- **Metode:** %s\n\n", escapeMDInlineCode(modeLabel)))

	b.WriteString("## Ringkasan Severity\n\n")
	b.WriteString("| Critical | High | Medium | Low | Info | Unknown | Total |\n")
	b.WriteString("| :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n")
	b.WriteString(fmt.Sprintf("| %d | %d | %d | %d | %d | %d | **%d** |\n\n",
		sum.Critical, sum.High, sum.Medium, sum.Low, sum.Info, sum.Unknown, sum.Total))

	if len(actionable) > 0 {
		b.WriteString("## Daftar Temuan\n\n")
		b.WriteString("| No | Severity | Template | Kategori | Status | URL | Hash |\n")
		b.WriteString("| :---: | :--- | :--- | :--- | :---: | :--- | :--- |\n")
		for i, it := range actionable {
			guide := buildRemediationGuide(it)
			shortHash := it.EvidenceHash
			if len(shortHash) > 12 {
				shortHash = shortHash[:12]
			}
			b.WriteString(fmt.Sprintf("| %d | **%s** | `%s` | %s | %d | %s | `%s` |\n",
				i+1,
				severityBadge(it.Severity),
				escapeMDCell(escapeMDInlineCode(it.TemplateID)),
				escapeMDCell(guide.Label),
				it.StatusCode,
				escapeMDCell(it.URL),
				shortHash,
			))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Detail Temuan & Referensi Perbaikan\n\n")
	for i, it := range items {
		guide := buildRemediationGuide(it)
		sampleTag := ""
		if isSampleFinding(it) {
			sampleTag = " `[sample]`"
		}
		b.WriteString(fmt.Sprintf("### %d. `%s`%s — %s *(%s)*\n\n",
			i+1,
			escapeMDInlineCode(it.TemplateID),
			sampleTag,
			escapeMDInlineCode(it.URL),
			escapeMDInlineCode(guide.Label),
		))
		b.WriteString(fmt.Sprintf("- **Kategori:** `%s` | **Severity:** `%s` | **HTTP Status:** `%d` | **Waktu:** `%s`\n",
			escapeMDInlineCode(guide.Label), severityBadge(it.Severity), it.StatusCode, it.Timestamp))
		b.WriteString(fmt.Sprintf("- **Ringkasan:** %s\n", guide.Summary))
		b.WriteString(fmt.Sprintf("- **Dampak Potensial:** %s\n", guide.Impact))
		b.WriteString(fmt.Sprintf("- **Bukti (Matcher):** `%s`\n", escapeMDInlineCode(it.Evidence)))
		if len(it.Extracted) > 0 {
			rawExt, _ := json.Marshal(it.Extracted)
			b.WriteString(fmt.Sprintf("- **Data Terekstrak:** `%s`\n", escapeMDInlineCode(string(rawExt))))
		}
		if len(it.ProxySignals) > 0 {
			rawProxy, _ := json.Marshal(it.ProxySignals)
			b.WriteString(fmt.Sprintf("- **Proxy / CDN Signals:** `%s`\n", escapeMDInlineCode(string(rawProxy))))
		}
		b.WriteString(fmt.Sprintf("- **Cara Verifikasi Aman:** %s\n", guide.Verify))
		if it.PriorChallenge != "" || it.PhaseStatus != "" {
			b.WriteString(fmt.Sprintf("- **Phase / Edge Trace:** `%s` (prior_challenge: `%s`)\n", escapeMDInlineCode(it.PhaseStatus), escapeMDInlineCode(it.PriorChallenge)))
		}
		if it.EffectiveSeverity != "" {
			b.WriteString(fmt.Sprintf("- **Scoring Policy:** effective_severity=`%s`, confidence=`%.2f`, verified=`%t` (`%s`)\n",
				severityBadge(it.EffectiveSeverity), it.ConfidenceScore, it.Verified, escapeMDInlineCode(it.PolicyReason)))
		}
		b.WriteString(fmt.Sprintf("- **SHA-256 Evidence:** `%s`\n\n", it.EvidenceHash))

		b.WriteString("**Langkah Perbaikan:**\n")
		for _, step := range guide.Steps {
			b.WriteString(fmt.Sprintf("- %s\n", step))
		}
		if strings.TrimSpace(guide.ConfigSample) != "" {
			b.WriteString(fmt.Sprintf("\n```%s\n%s\n```\n\n", guide.ConfigLang, guide.ConfigSample))
		} else {
			b.WriteString("\n")
		}
	}

	return os.WriteFile(path, []byte(b.String()), 0o644)
}

func mergeProxySignals(direct, ext map[string]string) map[string]string {
	out := make(map[string]string)
	for k, v := range extractProxySignals(ext) {
		out[k] = v
	}
	for k, v := range direct {
		key := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(k)), "-", "_")
		val := strings.TrimSpace(v)
		if key != "" && val != "" {
			out[key] = Redact(val)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func extractProxySignals(ext map[string]string) map[string]string {
	if len(ext) == 0 {
		return nil
	}
	keys := map[string]string{
		"server":         "server",
		"x-powered-by":   "x_powered_by",
		"via":            "via",
		"cf-ray":         "cf_ray",
		"x-cache":        "x_cache",
		"x-cache-status": "x_cache_status",
		"alt-svc":        "alt_svc",
	}
	out := make(map[string]string)
	for k, v := range ext {
		lk := strings.ToLower(strings.TrimSpace(k))
		if normKey, ok := keys[lk]; ok {
			val := strings.TrimSpace(v)
			if val != "" {
				out[normKey] = Redact(val)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func WriteJSONL(path string, items []NormalizedFinding) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	var b strings.Builder
	for _, it := range items {
		raw, err := json.Marshal(it)
		if err != nil {
			return err
		}
		b.Write(raw)
		b.WriteByte('\n')
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}
