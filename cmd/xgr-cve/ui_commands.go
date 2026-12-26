package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/XGR-LAB/xgr-cve/internal/engine"
	"github.com/XGR-LAB/xgr-cve/internal/guard"
	"github.com/XGR-LAB/xgr-cve/internal/loader"
	"github.com/XGR-LAB/xgr-cve/internal/ratelimit"
	"github.com/XGR-LAB/xgr-cve/internal/report"
	"github.com/XGR-LAB/xgr-cve/internal/session"
	"github.com/XGR-LAB/xgr-cve/internal/tui"
	"github.com/XGR-LAB/xgr-cve/internal/web"
)

func sanitizeTargetSlug(raw string) string {
	raw = strings.TrimSpace(raw)
	host := raw
	if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	host = strings.ToLower(host)
	var b strings.Builder
	for _, r := range host {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	slug := strings.Trim(b.String(), "-.")
	if slug == "" {
		return "target"
	}
	return slug
}

const xgrVersion = "v6-policy-20261226"

func maybeHandleSubcommand(args []string) bool {
	if len(args) == 0 {
		runInteractiveWizard()
		return true
	}
	switch args[0] {
	case "ui", "wizard":
		runInteractiveWizard()
		return true
	case "serve":
		runDashboardServe(args[1:])
		return true
	case "help", "--help", "-h":
		tui.PrintManualHelp(os.Stdout)
		return true
	case "clear-history", "clean-reports":
		clearReportHistory("")
		return true
	default:
		return false
	}
}

func runDashboardServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8080", "listen address (loopback recommended)")
	reportsDir := fs.String("reports", "reports", "reports directory")
	_ = fs.Parse(args)

	srv := &web.Server{
		ReportsDir: *reportsDir,
		Addr:       *addr,
	}
	fmt.Printf("[XGR-CVE] Dashboard aktif di http://%s (reports: %s)\n", *addr, *reportsDir)
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "[XGR-CVE] serve error: %v\n", err)
		os.Exit(1)
	}
}

func collectTemplateFiles(dir string) []string {
	var files []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext == ".yaml" || ext == ".yml" {
			rel, rerr := filepath.Rel(dir, p)
			if rerr == nil {
				files = append(files, filepath.ToSlash(rel))
			} else {
				files = append(files, d.Name())
			}
		}
		return nil
	})
	sort.Strings(files)
	return files
}

func previewTemplateFile(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Printf("%s[ERR] gagal membaca %s: %v%s\n", tui.AnsiYellow(), path, err, tui.AnsiReset())
		return
	}
	lines := strings.Split(string(data), "\n")
	maxLines := 28
	if len(lines) < maxLines {
		maxLines = len(lines)
	}
	fmt.Printf("\n%s--- Preview: %s (%d lines) ---%s\n", tui.AnsiCyan(), path, len(lines), tui.AnsiReset())
	for i := 0; i < maxLines; i++ {
		fmt.Printf("  %s%3d │%s %s\n", tui.AnsiGray(), i+1, tui.AnsiReset(), lines[i])
	}
	if len(lines) > maxLines {
		fmt.Printf("  %s... (%d baris lainnya)%s\n", tui.AnsiGray(), len(lines)-maxLines, tui.AnsiReset())
	}
	fmt.Println()
}

func inspectTemplates(tplDir string) {
	tplDir = resolveTemplatesDir(tplDir)
	entries, err := os.ReadDir(tplDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[XGR-CVE] gagal membaca %s: %v\n", tplDir, err)
		pauseReturnToMenu()
		return
	}
	type catInfo struct {
		name  string
		files []string
	}
	var cats []catInfo
	total := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(tplDir, e.Name())
		files := collectTemplateFiles(dir)
		cats = append(cats, catInfo{name: e.Name(), files: files})
		total += len(files)
	}
	sort.Slice(cats, func(i, j int) bool { return cats[i].name < cats[j].name })

	reader := bufio.NewReader(os.Stdin)
	for {
		tui.ClearScreen(os.Stdout)
		fmt.Printf("%s=== AVAILABLE TEMPLATES (%s) ===%s\n", tui.AnsiBold(), tplDir, tui.AnsiReset())
		fmt.Printf("%s%-16s %6s%s\n", tui.AnsiGray(), "CATEGORY", "COUNT", tui.AnsiReset())
		for idx, c := range cats {
			col := tui.CategoryColor(c.name)
			fmt.Printf("  %s[%d] %-13s%s %s%3d%s\n", col, idx+1, c.name, tui.AnsiReset(), tui.AnsiBold(), len(c.files), tui.AnsiReset())
		}
		fmt.Printf("%sTOTAL: %d template(s)%s\n\n", tui.AnsiGreen(), total, tui.AnsiReset())

		fmt.Printf("Filter: %s[Enter/all]%s semua | %s[1-%d]%s kategori | %s[v <cat>/<file.yaml>]%s preview | %s[0]%s kembali\n",
			tui.AnsiCyan(), tui.AnsiReset(), tui.AnsiYellow(), len(cats), tui.AnsiReset(), tui.AnsiGreen(), tui.AnsiReset(), tui.AnsiGray(), tui.AnsiReset())
		fmt.Print("? Pilih opsi: ")
		line, _ := reader.ReadString('\n')
		cmd := strings.TrimSpace(line)

		if cmd == "0" || strings.EqualFold(cmd, "back") || strings.EqualFold(cmd, "q") {
			return
		}
		if strings.HasPrefix(strings.ToLower(cmd), "v ") {
			rel := strings.TrimSpace(cmd[2:])
			clean := filepath.Clean(rel)
			if !strings.HasPrefix(clean, "..") && !filepath.IsAbs(clean) {
				previewTemplateFile(filepath.Join(tplDir, clean))
			} else {
				fmt.Println("[ERR] Path template tidak valid.")
			}
			pauseReturnToMenu()
			continue
		}

		selected := cats
		if cmd != "" && !strings.EqualFold(cmd, "all") {
			if n, err := strconv.Atoi(cmd); err == nil && n >= 1 && n <= len(cats) {
				selected = []catInfo{cats[n-1]}
			}
		}

		fmt.Println()
		for _, c := range selected {
			col := tui.CategoryColor(c.name)
			fmt.Printf("%s[%s] (%d)%s\n", col, c.name, len(c.files), tui.AnsiReset())
			if len(c.files) == 0 {
				fmt.Printf("  %s(kosong)%s\n", tui.AnsiGray(), tui.AnsiReset())
				continue
			}
			for _, f := range c.files {
				fmt.Printf("  %s•%s %s/%s\n", col, tui.AnsiReset(), c.name, f)
			}
			fmt.Println()
		}

		issues, err := loader.LintDir(tplDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] lint error: %v\n", err)
		} else if len(issues) > 0 {
			for _, it := range issues {
				fmt.Fprintf(os.Stderr, "[XGR-CVE] LINT %s: %s\n", it.File, it.Message)
			}
		} else {
			fmt.Printf("%s[XGR-CVE] lint ok: %s%s\n\n", tui.AnsiGreen(), tplDir, tui.AnsiReset())
		}
		pauseReturnToMenu()
	}
}

func pauseReturnToMenu() {
	fmt.Printf("%sTekan Enter untuk kembali...%s", tui.AnsiGray(), tui.AnsiReset())
	reader := bufio.NewReader(os.Stdin)
	_, _ = reader.ReadString('\n')
	fmt.Println()
}

func runInteractiveWizard() {
	for {
		tui.ClearScreen(os.Stdout)
		cfg, err := tui.RunWizard(os.Stdin, os.Stdout, xgrVersion, resolveTemplatesDir(os.Getenv("XGR_CVE_TEMPLATES")))
		if err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] wizard error: %v\n", err)
			pauseReturnToMenu()
			continue
		}

		switch cfg.Action {
		case "exit":
			fmt.Printf("%s[XGR-CVE] Sampai jumpa.%s\n", tui.AnsiCyan(), tui.AnsiReset())
			return
		case "serve":
			runDashboardServe([]string{"-addr", cfg.ServeAddr, "-reports", cfg.OutputDir})
			return
		case "templates":
			inspectTemplates(cfg.TemplateDir)
			continue
		case "help":
			tui.PrintManualHelp(os.Stdout)
			pauseReturnToMenu()
			continue
		case "import":
			runImportNucleiFlow(cfg.TemplateDir)
			pauseReturnToMenu()
			continue
		case "clear-history", "clean-reports", "clear-reports":
			clearReportHistory(cfg.OutputDir)
			continue
		}

		allowlist := guard.ParseAllowlistCSV(cfg.Allowlist)
		safeOnly := cfg.Mode != "aggressive"
		allowActive := cfg.Mode == "aggressive"

		policy := guard.Policy{
			SafeOnly:    safeOnly,
			AllowActive: allowActive,
			Allowlist:   allowlist,
		}
		if err := policy.CheckTarget(cfg.Target); err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] guard blocked target %s: %v\n", cfg.Target, err)
			pauseReturnToMenu()
			continue
		}

		conc, jitter, cooldown := 3, 250*time.Millisecond, 250*time.Millisecond
		switch cfg.Profile {
		case "fast":
			conc, jitter, cooldown = 8, 50*time.Millisecond, 100*time.Millisecond
		case "full-audit":
			conc, jitter, cooldown = 5, 150*time.Millisecond, 200*time.Millisecond
		}

		ts := time.Now().Format("20060102T150405")
		targetSlug := sanitizeTargetSlug(cfg.Target)
		runDir := filepath.Join(cfg.OutputDir, targetSlug+"-"+ts)
		_ = os.MkdirAll(runDir, 0o755)

		phaseNames := cfg.Phases
		if len(phaseNames) == 0 {
			phaseNames = []string{"tech", "safe", "chains", "verified", "drafts"}
		}
		statuses := make([]tui.PhaseStatus, len(phaseNames))
		for i, name := range phaseNames {
			statuses[i] = tui.PhaseStatus{Name: name, State: "PENDING"}
		}

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

		for i, name := range phaseNames {
			statuses[i].State = "RUNNING"
			tui.RenderProgressTable(os.Stdout, statuses)

			start := time.Now()
			tplDir := filepath.Join(cfg.TemplateDir, name)
			tpls, err := loader.LoadDir(tplDir)
			if err != nil {
				statuses[i].State = "ERR"
				statuses[i].Duration = time.Since(start)
				continue
			}

			limiter := ratelimit.NewController(5, 30*time.Second)
			sessStore, _ := session.NewStore(true, nil)
			runner := engine.NewRunner(10*time.Second, conc, policy, limiter, 1)
			runner.Session = sessStore
			runner.ChallengeCooldown = cooldown
			runner.Pacing.MaxJitter = jitter

			findings := runner.Scan(ctx, []string{cfg.Target}, tpls)
			challenges := runner.DrainChallenges()
			records := report.Normalize(findings)

			phaseDir := filepath.Join(runDir, name)
			_ = os.MkdirAll(phaseDir, 0o755)

			formats := strings.ToLower(cfg.Formats)
			if strings.Contains(formats, "json") {
				var chEntries []report.ChallengeEntry
				for _, c := range challenges {
					chEntries = append(chEntries, report.ChallengeEntry{
						TemplateID: c.TemplateID, Target: c.Target, URL: c.URL,
						StatusCode: c.StatusCode, Kind: c.Kind, Reasons: c.Reasons, Timestamp: c.Timestamp,
					})
				}
				b := report.BuildBundleReport(cfg.Target, records, chEntries, time.Now().UTC())
				_ = report.WriteBundleJSON(filepath.Join(phaseDir, "report.json"), b)
			}
			if strings.Contains(formats, "md") {
				_ = report.WriteMarkdown(filepath.Join(phaseDir, "report.md"), records, strings.ToUpper(cfg.Mode))
			}
			if strings.Contains(formats, "sarif") {
				_ = report.WriteSARIF(filepath.Join(phaseDir, "report.sarif"), records)
			}

			statuses[i].Findings = len(records)
			statuses[i].Challenges = len(challenges)
			statuses[i].Duration = time.Since(start)
			if len(challenges) > 0 {
				statuses[i].State = "CHALLENGED"
			} else {
				statuses[i].State = "DONE"
			}
			tui.RenderProgressTable(os.Stdout, statuses)
		}
		stop()

		fmt.Printf("\n%s[OK] Selesai -> %s%s\n", tui.AnsiGreen(), runDir, tui.AnsiReset())
		fmt.Printf("%s[TIP] Buka dashboard: ./xgr-cve serve -reports %s%s\n\n", tui.AnsiCyan(), cfg.OutputDir, tui.AnsiReset())
		pauseReturnToMenu()
	}
}

func runImportNucleiFlow(tplDir string) {
	reader := bufio.NewReader(os.Stdin)
	fmt.Printf("%s=== IMPORT & AUTO-REVIEW NUCLEI ===%s\n", tui.AnsiBold(), tui.AnsiReset())
	fmt.Print("? Folder Nuclei [/tmp/nuclei-templates/http/exposures]: ")
	srcDir, _ := reader.ReadString('\n')
	srcDir = strings.TrimSpace(srcDir)
	if srcDir == "" {
		srcDir = "/tmp/nuclei-templates/http/exposures"
	}

	fmt.Print("? Limit template [15]: ")
	limStr, _ := reader.ReadString('\n')
	limStr = strings.TrimSpace(limStr)
	if limStr == "" {
		limStr = "15"
	}
	if _, err := strconv.Atoi(limStr); err != nil {
		fmt.Printf("%s[WARN] limit tidak valid, pakai 15%s\n", tui.AnsiYellow(), tui.AnsiReset())
		limStr = "15"
	}

	fmt.Print("? Auto-apply READY->safe & HOLD->quarantine? [Y/n]: ")
	ans, _ := reader.ReadString('\n')
	ans = strings.TrimSpace(strings.ToLower(ans))
	apply := ans == "" || ans == "y" || ans == "yes"

	tplDir = resolveTemplatesDir(tplDir)
	scriptsDir := resolveScriptsDir()
	binPath := resolveBinaryPath()
	draftsDir := filepath.Join(tplDir, "drafts")
	convCmd := exec.Command("python3", filepath.Join(scriptsDir, "nuclei_to_xgr.py"), srcDir, "-o", draftsDir, "--limit", limStr)
	convOut, convErr := convCmd.CombinedOutput()
	fmt.Print(string(convOut))
	if convErr != nil {
		fmt.Fprintf(os.Stderr, "[XGR-CVE] convert error: %v\n", convErr)
		return
	}
	if strings.Contains(string(convOut), "converted=0") {
		fmt.Printf("%s[INFO] converted=0 — tidak ada template HTTP yang lolos filter/kompatibel di %s (bukan hang).%s\n",
			tui.AnsiYellow(), srcDir, tui.AnsiReset())
	}

	revArgs := []string{filepath.Join(scriptsDir, "review_drafts.py"), "--drafts-dir", draftsDir}
	if apply {
		revArgs = append(revArgs, "--apply")
	}
	revCmd := exec.Command("python3", revArgs...)
	revOut, revErr := revCmd.CombinedOutput()
	fmt.Print(string(revOut))
	if revErr != nil {
		fmt.Fprintf(os.Stderr, "[XGR-CVE] review error: %v\n", revErr)
		return
	}

	lintCmd := exec.Command(binPath, "-lint", "-t", tplDir)
	lintOut, lintErr := lintCmd.CombinedOutput()
	fmt.Print(string(lintOut))
	if lintErr != nil {
		fmt.Fprintf(os.Stderr, "[XGR-CVE] lint error: %v\n", lintErr)
	}
}


func resolveReportsCleanDir(cfgOut string) string {
	if env := strings.TrimSpace(os.Getenv("XGR_CVE_REPORTS")); env != "" {
		return filepath.Clean(env)
	}
	if strings.TrimSpace(cfgOut) != "" {
		return filepath.Clean(cfgOut)
	}
	return filepath.Clean("reports/runs")
}

func isSafeHistoryDir(dir string) bool {
	clean := filepath.Clean(dir)
	if clean == "" || clean == "." || clean == "/" || clean == "/opt" || clean == "/opt/xgr-cve" || clean == "/usr" || clean == "/etc" || clean == "/var" || clean == "/home" || clean == "/root" {
		return false
	}
	base := strings.ToLower(filepath.Base(clean))
	return strings.Contains(base, "report") || strings.Contains(base, "run") || strings.Contains(base, "xgr-cve")
}

func clearReportHistory(cfgOut string) {
	target := resolveReportsCleanDir(cfgOut)
	reader := bufio.NewReader(os.Stdin)

	fmt.Printf("\n%s=== HAPUS HISTORY REPORT ===%s\n", tui.AnsiBold(), tui.AnsiReset())
	fmt.Printf("Target direktori: %s%s%s\n", tui.AnsiCyan(), target, tui.AnsiReset())

	if !isSafeHistoryDir(target) {
		fmt.Printf("%s[ERR] Path ditolak demi keamanan (bukan direktori report/xgr-cve).%s\n", tui.AnsiYellow(), tui.AnsiReset())
		pauseReturnToMenu()
		return
	}

	entries, err := os.ReadDir(target)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Printf("%s[INFO] Tidak ada history report di %s.%s\n", tui.AnsiGray(), target, tui.AnsiReset())
		} else {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] gagal membaca %s: %v\n", target, err)
		}
		pauseReturnToMenu()
		return
	}

	if len(entries) == 0 {
		fmt.Printf("%s[INFO] Direktori history sudah kosong.%s\n", tui.AnsiGray(), tui.AnsiReset())
		pauseReturnToMenu()
		return
	}

	fmt.Printf("Akan menghapus %s%d%s item di dalam %s.\n", tui.AnsiYellow(), len(entries), tui.AnsiReset(), target)
	fmt.Print("Ketik HAPUS untuk melanjutkan (Enter untuk batal): ")
	confirm, _ := reader.ReadString('\n')
	if strings.TrimSpace(confirm) != "HAPUS" {
		fmt.Printf("%s[INFO] Dibatalkan.%s\n", tui.AnsiGray(), tui.AnsiReset())
		pauseReturnToMenu()
		return
	}

	deleted := 0
	for _, e := range entries {
		p := filepath.Join(target, e.Name())
		if err := os.RemoveAll(p); err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] gagal menghapus %s: %v\n", p, err)
			continue
		}
		deleted++
	}
	_ = os.MkdirAll(target, 0o755)
	fmt.Printf("%s[OK] %d item history report dihapus dari %s.%s\n", tui.AnsiGreen(), deleted, target, tui.AnsiReset())
	pauseReturnToMenu()
}
