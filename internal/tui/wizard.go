package tui

import (
	"bufio"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiCyan   = "\033[36m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiRed    = "\033[31m"
	ansiGray   = "\033[90m"
)

type WizardConfig struct {
	Action      string // scan | serve | templates | help | exit
	Target      string
	Allowlist   string
	Mode        string   // safe | aggressive
	Profile     string   // stealth | full-audit | fast
	Phases      []string // tech, safe, chains, verified, drafts
	Formats     string   // md,json,sarif
	TemplateDir string
	OutputDir   string
	ServeAddr   string
}

type PhaseStatus struct {
	Name       string
	State      string // PENDING | RUNNING | DONE | CHALLENGED | ERR
	Findings   int
	Challenges int
	Duration   time.Duration
}

func CountTemplates(root string) int {
	total := 0
	_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext == ".yaml" || ext == ".yml" {
			total++
		}
		return nil
	})
	return total
}

func PrintBanner(w io.Writer, version string, tplCount int) {
	banner := `
  ██╗  ██╗ ██████╗ ██████╗        ██████╗██╗   ██╗███████╗
  ╚██╗██╔╝██╔════╝ ██╔══██╗      ██╔════╝██║   ██║██╔════╝
   ╚███╔╝ ██║  ███╗██████╔╝█████╗██║     ██║   ██║█████╗  
   ██╔██╗ ██║   ██║██╔══██╗╚════╝██║     ╚██╗ ██╔╝██╔══╝  
  ██╔╝ ██╗╚██████╔╝██║  ██║      ╚██████╗ ╚████╔╝ ███████╗
  ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝       ╚═════╝  ╚═══╝  ╚══════╝`
	fmt.Fprintf(w, "%s%s%s\n", ansiCyan, banner, ansiReset)
	fmt.Fprintf(w, "%s  XGR-LAB Safe Triage & Policy Audit Framework%s  %s[%s | %d templates]%s\n",
		ansiBold, ansiReset, ansiGray, version, tplCount, ansiReset)
	fmt.Fprintf(w, "%s  Author : GHIFFARY AR RASYID%s\n", ansiGray, ansiReset)
	fmt.Fprintf(w, "%s  GitHub : https://github.com/XGR-LAB%s\n\n", ansiGray, ansiReset)
}

func PrintManualHelp(w io.Writer) {
	fmt.Fprintf(w, "\n%s=== MANUAL CLI & SCANNING CHEATSHEET ===%s\n", ansiBold, ansiReset)
	fmt.Fprintf(w, "  %s# Scan target tunggal (mode SAFE + allowlist)%s\n", ansiGray, ansiReset)
	fmt.Fprintf(w, "  ./xgr-cve -u https://target.tld -allow target.tld,*.target.tld -t templates/safe -o-md out.md -o-json out.json\n\n")
	fmt.Fprintf(w, "  %s# Scan daftar target dari file + resume checkpoint%s\n", ansiGray, ansiReset)
	fmt.Fprintf(w, "  ./xgr-cve -l targets.txt -allow-file allow.txt -c 5 -rate 5 -resume-file state.json -o-jsonl findings.jsonl\n\n")
	fmt.Fprintf(w, "  %s# Mode AGGRESSIVE (hanya untuk target berizin)%s\n", ansiGray, ansiReset)
	fmt.Fprintf(w, "  ./xgr-cve -u https://target.tld -allow target.tld -safe-only=false -allow-active -t templates/verified\n\n")
	fmt.Fprintf(w, "  %s# Validasi template & jalankan dashboard lokal%s\n", ansiGray, ansiReset)
	fmt.Fprintf(w, "  ./xgr-cve -lint -t templates\n")
	fmt.Fprintf(w, "  ./xgr-cve serve -addr 127.0.0.1:8080 -reports reports/runs\n\n")
	fmt.Fprintf(w, "  %s# Wrapper audit multi-fase%s\n", ansiGray, ansiReset)
	fmt.Fprintf(w, "  ./scripts/xgr-audit.sh https://target.tld target.tld balanced\n\n")
}

func RunWizard(r io.Reader, w io.Writer, version, tplDir string) (WizardConfig, error) {
	tplCount := CountTemplates(tplDir)
	PrintBanner(w, version, tplCount)

	reader := bufio.NewReader(r)
	ask := func(label, def string) string {
		if def != "" {
			fmt.Fprintf(w, "%s? %s%s [%s]: ", ansiGreen, ansiReset, label, def)
		} else {
			fmt.Fprintf(w, "%s? %s%s: ", ansiGreen, ansiReset, label)
		}
		line, _ := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		return line
	}

	fmt.Fprintf(w, "%s=== MAIN MENU ===%s\n", ansiBold, ansiReset)
	fmt.Fprintf(w, "  %s[1]%s Start Security Scan\n", ansiCyan, ansiReset)
	fmt.Fprintf(w, "  %s[2]%s Open Local Web Dashboard (127.0.0.1:8080)\n", ansiCyan, ansiReset)
	fmt.Fprintf(w, "  %s[3]%s Check Available Templates (list & lint)\n", ansiCyan, ansiReset)
	fmt.Fprintf(w, "  %s[4]%s Help & Manual CLI Commands\n", ansiCyan, ansiReset)
	fmt.Fprintf(w, "  %s[0]%s Exit\n\n", ansiGray, ansiReset)

	actChoice := ask("Select action", "1")
	switch actChoice {
	case "0", "exit", "q":
		return WizardConfig{Action: "exit"}, nil
	case "2", "serve":
		addr := ask("Dashboard listen address", "127.0.0.1:8080")
		outDir := ask("Reports directory to browse", "reports/runs")
		return WizardConfig{Action: "serve", ServeAddr: addr, OutputDir: outDir, TemplateDir: tplDir}, nil
	case "3", "templates", "lint":
		return WizardConfig{Action: "templates", TemplateDir: tplDir}, nil
	case "4", "help":
		return WizardConfig{Action: "help", TemplateDir: tplDir}, nil
	}

	fmt.Fprintf(w, "\n%s=== SCAN CONFIGURATION ===%s\n", ansiBold, ansiReset)
	target := ask("Target URL", "https://example.com")
	defaultAllow := "example.com,*.example.com"
	if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
		defaultAllow = u.Hostname() + ",*." + u.Hostname()
	}
	allow := ask("Allowlist scope (comma-separated)", defaultAllow)

	fmt.Fprintf(w, "\n%s--- Scan Mode ---%s\n", ansiBold, ansiReset)
	fmt.Fprintf(w, "  %s[1]%s SAFE       (safe_check/version_only, non-destructive)\n", ansiGreen, ansiReset)
	fmt.Fprintf(w, "  %s[2]%s AGGRESSIVE (allows active_check templates - authorized targets only)\n", ansiRed, ansiReset)
	modeChoice := ask("Select mode", "1")
	mode := "safe"
	if modeChoice == "2" || strings.EqualFold(modeChoice, "aggressive") {
		confirm := ask(fmt.Sprintf("%sConfirm authorized aggressive scan on %s (y/N)%s", ansiYellow, target, ansiReset), "n")
		if strings.EqualFold(confirm, "y") || strings.EqualFold(confirm, "yes") {
			mode = "aggressive"
		} else {
			fmt.Fprintf(w, "%s[INFO] Dibatalkan ke mode SAFE.%s\n", ansiYellow, ansiReset)
		}
	}

	fmt.Fprintf(w, "\n%s--- Speed Profile ---%s\n", ansiBold, ansiReset)
	fmt.Fprintf(w, "  %s[1]%s Stealth    (c=3, jitter 250ms, cooldown 250ms - WAF friendly)\n", ansiCyan, ansiReset)
	fmt.Fprintf(w, "  %s[2]%s Balanced   (c=5, jitter 150ms, cooldown 200ms)\n", ansiCyan, ansiReset)
	fmt.Fprintf(w, "  %s[3]%s Fast       (c=8, jitter 50ms,  cooldown 100ms)\n", ansiCyan, ansiReset)
	profChoice := ask("Select profile", "1")
	profile := "stealth"
	switch profChoice {
	case "2", "balanced", "full-audit":
		profile = "full-audit"
	case "3", "fast":
		profile = "fast"
	}

	fmt.Fprintf(w, "\n%s--- Template Phases ---%s\n", ansiBold, ansiReset)
	fmt.Fprintf(w, "  Available: tech, safe, chains, verified, drafts (or \"all\")\n")
	phaseInput := ask("Select phases (comma-separated)", "all")
	var phases []string
	if strings.EqualFold(strings.TrimSpace(phaseInput), "all") {
		phases = []string{"tech", "safe", "chains", "verified", "drafts"}
	} else {
		for _, p := range strings.Split(phaseInput, ",") {
			if s := strings.TrimSpace(p); s != "" {
				phases = append(phases, s)
			}
		}
	}

	formats := ask("Output formats (md,json,sarif)", "md,json,sarif")
	outDir := ask("Reports output directory", "reports/runs")

	fmt.Fprintf(w, "\n%s[SUMMARY]%s target=%s | mode=%s | profile=%s | phases=%s\n\n",
		ansiBold, ansiReset, target, strings.ToUpper(mode), profile, strings.Join(phases, ","))

	return WizardConfig{
		Action:      "scan",
		Target:      target,
		Allowlist:   allow,
		Mode:        mode,
		Profile:     profile,
		Phases:      phases,
		Formats:     formats,
		TemplateDir: tplDir,
		OutputDir:   outDir,
	}, nil
}

func RenderProgressTable(w io.Writer, phases []PhaseStatus) {
	fmt.Fprintf(w, "\r\033[K%s%-12s %-12s %-9s %-11s %-10s%s\n",
		ansiBold, "PHASE", "STATUS", "FINDINGS", "CHALLENGES", "ELAPSED", ansiReset)
	for _, p := range phases {
		col := ansiGray
		switch p.State {
		case "RUNNING":
			col = ansiCyan
		case "DONE":
			col = ansiGreen
		case "CHALLENGED":
			col = ansiYellow
		case "ERR":
			col = ansiRed
		}
		bar := "[..........]"
		switch p.State {
		case "RUNNING":
			bar = "[====>.....]"
		case "CHALLENGED":
			bar = "[=======!0.]"
		case "DONE":
			bar = "[==========]"
		}
		fmt.Fprintf(w, "%-12s %s%-12s%s %-9d %-11d %-10s %s%s%s\n",
			p.Name, col, p.State, ansiReset, p.Findings, p.Challenges,
			p.Duration.Round(100*time.Millisecond), col, bar, ansiReset)
	}
}
