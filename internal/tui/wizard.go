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
	"unicode/utf8"
)

const (
	ansiReset   = "\033[0m"
	ansiBold    = "\033[1m"
	ansiCyan    = "\033[36m"
	ansiGreen   = "\033[32m"
	ansiYellow  = "\033[33m"
	ansiRed     = "\033[31m"
	ansiMagenta = "\033[35m"
	ansiBlue    = "\033[34m"
	ansiGray    = "\033[90m"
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

func CategoryColor(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "tech":
		return ansiCyan
	case "safe":
		return ansiGreen
	case "chains":
		return ansiMagenta
	case "verified":
		return ansiYellow
	case "drafts":
		return ansiBlue
	default:
		return ansiGray
	}
}

func AnsiReset() string  { return ansiReset }
func AnsiBold() string   { return ansiBold }
func AnsiGray() string   { return ansiGray }
func AnsiCyan() string   { return ansiCyan }
func AnsiGreen() string  { return ansiGreen }
func AnsiYellow() string { return ansiYellow }

func ClearScreen(w io.Writer) {
	fmt.Fprint(w, "\033[H\033[2J")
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

func visibleLen(s string) int {
	var b strings.Builder
	inEsc := false
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b {
			inEsc = true
			continue
		}
		if inEsc {
			if s[i] == 'm' {
				inEsc = false
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return utf8.RuneCountInString(b.String())
}

func detectTermWidth(w io.Writer) int {
	if f, ok := w.(*os.File); ok {
		if info, err := f.Stat(); err == nil && (info.Mode()&os.ModeCharDevice) != 0 {
			if cols := os.Getenv("COLUMNS"); cols != "" {
				var n int
				if _, err := fmt.Sscanf(cols, "%d", &n); err == nil && n >= 64 {
					return n
				}
			}
		}
	}
	return 92
}

func centerLine(line string, width int) string {
	v := visibleLen(line)
	if width <= v {
		return line
	}
	pad := (width - v) / 2
	return strings.Repeat(" ", pad) + line
}

func boxRow(inner string, innerWidth int) string {
	v := visibleLen(inner)
	pad := innerWidth - v
	if pad < 0 {
		pad = 0
	}
	return fmt.Sprintf("%s│%s %s%s %s│%s", ansiGray, ansiReset, inner, strings.Repeat(" ", pad), ansiGray, ansiReset)
}

func PrintBanner(w io.Writer, version string, tplCount int) {
	termWidth := detectTermWidth(w)
	bannerLines := []string{
		"  ██╗  ██╗ ██████╗ ██████╗        ██████╗██╗   ██╗███████╗",
		"  ╚██╗██╔╝██╔════╝ ██╔══██╗      ██╔════╝██║   ██║██╔════╝",
		"   ╚███╔╝ ██║  ███╗██████╔╝█████╗██║     ██║   ██║█████╗  ",
		"   ██╔██╗ ██║   ██║██╔══██╗╚════╝██║     ╚██╗ ██╔╝██╔══╝  ",
		"  ██╔╝ ██╗╚██████╔╝██║  ██║      ╚██████╗ ╚████╔╝ ███████╗",
		"  ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝       ╚═════╝  ╚═══╝  ╚══════╝",
	}
	fmt.Fprintln(w)
	for _, bl := range bannerLines {
		fmt.Fprintln(w, centerLine(ansiCyan+bl+ansiReset, termWidth))
	}
	fmt.Fprintln(w)

	const boxInner = 58
	borderTop := fmt.Sprintf("%s┌%s┐%s", ansiGray, strings.Repeat("─", boxInner+2), ansiReset)
	borderBot := fmt.Sprintf("%s└%s┘%s", ansiGray, strings.Repeat("─", boxInner+2), ansiReset)

	line1 := fmt.Sprintf("%sVulnerability & exploitation Scanner%s", ansiBold, ansiReset)
	line2 := fmt.Sprintf("%s%-18s%s │ %s%d templates ready%s", ansiYellow, version, ansiReset, ansiGreen, tplCount, ansiReset)
	line3 := fmt.Sprintf("Product: %sXGR-CVE%s by %sXGR-LAB%s", ansiCyan, ansiReset, ansiBold, ansiReset)
	line4 := fmt.Sprintf("Author : %sGHIFFARY AR RASYID%s (Creator & Owner)", ansiBold, ansiReset)
	line5 := fmt.Sprintf("GitHub : %shttps://github.com/XGR-LAB%s", ansiCyan, ansiReset)

	boxLines := []string{
		borderTop,
		boxRow(line1, boxInner),
		boxRow(line2, boxInner),
		boxRow(line3, boxInner),
		boxRow(line4, boxInner),
		boxRow(line5, boxInner),
		borderBot,
	}
	for _, row := range boxLines {
		fmt.Fprintln(w, centerLine(row, termWidth))
	}
	fmt.Fprintln(w)
}

func PrintManualHelp(w io.Writer) {
	fmt.Fprintf(w, "\n%s╔══ MANUAL CLI & SCANNING CHEATSHEET ══════════════════════╗%s\n", ansiCyan, ansiReset)
	fmt.Fprintf(w, "%s  # Scan target tunggal (mode SAFE + allowlist)%s\n", ansiGray, ansiReset)
	fmt.Fprintf(w, "  %s./xgr-cve -u https://target.tld -allow target.tld,*.target.tld -t templates/safe -o-md out.md -o-json out.json%s\n\n", ansiGreen, ansiReset)
	fmt.Fprintf(w, "%s  # Scan daftar target dari file + resume checkpoint%s\n", ansiGray, ansiReset)
	fmt.Fprintf(w, "  %s./xgr-cve -l targets.txt -allow-file allow.txt -c 5 -rate 5 -resume-file state.json -o-jsonl findings.jsonl%s\n\n", ansiGreen, ansiReset)
	fmt.Fprintf(w, "%s  # Mode AGGRESSIVE (hanya untuk target berizin)%s\n", ansiGray, ansiReset)
	fmt.Fprintf(w, "  %s./xgr-cve -u https://target.tld -allow target.tld -safe-only=false -allow-active -t templates/verified%s\n\n", ansiYellow, ansiReset)
	fmt.Fprintf(w, "%s  # Validasi template & jalankan dashboard lokal%s\n", ansiGray, ansiReset)
	fmt.Fprintf(w, "  %s./xgr-cve -lint -t templates%s\n", ansiCyan, ansiReset)
	fmt.Fprintf(w, "  %s./xgr-cve serve -addr 127.0.0.1:8080 -reports reports/runs%s\n\n", ansiCyan, ansiReset)
	fmt.Fprintf(w, "%s  # Wrapper audit multi-fase%s\n", ansiGray, ansiReset)
	fmt.Fprintf(w, "  %s./scripts/xgr-audit.sh https://target.tld target.tld balanced%s\n", ansiMagenta, ansiReset)
	fmt.Fprintf(w, "%s╚══════════════════════════════════════════════════════════╝%s\n\n", ansiCyan, ansiReset)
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
	fmt.Fprintf(w, "  %s[1]%s %sStart Security Scan%s         %s(interactive wizard)%s\n", ansiCyan, ansiReset, ansiBold, ansiReset, ansiGray, ansiReset)
	fmt.Fprintf(w, "  %s[2]%s %sOpen Local Web Dashboard%s   %s(127.0.0.1:8080)%s\n", ansiGreen, ansiReset, ansiBold, ansiReset, ansiGray, ansiReset)
	fmt.Fprintf(w, "  %s[3]%s %sCheck Available Templates%s  %s(filter, inspect & lint)%s\n", ansiYellow, ansiReset, ansiBold, ansiReset, ansiGray, ansiReset)
	fmt.Fprintf(w, "  %s[4]%s %sHelp & Manual CLI Commands%s %s(cheatsheet)%s\n", ansiMagenta, ansiReset, ansiBold, ansiReset, ansiGray, ansiReset)
	fmt.Fprintf(w, "  %s[5]%s %sImport & Auto-Review Nuclei%s %s(convert, review & lint)%s\n", ansiCyan, ansiReset, ansiBold, ansiReset, ansiGray, ansiReset)
	fmt.Fprintf(w, "  %s[0]%s %sExit%s\n\n", ansiGray, ansiReset, ansiRed, ansiReset)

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
	case "5", "import":
		return WizardConfig{Action: "import", TemplateDir: tplDir}, nil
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
