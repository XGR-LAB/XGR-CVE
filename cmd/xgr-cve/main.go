package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/XGR-LAB/xgr-cve/internal/diff"
	"github.com/XGR-LAB/xgr-cve/internal/engine"
	"github.com/XGR-LAB/xgr-cve/internal/guard"
	"github.com/XGR-LAB/xgr-cve/internal/loader"
	"github.com/XGR-LAB/xgr-cve/internal/oast"
	"github.com/XGR-LAB/xgr-cve/internal/ratelimit"
	"github.com/XGR-LAB/xgr-cve/internal/report"
	"github.com/XGR-LAB/xgr-cve/internal/session"
)

func main() {
	if maybeHandleSubcommand(os.Args[1:]) {
		return
	}
	targetURL := flag.String("u", "", "single target URL")
	targetList := flag.String("l", "", "file containing target URLs (one per line)")
	templatesDir := flag.String("t", "templates", "templates directory")
	lintOnly := flag.Bool("lint", false, "validate templates and exit")

	allowCSV := flag.String("allow", "", "comma-separated allowlisted hosts/wildcards (e.g. example.com,*.lab.local)")
	allowFile := flag.String("allow-file", "", "file containing allowlisted hosts/wildcards")
	safeOnly := flag.Bool("safe-only", true, "restrict to safe_check/version_only and GET/HEAD/OPTIONS")
	allowActive := flag.Bool("allow-active", false, "allow active_check templates")

	concurrency := flag.Int("c", 5, "worker concurrency")
	ratePerSec := flag.Float64("rate", 5, "requests per second per host")
	maxBackoff := flag.Duration("max-backoff", 30*time.Second, "max rate-limit backoff duration")
	jitterMax := flag.Duration("jitter-max", 0, "max random jitter added per request")
	challengeCooldown := flag.Duration("challenge-cooldown", 0, "optional base cooldown per recorded edge challenge")
	cookieJar := flag.Bool("cookie-jar", false, "enable per-scan session cookie jar")
	authHeader := flag.String("auth-header", "", "optional default auth header (format: Key: Value)")
	retries := flag.Int("retries", 1, "retries on transient error/429/503")
	timeout := flag.Duration("timeout", 10*time.Second, "request timeout")

	diffBaseURL := flag.String("diff-base", "", "baseline URL for noise-normalized diff")
	diffProbeURL := flag.String("diff-probe", "", "probe URL for noise-normalized diff")

	outJSON := flag.String("o-json", "", "write JSON report path")
	outSARIF := flag.String("o-sarif", "", "write SARIF 2.1.0 report")
	outMD := flag.String("o-md", "", "write Markdown report path")
	outJSONSummary := flag.String("json-summary", "", "write compact JSON summary report path")
	maxBodyBytes := flag.Int64("max-body-bytes", 1<<20, "maximum HTTP response body bytes to read")
	suppressFile := flag.String("suppress-file", "", "JSON file containing evidence_hash false-positive suppressions")
	oastProvider := flag.String("oast-provider", "", "OAST callback provider: noop|webhook")
	oastBaseURL := flag.String("oast-base-url", "", "base URL or domain for self-hosted OAST callbacks")
	oastPollURL := flag.String("oast-poll-url", "", "polling endpoint URL for webhook OAST provider")
	oastTag := flag.String("oast-tag", "xgr-cve", "tag prefix for generated OAST correlation token")
	oastPollTimeout := flag.Duration("oast-poll-timeout", 0, "optional webhook OAST verification timeout (e.g. 3s)")
	oastEscalate := flag.Bool("oast-escalate", false, "escalate severity by 1 step on CONFIRMED OAST callback")

	proxyURL := flag.String("proxy", "", "upstream HTTP/SOCKS5 proxy URL (e.g. http://127.0.0.1:8080 or socks5://127.0.0.1:1080)")
	outJSONL := flag.String("o-jsonl", "", "write JSON Lines findings report path")
	tagsFlag := flag.String("tags", "", "comma-separated template tags to include")
	excludeTagsFlag := flag.String("exclude-tags", "", "comma-separated template tags to exclude")
	minSeverity := flag.String("severity", "", "minimum template severity (info|low|medium|high|critical)")
	resumeFile := flag.String("resume-file", "", "JSON checkpoint file to skip already-scanned targets and resume")
	flag.Parse()

	resolvedTemplatesDir := resolveTemplatesDir(*templatesDir)
	*templatesDir = resolvedTemplatesDir

	if *lintOnly {
		issues, err := loader.LintDir(*templatesDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] lint error: %v\n", err)
			os.Exit(1)
		}
		if len(issues) > 0 {
			for _, it := range issues {
				fmt.Fprintf(os.Stderr, "[XGR-CVE] LINT %s: %s\n", it.File, it.Message)
			}
			os.Exit(1)
		}
		fmt.Printf("[XGR-CVE] lint ok: %s\n", *templatesDir)
		return
	}

	if *diffBaseURL != "" && *diffProbeURL != "" {
		if handled, err := tryLocalJSONDiff(*diffBaseURL, *diffProbeURL, *outMD, *outJSON); handled {
			if err != nil {
				fmt.Fprintf(os.Stderr, "[XGR-CVE] %v\n", err)
				os.Exit(1)
			}
			return
		}
		baseStatus, baseBody, err := fetchSimple(context.Background(), *timeout, *diffBaseURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] diff base error: %v\n", err)
			os.Exit(1)
		}
		probeStatus, probeBody, err := fetchSimple(context.Background(), *timeout, *diffProbeURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] diff probe error: %v\n", err)
			os.Exit(1)
		}
		baseSnap := diff.MakeSnapshot("base", *diffBaseURL, baseStatus, baseBody)
		probeSnap := diff.MakeSnapshot("probe", *diffProbeURL, probeStatus, probeBody)
		res := diff.Compare(baseSnap, probeSnap)
		fmt.Printf("[XGR-CVE] diff status_changed=%v body_changed=%v\n", res.StatusChanged, res.BodyChanged)
		return
	}

	allowlist := guard.ParseAllowlistCSV(*allowCSV)
	if *allowFile != "" {
		lines, err := readLines(*allowFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] allow-file error: %v\n", err)
			os.Exit(1)
		}
		allowlist = append(allowlist, guard.ParseAllowlistCSV(strings.Join(lines, ","))...)
	}

	policy := guard.Policy{
		SafeOnly:    *safeOnly,
		AllowActive: *allowActive,
		Allowlist:   allowlist,
	}

	var targets []string
	if strings.TrimSpace(*targetURL) != "" {
		targets = append(targets, strings.TrimSpace(*targetURL))
	}
	if *targetList != "" {
		lines, err := readLines(*targetList)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] target list error: %v\n", err)
			os.Exit(1)
		}
		targets = append(targets, lines...)
	}
	if !*lintOnly && (*diffBaseURL == "" || *diffProbeURL == "") {
		if fi, err := os.Stdin.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) == 0 {
			stdinLines, err := readReaderLines(os.Stdin)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[XGR-CVE] stdin read error: %v\n", err)
				os.Exit(1)
			}
			targets = append(targets, stdinLines...)
		}
	}
	var ck *session.Checkpoint
	if strings.TrimSpace(*resumeFile) != "" {
		var err error
		ck, err = session.LoadCheckpoint(*resumeFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] resume-file error: %v\n", err)
			os.Exit(1)
		}
		filtered := make([]string, 0, len(targets))
		skipped := 0
		for _, t := range targets {
			if ck.Has(t) {
				skipped++
				continue
			}
			filtered = append(filtered, t)
		}
		if skipped > 0 {
			fmt.Fprintf(os.Stderr, "[XGR-CVE][RESUME] skipped %d completed target(s)\n", skipped)
		}
		targets = filtered
	}
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "[XGR-CVE] no targets specified (-u or -l)")
		os.Exit(2)
	}

	for _, t := range targets {
		if err := policy.CheckTarget(t); err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] guard blocked target %s: %v\n", t, err)
			os.Exit(1)
		}
	}

	tpls, err := loader.LoadDir(*templatesDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[XGR-CVE] load templates error: %v\n", err)
		os.Exit(1)
	}
	tpls = loader.FilterTemplates(tpls, strings.Split(*tagsFlag, ","), strings.Split(*excludeTagsFlag, ","), *minSeverity)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	limiter := ratelimit.NewController(*ratePerSec, *maxBackoff)
	defaultHdrs := session.ParseHeaderList(*authHeader)
	sessStore, err := session.NewStore(*cookieJar, defaultHdrs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[XGR-CVE] session store error: %v\n", err)
		os.Exit(1)
	}
	runner := engine.NewRunner(*timeout, *concurrency, policy, limiter, *retries)
	if strings.TrimSpace(*proxyURL) != "" {
		pu, err := url.Parse(strings.TrimSpace(*proxyURL))
		if err != nil || pu.Host == "" {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] invalid -proxy URL %q\n", *proxyURL)
			os.Exit(1)
		}
		runner.Client.Transport = &http.Transport{
			Proxy:               http.ProxyURL(pu),
			TLSHandshakeTimeout: *timeout,
		}
	}
	runner.Session = sessStore
	runner.ChallengeCooldown = *challengeCooldown
	if *maxBodyBytes > 0 {
		runner.MaxBodyBytes = *maxBodyBytes
	}
	if *jitterMax > 0 {
		runner.Pacing.MaxJitter = *jitterMax
	}
	findings := runner.Scan(ctx, targets, tpls)
	if ck != nil {
		for _, t := range targets {
			_ = ck.MarkDone(t)
		}
	}
	challenges := runner.DrainChallenges()
	if len(challenges) > 0 {
		fmt.Fprintf(os.Stderr, "[XGR-CVE][WARN] detected %d edge challenge response(s) (INCONCLUSIVE_CHALLENGED)\n", len(challenges))
	}

	records := report.Normalize(findings)
	if *oastProvider != "" {
		var prov oast.Provider
		switch *oastProvider {
		case "webhook":
			prov = &oast.WebhookProvider{BaseURL: *oastBaseURL, PollURL: *oastPollURL}
		case "noop":
			prov = &oast.NoopProvider{BaseDomain: *oastBaseURL}
		default:
			fmt.Fprintf(os.Stderr, "[XGR-CVE][WARN] unknown oast-provider %q (use noop|webhook)\n", *oastProvider)
		}
		if prov != nil {
			if tok, err := prov.NewToken(*oastTag); err == nil {
				fmt.Fprintf(os.Stderr, "[XGR-CVE][OAST] token=%s callback=%s\n", tok, prov.CallbackURL(tok))
				if *oastEscalate && (*oastProvider != "webhook" || *oastPollTimeout <= 0 || *oastPollURL == "") {
					fmt.Fprintln(os.Stderr, "[XGR-CVE][WARN] -oast-escalate enabled but webhook polling is incomplete (-oast-provider=webhook, -oast-poll-url, -oast-poll-timeout)")
				}
				if *oastProvider == "webhook" && *oastPollTimeout > 0 && *oastPollURL != "" {
					pCtx, pCancel := context.WithTimeout(ctx, *oastPollTimeout)
					vr := oast.PollWebhookToken(pCtx, &http.Client{Timeout: *oastPollTimeout}, *oastPollURL, tok)
					pCancel()
					fmt.Fprintf(os.Stderr, "[XGR-CVE][OAST] verify token=%s status=%s matches=%d\n", vr.Token, vr.Status, len(vr.Matches))
					records = applyOASTCorrelationToRecords(records, vr, *oastEscalate)
				}
			}
		}
	}
	if *suppressFile != "" {
		sl, err := report.LoadSuppressionList(*suppressFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE][WARN] failed to load suppress-file: %v\n", err)
		} else {
			var supCount int
			records, supCount = report.ApplySuppressions(records, sl, time.Now().UTC())
			if supCount > 0 {
				fmt.Fprintf(os.Stderr, "[XGR-CVE][INFO] suppressed %d finding(s) by evidence_hash\n", supCount)
			}
		}
	}
	fmt.Printf("[XGR-CVE] targets=%d | loaded=%d templates | findings=%d\n", len(targets), len(tpls), len(records))
	for _, r := range records {
		shortHash := r.EvidenceHash
		if len(shortHash) > 12 {
			shortHash = shortHash[:12]
		}
		fmt.Printf("[%s] %s (%s) -> %s [%d] #%s\n", r.Severity, r.TemplateID, r.CVE, r.URL, r.StatusCode, shortHash)
	}

	if *outJSON != "" {
		var chEntries []report.ChallengeEntry
		for _, c := range challenges {
			chEntries = append(chEntries, report.ChallengeEntry{
				TemplateID: c.TemplateID,
				Target:     c.Target,
				URL:        c.URL,
				StatusCode: c.StatusCode,
				Kind:       c.Kind,
				Reasons:    c.Reasons,
				Timestamp:  c.Timestamp,
			})
		}
		primaryTarget := ""
		if len(targets) > 0 {
			primaryTarget = targets[0]
		}
		challengeByKey := make(map[string]report.ChallengeEntry, len(chEntries))
		for _, ce := range chEntries {
			k := strings.ToUpper(strings.TrimSpace(ce.TemplateID)) + "|" + strings.TrimSpace(ce.URL)
			if prev, ok := challengeByKey[k]; !ok || ce.Timestamp.After(prev.Timestamp) {
				challengeByKey[k] = ce
			}
		}
		for i := range records {
			k := strings.ToUpper(strings.TrimSpace(records[i].TemplateID)) + "|" + strings.TrimSpace(records[i].URL)
			if ce, ok := challengeByKey[k]; ok {
				recTS, err := time.Parse(time.RFC3339, records[i].Timestamp)
				if err != nil || ce.Timestamp.IsZero() || !ce.Timestamp.After(recTS) {
					records[i].PriorChallenge = ce.Kind
					records[i].PhaseStatus = "PASSED_AFTER_CHALLENGE"
					continue
				}
			}
			records[i].PhaseStatus = "BASELINE_PASS"
		}
		b := report.BuildBundleReport(primaryTarget, records, chEntries, time.Now().UTC())
		if err := report.WriteBundleJSON(*outJSON, b); err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] write json error: %v\n", err)
			os.Exit(1)
		}
	}
	if *outSARIF != "" {
		if err := report.WriteSARIF(*outSARIF, records); err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] write sarif error: %v\n", err)
			os.Exit(1)
		}
	}
	if *outJSON != "" && len(challenges) > 0 {
		chalPath := strings.TrimSuffix(*outJSON, ".json") + ".challenges.json"
		uniqChal := make(map[string]struct{}, len(challenges))
		for _, c := range challenges {
			k := strings.ToUpper(strings.TrimSpace(c.TemplateID)) + "|" + strings.TrimSpace(c.URL)
			uniqChal[k] = struct{}{}
		}
		payload := map[string]any{
			"status":             "INCONCLUSIVE_CHALLENGED",
			"challenged_targets": len(challenges),
			"unique_challenges":  len(uniqChal),
			"challenges":         challenges,
		}
		if raw, err := json.MarshalIndent(payload, "", "  "); err == nil {
			_ = os.WriteFile(chalPath, append(raw, '\n'), 0o644)
		}
	}
	if *outJSONL != "" {
		if err := report.WriteJSONL(*outJSONL, records); err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] write jsonl error: %v\n", err)
			os.Exit(1)
		}
	}
	if *outMD != "" {
		scanMode := "SAFE"
		if !*safeOnly || *allowActive {
			scanMode = "AGGRESSIVE"
		}
		if err := report.WriteMarkdown(*outMD, records, scanMode); err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] write md error: %v\n", err)
			os.Exit(1)
		}
	}
	if *outJSONSummary != "" {
		scanMode := "SAFE"
		if !*safeOnly || *allowActive {
			scanMode = "AGGRESSIVE"
		}
		uniqChal := make(map[string]struct{}, len(challenges))
		for _, c := range challenges {
			k := strings.ToUpper(strings.TrimSpace(c.TemplateID)) + "|" + strings.TrimSpace(c.URL)
			uniqChal[k] = struct{}{}
		}
		summaryPayload := map[string]any{
			"generated_at":      time.Now().UTC().Format(time.RFC3339),
			"targets":           targets,
			"templates_loaded":  len(tpls),
			"mode":              scanMode,
			"summary":           report.Summarize(records),
			"challenges_total":  len(challenges),
			"challenges_unique": len(uniqChal),
			"artifacts": map[string]string{
				"json":  *outJSON,
				"jsonl": *outJSONL,
				"sarif": *outSARIF,
				"md":    *outMD,
			},
		}
		if err := os.MkdirAll(filepath.Dir(*outJSONSummary), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] json-summary mkdir error: %v\n", err)
			os.Exit(1)
		}
		raw, err := json.MarshalIndent(summaryPayload, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] json-summary marshal error: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*outJSONSummary, append(raw, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE] write json-summary error: %v\n", err)
			os.Exit(1)
		}
	}
}

func applyOASTCorrelationToRecords(records []report.NormalizedFinding, vr oast.VerificationResult, escalate bool) []report.NormalizedFinding {
	if len(records) == 0 || strings.TrimSpace(vr.Token) == "" {
		return records
	}
	metas := make([]oast.FindingMeta, len(records))
	for i, r := range records {
		metas[i] = oast.FindingMeta{
			TemplateID: r.TemplateID,
			URL:        r.URL,
			Evidence:   r.Evidence,
			Severity:   r.Severity,
		}
	}
	correlated, _ := applyV6EdgeAndOAST(metas, 0, nil, "", &vr, escalate)
	out := make([]report.NormalizedFinding, len(records))
	copy(out, records)
	for i := range out {
		if i < len(correlated) && correlated[i].OASTStatus != "" {
			out[i].Severity = correlated[i].Severity
			if out[i].ProxySignals == nil {
				out[i].ProxySignals = make(map[string]string)
			}
			out[i].ProxySignals["oast_status"] = correlated[i].OASTStatus
			out[i].ProxySignals["oast_hits"] = fmt.Sprintf("%d", correlated[i].OASTHits)
		}
	}
	return out
}

func fetchSimple(ctx context.Context, timeout time.Duration, rawURL string) (int, string, error) {
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, "", err
	}
	return resp.StatusCode, string(b), nil
}

func readLines(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		out = append(out, s)
	}
	return out, nil
}

func isLocalJSONFile(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || strings.HasPrefix(strings.ToLower(v), "http://") || strings.HasPrefix(strings.ToLower(v), "https://") {
		return false
	}
	info, err := os.Stat(v)
	return err == nil && !info.IsDir()
}

func tryLocalJSONDiff(base, probe, outMD, outJSON string) (bool, error) {
	if !isLocalJSONFile(base) || !isLocalJSONFile(probe) {
		return false, nil
	}
	res, err := diff.CompareLocalJSON(base, probe)
	if err != nil {
		return true, err
	}
	md := diff.FormatLocalDiffMarkdown(res, base, probe)
	if strings.TrimSpace(outMD) != "" {
		if err := os.MkdirAll(filepath.Dir(outMD), 0o755); err != nil {
			return true, err
		}
		if err := os.WriteFile(outMD, []byte(md), 0o644); err != nil {
			return true, err
		}
	}
	if strings.TrimSpace(outJSON) != "" {
		if err := os.MkdirAll(filepath.Dir(outJSON), 0o755); err != nil {
			return true, err
		}
		raw, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return true, err
		}
		if err := os.WriteFile(outJSON, append(raw, '\n'), 0o644); err != nil {
			return true, err
		}
	}
	fmt.Print(md)
	return true, nil
}

// --- V6 pipeline hooks ---
func applyV6EdgeAndOAST(items []oast.FindingMeta, status int, headers map[string]string, body string, vr *oast.VerificationResult, escalate bool) ([]oast.FindingMeta, diff.EdgeSignal) {
	edge := diff.ClassifyResponse(status, headers, body)
	if vr == nil {
		return items, edge
	}
	return oast.ApplyCorrelation(items, *vr, escalate), edge
}

func readReaderLines(r io.Reader) ([]string, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 16<<20))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		out = append(out, s)
	}
	return out, nil
}
