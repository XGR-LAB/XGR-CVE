package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/XGR-LAB/xgr-cve/internal/guard"
	"github.com/XGR-LAB/xgr-cve/internal/model"
	"github.com/XGR-LAB/xgr-cve/internal/ratelimit"
	"github.com/XGR-LAB/xgr-cve/internal/session"
)

type Runner struct {
	challengeCount     int64
	challengeUntilNano int64
	ChallengeCooldown  time.Duration
	Client       *http.Client
	Concurrency  int
	Policy       guard.Policy
	Limiter      *ratelimit.Controller
	Retries      int
	MaxBodyBytes int64
	Pacing       ratelimit.PacingConfig
	Session      *session.Store

	challengeMu sync.Mutex
	challenges  []ChallengeRecord

	chainMu   sync.RWMutex
	chainVars map[string]map[string]string
}

func NewRunner(timeout time.Duration, concurrency int, policy guard.Policy, limiter *ratelimit.Controller, retries int) *Runner {
	if concurrency < 1 {
		concurrency = 5
	}
	if retries < 0 {
		retries = 0
	}
	return &Runner{
		Client: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return http.ErrUseLastResponse
				}
				if policy.AllowUnrestricted {
					return nil
				}
				targetHost := strings.ToLower(req.URL.Hostname())
				if targetHost == "" {
					return http.ErrUseLastResponse
				}
				if len(policy.Allowlist) > 0 {
					if err := policy.CheckTarget(req.URL.String()); err != nil {
						return http.ErrUseLastResponse
					}
					return nil
				}
				if len(via) > 0 {
					origHost := strings.ToLower(via[0].URL.Hostname())
					if origHost != "" && targetHost != origHost {
						return http.ErrUseLastResponse
					}
				}
				return nil
			},
		},
		Concurrency: concurrency,
		Policy:      policy,
		Limiter:     limiter,
		Retries:     retries,
	}
}


func (r *Runner) clientForStep(timeoutSec int, noRedirect bool) *http.Client {
	timeout := r.Client.Timeout
	if timeoutSec > 0 {
		timeout = time.Duration(timeoutSec) * time.Second
	}
	baseTransport := r.Client.Transport
	var jar http.CookieJar
	if r.Session != nil && r.Session.Jar() != nil {
		jar = r.Session.Jar()
	}
	return &http.Client{
		Transport: baseTransport,
		Jar:       jar,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if noRedirect {
				return http.ErrUseLastResponse
			}
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			if r.Policy.AllowUnrestricted {
				return nil
			}
			targetHost := strings.ToLower(req.URL.Hostname())
			if targetHost == "" {
				return http.ErrUseLastResponse
			}
			if len(r.Policy.Allowlist) > 0 {
				if err := r.Policy.CheckTarget(req.URL.String()); err != nil {
					return http.ErrUseLastResponse
				}
				return nil
			}
			if len(via) > 0 {
				origHost := strings.ToLower(via[0].URL.Hostname())
				if origHost != "" && targetHost != origHost {
					return http.ErrUseLastResponse
				}
			}
			return nil
		},
	}
}

func (r *Runner) Scan(ctx context.Context, targets []string, templates []model.Template) []model.Finding {
	type job struct {
		target string
		tpl    model.Template
	}

	jobs := make(chan job)
	var findings []model.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup

	for i := 0; i < r.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if err := r.Policy.CheckTarget(j.target); err != nil {
					continue
				}
				if err := r.Policy.CheckTemplate(j.tpl); err != nil {
					continue
				}
				for _, f := range r.exec(ctx, j.target, j.tpl) {
					mu.Lock()
					findings = append(findings, f)
					mu.Unlock()
				}
			}
		}()
	}

	for _, t := range targets {
		base := strings.TrimRight(t, "/")
		if err := r.Policy.CheckTarget(base); err != nil {
			continue
		}
		for _, tpl := range templates {
			if err := r.Policy.CheckTemplate(tpl); err != nil {
				continue
			}
			select {
			case <-ctx.Done():
				close(jobs)
				wg.Wait()
				return findings
			case jobs <- job{target: base, tpl: tpl}:
			}
		}
	}
	close(jobs)
	wg.Wait()
	return findings
}

func (r *Runner) exec(ctx context.Context, base string, tpl model.Template) []model.Finding {
	var out []model.Finding
	host := extractHost(base)
	vars := make(map[string]string)
	r.chainMu.RLock()
	if hVars, ok := r.chainVars[base]; ok {
		for k, v := range hVars {
			vars[k] = v
		}
	}
	r.chainMu.RUnlock()

	for stepIdx, rq := range tpl.Requests {
		proto := strings.ToLower(strings.TrimSpace(rq.Protocol))
		if proto == "" {
			proto = "http"
		}

		if proto == "tcp" || proto == "tns-probe" {
			addr := fmt.Sprintf("%s:%d", host, rq.Port)
			if r.Limiter != nil {
				if err := r.Limiter.Wait(ctx, host); err != nil {
					return out
				}
			}
			if r.Pacing.BaseDelay > 0 || r.Pacing.MaxJitter > 0 {
				if err := ratelimit.WaitPaced(ctx, r.Pacing); err != nil {
					return out
				}
			}
			dialer := net.Dialer{Timeout: r.Client.Timeout}
			conn, err := dialer.DialContext(ctx, "tcp", addr)
			if err != nil {
				continue
			}
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			if proto == "tns-probe" {
				// TNS marker/probe packet baca-saja (tanpa payload eksploitasi).
				probe := []byte{
					0x00, 0x1a, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00,
					0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00,
				}
				_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_, _ = conn.Write(probe)
			} else if proto == "tcp" && rq.Body != "" {
				payload := applyVars(rq.Body, vars)
				_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_, _ = conn.Write([]byte(payload))
			}
			buf := make([]byte, 4096)
			n, _ := conn.Read(buf)
			_ = conn.Close()

			banner := string(buf[:n])
			extracted := runExtractors(http.Header{}, banner, rq.Extractors)
			r.storeChainVars(base, extracted)
			for k, v := range extracted {
				vars[k] = v
			}

			if ok, ev := matchAll(0, http.Header{}, banner, rq.MatchersCondition, rq.Matchers, n); ok {
				out = append(out, model.Finding{
					TemplateID: tpl.ID,
					CVE:        tpl.CVE,
					Severity:   tpl.Severity,
					Confidence: tpl.Confidence,
					Target:     base,
					URL:        proto + "://" + addr,
					StatusCode: 0,
					Evidence:   fmt.Sprintf("step=%d | %s (%d bytes)", stepIdx+1, ev, n),
					Extracted:  extracted,
				})
			}
			continue
		}

		method := strings.ToUpper(strings.TrimSpace(rq.Method))
		if method == "" {
			method = http.MethodGet
		}
		path := applyVars(rq.Path, vars)
		rawURL := base + path

		var resp *http.Response
		var body string
		var okResp bool

		for attempt := 0; attempt <= r.Retries; attempt++ {
			if r.Limiter != nil {
				if err := r.Limiter.Wait(ctx, host); err != nil {
					return out
				}
			}
			var bodyReader io.Reader
			if rq.Body != "" {
				bodyReader = strings.NewReader(applyVars(rq.Body, vars))
			}
			req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
			if err != nil {
				break
			}
			if r.Session != nil {
				r.Session.ApplyDefaultHeaders(req)
			}
			for k, v := range rq.Headers {
				req.Header.Set(k, applyVars(v, vars))
			}

			stepClient := r.clientForStep(rq.TimeoutSec, rq.NoRedirect)
			res, err := stepClient.Do(req)
			if err != nil {
				continue
			}
			bodyBytes, _ := io.ReadAll(io.LimitReader(res.Body, func() int64 {
				if r.MaxBodyBytes > 0 {
					return r.MaxBodyBytes
				}
				return 1 << 20
			}()))
			res.Body.Close()

			if r.Limiter != nil {
				r.Limiter.OnResponse(host, res)
			}
			if sig := DetectChallenge(res.StatusCode, res.Header, bodyBytes); sig.Detected {
				r.RecordChallenge(ChallengeRecord{
					TemplateID: tpl.ID,
					Target:     base,
					URL:        rawURL,
					StatusCode: res.StatusCode,
					Kind:       sig.Kind,
					Reasons:    sig.Reasons,
				})
			}
			resp = res
			body = string(bodyBytes)
			okResp = true

			if res.StatusCode != http.StatusTooManyRequests && res.StatusCode != http.StatusServiceUnavailable {
				break
			}
		}

		if !okResp || resp == nil {
			continue
		}

		extracted := runExtractors(resp.Header, body, rq.Extractors)
		r.storeChainVars(base, extracted)
		for k, v := range extracted {
			vars[k] = v
		}

		if ok, ev := matchAll(resp.StatusCode, resp.Header, body, rq.MatchersCondition, rq.Matchers, len(body)); ok {
			var snap map[string]string
			if len(vars) > 0 {
				snap = make(map[string]string, len(vars))
				for k, v := range vars {
					snap[k] = v
				}
			}
			out = append(out, model.Finding{
				TemplateID:   tpl.ID,
				CVE:          tpl.CVE,
				Severity:     tpl.Severity,
				Confidence:   tpl.Confidence,
				Target:       base,
				URL:          rawURL,
				StatusCode:   resp.StatusCode,
				Evidence:     fmt.Sprintf("step=%d | %s", stepIdx+1, ev),
				Extracted:    snap,
				ProxySignals: collectProxyHeaders(resp.Header),
			})
		}
	}
	return out
}

func applyVars(input string, vars map[string]string) string {
	if len(vars) == 0 || !strings.Contains(input, "{{") {
		return input
	}
	out := input
	for k, v := range vars {
		out = strings.ReplaceAll(out, "{{"+k+"}}", v)
	}
	return out
}

func runExtractors(headers http.Header, body string, extractors []model.Extractor) map[string]string {
	if len(extractors) == 0 {
		return nil
	}
	headerFlat := flattenHeaders(headers)
	out := make(map[string]string)

	for _, ex := range extractors {
		re, err := compileRegexCached(ex.Regex)
		if err != nil {
			continue
		}
		hay := body
		if strings.EqualFold(ex.Part, "header") {
			hay = headerFlat
		}
		matches := re.FindStringSubmatch(hay)
		if len(matches) == 0 {
			continue
		}
		grp := ex.Group
		if grp <= 0 {
			if len(matches) > 1 {
				grp = 1
			} else {
				grp = 0
			}
		}
		if grp < len(matches) {
			out[ex.Name] = matches[grp]
		}
	}
	return out
}

func extractHost(raw string) string {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func matchAll(status int, headers http.Header, body, condition string, matchers []model.Matcher, byteLen int) (bool, string) {
	if len(matchers) == 0 {
		return false, ""
	}
	cond := strings.ToLower(strings.TrimSpace(condition))
	if cond == "" {
		cond = "and"
	}

	results := make([]bool, 0, len(matchers))
	for _, m := range matchers {
		var hit bool
		switch strings.ToLower(m.Type) {
		case "status":
			if status == 0 && byteLen == 0 {
				hit = contains(m.Values, "0")
			} else {
				hit = contains(m.Values, fmt.Sprintf("%d", status))
			}
		case "word":
			hay := body
			if m.Part == "header" {
				hay = flattenHeaders(headers)
			}
			hit = anyContains(hay, m.Values)
		case "regex":
			hay := body
			if m.Part == "header" {
				hay = flattenHeaders(headers)
			}
			hit = anyRegex(hay, m.Values)
		case "regex-all":
			hay := body
			if m.Part == "header" {
				hay = flattenHeaders(headers)
			}
			hit = allRegex(hay, m.Values)
		case "contains-any":
			hay := body
			if m.Part == "header" {
				hay = flattenHeaders(headers)
			}
			hit = anyContains(hay, m.Values)
		case "word-all":
			hay := body
			if m.Part == "header" {
				hay = flattenHeaders(headers)
			}
			hit = allContains(hay, m.Values)
		case "header":
			hdr := flattenHeaders(headers)
			hit = anyContains(hdr, m.Values) || anyRegex(hdr, m.Values)
		case "dsl":
			hit = evalDSLLite(status, headers, body, byteLen, m.Values)
		case "body_hash", "json_field", "status_range", "header_contains":
			hdrMap := make(map[string]string, len(headers))
			for k, vals := range headers {
				if len(vals) > 0 {
					hdrMap[k] = strings.Join(vals, ", ")
				}
			}
			handled, extHit := MatchExtended(m, status, hdrMap, body)
			if handled {
				results = append(results, extHit)
				continue
			}
			hit = false
		default:
			hit = false
		}
		if m.Negative {
			hit = !hit
		}
		results = append(results, hit)
	}

	if cond == "or" {
		for _, r := range results {
			if r {
				return true, fmt.Sprintf("matched (%s) %d rule condition(s)", cond, len(matchers))
			}
		}
		return false, ""
	}

	for _, r := range results {
		if !r {
			return false, ""
		}
	}
	return true, fmt.Sprintf("matched (%s) %d rule condition(s)", cond, len(matchers))
}

func contains(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func anyContains(hay string, vals []string) bool {
	for _, w := range vals {
		if strings.Contains(hay, w) {
			return true
		}
	}
	return false
}

func anyRegex(hay string, exprs []string) bool {
	for _, expr := range exprs {
		re, err := compileRegexCached(expr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE][WARN] invalid regex %q: %v\n", expr, err)
			continue
		}
		if re.MatchString(hay) {
			return true
		}
	}
	return false
}

func flattenHeaders(h http.Header) string {
	var b strings.Builder
	for k, vals := range h {
		for _, v := range vals {
			b.WriteString(k + ": " + v + "\n")
		}
	}
	return b.String()
}

func collectProxyHeaders(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	want := []struct {
		header string
		key    string
	}{
		{"Server", "server"},
		{"X-Powered-By", "x_powered_by"},
		{"Via", "via"},
		{"CF-Ray", "cf_ray"},
		{"X-Cache", "x_cache"},
		{"X-Cache-Status", "x_cache_status"},
		{"Alt-Svc", "alt_svc"},
	}
	out := make(map[string]string)
	for _, item := range want {
		vals := h.Values(item.header)
		if len(vals) > 0 {
			joined := strings.TrimSpace(strings.Join(vals, "; "))
			if joined != "" {
				out[item.key] = joined
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

var regexCache sync.Map

func compileRegexCached(expr string) (*regexp.Regexp, error) {
	if v, ok := regexCache.Load(expr); ok {
		return v.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, err
	}
	actual, _ := regexCache.LoadOrStore(expr, re)
	return actual.(*regexp.Regexp), nil
}

func allContains(hay string, vals []string) bool {
	if len(vals) == 0 {
		return false
	}
	for _, w := range vals {
		if !strings.Contains(hay, w) {
			return false
		}
	}
	return true
}

func allRegex(hay string, exprs []string) bool {
	if len(exprs) == 0 {
		return false
	}
	for _, expr := range exprs {
		re, err := compileRegexCached(expr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[XGR-CVE][WARN] invalid regex %q: %v\n", expr, err)
			return false
		}
		if !re.MatchString(hay) {
			return false
		}
	}
	return true
}

func (r *Runner) ResetChainVars() {
	r.chainMu.Lock()
	r.chainVars = nil
	r.chainMu.Unlock()
}

func (r *Runner) storeChainVars(host string, extracted map[string]string) {
	if host == "" || len(extracted) == 0 {
		return
	}
	r.chainMu.Lock()
	if r.chainVars == nil {
		r.chainVars = make(map[string]map[string]string)
	}
	if r.chainVars[host] == nil {
		r.chainVars[host] = make(map[string]string)
	}
	for k, v := range extracted {
		if strings.TrimSpace(k) != "" {
			r.chainVars[host][k] = v
		}
	}
	r.chainMu.Unlock()
}

type dslTokKind int

const (
	dslTokEOF dslTokKind = iota
	dslTokLParen
	dslTokRParen
	dslTokNot
	dslTokAnd
	dslTokOr
	dslTokExpr
)

type dslToken struct {
	kind dslTokKind
	val  string
}

func tokenizeDSL(input string) []dslToken {
	var toks []dslToken
	var buf strings.Builder
	var quote byte
	inFunc := 0

	flush := func() {
		s := strings.TrimSpace(buf.String())
		buf.Reset()
		if s != "" {
			toks = append(toks, dslToken{kind: dslTokExpr, val: s})
		}
	}

	for i := 0; i < len(input); i++ {
		c := input[i]
		if quote != 0 {
			buf.WriteByte(c)
			if c == quote && (i == 0 || input[i-1] != '\\') {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			buf.WriteByte(c)
			continue
		}
		if c == '(' && buf.Len() > 0 && isIdentStart(buf.String()) {
			inFunc++
			buf.WriteByte(c)
			continue
		}
		if inFunc > 0 {
			buf.WriteByte(c)
			if c == '(' {
				inFunc++
			} else if c == ')' {
				inFunc--
			}
			continue
		}
		if c == '(' {
			flush()
			toks = append(toks, dslToken{kind: dslTokLParen})
			continue
		}
		if c == ')' {
			flush()
			toks = append(toks, dslToken{kind: dslTokRParen})
			continue
		}
		if c == '!' && (i+1 >= len(input) || input[i+1] != '=') {
			flush()
			toks = append(toks, dslToken{kind: dslTokNot})
			continue
		}
		if i+1 < len(input) && input[i] == '&' && input[i+1] == '&' {
			flush()
			toks = append(toks, dslToken{kind: dslTokAnd})
			i++
			continue
		}
		if i+1 < len(input) && input[i] == '|' && input[i+1] == '|' {
			flush()
			toks = append(toks, dslToken{kind: dslTokOr})
			i++
			continue
		}
		buf.WriteByte(c)
	}
	flush()
	toks = append(toks, dslToken{kind: dslTokEOF})
	return toks
}

func isIdentStart(s string) bool {
	s = strings.TrimSpace(s)
	return strings.HasPrefix(s, "contains")
}

type dslParser struct {
	toks []dslToken
	pos  int
	ctx  dslEvalCtx
}

type dslEvalCtx struct {
	status  int
	hdr     string
	body    string
	byteLen int
}

func (p *dslParser) peek() dslToken {
	if p.pos >= len(p.toks) {
		return dslToken{kind: dslTokEOF}
	}
	return p.toks[p.pos]
}

func (p *dslParser) next() dslToken {
	t := p.peek()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return t
}

func (p *dslParser) parseOr() bool {
	v := p.parseAnd()
	for p.peek().kind == dslTokOr {
		p.next()
		r := p.parseAnd()
		v = v || r
	}
	return v
}

func (p *dslParser) parseAnd() bool {
	v := p.parseUnary()
	for p.peek().kind == dslTokAnd {
		p.next()
		r := p.parseUnary()
		v = v && r
	}
	return v
}

func (p *dslParser) parseUnary() bool {
	if p.peek().kind == dslTokNot {
		p.next()
		return !p.parseUnary()
	}
	if p.peek().kind == dslTokLParen {
		p.next()
		v := p.parseOr()
		if p.peek().kind == dslTokRParen {
			p.next()
		}
		return v
	}
	t := p.next()
	if t.kind != dslTokExpr {
		return false
	}
	return evalDSLAtom(p.ctx, t.val)
}

func evalDSLAtom(ctx dslEvalCtx, e string) bool {
	e = strings.TrimSpace(e)
	switch {
	case strings.HasPrefix(e, "status=="):
		want := strings.TrimSpace(strings.TrimPrefix(e, "status=="))
		return fmt.Sprintf("%d", ctx.status) == want
	case strings.HasPrefix(e, "len>") || strings.HasPrefix(e, "content_length>"):
		rawNum := e
		if strings.HasPrefix(e, "content_length>") {
			rawNum = strings.TrimPrefix(e, "content_length>")
		} else {
			rawNum = strings.TrimPrefix(e, "len>")
		}
		var n int
		if _, err := fmt.Sscanf(strings.TrimSpace(rawNum), "%d", &n); err != nil {
			return false
		}
		return ctx.byteLen > n
	case strings.HasPrefix(e, "contains(body,") && strings.HasSuffix(e, ")"):
		q := strings.Trim(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(e, "contains(body,"), ")")), `"'`)
		return strings.Contains(ctx.body, q)
	case strings.HasPrefix(e, "contains(header,") && strings.HasSuffix(e, ")"):
		q := strings.Trim(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(e, "contains(header,"), ")")), `"'`)
		return strings.Contains(strings.ToLower(ctx.hdr), strings.ToLower(q))
	default:
		return false
	}
}

func evalDSLLite(status int, headers http.Header, body string, byteLen int, exprs []string) bool {
	if len(exprs) == 0 {
		return false
	}
	ctx := dslEvalCtx{
		status:  status,
		hdr:     flattenHeaders(headers),
		body:    body,
		byteLen: byteLen,
	}
	for _, expr := range exprs {
		e := strings.TrimSpace(expr)
		if e == "" {
			continue
		}
		p := &dslParser{toks: tokenizeDSL(e), ctx: ctx}
		if !p.parseOr() {
			return false
		}
	}
	return true
}
