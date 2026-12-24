package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XGR-LAB/xgr-cve/internal/guard"
	"github.com/XGR-LAB/xgr-cve/internal/model"
)

func TestCollectProxyHeaders(t *testing.T) {
	h := http.Header{}
	h.Add("Server", "LiteSpeed")
	h.Add("X-Powered-By", "PHP/8.4.28")
	h.Add("Alt-Svc", `h3=":443"; ma=2592000`)

	got := collectProxyHeaders(h)
	if got["server"] != "LiteSpeed" {
		t.Fatalf("expected server LiteSpeed, got %q", got["server"])
	}
	if got["x_powered_by"] != "PHP/8.4.28" {
		t.Fatalf("expected x_powered_by PHP/8.4.28, got %q", got["x_powered_by"])
	}
	if got["alt_svc"] == "" {
		t.Fatalf("expected alt_svc to be collected")
	}
}

func TestCheckRedirectBlocksCrossHostOutsideAllowlist(t *testing.T) {
	var externalHits atomic.Int32
	extSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		externalHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("EXTERNAL_LEAK"))
	}))
	defer extSrv.Close()

	var mainSrv *httptest.Server
	mainSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/go" {
			u, _ := url.Parse(extSrv.URL)
			// Paksa hostname berbeda dari allowlist (localhost vs 127.0.0.1) tanpa akses internet.
			redirectTarget := "http://localhost:" + u.Port() + "/leak"
			http.Redirect(w, r, redirectTarget, http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}))
	defer mainSrv.Close()

	pol := guard.Policy{
		SafeOnly:  true,
		Allowlist: []string{"127.0.0.1"},
	}
	r := NewRunner(3*time.Second, 1, pol, nil, 0)
	tpl := model.Template{
		ID:         "XGR-REDIR-001",
		Name:       "Redirect guard test",
		Severity:   "info",
		Confidence: "low",
		Mode:       "safe_check",
		Requests: []model.Req{{
			Method:   "GET",
			Path:     "/go",
			Matchers: []model.Matcher{{Type: "word", Values: []string{"EXTERNAL_LEAK"}}},
		}},
	}

	findings := r.Scan(context.Background(), []string{mainSrv.URL}, []model.Template{tpl})
	if len(findings) != 0 {
		t.Fatalf("expected cross-host redirect to be blocked, got %+v", findings)
	}
	if externalHits.Load() != 0 {
		t.Fatalf("expected external server not to be hit, got %d hits", externalHits.Load())
	}
}
