package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/XGR-LAB/xgr-cve/internal/guard"
	"github.com/XGR-LAB/xgr-cve/internal/model"
)

func TestDSLLitePrecedenceAndParens(t *testing.T) {
	hdr := http.Header{}
	hdr.Set("Server", "nginx")
	body := "token=abc&&ok"

	ok, _ := matchAll(200, hdr, body, "and", []model.Matcher{{
		Type:   "dsl",
		Values: []string{`(status==404 || (status==200 && contains(body, "token=abc&&ok"))) && !contains(header, "apache")`},
	}}, len(body))
	if !ok {
		t.Fatalf("expected DSL with parens and embedded && to match")
	}
}

func TestCrossTemplateChainVars(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			w.Header().Set("X-Session-Tok", "tok-999")
			_, _ = w.Write([]byte("issued"))
		case "/check":
			if r.URL.Query().Get("t") == "tok-999" {
				_, _ = w.Write([]byte("CHAIN_OK"))
				return
			}
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	pol := guard.Policy{AllowUnrestricted: true}
	r := NewRunner(3*time.Second, 1, pol, nil, 0)

	t1 := model.Template{
		ID:       "CHAIN-1",
		Severity: "info",
		Requests: []model.Req{{
			Method: http.MethodGet,
			Path:   "/token",
			Extractors: []model.Extractor{{
				Name:  "tok",
				Part:  "header",
				Regex: `X-Session-Tok:\s*(\S+)`,
				Group: 1,
			}},
			Matchers: []model.Matcher{{Type: "status", Values: []string{"200"}}},
		}},
	}
	t2 := model.Template{
		ID:       "CHAIN-2",
		Severity: "medium",
		Requests: []model.Req{{
			Method:   http.MethodGet,
			Path:     "/check?t={{tok}}",
			Matchers: []model.Matcher{{Type: "word", Values: []string{"CHAIN_OK"}}},
		}},
	}

	got := r.Scan(context.Background(), []string{srv.URL}, []model.Template{t1, t2})
	if len(got) != 2 {
		t.Fatalf("expected both templates to match via cross-template chain var, got %+v", got)
	}
}
