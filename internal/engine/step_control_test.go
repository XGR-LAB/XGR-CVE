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

func TestStepNoRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hop" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("FINAL_OK"))
	}))
	defer srv.Close()

	pol := guard.Policy{AllowUnrestricted: true}
	r := NewRunner(3*time.Second, 1, pol, nil, 0)

	tplNoRedir := model.Template{
		ID:       "T-NOREDIR",
		Severity: "info",
		Requests: []model.Req{{
			Method:     http.MethodGet,
			Path:       "/hop",
			NoRedirect: true,
			Matchers:   []model.Matcher{{Type: "status", Values: []string{"302"}}},
		}},
	}
	got := r.Scan(context.Background(), []string{srv.URL}, []model.Template{tplNoRedir})
	if len(got) != 1 || got[0].StatusCode != 302 {
		t.Fatalf("expected 302 with NoRedirect=true, got %+v", got)
	}
}
