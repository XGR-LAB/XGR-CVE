package oast

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNoopProviderTokenAndURL(t *testing.T) {
	p := &NoopProvider{BaseDomain: "oast.example.local"}
	tok, err := p.NewToken("ssrf")
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	if !strings.HasPrefix(tok, "ssrf-") {
		t.Fatalf("unexpected token %q", tok)
	}
	u := p.CallbackURL(tok)
	if !strings.HasSuffix(u, "/"+tok) {
		t.Fatalf("unexpected url %q", u)
	}
	hits, err := p.Poll(context.Background(), tok)
	if err != nil || len(hits) != 0 {
		t.Fatalf("expected empty noop poll, got %v, %v", hits, err)
	}
}

func TestWebhookProviderPoll(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := r.URL.Query().Get("token")
		_ = json.NewEncoder(w).Encode([]Hit{{
			Token:    tok,
			Protocol: "http",
			SeenAt:   time.Now().UTC(),
		}})
	}))
	defer srv.Close()

	wp := &WebhookProvider{PollURL: srv.URL, BaseURL: "https://oast.example.local"}
	hits, err := wp.Poll(context.Background(), "tok-123")
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(hits) != 1 || hits[0].Token != "tok-123" {
		t.Fatalf("unexpected hits: %+v", hits)
	}
}
