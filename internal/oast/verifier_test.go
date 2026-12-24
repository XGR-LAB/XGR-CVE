package oast

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPollWebhookToken_Confirmed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := r.URL.Query().Get("token")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"token":"` + tok + `","protocol":"http","source_ip":"198.51.100.10"}]`))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	got := PollWebhookToken(ctx, srv.Client(), srv.URL, "xgr-tok-1")
	if got.Status != "CONFIRMED" || len(got.Matches) != 1 {
		t.Fatalf("expected CONFIRMED with 1 match, got %+v", got)
	}
}

func TestPollWebhookToken_Unverified(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	got := PollWebhookToken(ctx, srv.Client(), srv.URL, "xgr-tok-2")
	if got.Status != "UNVERIFIED" {
		t.Fatalf("expected UNVERIFIED, got %+v", got)
	}
}
