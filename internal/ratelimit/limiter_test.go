package ratelimit

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestControllerWaitAndBackoff(t *testing.T) {
	ctrl := NewController(50, 2*time.Second)
	ctx := context.Background()

	start := time.Now()
	if err := ctrl.Wait(ctx, "example.com"); err != nil {
		t.Fatalf("wait failed: %v", err)
	}
	if err := ctrl.Wait(ctx, "example.com"); err != nil {
		t.Fatalf("second wait failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 15*time.Millisecond {
		t.Fatalf("expected rate limiting delay, got %v", elapsed)
	}

	resp := &http.Response{
		StatusCode: http.StatusTooManyRequests,
		Header:     http.Header{"Retry-After": []string{"1"}},
	}
	ctrl.OnResponse("example.com", resp)

	ctrl.mu.Lock()
	st := ctrl.hosts["example.com"]
	backoff := st.backoff
	ctrl.mu.Unlock()

	if backoff < time.Second {
		t.Fatalf("expected backoff >= 1s after 429, got %v", backoff)
	}
}
