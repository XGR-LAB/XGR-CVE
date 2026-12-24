package ratelimit

import (
	"context"
	"testing"
	"time"
)

func TestRandomJitter_Bounds(t *testing.T) {
	maxJ := 50 * time.Millisecond
	for i := 0; i < 64; i++ {
		d := RandomJitter(maxJ)
		if d < 0 || d > maxJ {
			t.Fatalf("jitter out of bounds: %v", d)
		}
	}
	if RandomJitter(0) != 0 {
		t.Fatalf("expected 0 jitter when maxJitter is 0")
	}
}

func TestWaitPaced_ContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := WaitPaced(ctx, PacingConfig{
		BaseDelay: 200 * time.Millisecond,
		MaxJitter: 100 * time.Millisecond,
	})
	if err == nil {
		t.Fatalf("expected context cancellation error")
	}
}
