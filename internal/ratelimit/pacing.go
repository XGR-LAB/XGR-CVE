package ratelimit

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"time"
)

type PacingConfig struct {
	BaseDelay time.Duration
	MaxJitter time.Duration
}

// RandomJitter returns a uniform random duration in [0, maxJitter].
func RandomJitter(maxJitter time.Duration) time.Duration {
	if maxJitter <= 0 {
		return 0
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return maxJitter / 2
	}
	v := binary.LittleEndian.Uint64(b[:])
	return time.Duration(v % uint64(maxJitter+1))
}

// WaitPaced sleeps for BaseDelay plus a random jitter, respecting ctx cancellation.
func WaitPaced(ctx context.Context, cfg PacingConfig) error {
	delay := cfg.BaseDelay
	if delay < 0 {
		delay = 0
	}
	delay += RandomJitter(cfg.MaxJitter)
	if delay == 0 {
		return ctx.Err()
	}

	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
