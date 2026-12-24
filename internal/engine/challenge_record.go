package engine

import (
	"context"
	"sync/atomic"
	"time"
)

type ChallengeRecord struct {
	TemplateID string    `json:"template_id"`
	Target     string    `json:"target"`
	URL        string    `json:"url"`
	StatusCode int       `json:"status_code"`
	Kind       string    `json:"kind"`
	Reasons    []string  `json:"reasons,omitempty"`
	Timestamp  time.Time `json:"timestamp"`
}

func (r *Runner) RecordChallenge(rec ChallengeRecord) {
	if r == nil {
		return
	}
	if rec.Timestamp.IsZero() {
		rec.Timestamp = time.Now().UTC()
	}
	r.challengeMu.Lock()
	r.challenges = append(r.challenges, rec)
	count := len(r.challenges)
	cooldown := r.ChallengeCooldown
	r.challengeMu.Unlock()

	atomic.StoreInt64(&r.challengeCount, int64(count))
	if cooldown > 0 {
		mult := count
		if mult > 4 {
			mult = 4
		}
		delay := time.Duration(mult) * cooldown
		maxDelay := 250 * time.Millisecond
		if delay > maxDelay {
			delay = maxDelay
		}
		nextUntil := time.Now().Add(delay).UnixNano()
		for {
			cur := atomic.LoadInt64(&r.challengeUntilNano)
			if nextUntil <= cur || atomic.CompareAndSwapInt64(&r.challengeUntilNano, cur, nextUntil) {
				break
			}
		}
	}
}

func (r *Runner) WaitChallengeCooldown(ctx context.Context) error {
	if r == nil || r.ChallengeCooldown <= 0 {
		return nil
	}
	untilNano := atomic.LoadInt64(&r.challengeUntilNano)
	if untilNano <= 0 {
		return nil
	}
	rem := time.Until(time.Unix(0, untilNano))
	if rem <= 0 {
		return nil
	}
	timer := time.NewTimer(rem)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (r *Runner) DrainChallenges() []ChallengeRecord {
	if r == nil {
		return nil
	}
	r.challengeMu.Lock()
	out := make([]ChallengeRecord, len(r.challenges))
	copy(out, r.challenges)
	r.challenges = nil
	r.challengeMu.Unlock()
	return out
}
