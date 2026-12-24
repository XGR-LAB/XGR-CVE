package ratelimit

import (
	"context"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"
)

type hostState struct {
	nextAllowed time.Time
	backoff     time.Duration
}

type Controller struct {
	mu          sync.Mutex
	hosts       map[string]*hostState
	minInterval time.Duration
	maxBackoff  time.Duration
}

func NewController(rps float64, maxBackoff time.Duration) *Controller {
	var interval time.Duration
	if rps > 0 {
		interval = time.Duration(float64(time.Second) / rps)
	}
	if maxBackoff <= 0 {
		maxBackoff = 30 * time.Second
	}
	return &Controller{
		hosts:       make(map[string]*hostState),
		minInterval: interval,
		maxBackoff:  maxBackoff,
	}
}

func (c *Controller) Wait(ctx context.Context, host string) error {
	if c == nil || host == "" {
		return nil
	}

	c.mu.Lock()
	st, ok := c.hosts[host]
	if !ok {
		st = &hostState{}
		c.hosts[host] = st
	}
	now := time.Now()
	waitUntil := st.nextAllowed
	if now.After(waitUntil) {
		waitUntil = now
	}
	if c.minInterval > 0 {
		st.nextAllowed = waitUntil.Add(c.minInterval)
	}
	c.mu.Unlock()

	delay := time.Until(waitUntil)
	if delay <= 0 {
		return nil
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

func (c *Controller) OnResponse(host string, resp *http.Response) {
	if c == nil || host == "" || resp == nil {
		return
	}

	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable {
		c.mu.Lock()
		if st, ok := c.hosts[host]; ok && st.backoff > 0 {
			st.backoff /= 2
			if st.backoff < 250*time.Millisecond {
				st.backoff = 0
			}
		}
		c.mu.Unlock()
		return
	}

	delay := parseRetryAfter(resp.Header.Get("Retry-After"))

	c.mu.Lock()
	st, ok := c.hosts[host]
	if !ok {
		st = &hostState{}
		c.hosts[host] = st
	}
	if st.backoff == 0 {
		st.backoff = time.Second
	} else {
		next := time.Duration(float64(st.backoff) * math.Pow(2, 1))
		if next > c.maxBackoff {
			next = c.maxBackoff
		}
		st.backoff = next
	}
	if delay > st.backoff {
		st.backoff = delay
	}
	if st.backoff > c.maxBackoff {
		st.backoff = c.maxBackoff
	}
	candidate := time.Now().Add(st.backoff)
	if candidate.After(st.nextAllowed) {
		st.nextAllowed = candidate
	}
	c.mu.Unlock()
}

func parseRetryAfter(val string) time.Duration {
	if val == "" {
		return 0
	}
	if secs, err := strconv.Atoi(val); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(val); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}
