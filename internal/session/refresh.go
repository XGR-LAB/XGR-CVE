package session

import (
	"context"
	"sync"
)

// HeaderRefresher supplies updated auth headers on demand (e.g. after 401/403).
type HeaderRefresher func(ctx context.Context) (map[string]string, error)

type RotatingAuth struct {
	mu        sync.RWMutex
	headers   map[string]string
	refreshFn HeaderRefresher
}

func NewRotatingAuth(initial map[string]string, fn HeaderRefresher) *RotatingAuth {
	cp := make(map[string]string, len(initial))
	for k, v := range initial {
		cp[k] = v
	}
	return &RotatingAuth{headers: cp, refreshFn: fn}
}

func (r *RotatingAuth) Snapshot() map[string]string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]string, len(r.headers))
	for k, v := range r.headers {
		out[k] = v
	}
	return out
}

func (r *RotatingAuth) Refresh(ctx context.Context) error {
	if r.refreshFn == nil {
		return nil
	}
	next, err := r.refreshFn(ctx)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, v := range next {
		r.headers[k] = v
	}
	return nil
}
