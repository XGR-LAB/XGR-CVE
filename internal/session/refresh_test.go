package session

import (
	"context"
	"testing"
)

func TestRotatingAuth(t *testing.T) {
	ra := NewRotatingAuth(map[string]string{"Authorization": "Bearer old"}, func(ctx context.Context) (map[string]string, error) {
		return map[string]string{"Authorization": "Bearer new"}, nil
	})
	if err := ra.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh error: %v", err)
	}
	if got := ra.Snapshot()["Authorization"]; got != "Bearer new" {
		t.Fatalf("expected refreshed token, got %q", got)
	}
}
