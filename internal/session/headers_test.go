package session

import "testing"

func TestParseHeaderList(t *testing.T) {
	got := ParseHeaderList("Authorization: Bearer tok123; X-Role: auditor:read")
	if got["Authorization"] != "Bearer tok123" {
		t.Fatalf("unexpected Authorization: %q", got["Authorization"])
	}
	if got["X-Role"] != "auditor:read" {
		t.Fatalf("unexpected X-Role: %q", got["X-Role"])
	}
}
