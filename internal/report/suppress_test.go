package report

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSuppressionListAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	path := filepath.Join(dir, "suppress.json")

	raw := `{
  "rules": [
    {
      "hash": "ABC123",
      "reason": "verified fp in staging",
      "expires_at": "2026-12-31T00:00:00Z"
    },
    {
      "hash": "EXPIRED999",
      "reason": "old rule",
      "expires_at": "2026-12-01T00:00:00Z"
    }
  ]
}`
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatalf("write suppress: %v", err)
	}

	sl, err := LoadSuppressionList(path)
	if err != nil {
		t.Fatalf("LoadSuppressionList: %v", err)
	}

	items := []NormalizedFinding{
		{TemplateID: "T1", EvidenceHash: "abc123"},
		{TemplateID: "T2", EvidenceHash: "expired999"},
		{TemplateID: "T3", EvidenceHash: "keepme"},
	}

	kept, count := ApplySuppressions(items, sl, now)
	if count != 1 {
		t.Fatalf("expected 1 suppressed, got %d", count)
	}
	if len(kept) != 2 || kept[0].TemplateID != "T2" || kept[1].TemplateID != "T3" {
		t.Fatalf("unexpected kept items: %+v", kept)
	}
}
