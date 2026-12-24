package diff

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompareLocalJSONIgnoresTimestamp(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.json")
	probe := filepath.Join(dir, "probe.json")

	baseJSON := `[{"timestamp":"2026-12-22T09:00:00Z","template_id":"XGR-EX-001","severity":"info","url":"https://example.test/","status_code":200,"evidence_hash":"abc123"}]`
	probeJSON := `[{"timestamp":"2026-12-22T14:00:00Z","template_id":"XGR-EX-001","severity":"info","url":"https://example.test/","status_code":200,"evidence_hash":"abc123"}]`

	if err := os.WriteFile(base, []byte(baseJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(probe, []byte(probeJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := CompareLocalJSON(base, probe)
	if err != nil {
		t.Fatalf("CompareLocalJSON failed: %v", err)
	}
	if res.Unchanged != 1 || len(res.Added) != 0 || len(res.Removed) != 0 || len(res.Changed) != 0 {
		t.Fatalf("unexpected diff result: %+v", res)
	}
	md := FormatLocalDiffMarkdown(res, base, probe)
	if !strings.Contains(md, "Unchanged:** **1**") {
		t.Fatalf("unexpected markdown: %s", md)
	}
}
