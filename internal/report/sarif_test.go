package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteSARIF(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "report.sarif")
	items := []NormalizedFinding{{
		TemplateID: "XGR-TEST-001",
		Severity:   "high",
		URL:        "https://example.test/secret",
		Evidence:   "matched",
	}}
	if err := WriteSARIF(out, items); err != nil {
		t.Fatalf("WriteSARIF error: %v", err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("ReadFile error: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", parsed["version"])
	}
}
