package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/XGR-LAB/xgr-cve/internal/model"
)

func TestNormalizeAndWriteJSONMarkdownE2E(t *testing.T) {
	raw := []model.Finding{
		{
			TemplateID: "XGR-LARAVEL-003",
			Severity:   "high",
			Confidence: "high",
			Target:     "https://example.test",
			URL:        "https://example.test/storage/logs/laravel.log",
			StatusCode: 200,
			Evidence:   "step=1 | matched (and) 3 rule condition(s)",
			ProxySignals: map[string]string{
				"server": "LiteSpeed",
			},
		},
	}

	norm := Normalize(raw)
	if len(norm) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(norm))
	}
	if norm[0].Confidence != "high" {
		t.Fatalf("expected confidence high, got %q", norm[0].Confidence)
	}
	if norm[0].ProxySignals["server"] != "LiteSpeed" {
		t.Fatalf("expected server LiteSpeed, got %q", norm[0].ProxySignals["server"])
	}

	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "report.json")
	mdPath := filepath.Join(dir, "report.md")

	if err := WriteJSONWithSummary(jsonPath, norm); err != nil {
		t.Fatalf("WriteJSONWithSummary: %v", err)
	}
	if err := WriteMarkdown(mdPath, norm); err != nil {
		t.Fatalf("WriteMarkdown: %v", err)
	}

	jsonBytes, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("read json: %v", err)
	}
	for _, want := range []string{`"confidence": "high"`, `"proxy_signals"`, `"LiteSpeed"`, `"evidence_hash"`} {
		if !strings.Contains(string(jsonBytes), want) {
			t.Fatalf("expected JSON to contain %s", want)
		}
	}

	mdBytes, err := os.ReadFile(mdPath)
	if err != nil {
		t.Fatalf("read md: %v", err)
	}
	if !strings.Contains(string(mdBytes), "Proxy / CDN Signals") {
		t.Fatalf("expected Markdown to contain Proxy / CDN Signals section")
	}
}
