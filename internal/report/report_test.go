package report

import (
	"os"
	"strings"
	"testing"

	"github.com/XGR-LAB/xgr-cve/internal/model"
)

func TestRedactAndNormalize(t *testing.T) {
	raw := []model.Finding{
		{
			TemplateID: "SEC-1",
			Severity:   "medium",
			Target:     "https://example.com",
			URL:        "https://example.com/debug",
			StatusCode: 200,
			Evidence:   "Authorization: Bearer supersecret123 token=xyz",
			Extracted:  map[string]string{"session_token": "secretval", "server": "nginx"},
		},
	}
	norm := Normalize(raw)
	if len(norm) != 1 {
		t.Fatalf("expected 1 normalized finding, got %d", len(norm))
	}
	if strings.Contains(norm[0].Evidence, "supersecret123") {
		t.Fatalf("expected bearer token redacted, got %s", norm[0].Evidence)
	}
	if norm[0].Extracted["session_token"] != "[REDACTED]" {
		t.Fatalf("expected session_token redacted, got %s", norm[0].Extracted["session_token"])
	}
	if len(norm[0].EvidenceHash) != 64 {
		t.Fatalf("expected 64-char sha256 hash, got %d", len(norm[0].EvidenceHash))
	}
}

func TestProxySignalsAndConfidenceFallback(t *testing.T) {
	raw := []model.Finding{
		{
			TemplateID: "XGR-1",
			Severity:   "high",
			Target:     "https://example.com",
			URL:        "https://example.com",
			StatusCode: 200,
			Evidence:   "matched",
			ProxySignals: map[string]string{
				"Server": "LiteSpeed",
				"CF-Ray": "token=secret123",
			},
			Extracted: map[string]string{
				"X-Powered-By": "PHP/8.4.28",
				"Server":       "Nginx",
			},
		},
		{
			TemplateID: "XGR-2",
			Severity:   "info",
			Target:     "https://example.com",
			URL:        "https://example.com/info",
			StatusCode: 200,
			Evidence:   "ok",
		},
	}

	norm := Normalize(raw)
	if len(norm) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(norm))
	}

	var f1, f2 NormalizedFinding
	for _, it := range norm {
		switch it.TemplateID {
		case "XGR-1":
			f1 = it
		case "XGR-2":
			f2 = it
		}
	}

	if f1.Confidence != "medium" {
		t.Fatalf("expected fallback confidence medium for high severity, got %q", f1.Confidence)
	}
	if f1.ProxySignals["server"] != "LiteSpeed" {
		t.Fatalf("expected direct proxy signal to take precedence, got %q", f1.ProxySignals["server"])
	}
	if f1.ProxySignals["x_powered_by"] != "PHP/8.4.28" {
		t.Fatalf("expected extracted x_powered_by, got %q", f1.ProxySignals["x_powered_by"])
	}
	if strings.Contains(f1.ProxySignals["cf_ray"], "secret123") {
		t.Fatalf("expected sensitive proxy signal redacted, got %q", f1.ProxySignals["cf_ray"])
	}
	if f2.Confidence != "baseline" {
		t.Fatalf("expected fallback confidence baseline for info severity, got %q", f2.Confidence)
	}
}

func TestWriteMarkdown_NoGenericFallbackBlock(t *testing.T) {
	items := []NormalizedFinding{
		{
			TemplateID: "XGR-EX-002",
			Severity:   "info",
			Target:     "https://example.test",
			URL:        "https://example.test/",
			StatusCode: 200,
			Evidence:   "matched",
		},
		{
			TemplateID: "XGR-CHAIN-API-001",
			Severity:   "medium",
			Target:     "https://example.test",
			URL:        "https://example.test/graphql",
			StatusCode: 200,
			Evidence:   "matched",
		},
	}

	dir := t.TempDir()
	mdPath := dir + "/report.md"
	if err := WriteMarkdown(mdPath, items); err != nil {
		t.Fatalf("WriteMarkdown: %v", err)
	}
	raw, err := os.ReadFile(mdPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	content := string(raw)
	if strings.Contains(content, "Review authorization, ACL, and response headers") {
		t.Fatalf("unexpected generic fallback snippet in report.md")
	}
	if !strings.Contains(content, "API Schema / Introspection Exposure") {
		t.Fatalf("expected API-specific remediation label in report.md")
	}
}
