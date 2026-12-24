package report

import (
	"testing"

	"github.com/XGR-LAB/xgr-cve/internal/model"
)

func TestBuildRemediationGuideWithOverride(t *testing.T) {
	it := NormalizedFinding{
		TemplateID: "XGR-CUSTOM-001",
		URL:        "https://example.local/debug",
		Severity:   "medium",
	}

	fallback := buildRemediationGuideWithOverride(it, nil)
	if fallback.Label == "" {
		t.Fatalf("expected fallback label")
	}

	ov := &model.Remediation{
		Label:        "Custom Debug Surface",
		Summary:      "Endpoint debug aktif di staging.",
		Steps:        []string{"Matikan debug mode.", "Batasi IP internal."},
		ConfigLang:   "nginx",
		ConfigSample: "location /debug { deny all; }",
	}
	got := buildRemediationGuideWithOverride(it, ov)
	if got.Label != "Custom Debug Surface" {
		t.Fatalf("expected overridden label, got %q", got.Label)
	}
	if len(got.Steps) != 2 || got.Steps[0] != "Matikan debug mode." {
		t.Fatalf("unexpected steps: %+v", got.Steps)
	}
	if got.ConfigSample != "location /debug { deny all; }" {
		t.Fatalf("unexpected config sample: %q", got.ConfigSample)
	}
}
