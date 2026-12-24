package guard

import (
	"testing"

	"github.com/XGR-LAB/xgr-cve/internal/model"
)

func TestCheckTargetAllowlist(t *testing.T) {
	p := Policy{
		SafeOnly:  true,
		Allowlist: ParseAllowlistCSV("example.com,*.lab.local"),
	}
	if err := p.CheckTarget("https://example.com"); err != nil {
		t.Fatalf("expected exact allow to pass: %v", err)
	}
	if err := p.CheckTarget("https://api.lab.local:8443/v1"); err != nil {
		t.Fatalf("expected wildcard allow to pass: %v", err)
	}
	if err := p.CheckTarget("https://evil.org"); err == nil {
		t.Fatal("expected out-of-scope target to be blocked")
	}
}

func TestCheckTemplateSafeOnly(t *testing.T) {
	p := Policy{SafeOnly: true}
	safeTpl := model.Template{
		ID:       "T-SAFE",
		Mode:     "safe_check",
		Requests: []model.Req{{Method: "GET", Path: "/"}},
	}
	if err := p.CheckTemplate(safeTpl); err != nil {
		t.Fatalf("expected safe template to pass: %v", err)
	}

	postTpl := model.Template{
		ID:       "T-POST",
		Mode:     "safe_check",
		Requests: []model.Req{{Method: "POST", Path: "/login"}},
	}
	if err := p.CheckTemplate(postTpl); err == nil {
		t.Fatal("expected POST method to be blocked in safe-only mode")
	}

	activeTpl := model.Template{
		ID:       "T-ACT",
		Mode:     "active_check",
		Requests: []model.Req{{Method: "GET", Path: "/"}},
	}
	if err := p.CheckTemplate(activeTpl); err == nil {
		t.Fatal("expected active_check mode to be blocked in safe-only mode")
	}
}
