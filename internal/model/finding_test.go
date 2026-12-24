package model

import "testing"

func TestFindingAndTemplateZeroValues(t *testing.T) {
	var tpl Template
	if tpl.ID != "" || len(tpl.Requests) != 0 {
		t.Fatalf("unexpected non-zero template defaults")
	}

	f := Finding{
		TemplateID: "XGR-TEST-001",
		Severity:   "medium",
		ProxySignals: map[string]string{
			"server": "LiteSpeed",
		},
	}
	if f.ProxySignals["server"] != "LiteSpeed" {
		t.Fatalf("expected proxy signal server=LiteSpeed")
	}
}
