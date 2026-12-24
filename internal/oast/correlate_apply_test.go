package oast

import "testing"

func TestApplyCorrelation_ConfirmAndEscalate(t *testing.T) {
	items := []FindingMeta{{
		TemplateID: "XGR-BLIND-01",
		URL:        "https://app.test/hook?x=tok-abc",
		Evidence:   "sent tok-abc",
		Severity:   "medium",
	}}
	vr := VerificationResult{
		Token:   "tok-abc",
		Status:  "CONFIRMED",
		Matches: []Interaction{{Token: "tok-abc", Protocol: "http"}},
	}

	got := ApplyCorrelation(items, vr, true)
	if got[0].OASTStatus != "CONFIRMED" || got[0].OASTHits != 1 {
		t.Fatalf("unexpected OAST metadata: %+v", got[0])
	}
	if got[0].Severity != "high" {
		t.Fatalf("expected escalated severity high, got %q", got[0].Severity)
	}
}
