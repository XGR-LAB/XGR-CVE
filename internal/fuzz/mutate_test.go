package fuzz

import "testing"

func TestBuildParamMutantsAndInject(t *testing.T) {
	muts := BuildParamMutants("query", "q", []string{"xgr_probe_1", "custom"}, 3)
	if len(muts) != 3 {
		t.Fatalf("expected 3 mutants, got %d", len(muts))
	}
	u, err := InjectQueryMutant("https://example.test/search?q=old", "q", muts[0].Value)
	if err != nil {
		t.Fatalf("inject error: %v", err)
	}
	if u != "https://example.test/search?q=xgr_probe_1" {
		t.Fatalf("unexpected url: %s", u)
	}
}
