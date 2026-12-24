package diff

import "testing"

func TestCompareNoiseNormalization(t *testing.T) {
	base := MakeSnapshot("baseline", "https://example.com", 200, `{"ts":"2026-12-22T00:00:00Z","ok":true}`)
	probe := MakeSnapshot("probe", "https://example.com", 200, `{"ts":"2026-12-22T13:30:00Z","ok":true}`)

	res := Compare(base, probe)
	if res.StatusChanged || res.BodyChanged {
		t.Fatalf("expected identical after noise normalization, got %+v", res)
	}

	drift := MakeSnapshot("probe", "https://example.com", 403, `{"error":"forbidden"}`)
	res2 := Compare(base, drift)
	if !res2.StatusChanged || !res2.BodyChanged {
		t.Fatalf("expected status & body drift, got %+v", res2)
	}
}
