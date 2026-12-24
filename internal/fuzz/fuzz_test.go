package fuzz

import "testing"

func TestBoundDedupAndCap(t *testing.T) {
	in := []string{" a ", "a", "", "b", "c", "d"}
	got := Bound(in, Config{MaxPayloads: 2})
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("unexpected bounded result: %+v", got)
	}
}

func TestSafeMarkersNonEmpty(t *testing.T) {
	markers := SafeMarkers()
	if len(markers) == 0 {
		t.Fatal("expected non-empty safe markers")
	}
}
