package oast

import "testing"

func TestMatchTokenInEvidence(t *testing.T) {
	if !MatchTokenInEvidence("callback xgr-cve-9988", "https://target.test/ping", "xgr-cve-9988") {
		t.Fatal("expected token match in evidence")
	}
	if MatchTokenInEvidence("clean", "https://target.test/ping", "xgr-cve-9988") {
		t.Fatal("expected no match")
	}
}
