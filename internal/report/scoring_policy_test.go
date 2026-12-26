package report

import "testing"

func TestEvaluateScoringPolicy_PassiveHighCappedToLow(t *testing.T) {
	d := EvaluateScoringPolicy(PolicyInput{
		Mode:           "safe_check",
		RawSeverity:    "high",
		BaseConfidence: 0.50,
	})
	if d.EffectiveSeverity != "low" {
		t.Fatalf("expected low, got %s (%s)", d.EffectiveSeverity, d.Reason)
	}
	if d.Verified {
		t.Fatalf("expected Verified=false for passive check")
	}
}

func TestEvaluateScoringPolicy_ChallengeNeverVerified(t *testing.T) {
	d := EvaluateScoringPolicy(PolicyInput{
		Mode:            "verified",
		RawSeverity:     "high",
		ChallengeStatus: "INCONCLUSIVE_CHALLENGED",
		OASTConfirmed:   true,
		BaseConfidence:  0.80,
	})
	if d.Verified {
		t.Fatalf("expected Verified=false when challenged")
	}
	if d.EffectiveSeverity != "low" {
		t.Fatalf("expected low cap on challenge, got %s", d.EffectiveSeverity)
	}
}

func TestEvaluateScoringPolicy_OASTConfirmedEscalates(t *testing.T) {
	d := EvaluateScoringPolicy(PolicyInput{
		Mode:           "verified",
		RawSeverity:    "medium",
		OASTConfirmed:  true,
		BaseConfidence: 0.80,
	})
	if !d.Verified {
		t.Fatalf("expected Verified=true")
	}
	if d.EffectiveSeverity != "high" {
		t.Fatalf("expected high, got %s", d.EffectiveSeverity)
	}
}
