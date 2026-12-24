package report

import (
	"strings"
	"testing"
)

func TestBuildTriageSummary_WithChallenges(t *testing.T) {
	sum := BuildTriageSummary(5, []ChallengeRecord{
		{
			URL:     "https://example.test/composer.lock",
			Kind:    "nginx_edge_js_challenge",
			Reasons: []string{"body_one_moment_please", "csp_strict_nonce_challenge"},
		},
	})

	if sum.Status != "INCONCLUSIVE_CHALLENGED" {
		t.Fatalf("expected INCONCLUSIVE_CHALLENGED, got %s", sum.Status)
	}
	if sum.ChallengedTargets != 1 {
		t.Fatalf("expected 1 challenged target, got %d", sum.ChallengedTargets)
	}

	md := RenderChallengeSectionMarkdown(sum)
	if !strings.Contains(md, "INCONCLUSIVE_CHALLENGED") || !strings.Contains(md, "composer.lock") {
		t.Fatalf("unexpected markdown output:\n%s", md)
	}
}

func TestBuildTriageSummary_Clean(t *testing.T) {
	sum := BuildTriageSummary(2, nil)
	if sum.Status != "COMPLETE" {
		t.Fatalf("expected COMPLETE, got %s", sum.Status)
	}
	if RenderChallengeSectionMarkdown(sum) != "" {
		t.Fatalf("expected empty section when no challenges exist")
	}
}
