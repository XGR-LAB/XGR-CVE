package report

import "strings"

type PolicyInput struct {
	Mode              string
	RawSeverity       string
	ChallengeStatus   string
	HasNegativeMatch  bool
	HasDiffBaseline   bool
	OASTConfirmed     bool
	BaseConfidence    float64
}

type PolicyDecision struct {
	EffectiveSeverity string
	Confidence        float64
	Verified          bool
	Reason            string
}

func policySeverityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info", "informational":
		return 1
	default:
		return 0
	}
}

func rankToSeverity(r int) string {
	switch {
	case r >= 5:
		return "critical"
	case r == 4:
		return "high"
	case r == 3:
		return "medium"
	case r == 2:
		return "low"
	default:
		return "info"
	}
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// EvaluateScoringPolicy enforces severity caps and confidence adjustments
// so passive exposures or WAF challenges are not over-rated during triage.
func EvaluateScoringPolicy(in PolicyInput) PolicyDecision {
	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	challenge := strings.ToUpper(strings.TrimSpace(in.ChallengeStatus))
	rawRank := policySeverityRank(in.RawSeverity)
	if rawRank == 0 {
		rawRank = 1
	}

	conf := in.BaseConfidence
	if conf <= 0 {
		if mode == "safe_check" || mode == "version_only" {
			conf = 0.40
		} else {
			conf = 0.65
		}
	}

	reasons := []string{}
	if in.HasNegativeMatch {
		conf += 0.20
		reasons = append(reasons, "neg_match:+0.20")
	}
	if in.HasDiffBaseline {
		conf += 0.25
		reasons = append(reasons, "diff_baseline:+0.25")
	}

	isChallenged := strings.Contains(challenge, "CHALLENGED") || strings.Contains(challenge, "INCONCLUSIVE")
	if isChallenged {
		conf -= 0.40
		reasons = append(reasons, "challenge:-0.40")
	}

	effRank := rawRank
	verified := false

	if isChallenged {
		if effRank > 2 {
			effRank = 2
		}
		reasons = append(reasons, "cap:challenged<=low")
	} else if mode == "safe_check" || mode == "version_only" {
		if !in.HasDiffBaseline && effRank > 2 {
			effRank = 2
			reasons = append(reasons, "cap:passive_no_diff<=low")
		}
		if conf > 0.55 && !in.HasDiffBaseline {
			conf = 0.55
			reasons = append(reasons, "conf_cap:0.55")
		}
	} else {
		verified = in.HasDiffBaseline || in.OASTConfirmed
	}

	if in.OASTConfirmed && !isChallenged {
		verified = true
		if effRank < 5 {
			effRank = rawRank + 1
			if effRank > 5 {
				effRank = 5
			}
			reasons = append(reasons, "oast_confirmed:+1_sev")
		}
	}

	conf = clamp01(conf)
	if len(reasons) == 0 {
		reasons = append(reasons, "default")
	}

	return PolicyDecision{
		EffectiveSeverity: rankToSeverity(effRank),
		Confidence:        conf,
		Verified:          verified,
		Reason:            strings.Join(reasons, ";"),
	}
}
