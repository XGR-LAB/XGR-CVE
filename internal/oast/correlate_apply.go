package oast

import "strings"

// FindingMeta mirrors the minimal fields needed to correlate OAST verification
// without coupling internal/oast to internal/report types.
type FindingMeta struct {
	TemplateID string
	URL        string
	Evidence   string
	Severity   string
	OASTStatus string
	OASTHits   int
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "info":
		return 1
	case "low":
		return 2
	case "medium":
		return 3
	case "high":
		return 4
	case "critical":
		return 5
	default:
		return 0
	}
}

func rankToSeverity(r int) string {
	switch r {
	case 1:
		return "info"
	case 2:
		return "low"
	case 3:
		return "medium"
	case 4:
		return "high"
	case 5:
		return "critical"
	default:
		return "info"
	}
}

// ApplyCorrelation annotates findings whose evidence/URL contains the token
// and optionally escalates severity by at most 1 step when CONFIRMED.
func ApplyCorrelation(items []FindingMeta, vr VerificationResult, escalateOnConfirm bool) []FindingMeta {
	out := make([]FindingMeta, len(items))
	copy(out, items)

	tok := strings.TrimSpace(vr.Token)
	if tok == "" {
		return out
	}

	for i := range out {
		if !MatchTokenInEvidence(out[i].Evidence, out[i].URL, tok) {
			continue
		}
		out[i].OASTStatus = vr.Status
		out[i].OASTHits = len(vr.Matches)

		if escalateOnConfirm && vr.Status == "CONFIRMED" {
			cur := severityRank(out[i].Severity)
			if cur > 0 && cur < 5 {
				next := cur + 1
				if strings.EqualFold(out[i].Severity, "medium") {
					next = 4 // medium -> high
				}
				out[i].Severity = rankToSeverity(next)
			}
		}
	}
	return out
}
