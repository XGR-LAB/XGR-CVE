package diff

import "strings"

type EdgeClassification string

const (
	EdgeClean         EdgeClassification = "CLEAN"
	EdgeWAFChallenge  EdgeClassification = "WAF_CHALLENGE"
	EdgeSoftNotFound  EdgeClassification = "SOFT_404"
	EdgeCDNRateLimit  EdgeClassification = "CDN_RATE_LIMIT"
)

type EdgeSignal struct {
	Class  EdgeClassification
	Reason string
}

// ClassifyResponse inspects status code, headers, and body snippets to separate
// real findings from WAF/CDN challenges and soft-200 pages.
func ClassifyResponse(status int, headers map[string]string, body string) EdgeSignal {
	lowBody := strings.ToLower(body)

	if status == 429 {
		return EdgeSignal{Class: EdgeCDNRateLimit, Reason: "http 429"}
	}

	wafMarkers := []string{
		"cf-mitigation",
		"attention required! | cloudflare",
		"just a moment...",
		"akamai reference",
		"incapsula incident",
		"request blocked",
		"waf",
	}
	for _, m := range wafMarkers {
		if strings.Contains(lowBody, m) {
			return EdgeSignal{Class: EdgeWAFChallenge, Reason: "matched " + m}
		}
	}

	for k, v := range headers {
		lk := strings.ToLower(k)
		lv := strings.ToLower(v)
		if lk == "cf-mitigated" && lv != "" {
			return EdgeSignal{Class: EdgeWAFChallenge, Reason: "cf-mitigated header"}
		}
	}

	if status == 200 {
		softMarkers := []string{"page not found", "cannot get ", "no route matches", "404 not found"}
		for _, m := range softMarkers {
			if strings.Contains(lowBody, m) && len(lowBody) < 4096 {
				return EdgeSignal{Class: EdgeSoftNotFound, Reason: "soft-200: " + m}
			}
		}
	}

	return EdgeSignal{Class: EdgeClean, Reason: "ok"}
}
