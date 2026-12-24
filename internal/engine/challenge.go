package engine

import (
	"net/http"
	"strings"
)

type ChallengeSignal struct {
	Detected bool
	Kind     string
	Reasons  []string
}

// DetectChallenge inspects HTTP status, headers, and response body for
// JS/WAF anti-bot interstitials and soft-200 challenge pages.
func DetectChallenge(statusCode int, headers http.Header, body []byte) ChallengeSignal {
	var sig ChallengeSignal

	bodyLower := strings.ToLower(string(body))
	csp := strings.ToLower(headers.Get("Content-Security-Policy"))
	ct := strings.ToLower(headers.Get("Content-Type"))
	cfEdge := strings.ToLower(headers.Get("Cf-Edge-Cache"))
	server := strings.ToLower(headers.Get("Server"))

	bodyMarkers := []struct {
		needle string
		reason string
	}{
		{"one moment, please", "body_one_moment_please"},
		{"window.location.reload", "body_js_reload"},
		{"cf-browser-verification", "body_cf_verification"},
		{"__cf_chl_", "body_cf_challenge_token"},
		{"checking your browser", "body_checking_browser"},
	}

	for _, m := range bodyMarkers {
		if strings.Contains(bodyLower, m.needle) {
			sig.Reasons = append(sig.Reasons, m.reason)
		}
	}

	if strings.Contains(csp, "default-src 'none'") && strings.Contains(csp, "nonce-") {
		sig.Reasons = append(sig.Reasons, "csp_strict_nonce_challenge")
	}

	if cfEdge == "no-cache" && strings.Contains(ct, "text/html") && len(sig.Reasons) > 0 {
		sig.Reasons = append(sig.Reasons, "edge_uncached_html")
	}

	if statusCode == http.StatusOK && len(sig.Reasons) > 0 {
		sig.Detected = true
		if strings.Contains(server, "nginx") {
			sig.Kind = "nginx_edge_js_challenge"
		} else {
			sig.Kind = "soft_200_challenge"
		}
		return sig
	}

	if statusCode == http.StatusAccepted || statusCode == http.StatusTooManyRequests || statusCode == http.StatusServiceUnavailable {
		if len(sig.Reasons) > 0 || strings.Contains(cfEdge, "no-cache") {
			sig.Detected = true
			sig.Kind = "rate_or_challenge_throttle"
		}
	}

	return sig
}
