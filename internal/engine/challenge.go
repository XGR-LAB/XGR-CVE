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
// JS/WAF anti-bot interstitials and soft-200 challenge pages while
// minimizing false positives on normal JSON/API or ordinary error pages.
func DetectChallenge(statusCode int, headers http.Header, body []byte) ChallengeSignal {
	var sig ChallengeSignal

	ct := strings.ToLower(headers.Get("Content-Type"))
	if strings.Contains(ct, "application/json") || strings.Contains(ct, "+json") {
		return sig
	}

	bodyLower := strings.ToLower(string(body))
	csp := strings.ToLower(headers.Get("Content-Security-Policy"))
	cfEdge := strings.ToLower(headers.Get("Cf-Edge-Cache"))
	cfMitigated := strings.ToLower(headers.Get("Cf-Mitigated"))
	server := strings.ToLower(headers.Get("Server"))

	addReason := func(r string) {
		for _, existing := range sig.Reasons {
			if existing == r {
				return
			}
		}
		sig.Reasons = append(sig.Reasons, r)
	}

	bodyMarkers := []struct {
		needle string
		reason string
	}{
		{"one moment, please", "body_one_moment_please"},
		{"window.location.reload", "body_js_reload"},
		{"cf-browser-verification", "body_cf_verification"},
		{"__cf_chl_", "body_cf_challenge_token"},
		{"checking your browser", "body_checking_browser"},
		{"cf-turnstile", "body_cf_turnstile"},
		{"challenge-platform", "body_challenge_platform"},
		{"ray id:", "body_ray_id"},
		{"incapsula incident id", "body_incapsula_id"},
		{"sucuri website firewall", "body_sucuri_firewall"},
	}

	for _, m := range bodyMarkers {
		if strings.Contains(bodyLower, m.needle) {
			addReason(m.reason)
		}
	}

	hasStrictNonceCSP := strings.Contains(csp, "default-src 'none'") && strings.Contains(csp, "nonce-")
	if hasStrictNonceCSP {
		addReason("csp_strict_nonce_challenge")
	}

	isHTML := strings.Contains(ct, "text/html") || ct == ""
	if cfEdge == "no-cache" && isHTML && len(sig.Reasons) > 0 {
		addReason("edge_uncached_html")
	}

	if cfMitigated == "challenge" {
		addReason("cf_mitigated_challenge")
		sig.Detected = true
		sig.Kind = "cloudflare_challenge"
		return sig
	}

	if statusCode == http.StatusOK {
		if len(sig.Reasons) > 0 {
			// Hindari false positive dari CSP ketat saja tanpa indikator JS/edge challenge.
			onlyCSP := len(sig.Reasons) == 1 && hasStrictNonceCSP
			if !onlyCSP {
				sig.Detected = true
				switch {
				case strings.Contains(server, "cloudflare") || strings.Contains(bodyLower, "__cf_chl_") || strings.Contains(bodyLower, "cf-browser-verification"):
					sig.Kind = "cloudflare_js_challenge"
				case strings.Contains(server, "nginx") && (strings.Contains(bodyLower, "window.location.reload") || strings.Contains(bodyLower, "one moment, please")):
					sig.Kind = "nginx_edge_js_challenge"
				default:
					sig.Kind = "soft_200_challenge"
				}
			}
		}
		return sig
	}

	if statusCode == http.StatusAccepted || statusCode == http.StatusForbidden || statusCode == http.StatusTooManyRequests || statusCode == http.StatusServiceUnavailable {
		if len(sig.Reasons) > 0 || (statusCode != http.StatusForbidden && strings.Contains(cfEdge, "no-cache")) {
			sig.Detected = true
			if statusCode == http.StatusForbidden {
				sig.Kind = "waf_challenge_403"
			} else {
				sig.Kind = "rate_or_challenge_throttle"
			}
		}
	}

	return sig
}
