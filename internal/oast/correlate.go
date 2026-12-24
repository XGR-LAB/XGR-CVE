package oast

import "strings"

// MatchTokenInEvidence checks whether a correlation token appears in finding evidence
// or URL so blind findings can be triaged consistently.
func MatchTokenInEvidence(evidence, urlStr, token string) bool {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return false
	}
	return strings.Contains(evidence, tok) || strings.Contains(urlStr, tok)
}
