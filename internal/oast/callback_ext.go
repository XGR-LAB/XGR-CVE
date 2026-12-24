package oast

import (
	"context"
	"net/http"
	"strings"
)

type CallbackEvent struct {
	Token    string `json:"token"`
	Protocol string `json:"protocol,omitempty"` // http | dns | smtp
	RemoteIP string `json:"remote_ip,omitempty"`
	Raw      string `json:"raw,omitempty"`
}

func VerifyTokens(ctx context.Context, client *http.Client, pollURL string, tokens []string) map[string]VerificationResult {
	out := make(map[string]VerificationResult, len(tokens))
	if strings.TrimSpace(pollURL) == "" {
		return out
	}
	if client == nil {
		client = http.DefaultClient
	}
	seen := make(map[string]struct{}, len(tokens))
	for _, tok := range tokens {
		t := strings.TrimSpace(tok)
		if t == "" {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out[t] = PollWebhookToken(ctx, client, pollURL, t)
	}
	return out
}
