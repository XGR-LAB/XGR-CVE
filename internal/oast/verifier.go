package oast

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type Interaction struct {
	Token     string `json:"token"`
	Protocol  string `json:"protocol,omitempty"`
	SourceIP  string `json:"source_ip,omitempty"`
	Timestamp string `json:"timestamp,omitempty"`
}

type VerificationResult struct {
	Token     string        `json:"token"`
	Status    string        `json:"status"` // CONFIRMED | UNVERIFIED | ERROR
	Matches   []Interaction `json:"matches,omitempty"`
	ErrorText string        `json:"error,omitempty"`
}

func PollWebhookToken(ctx context.Context, client *http.Client, pollURL, token string) VerificationResult {
	res := VerificationResult{
		Token:  strings.TrimSpace(token),
		Status: "UNVERIFIED",
	}
	if res.Token == "" {
		res.ErrorText = "empty token"
		res.Status = "ERROR"
		return res
	}
	if strings.TrimSpace(pollURL) == "" {
		return res
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}

	sep := "?"
	if strings.Contains(pollURL, "?") {
		sep = "&"
	}
	reqURL := fmt.Sprintf("%s%stoken=%s", pollURL, sep, res.Token)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		res.Status = "ERROR"
		res.ErrorText = err.Error()
		return res
	}

	resp, err := client.Do(req)
	if err != nil {
		res.Status = "ERROR"
		res.ErrorText = err.Error()
		return res
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		res.Status = "ERROR"
		res.ErrorText = fmt.Sprintf("http %d", resp.StatusCode)
		return res
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		res.Status = "ERROR"
		res.ErrorText = err.Error()
		return res
	}

	var list []Interaction
	if err := json.Unmarshal(raw, &list); err == nil {
		for _, it := range list {
			if strings.Contains(it.Token, res.Token) || it.Token == "" {
				if it.Token == "" {
					it.Token = res.Token
				}
				res.Matches = append(res.Matches, it)
			}
		}
		if len(res.Matches) > 0 {
			res.Status = "CONFIRMED"
		}
		return res
	}

	if strings.Contains(string(raw), res.Token) {
		res.Status = "CONFIRMED"
		res.Matches = []Interaction{{Token: res.Token}}
	}
	return res
}
