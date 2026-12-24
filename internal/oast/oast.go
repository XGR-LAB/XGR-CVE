package oast

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type Hit struct {
	Token    string    `json:"token"`
	SourceIP string    `json:"source_ip,omitempty"`
	Protocol string    `json:"protocol,omitempty"`
	SeenAt   time.Time `json:"seen_at"`
}

type Provider interface {
	NewToken(tag string) (string, error)
	CallbackURL(token string) string
	Poll(ctx context.Context, token string) ([]Hit, error)
}

type NoopProvider struct {
	BaseDomain string
}

func (n *NoopProvider) NewToken(tag string) (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	cleanTag := strings.ToLower(strings.TrimSpace(tag))
	if cleanTag == "" {
		cleanTag = "scan"
	}
	return fmt.Sprintf("%s-%s", cleanTag, hex.EncodeToString(buf)), nil
}

func (n *NoopProvider) CallbackURL(token string) string {
	dom := strings.Trim(strings.TrimSpace(n.BaseDomain), "/")
	if dom == "" {
		return ""
	}
	if strings.HasPrefix(dom, "http://") || strings.HasPrefix(dom, "https://") {
		return fmt.Sprintf("%s/%s", dom, token)
	}
	return fmt.Sprintf("https://%s/%s", dom, token)
}

func (n *NoopProvider) Poll(_ context.Context, _ string) ([]Hit, error) {
	return nil, nil
}

type WebhookProvider struct {
	PollURL string
	BaseURL string
	Client  *http.Client
}

func (w *WebhookProvider) NewToken(tag string) (string, error) {
	p := &NoopProvider{BaseDomain: w.BaseURL}
	return p.NewToken(tag)
}

func (w *WebhookProvider) CallbackURL(token string) string {
	base := strings.TrimRight(strings.TrimSpace(w.BaseURL), "/")
	if base == "" {
		return ""
	}
	return base + "/" + token
}

func (w *WebhookProvider) Poll(ctx context.Context, token string) ([]Hit, error) {
	if strings.TrimSpace(w.PollURL) == "" {
		return nil, nil
	}
	client := w.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	sep := "?"
	if strings.Contains(w.PollURL, "?") {
		sep = "&"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, w.PollURL+sep+"token="+token, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, fmt.Errorf("oast poll status %d", res.StatusCode)
	}
	var hits []Hit
	if err := json.NewDecoder(res.Body).Decode(&hits); err != nil {
		return nil, err
	}
	return hits, nil
}
