package diff

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

type Snapshot struct {
	Label      string `json:"label"`
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	BodyHash   string `json:"body_hash"`
	BodyLen    int    `json:"body_len"`
}

type Result struct {
	URL           string   `json:"url"`
	BaselineLabel string   `json:"baseline_label"`
	ProbeLabel    string   `json:"probe_label"`
	StatusChanged bool     `json:"status_changed"`
	BodyChanged   bool     `json:"body_changed"`
	LengthDelta   int      `json:"length_delta"`
	Summary       string   `json:"summary"`
	Baseline      Snapshot `json:"baseline"`
	Probe         Snapshot `json:"probe"`
}

var noisePatterns = []*regexp.Regexp{
	regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`),
	regexp.MustCompile(`\b[0-9a-fA-F]{32,64}\b`),
	regexp.MustCompile(`(?i)(csrf|nonce|request[_-]?id|trace[_-]?id)=[A-Za-z0-9\-_]+`),
}

func NormalizeBody(body string) string {
	out := strings.TrimSpace(body)
	for _, re := range noisePatterns {
		out = re.ReplaceAllString(out, "<NOISE>")
	}
	return out
}

func MakeSnapshot(label, rawURL string, status int, body string) Snapshot {
	norm := NormalizeBody(body)
	sum := sha256.Sum256([]byte(norm))
	return Snapshot{
		Label:      label,
		URL:        rawURL,
		StatusCode: status,
		BodyHash:   hex.EncodeToString(sum[:]),
		BodyLen:    len(norm),
	}
}

func Compare(base, probe Snapshot) Result {
	statusChanged := base.StatusCode != probe.StatusCode
	bodyChanged := base.BodyHash != probe.BodyHash
	delta := probe.BodyLen - base.BodyLen

	var parts []string
	if statusChanged {
		parts = append(parts, fmt.Sprintf("status %d->%d", base.StatusCode, probe.StatusCode))
	}
	if bodyChanged {
		parts = append(parts, fmt.Sprintf("body drift (%+dB)", delta))
	}
	if len(parts) == 0 {
		parts = append(parts, "identical (after noise normalization)")
	}

	return Result{
		URL:           probe.URL,
		BaselineLabel: base.Label,
		ProbeLabel:    probe.Label,
		StatusChanged: statusChanged,
		BodyChanged:   bodyChanged,
		LengthDelta:   delta,
		Summary:       strings.Join(parts, ", "),
		Baseline:      base,
		Probe:         probe,
	}
}
