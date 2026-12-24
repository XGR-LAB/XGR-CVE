package report

import (
	"encoding/json"
	"os"
	"strings"
	"time"
)

type SuppressionRule struct {
	Hash      string `json:"hash"`
	Reason    string `json:"reason,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"` // RFC3339 (opsional)
}

type SuppressionList struct {
	Rules []SuppressionRule `json:"rules"`
}

func LoadSuppressionList(path string) (*SuppressionList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var sl SuppressionList
	if err := json.Unmarshal(data, &sl); err != nil {
		return nil, err
	}
	return &sl, nil
}

func (sl *SuppressionList) IsSuppressed(hash string, now time.Time) (bool, string) {
	if sl == nil || len(sl.Rules) == 0 {
		return false, ""
	}
	target := strings.ToLower(strings.TrimSpace(hash))
	if target == "" {
		return false, ""
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for _, r := range sl.Rules {
		if strings.ToLower(strings.TrimSpace(r.Hash)) != target {
			continue
		}
		if exp := strings.TrimSpace(r.ExpiresAt); exp != "" {
			tExp, err := time.Parse(time.RFC3339, exp)
			if err == nil && !now.Before(tExp) {
				continue
			}
		}
		reason := strings.TrimSpace(r.Reason)
		if reason == "" {
			reason = "suppressed by hash"
		}
		return true, reason
	}
	return false, ""
}

func ApplySuppressions(items []NormalizedFinding, sl *SuppressionList, now time.Time) (kept []NormalizedFinding, suppressedCount int) {
	if sl == nil || len(items) == 0 {
		return items, 0
	}
	kept = make([]NormalizedFinding, 0, len(items))
	for _, it := range items {
		if ok, _ := sl.IsSuppressed(it.EvidenceHash, now); ok {
			suppressedCount++
			continue
		}
		kept = append(kept, it)
	}
	return kept, suppressedCount
}
