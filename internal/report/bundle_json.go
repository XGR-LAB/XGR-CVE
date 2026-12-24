package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

type ChallengeEntry struct {
	TemplateID string    `json:"template_id"`
	Target     string    `json:"target"`
	URL        string    `json:"url"`
	StatusCode int       `json:"status_code"`
	Kind       string    `json:"kind"`
	Reasons    []string  `json:"reasons,omitempty"`
	Timestamp  time.Time `json:"timestamp"`
}

type BundleReport struct {
	Target            string           `json:"target"`
	GeneratedAt       string           `json:"generated_at"`
	Status            string           `json:"status"`
	ChallengedTargets int              `json:"challenged_targets"`
	Challenges        []ChallengeEntry `json:"challenges"`
	Total             int              `json:"total"`
	BySeverity        map[string]int   `json:"by_severity"`
	Findings          []NormalizedFinding  `json:"findings"`
}

func BuildBundleReport(target string, records []NormalizedFinding, challenges []ChallengeEntry, now time.Time) BundleReport {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	counts := map[string]int{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
		"info":     0,
		"unknown":  0,
	}
	for _, r := range records {
		sev := r.Severity
		if sev == "" {
			sev = "unknown"
		}
		if _, ok := counts[sev]; !ok {
			sev = "unknown"
		}
		counts[sev]++
	}
	status := "COMPLETE"
	if len(challenges) > 0 {
		status = "INCONCLUSIVE_CHALLENGED"
	}
	if challenges == nil {
		challenges = []ChallengeEntry{}
	}
	if records == nil {
		records = []NormalizedFinding{}
	}
	return BundleReport{
		Target:            target,
		GeneratedAt:       now.UTC().Format(time.RFC3339),
		Status:            status,
		ChallengedTargets: len(challenges),
		Challenges:        challenges,
		Total:             len(records),
		BySeverity:        counts,
		Findings:          records,
	}
}

func WriteBundleJSON(path string, b BundleReport) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}
