package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type BundleSummary struct {
	GeneratedAt string          `json:"generated_at"`
	Total       int             `json:"total"`
	BySeverity  map[string]int  `json:"by_severity"`
	Findings    []FindingRecord `json:"findings"`
}

type FindingRecord struct {
	TemplateID   string `json:"template_id"`
	Severity     string `json:"severity"`
	URL          string `json:"url"`
	Status       int    `json:"status,omitempty"`
	EvidenceHash string `json:"evidence_hash,omitempty"`
	Remediation  string `json:"remediation,omitempty"`
}

// MergeJSONFiles menggabungkan beberapa file JSON hasil scan, melakukan deduplikasi
// berdasarkan evidence_hash (fallback ke template_id|url|severity), lalu mengurutkan.
func MergeJSONFiles(paths []string) (BundleSummary, error) {
	seen := make(map[string]struct{})
	counts := map[string]int{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
		"info":     0,
	}
	var merged []FindingRecord

	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return BundleSummary{}, fmt.Errorf("read %s: %w", p, err)
		}

		var items []FindingRecord
		if err := json.Unmarshal(raw, &items); err != nil {
			var wrapper struct {
				Findings []FindingRecord `json:"findings"`
			}
			if err2 := json.Unmarshal(raw, &wrapper); err2 != nil {
				return BundleSummary{}, fmt.Errorf("parse %s: %w", p, err)
			}
			items = wrapper.Findings
		}

		for _, it := range items {
			sev := strings.ToLower(strings.TrimSpace(it.Severity))
			if sev == "" {
				sev = "info"
			}
			it.Severity = sev

			key := strings.ToLower(strings.TrimSpace(it.EvidenceHash))
			if key == "" {
				key = fmt.Sprintf("%s|%s|%s", it.TemplateID, it.URL, it.Severity)
			}
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			merged = append(merged, it)
			counts[sev]++
		}
	}

	sort.Slice(merged, func(i, j int) bool {
		ri, rj := severityRank(merged[i].Severity), severityRank(merged[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if merged[i].TemplateID != merged[j].TemplateID {
			return merged[i].TemplateID < merged[j].TemplateID
		}
		return merged[i].URL < merged[j].URL
	})

	return BundleSummary{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Total:       len(merged),
		BySeverity:  counts,
		Findings:    merged,
	}, nil
}

func WriteBundleOutputs(jsonPath, mdPath string, summary BundleSummary) error {
	if err := os.MkdirAll(filepath.Dir(jsonPath), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(mdPath), 0o755); err != nil {
		return err
	}

	rawJSON, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(jsonPath, append(rawJSON, '\n'), 0o644); err != nil {
		return err
	}

	var sb strings.Builder
	sb.WriteString("# XGR-CVE Consolidated Audit Report\n\n")
	sb.WriteString(fmt.Sprintf("- Generated (UTC): `%s`\n", summary.GeneratedAt))
	sb.WriteString(fmt.Sprintf("- Total Unique Findings: **%d**\n\n", summary.Total))
	sb.WriteString("## Severity Summary\n\n")
	sb.WriteString("| Severity | Count |\n|---|---|\n")
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		sb.WriteString(fmt.Sprintf("| %s | %d |\n", strings.ToUpper(sev), summary.BySeverity[sev]))
	}
	sb.WriteString("\n## Findings\n\n")
	sb.WriteString("| Severity | Template | Target URL | Evidence Hash |\n|---|---|---|---|\n")
	for _, f := range summary.Findings {
		shortHash := f.EvidenceHash
		if len(shortHash) > 12 {
			shortHash = shortHash[:12]
		}
		sb.WriteString(fmt.Sprintf("| %s | `%s` | %s | `%s` |\n",
			strings.ToUpper(f.Severity), f.TemplateID, f.URL, shortHash))
	}

	return os.WriteFile(mdPath, []byte(sb.String()), 0o644)
}
