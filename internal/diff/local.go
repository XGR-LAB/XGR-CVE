package diff

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/XGR-LAB/xgr-cve/internal/report"
)

type LocalDiffResult struct {
	Added     []report.NormalizedFinding `json:"added"`
	Removed   []report.NormalizedFinding `json:"removed"`
	Changed   []ChangedFinding           `json:"changed"`
	Unchanged int                        `json:"unchanged"`
}

type ChangedFinding struct {
	Key    string                   `json:"key"`
	Before report.NormalizedFinding `json:"before"`
	After  report.NormalizedFinding `json:"after"`
}

func findingKey(f report.NormalizedFinding) string {
	return strings.TrimSpace(f.TemplateID) + "|" + strings.TrimSpace(f.URL)
}

func LoadFindingsJSON(path string) ([]report.NormalizedFinding, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var arr []report.NormalizedFinding
	if err := json.Unmarshal(raw, &arr); err == nil {
		return arr, nil
	}
	var env report.ReportEnvelope
	if err := json.Unmarshal(raw, &env); err == nil && env.Findings != nil {
		return env.Findings, nil
	}
	return nil, fmt.Errorf("invalid findings JSON format in %s", path)
}

func CompareLocalJSON(basePath, probePath string) (*LocalDiffResult, error) {
	baseItems, err := LoadFindingsJSON(basePath)
	if err != nil {
		return nil, fmt.Errorf("diff base error: %w", err)
	}
	probeItems, err := LoadFindingsJSON(probePath)
	if err != nil {
		return nil, fmt.Errorf("diff probe error: %w", err)
	}

	baseMap := make(map[string]report.NormalizedFinding, len(baseItems))
	for _, it := range baseItems {
		baseMap[findingKey(it)] = it
	}
	probeMap := make(map[string]report.NormalizedFinding, len(probeItems))
	for _, it := range probeItems {
		probeMap[findingKey(it)] = it
	}

	res := &LocalDiffResult{}
	for k, after := range probeMap {
		before, ok := baseMap[k]
		if !ok {
			res.Added = append(res.Added, after)
			continue
		}
		if before.StatusCode != after.StatusCode ||
			before.EvidenceHash != after.EvidenceHash ||
			before.Severity != after.Severity {
			res.Changed = append(res.Changed, ChangedFinding{
				Key:    k,
				Before: before,
				After:  after,
			})
		} else {
			res.Unchanged++
		}
	}
	for k, before := range baseMap {
		if _, ok := probeMap[k]; !ok {
			res.Removed = append(res.Removed, before)
		}
	}

	sort.Slice(res.Added, func(i, j int) bool { return findingKey(res.Added[i]) < findingKey(res.Added[j]) })
	sort.Slice(res.Removed, func(i, j int) bool { return findingKey(res.Removed[i]) < findingKey(res.Removed[j]) })
	sort.Slice(res.Changed, func(i, j int) bool { return res.Changed[i].Key < res.Changed[j].Key })
	return res, nil
}

func FormatLocalDiffMarkdown(res *LocalDiffResult, basePath, probePath string) string {
	var b strings.Builder
	b.WriteString("# XGR-CVE Local Baseline Diff Report\n\n")
	b.WriteString(fmt.Sprintf("- **Base:** `%s`\n", basePath))
	b.WriteString(fmt.Sprintf("- **Probe:** `%s`\n", probePath))
	b.WriteString(fmt.Sprintf("- **Added:** **%d** | **Removed:** **%d** | **Changed:** **%d** | **Unchanged:** **%d**\n\n",
		len(res.Added), len(res.Removed), len(res.Changed), res.Unchanged))

	if len(res.Removed) > 0 {
		b.WriteString("## Resolved / Removed\n\n")
		for _, it := range res.Removed {
			b.WriteString(fmt.Sprintf("- `%s` (`%s`) — %s (status `%d`)\n", it.TemplateID, it.Severity, it.URL, it.StatusCode))
		}
		b.WriteString("\n")
	}
	if len(res.Added) > 0 {
		b.WriteString("## New / Added\n\n")
		for _, it := range res.Added {
			b.WriteString(fmt.Sprintf("- `%s` (`%s`) — %s (status `%d`)\n", it.TemplateID, it.Severity, it.URL, it.StatusCode))
		}
		b.WriteString("\n")
	}
	if len(res.Changed) > 0 {
		b.WriteString("## Changed\n\n")
		for _, ch := range res.Changed {
			b.WriteString(fmt.Sprintf("- `%s` (`%s` -> `%s`, status `%d` -> `%d`)\n",
				ch.Key, ch.Before.Severity, ch.After.Severity, ch.Before.StatusCode, ch.After.StatusCode))
		}
		b.WriteString("\n")
	}
	if len(res.Added) == 0 && len(res.Removed) == 0 && len(res.Changed) == 0 {
		b.WriteString("Tidak ada perubahan temuan (timestamp diabaikan).\n")
	}
	return b.String()
}
