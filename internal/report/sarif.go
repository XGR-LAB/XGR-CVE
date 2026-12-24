package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type sarifResult struct {
	RuleID  string       `json:"ruleId"`
	Level   string       `json:"level"`
	Message sarifMessage `json:"message"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

func severityToSARIFLevel(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "high":
		return "error"
	case "medium", "low":
		return "warning"
	default:
		return "note"
	}
}

func WriteSARIF(path string, items []NormalizedFinding) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	results := make([]sarifResult, 0, len(items))
	for _, it := range items {
		msg := it.TemplateID
		if it.URL != "" {
			msg += " @ " + it.URL
		}
		if it.Evidence != "" {
			msg += " (" + it.Evidence + ")"
		}
		results = append(results, sarifResult{
			RuleID:  it.TemplateID,
			Level:   severityToSARIFLevel(it.Severity),
			Message: sarifMessage{Text: msg},
		})
	}
	log := sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{Name: "xgr-cve", Version: "v6"}},
			Results: results,
		}},
	}
	raw, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}
