package loader

import (
	"fmt"
	"os"
	"strings"
	"path/filepath"

	"github.com/XGR-LAB/xgr-cve/internal/model"
	"gopkg.in/yaml.v3"
)

func LoadDir(dir string) ([]model.Template, error) {
	var templates []model.Template

	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		ext := filepath.Ext(path)
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var t model.Template
		if err := yaml.Unmarshal(data, &t); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		if t.ID == "" || len(t.Requests) == 0 {
			return fmt.Errorf("invalid template %s: missing id or requests", path)
		}
		if t.Mode == "" {
			t.Mode = "safe_check"
		}
		templates = append(templates, t)
		return nil
	})
	return templates, err
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "info":
		return 1
	case "low":
		return 2
	case "medium":
		return 3
	case "high":
		return 4
	case "critical":
		return 5
	default:
		return 0
	}
}

func FilterTemplates(items []model.Template, includeTags, excludeTags []string, minSeverity string) []model.Template {
	inc := map[string]struct{}{}
	for _, t := range includeTags {
		t = strings.ToLower(strings.TrimSpace(t))
		if t != "" {
			inc[t] = struct{}{}
		}
	}
	exc := map[string]struct{}{}
	for _, t := range excludeTags {
		t = strings.ToLower(strings.TrimSpace(t))
		if t != "" {
			exc[t] = struct{}{}
		}
	}
	minRank := severityRank(minSeverity)

	out := make([]model.Template, 0, len(items))
	for _, tpl := range items {
		tags := make(map[string]struct{}, len(tpl.Tags))
		for _, tag := range tpl.Tags {
			tags[strings.ToLower(strings.TrimSpace(tag))] = struct{}{}
		}
		skip := false
		for k := range exc {
			if _, ok := tags[k]; ok {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		if len(inc) > 0 {
			matched := false
			for k := range inc {
				if _, ok := tags[k]; ok {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if minRank > 0 && severityRank(tpl.Severity) < minRank {
			continue
		}
		out = append(out, tpl)
	}
	return out
}
