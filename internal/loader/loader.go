package loader

import (
	"fmt"
	"os"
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
