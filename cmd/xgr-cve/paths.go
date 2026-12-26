package main

import (
	"os"
	"path/filepath"
	"strings"
)

func dirHasTemplates(dir string) bool {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return false
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	found := false
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext == ".yaml" || ext == ".yml" {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

func resolveTemplatesDir(explicit string) string {
	explicit = strings.TrimSpace(explicit)
	if explicit != "" && explicit != "templates" {
		return explicit
	}

	candidates := []string{
		os.Getenv("XGR_CVE_TEMPLATES"),
		"templates",
		"/opt/xgr-cve/templates",
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, "..", "templates"),
			filepath.Join(exeDir, "templates"),
		)
	}

	for _, c := range candidates {
		if dirHasTemplates(c) {
			return filepath.Clean(c)
		}
	}
	if env := strings.TrimSpace(os.Getenv("XGR_CVE_TEMPLATES")); env != "" {
		return env
	}
	return "/opt/xgr-cve/templates"
}

func resolveScriptsDir() string {
	if env := strings.TrimSpace(os.Getenv("XGR_CVE_SCRIPTS")); env != "" {
		return env
	}
	if _, err := os.Stat("scripts"); err == nil {
		return "scripts"
	}
	return "/opt/xgr-cve/scripts"
}

func resolveBinaryPath() string {
	if exe, err := os.Executable(); err == nil && exe != "" {
		return exe
	}
	if _, err := os.Stat("/opt/xgr-cve/bin/xgr-cve"); err == nil {
		return "/opt/xgr-cve/bin/xgr-cve"
	}
	return "xgr-cve"
}
